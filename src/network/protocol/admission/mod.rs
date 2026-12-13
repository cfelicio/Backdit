//! Server-owned proven sessions shared with the decoder. No deserializer can mint a permit.
use crate::network::protocol::wire::{
    RequestControl, RequestOperation, WireChallenge, denied, invalid,
};
use crate::{
    account::AccountId,
    device::{DeviceCertificate, DeviceRevocation},
    metadata::{MAX_HOST_REVOCATIONS, PlacementId},
    storage::{
        SealedHostedObject,
        sealing::{
            HostSealer, SealingError, StorageAuthorization, StorageConnection, StorageSession,
            UnsealedPayload,
        },
    },
};
use libp2p::PeerId;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    io,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
pub const MAX_PENDING_SESSIONS: usize = 64;
pub const PENDING_SESSION_TTL: Duration = Duration::from_secs(15);
pub const DEFAULT_MAX_READY_SESSIONS: usize = 256;
pub const MAX_READY_SESSIONS_LIMIT: usize = 512;
pub const READY_IDLE_EVICT_GRACE: Duration = Duration::from_secs(30);
pub(super) const MAX_NONCES: usize = 4096;
pub(super) const MAX_HELLO_NONCES: usize = 2048;

pub(super) struct BoundedNonces {
    entries: HashMap<(PeerId, [u8; 32]), Instant>,
    order: VecDeque<(PeerId, [u8; 32])>,
    cap: usize,
}

impl BoundedNonces {
    fn new(cap: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            cap,
        }
    }

    fn prune_expired(&mut self, now: Instant) {
        while let Some(front) = self.order.front() {
            match self.entries.get(front) {
                Some(&dl) if dl > now => break,
                Some(_) => {
                    if let Some(k) = self.order.pop_front() {
                        self.entries.remove(&k);
                    }
                }
                None => {
                    self.order.pop_front();
                }
            }
        }
        if self.entries.len() >= self.cap / 2 {
            self.entries.retain(|_, dl| *dl > now);
        }
    }

    fn contains(&self, key: &(PeerId, [u8; 32]), now: Instant) -> bool {
        self.entries.get(key).is_some_and(|dl| *dl > now)
    }

    fn remove(&mut self, key: &(PeerId, [u8; 32])) {
        self.entries.remove(key);
    }

    fn insert(&mut self, key: (PeerId, [u8; 32]), deadline: Instant, now: Instant) {
        self.prune_expired(now);
        if let std::collections::hash_map::Entry::Occupied(mut e) = self.entries.entry(key) {
            e.insert(deadline);
            return;
        }
        while self.entries.len() >= self.cap {
            let Some(oldest) = self.order.pop_front() else {
                self.entries.clear();
                break;
            };
            self.entries.remove(&oldest);
        }
        self.entries.insert(key, deadline);
        self.order.push_back(key);
    }
}

struct Pending {
    connection: StorageConnection,
    certificate: DeviceCertificate,
    hello_nonce: [u8; 32],
    issued_at: Instant,
    seq: u64,
    deadline: Instant,
}
struct Ready {
    connection: StorageConnection,
    certificate: DeviceCertificate,
    session: Arc<StorageSession>,
    used_nonces: HashSet<[u8; 32]>,
    last_used_at: Instant,
}
struct State {
    pending: HashMap<PeerId, Pending>,
    ready: HashMap<PeerId, Ready>,
    // Isolate FIFO-bounded unauthenticated Hello nonces (never returning busy() on floods) from
    // proven handshake nonces so >2,048 unauthenticated Hellos never wedge newcomers or evict proven nonces.
    unproved_hello_nonces: BoundedNonces,
    proven_hello_nonces: BoundedNonces,
    revocations: Vec<DeviceRevocation>,
    clock: Option<(u64, Instant)>,
    next_pending_seq: u64,
}
pub struct Admission {
    host: AccountId,
    sealer: HostSealer,
    max_ready_sessions: usize,
    state: Mutex<State>,
}
pub struct RequestPermit {
    session: Arc<StorageSession>,
    connection: StorageConnection,
    certificate: DeviceCertificate,
    nonce: [u8; 32],
}
impl RequestPermit {
    pub fn owner(&self) -> AccountId {
        self.session.owner()
    }
    pub fn recipient(&self) -> [u8; 32] {
        self.session.recipient()
    }
}
impl Admission {
    pub fn new(host: AccountId, revocations: Vec<DeviceRevocation>) -> io::Result<Self> {
        Self::with_max_ready_sessions(host, revocations, DEFAULT_MAX_READY_SESSIONS)
    }

    pub fn with_max_ready_sessions(
        host: AccountId,
        revocations: Vec<DeviceRevocation>,
        max_ready_sessions: usize,
    ) -> io::Result<Self> {
        if revocations.len() > MAX_HOST_REVOCATIONS {
            return Err(invalid());
        }
        for revocation in &revocations {
            revocation
                .validate(revocation.account_id)
                .map_err(|_| denied())?;
        }
        Ok(Self {
            host,
            sealer: HostSealer::new(host).map_err(sealing_error)?,
            max_ready_sessions: max_ready_sessions.clamp(1, MAX_READY_SESSIONS_LIMIT),
            state: Mutex::new(State {
                pending: HashMap::new(),
                ready: HashMap::new(),
                unproved_hello_nonces: BoundedNonces::new(MAX_HELLO_NONCES),
                proven_hello_nonces: BoundedNonces::new(MAX_HELLO_NONCES),
                revocations,
                clock: None,
                next_pending_seq: 0,
            }),
        })
    }

    pub fn ready_session_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .ready
            .len()
    }

    pub fn pending_session_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pending
            .len()
    }

    #[cfg(test)]
    pub(crate) fn test_backdate_ready_last_used(&self, peer: PeerId, elapsed: Duration) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ready) = state.ready.get_mut(&peer) {
            ready.last_used_at = Instant::now() - elapsed;
        }
    }
    pub fn hello(
        &self,
        control: &RequestControl,
        actual_peer: PeerId,
        now: u64,
    ) -> io::Result<WireChallenge> {
        control.validate(now)?;
        if !matches!(control.body, RequestOperation::Hello)
            || control
                .auth
                .target
                .is_some_and(|target| target != self.host)
        {
            return Err(denied());
        }
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        check_clock(&mut state, now)?;
        let revocations = for_account(&state, control.auth.certificate.account_id);
        control.auth.verify_transport(
            control.auth.certificate.account_id,
            actual_peer,
            &revocations,
            now,
        )?;
        let now_inst = Instant::now();
        state.unproved_hello_nonces.prune_expired(now_inst);
        state.proven_hello_nonces.prune_expired(now_inst);
        let hello_key = (actual_peer, control.auth.nonce);
        if state.unproved_hello_nonces.contains(&hello_key, now_inst)
            || state.proven_hello_nonces.contains(&hello_key, now_inst)
        {
            return Err(denied());
        }
        // Unauthenticated Hello floods fill only `pending` (15s TTL) and NEVER evict `ready` sessions.
        // Drop only expired pending entries and enforce `MAX_PENDING_SESSIONS`.
        let expired: Vec<_> = state
            .pending
            .iter()
            .filter(|(_, pending)| pending.deadline <= now_inst)
            .map(|(peer, _)| *peer)
            .collect();
        for peer in expired {
            if let Some(pending) = state.pending.remove(&peer) {
                self.sealer.forget_connection(&pending.connection);
            }
        }
        // A fresh, fully authenticated Hello replaces this peer's unfinished
        // challenge. Lost replies/cancelled proof drivers can retry immediately;
        // the old capability is invalidated before allocating its replacement.
        if let Some(pending) = state.pending.remove(&actual_peer) {
            self.sealer.forget_connection(&pending.connection);
        }
        // Evict the oldest unauthenticated pending handshake (FIFO) so a flood of
        // fresh PeerIds cannot wedge newcomers out of `pending` while never touching `ready`.
        while state.pending.len() >= MAX_PENDING_SESSIONS {
            let oldest_peer = state
                .pending
                .iter()
                .min_by_key(|(_, pending)| (pending.issued_at, pending.seq))
                .map(|(peer, _)| *peer);
            let Some(evict_peer) = oldest_peer else {
                break;
            };
            if let Some(evicted) = state.pending.remove(&evict_peer) {
                self.sealer.forget_connection(&evicted.connection);
            }
        }
        let mut nonce = [0; 32];
        getrandom::fill(&mut nonce).map_err(|_| invalid())?;
        let connection = StorageConnection {
            account: control.auth.certificate.account_id,
            peer: actual_peer,
            session: nonce,
        };
        let challenge = self
            .sealer
            .challenge(
                StorageAuthorization {
                    connection: &connection,
                    now,
                    revocations: &revocations,
                },
                &control.auth.certificate,
            )
            .map_err(sealing_error)?;
        let pending_seq = state.next_pending_seq;
        state.next_pending_seq = pending_seq.wrapping_add(1);
        state.unproved_hello_nonces.insert(
            (actual_peer, control.auth.nonce),
            now_inst + Duration::from_secs(900),
            now_inst,
        );
        state.pending.insert(
            actual_peer,
            Pending {
                connection,
                certificate: control.auth.certificate.clone(),
                hello_nonce: control.auth.nonce,
                issued_at: now_inst,
                seq: pending_seq,
                deadline: now_inst + PENDING_SESSION_TTL,
            },
        );
        Ok(challenge.into())
    }
    pub fn prove(
        &self,
        control: &RequestControl,
        actual_peer: PeerId,
        now: u64,
    ) -> io::Result<u64> {
        control.validate(now)?;
        let RequestOperation::Prove { proof } = &control.body else {
            return Err(invalid());
        };
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        check_clock(&mut state, now)?;
        let pending = state.pending.get(&actual_peer).ok_or_else(denied)?;
        if control.auth.target != Some(self.host)
            || control.auth.session != pending.connection.session
            || control.auth.certificate != pending.certificate
        {
            return Err(denied());
        }
        let revocations = for_account(&state, pending.connection.account);
        control.auth.verify_transport(
            pending.connection.account,
            actual_peer,
            &revocations,
            now,
        )?;
        // Enforce `max_ready_sessions` ONLY when promoting an authenticated peer into `ready`.
        if !state.ready.contains_key(&actual_peer) && state.ready.len() >= self.max_ready_sessions {
            let expired_ready: Vec<_> = state
                .ready
                .iter()
                .filter(|(_, ready)| {
                    self.sealer
                        .authorize_session(
                            &ready.session,
                            StorageAuthorization {
                                connection: &ready.connection,
                                now,
                                revocations: &[],
                            },
                        )
                        .is_err()
                })
                .map(|(peer, _)| *peer)
                .collect();
            for peer in expired_ready {
                if let Some(evicted) = state.ready.remove(&peer) {
                    self.sealer.forget_connection(&evicted.connection);
                }
            }
            if state.ready.len() >= self.max_ready_sessions {
                let now_inst = Instant::now();
                let lru_idle_peer = state
                    .ready
                    .iter()
                    .filter(|(_, ready)| {
                        now_inst.saturating_duration_since(ready.last_used_at)
                            >= READY_IDLE_EVICT_GRACE
                    })
                    .min_by_key(|(_, ready)| ready.last_used_at)
                    .map(|(peer, _)| *peer);
                if let Some(evict_peer) = lru_idle_peer {
                    if let Some(evicted) = state.ready.remove(&evict_peer) {
                        self.sealer.forget_connection(&evicted.connection);
                    }
                } else {
                    return Err(busy());
                }
            }
        }
        // Scope checks precede consumption. A matching failed proof is one-use.
        let pending = state.pending.remove(&actual_peer).ok_or_else(denied)?;
        let session = self
            .sealer
            .complete(
                StorageAuthorization {
                    connection: &pending.connection,
                    now,
                    revocations: &revocations,
                },
                proof.clone().into_proof(),
            )
            .map_err(sealing_error)?;
        let expires = session.expires_at();
        let proven_key = (actual_peer, pending.hello_nonce);
        state.unproved_hello_nonces.remove(&proven_key);
        let prove_inst = Instant::now();
        state.proven_hello_nonces.insert(
            proven_key,
            prove_inst + Duration::from_secs(900),
            prove_inst,
        );
        let mut used_nonces = HashSet::new();
        used_nonces.insert(control.auth.nonce);
        if let Some(old_ready) = state.ready.insert(
            actual_peer,
            Ready {
                connection: pending.connection,
                certificate: pending.certificate,
                session: Arc::new(session),
                used_nonces,
                last_used_at: Instant::now(),
            },
        ) {
            self.sealer.forget_connection(&old_ready.connection);
        }
        Ok(expires)
    }
    pub fn admit(&self, control: &RequestControl, now: u64) -> io::Result<RequestPermit> {
        control.validate(now)?;
        if matches!(
            control.body,
            RequestOperation::Hello | RequestOperation::Prove { .. }
        ) || control.auth.target != Some(self.host)
        {
            return Err(denied());
        }
        let peer = control.auth.certificate.peer_id().map_err(|_| denied())?;
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        check_clock(&mut state, now)?;
        let revocations = for_account(&state, control.auth.certificate.account_id);
        let ready = state.ready.get_mut(&peer).ok_or_else(denied)?;
        if ready.connection.session != control.auth.session
            || ready.certificate != control.auth.certificate
        {
            return Err(denied());
        }
        self.sealer
            .authorize_session(
                &ready.session,
                StorageAuthorization {
                    connection: &ready.connection,
                    now,
                    revocations: &revocations,
                },
            )
            .map_err(sealing_error)?;
        if ready.used_nonces.contains(&control.auth.nonce) {
            return Err(denied());
        }
        if ready.used_nonces.len() >= MAX_NONCES {
            return Err(busy());
        }
        // Never forget an accepted nonce while the session is live; new sessions
        // have independent random tokens, so cache expiry cannot reopen replay.
        ready.used_nonces.insert(control.auth.nonce);
        ready.last_used_at = Instant::now();
        Ok(RequestPermit {
            session: ready.session.clone(),
            connection: ready.connection.clone(),
            certificate: ready.certificate.clone(),
            nonce: control.auth.nonce,
        })
    }
    pub fn authorize_request_permit(
        &self,
        permit: &RequestPermit,
        control: &RequestControl,
        peer: PeerId,
        now: u64,
    ) -> io::Result<()> {
        control.validate(now)?;
        if control.auth.certificate != permit.certificate
            || control.auth.nonce != permit.nonce
            || control.auth.session != permit.connection.session
            || control.auth.target != Some(self.host)
        {
            return Err(denied());
        }
        self.authorize_permit(permit, peer, now)
    }
    pub fn authorize_permit(
        &self,
        permit: &RequestPermit,
        actual_peer: PeerId,
        now: u64,
    ) -> io::Result<()> {
        if permit.connection.peer != actual_peer {
            return Err(denied());
        }
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        check_clock(&mut state, now)?;
        let ready = state.ready.get_mut(&actual_peer).ok_or_else(denied)?;
        if ready.connection != permit.connection
            || !Arc::ptr_eq(&ready.session, &permit.session)
            || ready.certificate != permit.certificate
        {
            return Err(denied());
        }
        ready.last_used_at = Instant::now();
        let revocations = for_account(&state, permit.owner());
        self.sealer
            .authorize_session(
                &permit.session,
                StorageAuthorization {
                    connection: &permit.connection,
                    now,
                    revocations: &revocations,
                },
            )
            .map_err(sealing_error)
    }
    #[allow(clippy::too_many_arguments)]
    pub fn admit_sealed(
        &self,
        permit: &RequestPermit,
        actual_peer: PeerId,
        placement: PlacementId,
        expected_source_size: u64,
        expected_sealed_root: [u8; 32],
        payload: UnsealedPayload,
        now: u64,
    ) -> io::Result<SealedHostedObject> {
        self.authorize_permit(permit, actual_peer, now)?;
        let revocations = {
            let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            for_account(&state, permit.owner())
        };
        self.sealer
            .admit_sealed(
                &permit.session,
                StorageAuthorization {
                    connection: &permit.connection,
                    now,
                    revocations: &revocations,
                },
                placement,
                expected_source_size,
                expected_sealed_root,
                payload,
            )
            .map_err(sealing_error)
    }
    /// Apply only after the signed revocation has been durably persisted by the host.
    pub fn apply_revocation(&self, revocation: DeviceRevocation) -> io::Result<()> {
        revocation
            .validate(revocation.account_id)
            .map_err(|_| denied())?;
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let existing = state.revocations.iter().position(|record| {
            record.account_id == revocation.account_id && record.peer_id == revocation.peer_id
        });
        if let Some(index) = existing {
            if state.revocations[index].revoked_at <= revocation.revoked_at {
                return Ok(());
            }
        } else if state.revocations.len() >= MAX_HOST_REVOCATIONS {
            return Err(busy());
        }
        let peer: PeerId = revocation.peer_id.parse().map_err(|_| denied())?;
        if let Some(pending) = state.pending.get(&peer)
            && pending.connection.account == revocation.account_id
        {
            let pending = state.pending.remove(&peer).ok_or_else(denied)?;
            self.sealer.forget_connection(&pending.connection);
        }
        state.ready.retain(|_, ready| {
            ready.connection.account != revocation.account_id || ready.connection.peer != peer
        });
        if let Some(index) = existing {
            state.revocations[index] = revocation;
        } else {
            state.revocations.push(revocation);
        }
        Ok(())
    }
    /// Last transport connection closed: outstanding capabilities cannot revive it.
    pub fn disconnect(&self, peer: PeerId) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(pending) = state.pending.remove(&peer) {
            self.sealer.forget_connection(&pending.connection);
        }
        state.ready.remove(&peer);
    }
    pub fn revocations_for(&self, account: AccountId) -> Vec<DeviceRevocation> {
        for_account(
            &self.state.lock().unwrap_or_else(|e| e.into_inner()),
            account,
        )
    }
}
fn for_account(state: &State, account: AccountId) -> Vec<DeviceRevocation> {
    state
        .revocations
        .iter()
        .filter(|r| r.account_id == account)
        .cloned()
        .collect()
}
fn check_clock(state: &mut State, now: u64) -> io::Result<()> {
    // An inactive server still detects a large rollback relative to monotonic
    // elapsed time; it cannot silently revive expired packet timestamps.
    if let Some((wall, instant)) = state.clock {
        let predicted = wall.saturating_add(instant.elapsed().as_secs());
        if now.saturating_add(30) < predicted {
            return Err(denied());
        }
        if now > predicted {
            state.clock = Some((now, Instant::now()));
        }
    } else {
        state.clock = Some((now, Instant::now()));
    }
    Ok(())
}
pub(super) fn busy() -> io::Error {
    io::Error::new(
        io::ErrorKind::WouldBlock,
        "Placement session capacity exhausted",
    )
}
pub(super) fn sealing_error(error: SealingError) -> io::Error {
    match error {
        SealingError::Memory(error) => io::Error::new(io::ErrorKind::WouldBlock, error),
        SealingError::Busy => busy(),
        SealingError::Unauthorized | SealingError::InvalidProof => denied(),
        _ => invalid(),
    }
}

#[cfg(test)]
mod tests;
