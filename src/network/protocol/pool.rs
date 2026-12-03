//! Share proof sessions per authenticated transport route, pinning its account.
use super::{
    HostEndpoint, PlacementClient, RemoteError, Request, RequestOperation, ResponseOperation,
};
use crate::{
    device::DeviceRevocation,
    identity::IdentityBundle,
    network::{NetworkError, NetworkHandle},
    workers::WorkerSet,
};
use libp2p::PeerId;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::{Arc, Mutex as StdMutex},
    time::{Duration, Instant},
};
use tokio::sync::Mutex;

const MAX_ROUTES: usize = 256;
/// Maximum `(PeerId -> AccountId)` entries retained in memory per client pool.
pub const MAX_PEER_ACCOUNT_CACHE: usize = 4_096;
/// Cache TTL (`6h`) for peers that rejected storage operations with `RemoteError::BootstrapOnly`.
pub const BOOTSTRAP_ONLY_TTL_SECS: u64 = 6 * 60 * 60;
/// Cache TTL (`15m`) for peers that rejected storage operations with `RemoteError::InsufficientCredit`.
pub const INSUFFICIENT_CREDIT_TTL_SECS: u64 = 15 * 60;
/// Cache TTL (`15m`) for peers that rejected storage operations with `RemoteError::QuotaExceeded`.
pub const QUOTA_EXCEEDED_TTL_SECS: u64 = 15 * 60;
/// Cache TTL (`10m`) for peers that recently timed out or failed transport dial/handshake.
pub const UNREACHABLE_DIAL_TTL_SECS: u64 = 10 * 60;
const MAX_REJECTION_CACHE: usize = 4_096;
type Route = Arc<Mutex<Option<Arc<PlacementClient>>>>;

#[derive(Default)]
struct ExpiringPeerCache {
    entries: HashMap<PeerId, Instant>,
}

impl ExpiringPeerCache {
    fn mark_at(&mut self, peer: PeerId, now: Instant, ttl_secs: u64) {
        let expiry = now + Duration::from_secs(ttl_secs);
        self.entries.retain(|_, exp| *exp > now);
        if self.entries.len() >= MAX_REJECTION_CACHE
            && !self.entries.contains_key(&peer)
            && let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, exp)| *exp)
                .map(|(p, _)| *p)
        {
            self.entries.remove(&oldest);
        }
        self.entries.insert(peer, expiry);
    }

    fn contains_at(&mut self, peer: &PeerId, now: Instant) -> bool {
        self.entries.retain(|_, exp| *exp > now);
        self.entries.contains_key(peer)
    }

    fn active_peers_at(&mut self, now: Instant) -> HashSet<PeerId> {
        self.entries.retain(|_, exp| *exp > now);
        self.entries.keys().copied().collect()
    }

    fn clear(&mut self, peer: &PeerId) {
        self.entries.remove(peer);
    }
}

#[derive(Default)]
struct PeerAccountMap {
    accounts: HashMap<PeerId, crate::account::AccountId>,
    order: VecDeque<PeerId>,
}

impl PeerAccountMap {
    fn get(&self, peer: &PeerId) -> Option<crate::account::AccountId> {
        self.accounts.get(peer).copied()
    }

    fn insert(&mut self, peer: PeerId, account: crate::account::AccountId) {
        if let Some(existing) = self.accounts.get_mut(&peer) {
            *existing = account;
            return;
        }
        while self.accounts.len() >= MAX_PEER_ACCOUNT_CACHE {
            if let Some(evicted) = self.order.pop_front() {
                self.accounts.remove(&evicted);
            } else {
                break;
            }
        }
        self.accounts.insert(peer, account);
        self.order.push_back(peer);
    }
}

pub struct PlacementClientPool {
    identity: Arc<IdentityBundle>,
    network: NetworkHandle,
    workers: WorkerSet,
    routes: Mutex<HashMap<PeerId, Route>>,
    peer_accounts: StdMutex<PeerAccountMap>,
    bootstrap_only_peers: StdMutex<ExpiringPeerCache>,
    insufficient_credit_peers: StdMutex<ExpiringPeerCache>,
    quota_exceeded_peers: StdMutex<ExpiringPeerCache>,
    unreachable_peers: StdMutex<ExpiringPeerCache>,
    pool_closed_peers: Arc<StdMutex<HashSet<PeerId>>>,
}
impl PlacementClientPool {
    pub async fn connect_hint(
        &self,
        endpoint: HostEndpoint,
        hints: &[String],
    ) -> Result<(), NetworkError> {
        let cancel = self.workers.cancellation_token();
        let res = tokio::select! {
            _ = cancel.cancelled() => Err(NetworkError::ChannelClosed),
            result = self.network.connect_placement_peer(endpoint.peer, hints.to_vec()) => result,
        };
        match &res {
            Ok(()) => self.clear_unreachable(&endpoint.peer),
            Err(
                NetworkError::PeerUnreachable(_)
                | NetworkError::ResourceUnavailable
                | NetworkError::ChannelClosed,
            ) => self.mark_unreachable(endpoint.peer),
            Err(_) => {}
        }
        res
    }
    pub fn new(identity: Arc<IdentityBundle>, network: NetworkHandle, workers: WorkerSet) -> Self {
        Self {
            identity,
            network,
            workers,
            routes: Mutex::new(HashMap::new()),
            peer_accounts: StdMutex::new(PeerAccountMap::default()),
            bootstrap_only_peers: StdMutex::new(ExpiringPeerCache::default()),
            insufficient_credit_peers: StdMutex::new(ExpiringPeerCache::default()),
            quota_exceeded_peers: StdMutex::new(ExpiringPeerCache::default()),
            unreachable_peers: StdMutex::new(ExpiringPeerCache::default()),
            pool_closed_peers: Arc::default(),
        }
    }

    /// Cache a peer that rejected storage with `RemoteError::BootstrapOnly` for 6 hours.
    pub fn mark_bootstrap_only(&self, peer: PeerId) {
        self.mark_bootstrap_only_at(peer, Instant::now());
    }

    pub(crate) fn mark_bootstrap_only_at(&self, peer: PeerId, now: Instant) {
        self.bootstrap_only_peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .mark_at(peer, now, BOOTSTRAP_ONLY_TTL_SECS);
    }

    /// Returns `true` if `peer` is within its cached `BootstrapOnly` exclusion TTL.
    pub fn is_bootstrap_only(&self, peer: &PeerId) -> bool {
        self.is_bootstrap_only_at(peer, Instant::now())
    }

    pub(crate) fn is_bootstrap_only_at(&self, peer: &PeerId, now: Instant) -> bool {
        self.bootstrap_only_peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_at(peer, now)
    }

    /// Snapshot all peers currently known to be `BootstrapOnly` (non-expired TTL).
    pub fn bootstrap_only_peers(&self) -> HashSet<PeerId> {
        self.bootstrap_only_peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .active_peers_at(Instant::now())
    }

    /// Cache a peer that rejected storage with `RemoteError::InsufficientCredit` for 15 minutes.
    pub fn mark_insufficient_credit(&self, peer: PeerId) {
        self.mark_insufficient_credit_at(peer, Instant::now());
        self.pool_closed_peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(peer);
        self.network.try_record_peer_pool_status(peer, Some(false));
    }

    /// Snapshot all peers known from live placement handshakes or `InsufficientCredit` rejections
    /// to have closed bootstrap pools.
    pub fn pool_closed_peers(&self) -> HashSet<PeerId> {
        self.pool_closed_peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub(crate) fn mark_insufficient_credit_at(&self, peer: PeerId, now: Instant) {
        self.insufficient_credit_peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .mark_at(peer, now, INSUFFICIENT_CREDIT_TTL_SECS);
    }

    /// Returns `true` if `peer` is within its cached `InsufficientCredit` backoff TTL.
    pub fn is_insufficient_credit(&self, peer: &PeerId) -> bool {
        self.is_insufficient_credit_at(peer, Instant::now())
    }

    pub(crate) fn is_insufficient_credit_at(&self, peer: &PeerId, now: Instant) -> bool {
        self.insufficient_credit_peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_at(peer, now)
    }

    /// Clear cached `InsufficientCredit` and `QuotaExceeded` lockouts for `peer`
    /// after freeing placements on that host (e.g. transfer cancel or file delete).
    pub fn clear_credit_limits(&self, peer: PeerId) {
        self.insufficient_credit_peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear(&peer);
        self.quota_exceeded_peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear(&peer);
    }

    /// Snapshot all peers currently in `InsufficientCredit` backoff TTL.
    pub fn insufficient_credit_peers(&self) -> HashSet<PeerId> {
        self.insufficient_credit_peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .active_peers_at(Instant::now())
    }

    /// Cache a peer that rejected storage with `RemoteError::QuotaExceeded` for 15 minutes.
    pub fn mark_quota_exceeded(&self, peer: PeerId) {
        self.mark_quota_exceeded_at(peer, Instant::now());
    }

    pub(crate) fn mark_quota_exceeded_at(&self, peer: PeerId, now: Instant) {
        self.quota_exceeded_peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .mark_at(peer, now, QUOTA_EXCEEDED_TTL_SECS);
    }

    /// Returns `true` if `peer` is within its cached `QuotaExceeded` exclusion TTL.
    pub fn is_quota_exceeded(&self, peer: &PeerId) -> bool {
        self.quota_exceeded_peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_at(peer, Instant::now())
    }

    /// Snapshot all peers currently in `QuotaExceeded` backoff TTL.
    pub fn quota_exceeded_peers(&self) -> HashSet<PeerId> {
        self.quota_exceeded_peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .active_peers_at(Instant::now())
    }

    /// Cache a peer that failed transport dial/handshake as unreachable for 10 minutes.
    pub fn mark_unreachable(&self, peer: PeerId) {
        self.mark_unreachable_at(peer, Instant::now());
    }

    pub(crate) fn mark_unreachable_at(&self, peer: PeerId, now: Instant) {
        self.unreachable_peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .mark_at(peer, now, UNREACHABLE_DIAL_TTL_SECS);
    }

    /// Clear `peer` from the unreachable dial cache once it connects again.
    pub fn clear_unreachable(&self, peer: &PeerId) {
        self.unreachable_peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear(peer);
    }

    /// Returns `true` if `peer` is within the unreachable dial backoff TTL.
    pub fn is_unreachable(&self, peer: &PeerId) -> bool {
        self.is_unreachable_at(peer, Instant::now())
    }

    pub(crate) fn is_unreachable_at(&self, peer: &PeerId, now: Instant) -> bool {
        self.unreachable_peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_at(peer, now)
    }

    /// Snapshot all peers currently in unreachable dial backoff TTL.
    pub fn unreachable_peers(&self) -> HashSet<PeerId> {
        self.unreachable_peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .active_peers_at(Instant::now())
    }

    /// Lookup an in-memory `PeerId -> AccountId` mapping learned from prior handshakes.
    pub fn cached_peer_account(&self, peer: &PeerId) -> Option<crate::account::AccountId> {
        self.peer_accounts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(peer)
    }

    /// Record a `PeerId -> AccountId` mapping (bounded FIFO eviction at 4,096 entries).
    pub fn record_peer_account(&self, peer: PeerId, account: crate::account::AccountId) {
        self.peer_accounts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(peer, account);
    }

    #[cfg(test)]
    pub fn cached_peer_account_count(&self) -> usize {
        self.peer_accounts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .accounts
            .len()
    }

    /// First contact verifies an account certificate against the actual transport
    /// peer. This discovers an account; it is not an externally supplied trust pin.
    pub async fn discover(&self, peer: PeerId) -> Result<Arc<PlacementClient>, NetworkError> {
        if self.is_bootstrap_only(&peer) {
            return Err(NetworkError::PlacementRejected(RemoteError::BootstrapOnly));
        }
        if self.is_insufficient_credit(&peer) {
            return Err(NetworkError::PlacementRejected(
                RemoteError::InsufficientCredit,
            ));
        }
        if self.is_quota_exceeded(&peer) {
            return Err(NetworkError::PlacementRejected(RemoteError::QuotaExceeded));
        }
        self.client(peer, None, vec![]).await
    }

    /// Previously persisted account bindings always override discovery.
    pub async fn pinned(
        &self,
        endpoint: HostEndpoint,
        revocations: Vec<DeviceRevocation>,
    ) -> Result<Arc<PlacementClient>, NetworkError> {
        self.client(endpoint.peer, Some(endpoint.account), revocations)
            .await
    }

    async fn client(
        &self,
        peer: PeerId,
        expected: Option<crate::account::AccountId>,
        revocations: Vec<DeviceRevocation>,
    ) -> Result<Arc<PlacementClient>, NetworkError> {
        let cancel = self.workers.cancellation_token();
        tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(NetworkError::ChannelClosed),
            result = tokio::time::timeout(Duration::from_secs(120), self.client_inner(peer, expected, revocations)) =>
                result.map_err(|_| NetworkError::PeerUnreachable("Placement route deadline exceeded".into()))?,
        }
    }

    async fn client_inner(
        &self,
        peer: PeerId,
        expected: Option<crate::account::AccountId>,
        revocations: Vec<DeviceRevocation>,
    ) -> Result<Arc<PlacementClient>, NetworkError> {
        let route = {
            let mut routes = self.routes.lock().await;
            if let Some(route) = routes.get(&peer) {
                route.clone()
            } else {
                if routes.len() >= MAX_ROUTES {
                    // Reclaim only idle entries. Persisted owner intents retain
                    // their account pin independently of this bounded cache.
                    let idle = routes.iter().find_map(|(peer, route)| {
                        if Arc::strong_count(route) != 1 {
                            return None;
                        }
                        let state = route.try_lock().ok()?;
                        state
                            .as_ref()
                            .is_none_or(|client| Arc::strong_count(client) == 1)
                            .then_some(*peer)
                    });
                    if let Some(peer) = idle {
                        routes.remove(&peer);
                    } else {
                        return Err(NetworkError::ResourceUnavailable);
                    }
                }
                let route = Arc::new(Mutex::new(None));
                routes.insert(peer, route.clone());
                route
            }
        };
        let mut state = route.lock().await;
        if let Some(client) = state.as_ref() {
            if expected.is_some_and(|account| account != client.endpoint().account) {
                return Err(NetworkError::PlacementAuthenticationFailed);
            }
            client.refresh_revocations(revocations).await?;
            return Ok(client.clone());
        }
        let mut discovered = None;
        let account = if let Some(account) = expected {
            account
        } else {
            let hello = Request::signed(
                &self.identity,
                None,
                [0; 32],
                RequestOperation::Hello,
                None,
                super::wire::current_time()
                    .map_err(|_| NetworkError::PlacementAuthenticationFailed)?,
            )
            .map_err(|_| NetworkError::PlacementAuthenticationFailed)?;
            let reply = match self.network.placement_request(peer, hello, vec![]).await {
                Ok(reply) => {
                    self.clear_unreachable(&peer);
                    reply
                }
                Err(NetworkError::PlacementRejected(RemoteError::BootstrapOnly)) => {
                    self.mark_bootstrap_only(peer);
                    return Err(NetworkError::PlacementRejected(RemoteError::BootstrapOnly));
                }
                Err(err) => {
                    if matches!(
                        err,
                        NetworkError::PeerUnreachable(_)
                            | NetworkError::ChannelClosed
                            | NetworkError::ResourceUnavailable
                    ) {
                        self.mark_unreachable(peer);
                    }
                    return Err(err);
                }
            };
            if let ResponseOperation::Error { code } = reply.control.body {
                tracing::warn!(
                    peer = %peer,
                    code = ?code,
                    "Placement Hello discovery rejected by host"
                );
                if code == RemoteError::BootstrapOnly {
                    self.mark_bootstrap_only(peer);
                }
                return Err(NetworkError::PlacementRejected(code));
            }
            if !matches!(reply.control.body, ResponseOperation::Challenge { .. }) {
                tracing::warn!(
                    peer = %peer,
                    "Placement Hello discovery returned unexpected response body"
                );
                return Err(NetworkError::PlacementAuthenticationFailed);
            }
            let account = reply.control.auth.certificate.account_id;
            self.record_peer_account(peer, account);
            discovered = Some(reply);
            account
        };
        if expected.is_some() {
            self.record_peer_account(peer, account);
        }
        let mut client = PlacementClient::new(
            self.identity.clone(),
            self.network.clone(),
            HostEndpoint { account, peer },
            revocations,
            self.workers.clone(),
        )?
        .with_pool_closed_peers(Arc::clone(&self.pool_closed_peers));
        if let Some(reply) = discovered {
            client.accept_discovery_challenge(reply);
        }
        let client = Arc::new(client);
        *state = Some(client.clone());
        Ok(client)
    }
}
