//! Circuit Relay v2 client helpers: which connected peers can act as relays, and how to build the
//! `listen_on` multiaddr for a reservation.
//!
//! `libp2p::relay::client::Transport::listen_on` rejects a bare `/p2p/<relay>/p2p-circuit` with
//! `Error::MissingRelayAddr`: the address must start with the relay's own dialable transport
//! address, i.e. `/ip4/<ip>/udp/9010/quic-v1/p2p/<relay>/p2p-circuit`.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use libp2p::{Multiaddr, PeerId, identify, multiaddr::Protocol, relay};

use super::address_hygiene::{
    is_dialable_addr_with_policy, is_ephemeral_nat_udp_addr, is_routable_external_addr,
};
use super::ip_family::{IpFamily, IpFamilyGate, dial_family};

const MAX_TRACKED_RELAYS: usize = 256;
const MAX_ADDRS_PER_RELAY: usize = 16;

#[derive(Default)]
struct RelayInfo {
    /// Identify advertised `/libp2p/circuit/relay/0.2.0/hop`.
    hop_capable: bool,
    /// Relay's advertised listen addresses (dialable, non-relayed).
    listen_addrs: Vec<Multiaddr>,
    /// Remote addresses of live direct connections we dialed (inbound ephemeral ports excluded).
    dialed_addrs: Vec<Multiaddr>,
}

/// Directory of connected peers that may serve as relays.
#[derive(Default)]
pub struct RelayDirectory {
    peers: HashMap<PeerId, RelayInfo>,
}

fn is_relayed(addr: &Multiaddr) -> bool {
    addr.iter().any(|p| p == Protocol::P2pCircuit)
}

/// Extract the relay `PeerId` immediately preceding `/p2p-circuit` in a circuit multiaddr.
pub fn relay_peer_id(addr: &Multiaddr) -> Option<PeerId> {
    let mut prev_p2p: Option<PeerId> = None;
    for proto in addr.iter() {
        match proto {
            Protocol::P2p(peer) => prev_p2p = Some(peer),
            Protocol::P2pCircuit => return prev_p2p,
            _ => {}
        }
    }
    None
}

/// Rank a relay/circuit transport address: literal-IP QUIC (0) < literal-IP TCP (1) <
/// DNS QUIC (2) < DNS TCP (3).
pub fn circuit_addr_rank(addr: &Multiaddr) -> u8 {
    let mut is_dns = false;
    let mut is_quic = false;
    for proto in addr.iter() {
        match proto {
            Protocol::P2pCircuit => break,
            Protocol::Dns(_) | Protocol::Dns4(_) | Protocol::Dns6(_) | Protocol::Dnsaddr(_) => {
                is_dns = true;
            }
            Protocol::Quic | Protocol::QuicV1 => is_quic = true,
            _ => {}
        }
    }
    match (is_dns, is_quic) {
        (false, true) => 0,
        (false, false) => 1,
        (true, true) => 2,
        (true, false) => 3,
    }
}

/// Deduplicate `/p2p-circuit` addresses to at most **1 canonical address per relay `PeerId`**.
///
/// Non-circuit addresses are preserved in order. For each relay `PeerId`, addresses whose relay
/// hop belongs to a locally unreachable/suppressed IP family are skipped when a reachable variant
/// exists, and the best-ranked transport (literal-IP QUIC > literal-IP TCP > DNS QUIC > DNS TCP)
/// is kept so Swarm never advertises or dials 5 parallel circuits through the same relay.
pub fn deduplicate_circuit_addrs(
    addrs: impl IntoIterator<Item = Multiaddr>,
    gate: &IpFamilyGate,
    now: Instant,
) -> Vec<Multiaddr> {
    let mut direct = Vec::new();
    let mut best_per_relay: HashMap<PeerId, (bool, u8, Multiaddr)> = HashMap::new();
    let mut relay_order: Vec<PeerId> = Vec::new();
    let mut anonymous_circuit: Option<(bool, u8, Multiaddr)> = None;

    for addr in addrs {
        if !is_relayed(&addr) {
            direct.push(addr);
            continue;
        }
        let family_ok =
            gate.allows_addr(&addr, now) && dial_family(&addr).is_none_or(|f| gate.allows(f, now));
        let rank = circuit_addr_rank(&addr);
        if let Some(relay_id) = relay_peer_id(&addr) {
            match best_per_relay.entry(relay_id) {
                std::collections::hash_map::Entry::Vacant(slot) => {
                    relay_order.push(relay_id);
                    slot.insert((family_ok, rank, addr));
                }
                std::collections::hash_map::Entry::Occupied(mut slot) => {
                    let (cur_ok, cur_rank, _) = *slot.get();
                    if (family_ok && !cur_ok) || (family_ok == cur_ok && rank < cur_rank) {
                        slot.insert((family_ok, rank, addr));
                    }
                }
            }
        } else {
            let replace = anonymous_circuit
                .as_ref()
                .is_none_or(|(cur_ok, cur_rank, _)| {
                    (family_ok && !cur_ok) || (family_ok == *cur_ok && rank < *cur_rank)
                });
            if replace {
                anonymous_circuit = Some((family_ok, rank, addr));
            }
        }
    }

    for relay_id in relay_order {
        if let Some((family_ok, _, addr)) = best_per_relay.remove(&relay_id)
            && family_ok
        {
            direct.push(addr);
        }
    }
    if let Some((family_ok, _, addr)) = anonymous_circuit
        && family_ok
    {
        direct.push(addr);
    }
    direct
}

/// Remove trailing `/p2p/<id>` so exactly one is appended when building circuit addresses.
fn strip_p2p_suffix(mut addr: Multiaddr) -> Multiaddr {
    while matches!(addr.iter().last(), Some(Protocol::P2p(_))) {
        addr.pop();
    }
    addr
}

impl RelayDirectory {
    pub fn note_identify(&mut self, peer: PeerId, info: &identify::Info) {
        if self.peers.len() >= MAX_TRACKED_RELAYS && !self.peers.contains_key(&peer) {
            return;
        }
        let entry = self.peers.entry(peer).or_default();
        entry.hop_capable = info
            .protocols
            .iter()
            .any(|p| p.as_ref() == relay::HOP_PROTOCOL_NAME.as_ref());
        entry.listen_addrs = info
            .listen_addrs
            .iter()
            .filter(|a| !is_relayed(a) && !is_ephemeral_nat_udp_addr(a))
            .take(MAX_ADDRS_PER_RELAY)
            .cloned()
            .collect();
    }

    /// Record a live connection endpoint. Only addresses *we dialed* are dialable by definition.
    pub fn note_connection(&mut self, peer: PeerId, remote: &Multiaddr, we_dialed: bool) {
        if !we_dialed || is_relayed(remote) {
            return;
        }
        if self.peers.len() >= MAX_TRACKED_RELAYS && !self.peers.contains_key(&peer) {
            return;
        }
        let entry = self.peers.entry(peer).or_default();
        let addr = strip_p2p_suffix(remote.clone());
        if !entry.dialed_addrs.contains(&addr) && entry.dialed_addrs.len() < MAX_ADDRS_PER_RELAY {
            entry.dialed_addrs.push(addr);
        }
    }

    pub fn forget(&mut self, peer: &PeerId) {
        self.peers.remove(peer);
    }

    pub fn is_hop_capable(&self, peer: &PeerId) -> bool {
        self.peers.get(peer).is_some_and(|i| i.hop_capable)
    }

    /// Build `<relay transport addr>/p2p/<relay>/p2p-circuit` for `relay_peer`.
    ///
    /// Preference: literal-IP QUIC, then literal-IP TCP, then `/dns*` as a last resort (the
    /// reservation reuses the already-open connection, so the address chiefly has to be non-empty
    /// and well-formed). Families the local host cannot route are skipped.
    pub fn circuit_listen_addr(
        &self,
        relay_peer: PeerId,
        gate: &IpFamilyGate,
        allow_local: bool,
        now: Instant,
    ) -> Option<Multiaddr> {
        let info = self.peers.get(&relay_peer)?;
        if !info.hop_capable {
            return None;
        }
        let mut best: Option<(u8, Multiaddr)> = None;
        // Advertised addresses come first so that a `/dns/`-dialed bootnode still resolves to a
        // literal IP; connection endpoints break ties.
        for addr in info.listen_addrs.iter().chain(&info.dialed_addrs) {
            let addr = strip_p2p_suffix(addr.clone());
            let is_dns = addr
                .iter()
                .any(|p| matches!(p, Protocol::Dns(_) | Protocol::Dns4(_) | Protocol::Dns6(_)));
            let usable = if allow_local {
                is_dialable_addr_with_policy(&addr, true)
            } else {
                is_routable_external_addr(&addr)
            };
            if !usable || !gate.allows_addr(&addr, now) {
                continue;
            }
            if dial_family(&addr).is_some_and(|f| !gate.allows(f, now)) {
                continue;
            }
            let quic = addr.iter().any(|p| p == Protocol::QuicV1);
            let rank = match (is_dns, quic) {
                (false, true) => 0,
                (false, false) => 1,
                (true, true) => 2,
                (true, false) => 3,
            };
            if best.as_ref().is_none_or(|(r, _)| rank < *r) {
                best = Some((rank, addr));
            }
        }
        best.map(|(_, addr)| {
            addr.with(Protocol::P2p(relay_peer))
                .with(Protocol::P2pCircuit)
        })
    }
}

/// Tracks per-peer DCUtR / circuit-upgrade failures with exponential backoff (`5m -> 15m -> 60m`
/// plus bounded jitter) so non-upgradeable NAT/cross-family pairs do not hammer relays every 60s.
#[derive(Debug, Default)]
pub struct CircuitDialBackoff {
    entries: HashMap<PeerId, CircuitBackoffEntry>,
}

#[derive(Debug, Clone, Copy)]
struct CircuitBackoffEntry {
    failures: u32,
    next_allowed_at: Instant,
}

impl CircuitDialBackoff {
    /// Base backoff durations for failures 1, 2, 3+ (`5m -> 15m -> 60m`).
    const SCHEDULE_SECS: [u64; 3] = [5 * 60, 15 * 60, 60 * 60];
    const MAX_JITTER_SECS: u64 = 30;
    const MAX_ENTRIES: usize = 512;

    /// Records a DCUtR / circuit-upgrade failure for `peer` and returns the applied backoff duration.
    pub fn record_failure(&mut self, peer: PeerId, now: Instant) -> std::time::Duration {
        let failures = self
            .entries
            .get(&peer)
            .map(|e| e.failures.saturating_add(1))
            .unwrap_or(1);
        let base_secs = Self::SCHEDULE_SECS[(failures.saturating_sub(1) as usize).min(2)];
        // Deterministic per-peer jitter in `0..MAX_JITTER_SECS` avoids thundering herds while
        // keeping tests deterministic.
        let jitter_secs = peer
            .to_bytes()
            .iter()
            .fold(0u64, |acc, &b| acc.wrapping_add(b as u64))
            % Self::MAX_JITTER_SECS;
        let delay = std::time::Duration::from_secs(base_secs + jitter_secs);
        if self.entries.len() >= Self::MAX_ENTRIES && !self.entries.contains_key(&peer) {
            self.entries.retain(|_, e| e.next_allowed_at > now);
            if self.entries.len() >= Self::MAX_ENTRIES
                && let Some(oldest) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, e)| e.next_allowed_at)
                    .map(|(p, _)| *p)
            {
                self.entries.remove(&oldest);
            }
        }
        self.entries.insert(
            peer,
            CircuitBackoffEntry {
                failures,
                next_allowed_at: now + delay,
            },
        );
        delay
    }

    /// Returns `true` if `/p2p-circuit` dials to `peer` are currently in backoff.
    pub fn is_backed_off(&self, peer: &PeerId, now: Instant) -> bool {
        self.entries
            .get(peer)
            .is_some_and(|e| e.next_allowed_at > now)
    }

    /// Clears backoff for `peer` (e.g., on direct connection or when new direct addresses arrive).
    pub fn clear_peer(&mut self, peer: &PeerId) {
        self.entries.remove(peer);
    }

    /// Clears all backoff entries (e.g., on local NAT state or IP-family capability change).
    pub fn clear_all(&mut self) {
        self.entries.clear();
    }
}

/// Returns `[has_global_v4, has_global_v6]` for direct (non-circuit) global unicast addresses.
fn direct_global_families(addrs: &[Multiaddr]) -> [bool; 2] {
    let mut families = [false; 2];
    for addr in addrs {
        if addr.iter().any(|p| p == Protocol::P2pCircuit) {
            continue;
        }
        let Some(family) = crate::network::ip_family::dial_family(addr) else {
            continue;
        };
        let is_global = addr.iter().any(|p| match p {
            Protocol::Ip4(v4) => {
                crate::network::address_hygiene::is_global_unicast_ip(std::net::IpAddr::V4(v4))
            }
            Protocol::Ip6(v6) => {
                crate::network::address_hygiene::is_global_unicast_ip(std::net::IpAddr::V6(v6))
            }
            _ => false,
        });
        if is_global {
            families[family.index()] = true;
        }
    }
    families
}

/// Returns `true` when `addrs` contains at least one global direct address for the target peer,
/// and **none** of those direct addresses match an **effectively** routable local IP family
/// (locally routable AND not dynamically suppressed).
///
/// Under Direct-Only Data, an IPv4-only node (or an IPv6-only node whose RFC1918 IPv4 route is
/// dynamically suppressed) cannot hole-punch to an incompatible peer, so initiating a
/// `/p2p-circuit` dial only wastes relay capacity.
#[cfg(test)]
pub fn is_cross_family_incompatible(
    addrs: &[Multiaddr],
    gate: &IpFamilyGate,
    now: Instant,
) -> bool {
    let [has_v4, has_v6] = direct_global_families(addrs);
    if !has_v4 && !has_v6 {
        return false;
    }
    let v4_ok = has_v4 && gate.is_effectively_routable(IpFamily::V4, now);
    let v6_ok = has_v6 && gate.is_effectively_routable(IpFamily::V6, now);
    !v4_ok && !v6_ok
}

/// Per-relay cooldown applied when a relay returns `Connect(ResourceLimitExceeded)` so a
/// saturated relay (`boot1`/`boot2`) is not hammered every 5–10 seconds.
const RELAY_RESOURCE_LIMIT_COOLDOWN: std::time::Duration = std::time::Duration::from_secs(60);

/// Extract `(target_peer, relay_peer, is_resource_limit)` tuples from a `DialError` when an
/// outbound `/p2p-circuit/p2p/<target>` dial failed due to relay rejection/saturation
/// (`ResourceLimitExceeded`, `Unsupported`, `ReservationRefused`, `NoReservation`, or
/// `ResponseFromBehaviourCanceled` / `Canceled`).
pub fn classify_circuit_dial_error(
    error: &libp2p::swarm::DialError,
) -> Vec<(PeerId, Option<PeerId>, bool)> {
    let libp2p::swarm::DialError::Transport(failures) = error else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (addr, err) in failures {
        let libp2p::TransportError::Other(inner) = err else {
            continue;
        };
        let Some(target) = target_peer_of_circuit_dial(addr) else {
            continue;
        };
        let dbg = format!("{inner:?}");
        let is_resource_limit = dbg.contains("ResourceLimitExceeded");
        let is_circuit_rejection = is_resource_limit
            || dbg.contains("Unsupported")
            || dbg.contains("ReservationRefused")
            || dbg.contains("NoReservation")
            || dbg.contains("ResponseFromBehaviourCanceled")
            || dbg.contains("Canceled");
        if is_circuit_rejection {
            out.push((target, relay_peer_id(addr), is_resource_limit));
        }
    }
    out
}

/// Extracts the target `PeerId` of an outbound `/p2p-circuit/p2p/<target>` dial multiaddr.
///
/// Relay reservation listens (`/ip4/.../p2p/<relay>/p2p-circuit`) have no `/p2p/<target>`
/// component after `/p2p-circuit` and return `None`.
pub fn target_peer_of_circuit_dial(addr: &Multiaddr) -> Option<PeerId> {
    let mut after_circuit = false;
    for proto in addr.iter() {
        if after_circuit {
            if let Protocol::P2p(peer) = proto {
                return Some(peer);
            }
        } else if proto == Protocol::P2pCircuit {
            after_circuit = true;
        }
    }
    None
}

/// Returns `true` if `addr` is a `/p2p-circuit` address whose relay hop is `local_peer` itself.
///
/// A node can never dial a remote peer through itself as a relay; filtering self-relay circuits
/// prevents wasted dial attempts and Kademlia/route pollution.
pub fn is_self_relay_circuit(addr: &Multiaddr, local_peer: &PeerId) -> bool {
    relay_peer_id(addr).is_some_and(|relay| relay == *local_peer)
}

/// Extract the trailing `/p2p/<peer_id>` from a direct (non-circuit) multiaddr, if present.
fn direct_target_peer_id(addr: &Multiaddr) -> Option<PeerId> {
    if is_relayed(addr) {
        return None;
    }
    match addr.iter().last() {
        Some(Protocol::P2p(peer)) => Some(peer),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy)]
struct DirectBackoffEntry {
    consecutive_failures: u32,
    next_allowed_at: Option<Instant>,
}

/// Dual-keyed (`PeerId` + normalized direct `Multiaddr`) exponential backoff for repeated direct
/// dial failures against departed/offline peers (`30s -> 2m -> 10m -> 30m` after 2 consecutive
/// failures, plus bounded jitter).
///
/// Because `libp2p::Swarm` strips `/p2p/<peer_id>` before calling `Transport::dial`, keying by
/// both `PeerId` and normalized direct `Multiaddr` lets both `PlacementRoutes` and
/// `DialPolicyGuardTransport` suppress offline peer dial churn in 0ms. Clearing a peer clears
/// both keys, and configured bootnode peers and direct addresses are permanently exempt.
#[derive(Debug, Default)]
pub struct DirectDialBackoff {
    by_peer: HashMap<PeerId, DirectBackoffEntry>,
    by_addr: HashMap<Multiaddr, DirectBackoffEntry>,
    peer_to_addrs: HashMap<PeerId, HashSet<Multiaddr>>,
    addr_to_peer: HashMap<Multiaddr, PeerId>,
    exempt_peers: HashSet<PeerId>,
    exempt_addrs: HashSet<Multiaddr>,
}

impl DirectDialBackoff {
    /// Engage backoff starting on the 2nd consecutive direct dial failure.
    const THRESHOLD: u32 = 2;
    /// Escalating backoff tiers (`30s -> 2m -> 10m -> 30m`).
    const SCHEDULE_SECS: [u64; 4] = [30, 2 * 60, 10 * 60, 30 * 60];
    const MAX_JITTER_SECS: u64 = 15;
    const MAX_ENTRIES: usize = 1024;

    pub fn exempt_peer(&mut self, peer: PeerId) {
        self.exempt_peers.insert(peer);
        self.clear_peer(&peer);
    }

    pub fn exempt_addr(&mut self, addr: &Multiaddr) {
        if is_relayed(addr) {
            return;
        }
        let normalized = strip_p2p_suffix(addr.clone());
        self.exempt_addrs.insert(normalized.clone());
        self.clear_addr(&normalized);
    }

    pub fn record_failure(
        &mut self,
        peer: Option<PeerId>,
        addr: &Multiaddr,
        now: Instant,
    ) -> Option<Duration> {
        if is_relayed(addr) {
            return None;
        }
        let normalized = strip_p2p_suffix(addr.clone());
        if !super::address_hygiene::is_direct_routable_external_addr(&normalized) {
            return None;
        }
        if peer.is_some_and(|p| self.exempt_peers.contains(&p))
            || self.exempt_addrs.contains(&normalized)
        {
            return None;
        }

        // Compute new consecutive failure count across both keys so a peer failing over
        // multiple addresses or bare Kademlia dials escalates cleanly.
        let prev_failures = peer
            .and_then(|p| self.by_peer.get(&p).map(|e| e.consecutive_failures))
            .into_iter()
            .chain(
                self.by_addr
                    .get(&normalized)
                    .map(|e| e.consecutive_failures),
            )
            .max()
            .unwrap_or(0);
        let consecutive_failures = prev_failures.saturating_add(1);

        let delay = if consecutive_failures >= Self::THRESHOLD {
            let tier = (consecutive_failures - Self::THRESHOLD) as usize;
            let base_secs = Self::SCHEDULE_SECS[tier.min(Self::SCHEDULE_SECS.len() - 1)];
            let jitter_seed: u64 = normalized
                .as_ref()
                .iter()
                .fold(0u64, |acc, &b| acc.wrapping_add(u64::from(b)));
            let jitter_secs = jitter_seed % Self::MAX_JITTER_SECS;
            Some(Duration::from_secs(base_secs + jitter_secs))
        } else {
            None
        };
        let entry = DirectBackoffEntry {
            consecutive_failures,
            next_allowed_at: delay.map(|d| now + d),
        };

        if self.by_addr.len() >= Self::MAX_ENTRIES && !self.by_addr.contains_key(&normalized) {
            self.by_addr
                .retain(|_, e| e.next_allowed_at.is_some_and(|t| t > now));
            self.addr_to_peer
                .retain(|a, _| self.by_addr.contains_key(a));
        }
        if self.by_addr.len() < Self::MAX_ENTRIES || self.by_addr.contains_key(&normalized) {
            self.by_addr.insert(normalized.clone(), entry);
        }

        if let Some(peer_id) = peer {
            if self.by_peer.len() >= Self::MAX_ENTRIES && !self.by_peer.contains_key(&peer_id) {
                self.by_peer
                    .retain(|_, e| e.next_allowed_at.is_some_and(|t| t > now));
                self.peer_to_addrs
                    .retain(|p, _| self.by_peer.contains_key(p));
                self.addr_to_peer
                    .retain(|_, p| self.by_peer.contains_key(p));
            }
            if self.by_peer.len() < Self::MAX_ENTRIES || self.by_peer.contains_key(&peer_id) {
                self.by_peer.insert(peer_id, entry);
                if self.peer_to_addrs.len() < Self::MAX_ENTRIES
                    || self.peer_to_addrs.contains_key(&peer_id)
                {
                    let addrs = self.peer_to_addrs.entry(peer_id).or_default();
                    if addrs.len() < 16 {
                        addrs.insert(normalized.clone());
                    }
                }
                if self.addr_to_peer.len() < Self::MAX_ENTRIES
                    || self.addr_to_peer.contains_key(&normalized)
                {
                    self.addr_to_peer.insert(normalized, peer_id);
                }
            }
        }
        delay
    }

    pub fn is_blocked(
        &self,
        peer: Option<&PeerId>,
        addr: Option<&Multiaddr>,
        now: Instant,
    ) -> bool {
        if let Some(p) = peer {
            if self.exempt_peers.contains(p) {
                return false;
            }
            if self
                .by_peer
                .get(p)
                .and_then(|e| e.next_allowed_at)
                .is_some_and(|until| until > now)
            {
                return true;
            }
        }
        if let Some(a) = addr {
            if is_relayed(a) {
                return false;
            }
            let normalized = strip_p2p_suffix(a.clone());
            if self.exempt_addrs.contains(&normalized) {
                return false;
            }
            if self
                .by_addr
                .get(&normalized)
                .and_then(|e| e.next_allowed_at)
                .is_some_and(|until| until > now)
            {
                return true;
            }
        }
        false
    }

    /// Clears direct-dial backoff for `peer` AND every normalized direct `Multiaddr` associated
    /// with `peer`.
    pub fn clear_peer(&mut self, peer: &PeerId) {
        self.by_peer.remove(peer);
        if let Some(addrs) = self.peer_to_addrs.remove(peer) {
            for addr in addrs {
                self.by_addr.remove(&addr);
                self.addr_to_peer.remove(&addr);
            }
        }
    }

    /// Clears direct-dial backoff for `addr` and, if linked to a `PeerId`, clears that peer's
    /// dual-key backoff state as well.
    pub fn clear_addr(&mut self, addr: &Multiaddr) {
        let normalized = strip_p2p_suffix(addr.clone());
        self.by_addr.remove(&normalized);
        if let Some(peer) = self.addr_to_peer.remove(&normalized) {
            self.clear_peer(&peer);
        }
    }

    /// Clears all backoff entries while preserving configured bootnode exemptions.
    pub fn clear_all(&mut self) {
        self.by_peer.clear();
        self.by_addr.clear();
        self.peer_to_addrs.clear();
        self.addr_to_peer.clear();
    }
}

/// Shared dial policy enforced at both the outer transport boundary (`DialPolicyGuardTransport`),
/// `PlacementRoutes`, and Kademlia address admission (`try_add_kad_address`).
#[derive(Debug)]
pub struct DialPolicy {
    gate: &'static IpFamilyGate,
    local_peer: Option<PeerId>,
    backoff: std::sync::Mutex<CircuitDialBackoff>,
    direct_backoff: std::sync::Mutex<DirectDialBackoff>,
    /// Observed direct global IP families `[has_v4, has_v6]` per peer, evaluated live against
    /// `self.gate.is_effectively_routable(...)` so dynamic IP-family suppression immediately
    /// blocks cross-family `/p2p-circuit` dials without waiting for a new Identify exchange.
    peer_direct_families: std::sync::Mutex<HashMap<PeerId, [bool; 2]>>,
    /// Short per-relay cooldowns after `Connect(ResourceLimitExceeded)` to prevent circuit storms.
    relay_cooldowns: std::sync::Mutex<HashMap<PeerId, Instant>>,
    /// Short-lived AutoNAT server dial-back bypasses (`15s`) so an inbound AutoNAT probe can
    /// verify a peer that just opened port forwarding without permanently wiping `DirectDialBackoff`
    /// for unreachable NAT peers that probe every ~80-100s.
    autonat_probe_peers: std::sync::Mutex<HashMap<PeerId, Instant>>,
    autonat_probe_addrs: std::sync::Mutex<HashMap<Multiaddr, Instant>>,
    /// Whether loopback/private/ULA dials are permitted (dev/test/Friends mode).
    allow_local_network: std::sync::atomic::AtomicBool,
}

impl Default for DialPolicy {
    fn default() -> Self {
        Self {
            gate: crate::network::ip_family::global(),
            local_peer: None,
            backoff: std::sync::Mutex::new(CircuitDialBackoff::default()),
            direct_backoff: std::sync::Mutex::new(DirectDialBackoff::default()),
            peer_direct_families: std::sync::Mutex::new(HashMap::new()),
            relay_cooldowns: std::sync::Mutex::new(HashMap::new()),
            autonat_probe_peers: std::sync::Mutex::new(HashMap::new()),
            autonat_probe_addrs: std::sync::Mutex::new(HashMap::new()),
            allow_local_network: std::sync::atomic::AtomicBool::new(cfg!(test)),
        }
    }
}

impl DialPolicy {
    pub fn new() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self::default())
    }

    pub fn with_local_peer(local_peer: PeerId) -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            local_peer: Some(local_peer),
            ..Self::default()
        })
    }

    #[cfg(test)]
    pub fn with_gate(gate: &'static IpFamilyGate) -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            gate,
            local_peer: None,
            backoff: std::sync::Mutex::new(CircuitDialBackoff::default()),
            direct_backoff: std::sync::Mutex::new(DirectDialBackoff::default()),
            peer_direct_families: std::sync::Mutex::new(HashMap::new()),
            relay_cooldowns: std::sync::Mutex::new(HashMap::new()),
            autonat_probe_peers: std::sync::Mutex::new(HashMap::new()),
            autonat_probe_addrs: std::sync::Mutex::new(HashMap::new()),
            allow_local_network: std::sync::atomic::AtomicBool::new(true),
        })
    }

    pub fn set_allow_local_network(&self, allow: bool) {
        self.allow_local_network
            .store(allow, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn local_peer(&self) -> Option<PeerId> {
        self.local_peer
    }

    /// Exempt a configured bootnode `PeerId` from direct-dial backoff.
    pub fn register_bootnode_peer(&self, peer: PeerId) {
        self.direct_backoff
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .exempt_peer(peer);
    }

    /// Exempt a configured or resolved bootnode direct `Multiaddr` from direct-dial backoff.
    pub fn register_bootnode_addr(&self, addr: &Multiaddr) {
        self.direct_backoff
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .exempt_addr(addr);
    }

    /// Records a direct-dial failure (`HandshakeTimedOut`, `TimedOut`, `ConnectionRefused`)
    /// against `peer` / `addr`, engaging exponential backoff (`30s -> 2m -> 10m -> 30m`) after
    /// 2 consecutive failures. Configured bootnodes are exempt.
    pub fn record_direct_dial_failure(
        &self,
        peer: Option<PeerId>,
        addr: &Multiaddr,
        now: Instant,
    ) -> Option<Duration> {
        self.direct_backoff
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record_failure(peer, addr, now)
    }

    /// Grants a short-lived (`15s`) `DirectDialBackoff` bypass for an inbound AutoNAT dial-back
    /// probe so a peer that just opened port forwarding can be verified without permanently wiping
    /// `DirectDialBackoff` for unreachable NAT peers that probe every ~80-100s.
    pub fn allow_autonat_probe(&self, peer: PeerId, addrs: &[Multiaddr], now: Instant) {
        const AUTONAT_PROBE_BYPASS_TTL: Duration = Duration::from_secs(15);
        const MAX_BYPASS_ENTRIES: usize = 256;
        let until = now + AUTONAT_PROBE_BYPASS_TTL;
        {
            let mut peers = self
                .autonat_probe_peers
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if peers.len() >= MAX_BYPASS_ENTRIES && !peers.contains_key(&peer) {
                peers.retain(|_, exp| *exp > now);
            }
            if peers.len() < MAX_BYPASS_ENTRIES || peers.contains_key(&peer) {
                peers.insert(peer, until);
            }
        }
        let mut addr_map = self
            .autonat_probe_addrs
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for addr in addrs {
            if is_relayed(addr) {
                continue;
            }
            let normalized = strip_p2p_suffix(addr.clone());
            if addr_map.len() >= MAX_BYPASS_ENTRIES && !addr_map.contains_key(&normalized) {
                addr_map.retain(|_, exp| *exp > now);
            }
            if addr_map.len() < MAX_BYPASS_ENTRIES || addr_map.contains_key(&normalized) {
                addr_map.insert(normalized, until);
            }
        }
    }

    /// Ends any active AutoNAT probe bypass for `peer` once its inbound probe completes or fails.
    pub fn clear_autonat_probe_bypass(&self, peer: &PeerId, addrs: &[Multiaddr]) {
        self.autonat_probe_peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(peer);
        if !addrs.is_empty() {
            let mut addr_map = self
                .autonat_probe_addrs
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for addr in addrs {
                let normalized = strip_p2p_suffix(addr.clone());
                addr_map.remove(&normalized);
            }
        }
    }

    /// Returns `true` if direct dials to `peer` or `addr` are currently backed off (and not
    /// covered by an active short-lived AutoNAT server dial-back probe window).
    pub fn is_direct_dial_blocked(
        &self,
        peer: Option<&PeerId>,
        addr: Option<&Multiaddr>,
        now: Instant,
    ) -> bool {
        if let Some(p) = peer
            && self
                .autonat_probe_peers
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(p)
                .is_some_and(|until| *until > now)
        {
            return false;
        }
        if let Some(a) = addr
            && !is_relayed(a)
        {
            let normalized = strip_p2p_suffix(a.clone());
            if self
                .autonat_probe_addrs
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&normalized)
                .is_some_and(|until| *until > now)
            {
                return false;
            }
        }
        self.direct_backoff
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_blocked(peer, addr, now)
    }

    /// Clears direct-dial backoff for `peer` AND every normalized direct `Multiaddr` linked to it.
    pub fn clear_direct_backoff_peer(&self, peer: &PeerId) {
        self.direct_backoff
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear_peer(peer);
    }

    /// Clears direct-dial backoff for `addr` (and its linked `PeerId`, if any).
    pub fn clear_direct_backoff_addr(&self, addr: &Multiaddr) {
        self.direct_backoff
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear_addr(addr);
    }

    /// Records a DCUtR / circuit-upgrade failure for `peer` and returns the applied backoff.
    pub fn record_dcutr_failure(&self, peer: PeerId, now: Instant) -> std::time::Duration {
        self.backoff
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record_failure(peer, now)
    }

    /// Records a failed outbound `/p2p-circuit/p2p/<target>` dial (`ResourceLimitExceeded`,
    /// `Unsupported`, `ReservationRefused`, `NoReservation`, `ResponseFromBehaviourCanceled`).
    /// Applies per-target circuit dial backoff and, on `ResourceLimitExceeded`, a short per-relay
    /// cooldown so a saturated relay is not hammered repeatedly.
    pub fn record_circuit_dial_failure(
        &self,
        target: PeerId,
        relay: Option<PeerId>,
        is_resource_limit: bool,
        now: Instant,
    ) -> std::time::Duration {
        let delay = self
            .backoff
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record_failure(target, now);
        if is_resource_limit && let Some(relay_id) = relay {
            let mut cooldowns = self
                .relay_cooldowns
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if cooldowns.len() >= 256 && !cooldowns.contains_key(&relay_id) {
                cooldowns.retain(|_, exp| *exp > now);
            }
            if cooldowns.len() < 256 || cooldowns.contains_key(&relay_id) {
                cooldowns.insert(relay_id, now + RELAY_RESOURCE_LIMIT_COOLDOWN);
            }
        }
        delay
    }

    /// Returns `true` if `relay` is currently in a `ResourceLimitExceeded` cooldown window.
    pub fn is_relay_in_cooldown(&self, relay: &PeerId, now: Instant) -> bool {
        self.relay_cooldowns
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(relay)
            .is_some_and(|until| *until > now)
    }

    /// Updates observed direct global IP families for `peer` from its known addresses.
    pub fn note_peer_addrs(&self, peer: PeerId, addrs: &[Multiaddr]) {
        let families = direct_global_families(addrs);
        let mut map = self
            .peer_direct_families
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if families[0] || families[1] {
            if map.len() < 1024 || map.contains_key(&peer) {
                map.insert(peer, families);
            }
        } else {
            map.remove(&peer);
        }
    }

    /// Returns `true` if `peer` is currently cross-family incompatible under the gate's effective
    /// routable families (locally routable AND not dynamically suppressed).
    pub fn is_cross_family_incompatible(&self, peer: &PeerId, now: Instant) -> bool {
        if let Some(&[has_v4, has_v6]) = self
            .peer_direct_families
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(peer)
            && (has_v4 || has_v6)
        {
            let v4_ok = has_v4 && self.gate.is_effectively_routable(IpFamily::V4, now);
            let v6_ok = has_v6 && self.gate.is_effectively_routable(IpFamily::V6, now);
            return !v4_ok && !v6_ok;
        }
        false
    }

    /// Returns `true` if outbound `/p2p-circuit` dials to `peer` should be blocked (either
    /// cross-family incompatible under current effective routable families, or in circuit backoff).
    pub fn is_circuit_blocked(&self, peer: &PeerId, now: Instant) -> bool {
        if self.is_cross_family_incompatible(peer, now) {
            return true;
        }
        self.backoff
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_backed_off(peer, now)
    }

    /// Clears per-peer circuit backoff (ONLY on direct connection or newly advertised global
    /// direct addresses — never on relayed connections).
    pub fn clear_circuit_backoff(&self, peer: &PeerId) {
        self.backoff
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear_peer(peer);
    }

    /// Clears both circuit and direct-dial backoff for `peer` (e.g. on direct connection or
    /// newly advertised global direct addresses).
    pub fn clear_peer(&self, peer: &PeerId) {
        self.clear_circuit_backoff(peer);
        self.clear_direct_backoff_peer(peer);
    }

    /// Clears all circuit, direct-dial, and relay cooldown state (on local NAT or IP-family change).
    pub fn clear_all(&self) {
        self.backoff
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear_all();
        self.direct_backoff
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear_all();
        self.relay_cooldowns
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    /// Evaluates whether an outbound transport dial to `addr` must be rejected locally in 0ms.
    pub fn should_block_dial(&self, addr: &Multiaddr, now: Instant) -> bool {
        if let Some(local) = self.local_peer
            && is_self_relay_circuit(addr, &local)
        {
            return true;
        }
        // Reject bare `/p2p/<PEER>` (no transport/IP/DNS/Memory prefix) and non-routable
        // unspecified/link-local/multicast addresses unconditionally, plus all non-global
        // addresses (loopback, RFC 1918, CGNAT, IPv6 ULA) in Open mode (`!allow_local_network`).
        let allow_local = self
            .allow_local_network
            .load(std::sync::atomic::Ordering::Relaxed);
        let mut has_transport_prefix = false;
        for proto in addr.iter() {
            match proto {
                Protocol::Ip4(ip) => {
                    has_transport_prefix = true;
                    if ip.is_unspecified()
                        || ip.is_link_local()
                        || ip.is_multicast()
                        || ip.is_broadcast()
                        || (!allow_local
                            && !crate::network::address_hygiene::is_global_unicast_ip(
                                std::net::IpAddr::V4(ip),
                            ))
                    {
                        return true;
                    }
                }
                Protocol::Ip6(ip) => {
                    has_transport_prefix = true;
                    if crate::network::address_hygiene::is_always_invalid_v6(ip)
                        || (!allow_local
                            && !crate::network::address_hygiene::is_global_unicast_ip(
                                std::net::IpAddr::V6(ip),
                            ))
                    {
                        return true;
                    }
                }
                Protocol::Dns(_)
                | Protocol::Dns4(_)
                | Protocol::Dns6(_)
                | Protocol::Dnsaddr(_)
                | Protocol::Memory(_) => {
                    has_transport_prefix = true;
                }
                _ => {}
            }
        }
        if !has_transport_prefix {
            return true;
        }
        if !self.gate.allows_addr(addr, now) {
            return true;
        }
        if let Some(target) = target_peer_of_circuit_dial(addr) {
            if self.is_circuit_blocked(&target, now) {
                return true;
            }
            if let Some(relay) = relay_peer_id(addr)
                && self.is_relay_in_cooldown(&relay, now)
            {
                return true;
            }
        } else if !is_relayed(addr) {
            let target = direct_target_peer_id(addr);
            if self.is_direct_dial_blocked(target.as_ref(), Some(addr), now) {
                return true;
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use libp2p::{StreamProtocol, identity::Keypair};

    fn info(keypair: &Keypair, hop: bool, listen: &[&str]) -> identify::Info {
        let mut protocols = vec![StreamProtocol::new("/backdit/test")];
        if hop {
            protocols.push(relay::HOP_PROTOCOL_NAME);
        }
        identify::Info {
            public_key: keypair.public(),
            protocol_version: "test".into(),
            agent_version: "test".into(),
            listen_addrs: listen.iter().map(|a| a.parse().unwrap()).collect(),
            protocols,
            observed_addr: "/ip4/203.0.113.9/udp/1024/quic-v1".parse().unwrap(),
            signed_peer_record: None,
        }
    }

    #[test]
    fn builds_full_transport_circuit_address_with_single_p2p_component() {
        let kp = Keypair::generate_ed25519();
        let relay = kp.public().to_peer_id();
        let mut dir = RelayDirectory::default();
        let gate = IpFamilyGate::with_capabilities(true, true);
        dir.note_identify(
            relay,
            &info(
                &kp,
                true,
                &[
                    "/ip4/198.51.100.7/tcp/9010",
                    "/ip4/198.51.100.7/udp/9010/quic-v1",
                    "/ip4/10.0.0.4/udp/9010/quic-v1",
                ],
            ),
        );
        // A dialed address that already carries /p2p/<relay> must not produce a duplicate.
        dir.note_connection(
            relay,
            &format!("/dns/boot1.backdit.org/udp/9010/quic-v1/p2p/{relay}")
                .parse()
                .unwrap(),
            true,
        );
        let addr = dir
            .circuit_listen_addr(relay, &gate, false, Instant::now())
            .unwrap();
        assert_eq!(
            addr.to_string(),
            format!("/ip4/198.51.100.7/udp/9010/quic-v1/p2p/{relay}/p2p-circuit")
        );
        assert_eq!(
            addr.iter()
                .filter(|p| matches!(p, Protocol::P2p(_)))
                .count(),
            1
        );
    }

    #[test]
    fn deduplicate_circuit_addrs_emits_one_canonical_addr_per_relay() {
        let relay = Keypair::generate_ed25519().public().to_peer_id();
        let target = Keypair::generate_ed25519().public().to_peer_id();
        let gate_v4_only = IpFamilyGate::with_capabilities(true, false);
        let input: Vec<Multiaddr> = [
            format!("/dns/boot2.backdit.org/tcp/9010/p2p/{relay}/p2p-circuit/p2p/{target}"),
            format!("/dns/boot2.backdit.org/udp/9010/quic-v1/p2p/{relay}/p2p-circuit/p2p/{target}"),
            format!("/ip6/2001:db8::2/tcp/9010/p2p/{relay}/p2p-circuit/p2p/{target}"),
            format!("/ip6/2001:db8::2/udp/9010/quic-v1/p2p/{relay}/p2p-circuit/p2p/{target}"),
            format!("/ip4/198.51.100.2/udp/9010/quic-v1/p2p/{relay}/p2p-circuit/p2p/{target}"),
        ]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect();

        let deduped = deduplicate_circuit_addrs(input, &gate_v4_only, Instant::now());
        assert_eq!(deduped.len(), 1, "must collapse 5 relay variants into 1");
        assert_eq!(
            deduped[0].to_string(),
            format!("/ip4/198.51.100.2/udp/9010/quic-v1/p2p/{relay}/p2p-circuit/p2p/{target}")
        );
    }

    #[test]
    fn requires_hop_support_and_skips_unreachable_families() {
        let kp = Keypair::generate_ed25519();
        let relay = kp.public().to_peer_id();
        let mut dir = RelayDirectory::default();
        let v4_only = IpFamilyGate::with_capabilities(true, false);
        let now = Instant::now();

        dir.note_identify(relay, &info(&kp, false, &["/ip4/198.51.100.7/tcp/9010"]));
        assert!(
            dir.circuit_listen_addr(relay, &v4_only, false, now)
                .is_none()
        );
        assert!(!dir.is_hop_capable(&relay));

        dir.note_identify(
            relay,
            &info(
                &kp,
                true,
                &[
                    "/ip6/2001:4860:4860::1/udp/9010/quic-v1",
                    "/ip4/198.51.100.7/tcp/9010",
                ],
            ),
        );
        let addr = dir
            .circuit_listen_addr(relay, &v4_only, false, now)
            .unwrap();
        assert!(
            addr.to_string()
                .starts_with("/ip4/198.51.100.7/tcp/9010/p2p/")
        );
        assert!(dir.is_hop_capable(&relay));

        dir.forget(&relay);
        assert!(
            dir.circuit_listen_addr(relay, &v4_only, false, now)
                .is_none()
        );
    }

    #[test]
    fn inbound_ephemeral_endpoints_are_not_dialable_relay_addresses() {
        let kp = Keypair::generate_ed25519();
        let relay = kp.public().to_peer_id();
        let mut dir = RelayDirectory::default();
        let gate = IpFamilyGate::with_capabilities(true, true);
        dir.note_identify(relay, &info(&kp, true, &[]));
        dir.note_connection(
            relay,
            &"/ip4/198.51.100.7/udp/54321/quic-v1".parse().unwrap(),
            false,
        );
        assert!(
            dir.circuit_listen_addr(relay, &gate, false, Instant::now())
                .is_none()
        );
    }

    #[test]
    fn circuit_dial_backoff_escalates_and_clears_on_reset() {
        let peer = Keypair::generate_ed25519().public().to_peer_id();
        let mut backoff = CircuitDialBackoff::default();
        let t0 = Instant::now();

        assert!(!backoff.is_backed_off(&peer, t0));
        let d1 = backoff.record_failure(peer, t0);
        assert!(d1 >= std::time::Duration::from_secs(5 * 60));
        assert!(d1 < std::time::Duration::from_secs(5 * 60 + 30));
        assert!(backoff.is_backed_off(&peer, t0 + std::time::Duration::from_secs(60)));
        assert!(!backoff.is_backed_off(&peer, t0 + d1));

        let d2 = backoff.record_failure(peer, t0 + d1);
        assert!(d2 >= std::time::Duration::from_secs(15 * 60));
        assert!(d2 < std::time::Duration::from_secs(15 * 60 + 30));

        let d3 = backoff.record_failure(peer, t0 + d1 + d2);
        assert!(d3 >= std::time::Duration::from_secs(60 * 60));
        assert!(d3 < std::time::Duration::from_secs(60 * 60 + 30));

        backoff.clear_peer(&peer);
        assert!(!backoff.is_backed_off(&peer, t0 + d1 + d2));

        backoff.record_failure(peer, t0);
        backoff.clear_all();
        assert!(!backoff.is_backed_off(&peer, t0));
    }

    #[test]
    fn cross_family_incompatible_skips_v4_only_to_v6_only_circuit_dials() {
        let v4_only = IpFamilyGate::with_capabilities(true, false);
        let v6_only = IpFamilyGate::with_capabilities(false, true);
        let dual = IpFamilyGate::with_capabilities(true, true);
        let now = Instant::now();

        let peer_v6_only: Vec<Multiaddr> = vec![
            "/ip6/2600:1900::7/udp/9010/quic-v1".parse().unwrap(),
            "/ip4/198.51.100.1/udp/9010/quic-v1/p2p/12D3KooWRBhwfeP2Y4TCx1SM6s9rUoHhR5STiGwxBhgFRm3U3d3U/p2p-circuit".parse().unwrap(),
        ];
        assert!(is_cross_family_incompatible(&peer_v6_only, &v4_only, now));
        assert!(!is_cross_family_incompatible(&peer_v6_only, &v6_only, now));
        assert!(!is_cross_family_incompatible(&peer_v6_only, &dual, now));

        // Peer with only /p2p-circuit (both behind NAT) is NOT marked cross-family incompatible.
        let nat_only: Vec<Multiaddr> = vec![
            "/ip4/198.51.100.1/udp/9010/quic-v1/p2p/12D3KooWRBhwfeP2Y4TCx1SM6s9rUoHhR5STiGwxBhgFRm3U3d3U/p2p-circuit".parse().unwrap(),
        ];
        assert!(!is_cross_family_incompatible(&nat_only, &v4_only, now));
    }

    #[test]
    fn dynamic_ipv4_suppression_makes_v4_only_peers_cross_family_incompatible_in_dial_policy() {
        use std::sync::OnceLock;

        // Simulates `bd-pub-v6only-jp`: RFC1918 IPv4 makes static ipv4_routable=true, IPv6 works.
        static JP_GATE: OnceLock<IpFamilyGate> = OnceLock::new();
        let gate = JP_GATE.get_or_init(|| IpFamilyGate::with_capabilities(true, true));
        let policy = DialPolicy::with_gate(gate);
        let t0 = Instant::now();
        gate.record_success_at(IpFamily::V6, t0);

        let v4_peer = Keypair::generate_ed25519().public().to_peer_id();
        let relay = Keypair::generate_ed25519().public().to_peer_id();
        let v4_addrs: Vec<Multiaddr> = vec![
            "/ip4/34.4.210.149/udp/9010/quic-v1".parse().unwrap(),
            format!("/ip6/2600:1900::1/udp/9010/quic-v1/p2p/{relay}/p2p-circuit")
                .parse()
                .unwrap(),
        ];
        let circuit_dial: Multiaddr =
            format!("/ip6/2600:1900::1/udp/9010/quic-v1/p2p/{relay}/p2p-circuit/p2p/{v4_peer}")
                .parse()
                .unwrap();

        // Before IPv4 is suppressed, IPv4-only peer is NOT cross-family incompatible.
        policy.note_peer_addrs(v4_peer, &v4_addrs);
        assert!(!policy.is_cross_family_incompatible(&v4_peer, t0));
        assert!(!policy.should_block_dial(&circuit_dial, t0));

        // Once IPv4 is dynamically suppressed (e.g. 3 soft failures), IPv4-only peer IMMEDIATELY
        // becomes cross-family incompatible and circuit dials are blocked in 0ms without re-Identify.
        assert!(!gate.record_failure(IpFamily::V4, false, t0));
        assert!(!gate.record_failure(IpFamily::V4, false, t0));
        assert!(gate.record_failure(IpFamily::V4, false, t0));
        assert!(is_cross_family_incompatible(&v4_addrs, gate, t0));
        assert!(policy.is_cross_family_incompatible(&v4_peer, t0));
        assert!(policy.should_block_dial(&circuit_dial, t0));
    }

    #[test]
    fn circuit_dial_errors_engage_backoff_and_per_relay_cooldown_via_guard_transport() {
        use crate::network::ip_family::DialPolicyGuardTransport;
        use libp2p::TransportError;
        use libp2p::core::transport::{DialOpts as TransportDialOpts, MemoryTransport, Transport};
        use libp2p::swarm::DialError;
        use std::sync::OnceLock;

        static DUAL_GATE: OnceLock<IpFamilyGate> = OnceLock::new();
        let gate = DUAL_GATE.get_or_init(|| IpFamilyGate::with_capabilities(true, true));
        let policy = DialPolicy::with_gate(gate);
        let mut transport =
            DialPolicyGuardTransport::new(MemoryTransport::default(), policy.clone());

        let relay1 = Keypair::generate_ed25519().public().to_peer_id();
        let relay2 = Keypair::generate_ed25519().public().to_peer_id();
        let target_a = Keypair::generate_ed25519().public().to_peer_id();
        let target_b = Keypair::generate_ed25519().public().to_peer_id();
        let target_c = Keypair::generate_ed25519().public().to_peer_id();

        let dial_a_r1: Multiaddr =
            format!("/ip4/198.51.100.1/tcp/9010/p2p/{relay1}/p2p-circuit/p2p/{target_a}")
                .parse()
                .unwrap();
        let dial_b_r1: Multiaddr =
            format!("/ip4/198.51.100.1/tcp/9010/p2p/{relay1}/p2p-circuit/p2p/{target_b}")
                .parse()
                .unwrap();
        let dial_c_r2: Multiaddr =
            format!("/ip4/198.51.100.2/tcp/9010/p2p/{relay2}/p2p-circuit/p2p/{target_c}")
                .parse()
                .unwrap();

        let dial_err = DialError::Transport(vec![
            (
                dial_a_r1.clone(),
                TransportError::Other(std::io::Error::other("Connect(ResourceLimitExceeded)")),
            ),
            (
                dial_c_r2.clone(),
                TransportError::Other(std::io::Error::other(
                    "ResponseFromBehaviourCanceled(Canceled)",
                )),
            ),
        ]);
        let classified = classify_circuit_dial_error(&dial_err);
        assert_eq!(classified.len(), 2);

        let now = Instant::now();
        for (target, relay, is_res_limit) in classified {
            policy.record_circuit_dial_failure(target, relay, is_res_limit, now);
        }

        // target_a and target_c are both in per-target circuit backoff.
        assert!(policy.is_circuit_blocked(&target_a, now));
        assert!(policy.is_circuit_blocked(&target_c, now));
        // relay1 hit ResourceLimitExceeded -> per-relay cooldown blocks even OTHER targets on relay1!
        assert!(policy.is_relay_in_cooldown(&relay1, now));
        assert!(!policy.is_relay_in_cooldown(&relay2, now));

        let opts = TransportDialOpts {
            role: libp2p::core::Endpoint::Dialer,
            port_use: libp2p::core::transport::PortUse::Reuse,
        };
        assert!(matches!(
            transport.dial(dial_a_r1.clone(), opts),
            Err(TransportError::MultiaddrNotSupported(a)) if a == dial_a_r1
        ));
        assert!(matches!(
            transport.dial(dial_b_r1.clone(), opts),
            Err(TransportError::MultiaddrNotSupported(a)) if a == dial_b_r1
        ));
        assert!(matches!(
            transport.dial(dial_c_r2.clone(), opts),
            Err(TransportError::MultiaddrNotSupported(a)) if a == dial_c_r2
        ));
    }

    #[test]
    fn direct_dial_backoff_engages_blocks_both_keys_exempts_bootnodes_and_clears_cleanly() {
        use std::sync::OnceLock;

        static DIRECT_GATE: OnceLock<IpFamilyGate> = OnceLock::new();
        let gate = DIRECT_GATE.get_or_init(|| IpFamilyGate::with_capabilities(true, true));
        let policy = DialPolicy::with_gate(gate);
        let t0 = Instant::now();

        let offline_peer = Keypair::generate_ed25519().public().to_peer_id();
        let offline_addr: Multiaddr = "/ip4/50.64.38.216/udp/9010/quic-v1".parse().unwrap();
        let offline_addr_with_p2p: Multiaddr =
            format!("/ip4/50.64.38.216/udp/9010/quic-v1/p2p/{offline_peer}")
                .parse()
                .unwrap();

        // 1st failure does not engage backoff yet (threshold = 2).
        assert!(
            policy
                .record_direct_dial_failure(Some(offline_peer), &offline_addr, t0)
                .is_none()
        );
        assert!(!policy.should_block_dial(&offline_addr, t0));

        // 2nd consecutive failure engages tier 1 (~30s) and blocks BOTH PeerId and bare Multiaddr.
        let d1 = policy
            .record_direct_dial_failure(Some(offline_peer), &offline_addr, t0)
            .expect("2nd failure must engage direct-dial backoff");
        assert!(d1 >= Duration::from_secs(30) && d1 < Duration::from_secs(45));
        assert!(policy.is_direct_dial_blocked(Some(&offline_peer), None, t0));
        assert!(policy.should_block_dial(&offline_addr, t0));
        assert!(policy.should_block_dial(&offline_addr_with_p2p, t0));

        // 3rd failure escalates to tier 2 (~2m).
        let t1 = t0 + d1;
        let d2 = policy
            .record_direct_dial_failure(Some(offline_peer), &offline_addr, t1)
            .expect("3rd failure must escalate");
        assert!(d2 >= Duration::from_secs(120) && d2 < Duration::from_secs(135));

        // Clearing by PeerId clears BOTH PeerId and normalized Multiaddr keys.
        policy.clear_direct_backoff_peer(&offline_peer);
        assert!(!policy.is_direct_dial_blocked(Some(&offline_peer), Some(&offline_addr), t1));
        assert!(!policy.should_block_dial(&offline_addr, t1));

        // Bootnode PeerId and direct Multiaddr are permanently exempt.
        let boot_peer = Keypair::generate_ed25519().public().to_peer_id();
        let boot_addr: Multiaddr = "/ip4/129.153.129.53/udp/9010/quic-v1".parse().unwrap();
        policy.register_bootnode_peer(boot_peer);
        policy.register_bootnode_addr(&boot_addr);
        for _ in 0..5 {
            assert!(
                policy
                    .record_direct_dial_failure(Some(boot_peer), &boot_addr, t1)
                    .is_none()
            );
            assert!(
                policy
                    .record_direct_dial_failure(None, &boot_addr, t1)
                    .is_none()
            );
        }
        assert!(!policy.should_block_dial(&boot_addr, t1));
    }

    #[test]
    fn self_relay_circuit_is_blocked_by_dial_policy() {
        let local_peer = Keypair::generate_ed25519().public().to_peer_id();
        let other_relay = Keypair::generate_ed25519().public().to_peer_id();
        let target = Keypair::generate_ed25519().public().to_peer_id();

        let self_circuit: Multiaddr = format!(
            "/ip4/136.87.183.246/udp/9010/quic-v1/p2p/{local_peer}/p2p-circuit/p2p/{target}"
        )
        .parse()
        .unwrap();
        let remote_circuit: Multiaddr = format!(
            "/ip4/136.87.183.246/udp/9010/quic-v1/p2p/{other_relay}/p2p-circuit/p2p/{target}"
        )
        .parse()
        .unwrap();

        assert!(is_self_relay_circuit(&self_circuit, &local_peer));
        assert!(!is_self_relay_circuit(&remote_circuit, &local_peer));

        let policy = DialPolicy::with_local_peer(local_peer);
        assert!(policy.should_block_dial(&self_circuit, Instant::now()));
    }

    #[test]
    fn non_routable_and_bare_p2p_addresses_blocked_in_open_mode() {
        let gate = Box::leak(Box::new(IpFamilyGate::with_capabilities(true, true)));
        let policy = DialPolicy::with_gate(gate);
        policy.set_allow_local_network(false);
        let now = Instant::now();
        let peer = Keypair::generate_ed25519().public().to_peer_id();

        for blocked in [
            format!("/ip4/127.0.0.1/udp/9010/quic-v1/p2p/{peer}"),
            format!("/ip6/::1/udp/9010/quic-v1/p2p/{peer}"),
            format!("/ip4/0.0.0.0/tcp/9010/p2p/{peer}"),
            format!("/ip6/::/tcp/9010/p2p/{peer}"),
            format!("/ip4/169.254.1.2/tcp/9010/p2p/{peer}"),
            format!("/ip6/fe80::1/udp/9010/quic-v1/p2p/{peer}"),
            // RFC 1918 private LAN/VPC ranges
            format!("/ip4/10.10.0.2/udp/9010/quic-v1/p2p/{peer}"),
            format!("/ip4/172.16.0.5/tcp/9010/p2p/{peer}"),
            format!("/ip4/192.168.1.42/udp/9010/quic-v1/p2p/{peer}"),
            // CGNAT (100.64.0.0/10)
            format!("/ip4/100.64.12.34/udp/9010/quic-v1/p2p/{peer}"),
            // IPv6 ULA (fc00::/7)
            format!("/ip6/fc00::1/udp/9010/quic-v1/p2p/{peer}"),
            format!("/ip6/fd12:3456:789a::1/tcp/9010/p2p/{peer}"),
            format!("/p2p/{peer}"),
        ] {
            let ma: Multiaddr = blocked.parse().unwrap();
            assert!(
                policy.should_block_dial(&ma, now),
                "expected {blocked} to be blocked in Open mode"
            );
        }

        // Global unicast addresses remain allowed in Open mode.
        for allowed in [
            format!("/ip4/34.4.210.149/udp/9010/quic-v1/p2p/{peer}"),
            format!("/ip6/2600:1900::1/udp/9010/quic-v1/p2p/{peer}"),
        ] {
            let ma: Multiaddr = allowed.parse().unwrap();
            assert!(
                !policy.should_block_dial(&ma, now),
                "expected global {allowed} to be allowed in Open mode"
            );
        }

        // Loopback, RFC 1918, CGNAT, and IPv6 ULA are allowed when allow_local_network is enabled,
        // while unspecified/link-local/bare remain blocked.
        policy.set_allow_local_network(true);
        for local_allowed in [
            format!("/ip4/127.0.0.1/udp/9010/quic-v1/p2p/{peer}"),
            format!("/ip6/::1/udp/9010/quic-v1/p2p/{peer}"),
            format!("/ip4/10.10.0.2/udp/9010/quic-v1/p2p/{peer}"),
            format!("/ip4/172.16.0.5/tcp/9010/p2p/{peer}"),
            format!("/ip4/192.168.1.42/udp/9010/quic-v1/p2p/{peer}"),
            format!("/ip4/100.64.12.34/udp/9010/quic-v1/p2p/{peer}"),
            format!("/ip6/fc00::1/udp/9010/quic-v1/p2p/{peer}"),
            format!("/ip6/fd12:3456:789a::1/tcp/9010/p2p/{peer}"),
        ] {
            let ma: Multiaddr = local_allowed.parse().unwrap();
            assert!(
                !policy.should_block_dial(&ma, now),
                "expected {local_allowed} to be allowed when allow_local_network=true"
            );
        }
        let bare: Multiaddr = format!("/p2p/{peer}").parse().unwrap();
        assert!(policy.should_block_dial(&bare, now));
    }
}
