//! Event handlers for network swarm events.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use libp2p::{
    Multiaddr, PeerId, Swarm, autonat, identify,
    kad::{self, Mode as KadMode},
    relay,
    swarm::SwarmEvent,
    upnp,
};
use tokio::sync::oneshot;
use tracing::{debug, info, warn};

use crate::config::{BuildHashPolicy, NetworkMode, NetworkProfile};
use crate::metadata::MetadataDb;

use crate::network::behaviour::{BackditBehaviour, BackditBehaviourEvent};
use crate::network::command::NetworkCommand;
use crate::network::error::NetworkError;
use crate::network::pow::{
    decode_provenance_hex, parse_any_backdit_provenance_hex, parse_build_hash, parse_pow_nonce,
    parse_provenance_hex, parse_provenance_sha256, verify_puzzle_detailed,
};

use crate::metrics;

mod commands;
mod handlers;

pub use commands::{handle_command, handle_swarm_event};

/// Shared dependencies and mutable state for swarm/event handlers.
pub struct EventHandlerContext<'a> {
    pub pow_difficulty: u32,
    pub pending: &'a mut PendingRequests,
    pub workers: &'a crate::workers::WorkerSet,
    pub metadata_db: Option<&'a Arc<MetadataDb>>,
    pub trusted_peers: &'a HashSet<PeerId>,
    pub bootnode_peers: &'a HashSet<PeerId>,
    pub banned_peers: &'a HashSet<PeerId>,
    pub network_mode: NetworkMode,
    pub build_hash_policy: BuildHashPolicy,
    pub trusted_build_hashes: &'a HashSet<String>,
    pub build_hash_state: &'a mut BuildHashState,
    pub kad_subnet_guard: &'a mut KademliaSubnetGuard,
    pub allow_local_addrs: bool,
    pub allow_auto_loopback: bool,
    pub loopback_peers: &'a HashSet<PeerId>,
    pub pow_verified_peers: &'a mut HashSet<PeerId>,
    pub upnp_unavailable_logged: &'a mut bool,
    pub nat_hysteresis: &'a mut NatHysteresis,
}

/// Effective NAT reachability state after applying profile lock-in and small-swarm hysteresis.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EffectiveNatStatus {
    Unknown,
    Public,
    Private,
}

/// Stabilizes AutoNAT transitions:
/// - `NetworkProfile::Bootstrap`: permanently locked to `KadMode::Server`, ignores `Private`
///   demotions, and reports `dht_mode = "full"` whenever routable external addresses are configured.
/// - `Desktop`/`Seed`: requires consecutive failures across distinct peers before demoting from
///   `Public` to `Private`, and honors confirmed explicit `external_addresses` or bootnode
///   dial-back probes so port-forwarded nodes stop bouncing in 3-4 peer swarms.
#[derive(Clone, Debug)]
pub struct NatHysteresis {
    profile: NetworkProfile,
    has_explicit_external: bool,
    listen_port: u16,
    effective: EffectiveNatStatus,
    private_failure_peers: HashSet<PeerId>,
    observed_ip_voters: HashMap<std::net::IpAddr, HashSet<PeerId>>,
    probed_port_candidates: HashSet<Multiaddr>,
    /// Externally confirmed addresses (AutoNAT v1 probe responses, AutoNAT v2 per-address
    /// confirmations, and UPnP external mappings). Tracked so IPv4 and IPv6 reachability are
    /// judged independently.
    confirmed: HashSet<Multiaddr>,
    /// Distinct AutoNAT v2 servers that have reported dial-back failure for a specific confirmed
    /// address; requires 2 distinct servers before evicting a confirmed address.
    v2_addr_failure_peers: HashMap<Multiaddr, HashSet<PeerId>>,
    /// Deduplicated relay circuit advertisements logged per `(relay_peer, ip_family)`.
    logged_relay_circuits:
        HashMap<(PeerId, Option<crate::network::ip_family::IpFamily>), Multiaddr>,
    /// External addresses already logged at `info!` on `ExternalAddrConfirmed` so repeat
    /// AutoNAT probe confirmations do not spam INFO logs every 2 minutes.
    logged_confirmed_external: HashSet<Multiaddr>,
    /// Peers currently undergoing an AutoNAT server inbound dial-back probe (exempt from
    /// `DirectDialBackoff` strikes during the probe window).
    inbound_autonat_probes: HashMap<PeerId, std::time::Instant>,
    /// Shared dial policy for Kademlia circuit-address hygiene and transport dial enforcement.
    dial_policy: std::sync::Arc<crate::network::relay_addr::DialPolicy>,
}

impl NatHysteresis {
    pub fn new(profile: NetworkProfile, has_explicit_external: bool) -> Self {
        let effective = if has_explicit_external {
            EffectiveNatStatus::Public
        } else {
            EffectiveNatStatus::Unknown
        };
        Self {
            profile,
            has_explicit_external,
            listen_port: 0,
            effective,
            private_failure_peers: HashSet::new(),
            observed_ip_voters: HashMap::new(),
            probed_port_candidates: HashSet::new(),
            confirmed: HashSet::new(),
            v2_addr_failure_peers: HashMap::new(),
            logged_relay_circuits: HashMap::new(),
            logged_confirmed_external: HashSet::new(),
            inbound_autonat_probes: HashMap::new(),
            dial_policy: crate::network::relay_addr::DialPolicy::new(),
        }
    }

    pub fn with_dial_policy(
        mut self,
        dial_policy: std::sync::Arc<crate::network::relay_addr::DialPolicy>,
    ) -> Self {
        self.dial_policy = dial_policy;
        self
    }

    pub fn dial_policy(&self) -> &std::sync::Arc<crate::network::relay_addr::DialPolicy> {
        &self.dial_policy
    }

    /// Returns `true` if `addr` is a direct, globally routable address with a concrete IP family
    /// that is eligible to confirm `PUBLIC` reachability (rejecting `/p2p-circuit`, bare
    /// `/p2p/<id>`, and ephemeral Cone-NAT ports that do not match our listening port).
    pub fn is_confirmable_public_addr(&self, addr: &Multiaddr) -> bool {
        if !crate::network::address_hygiene::is_direct_routable_external_addr(addr) {
            return false;
        }
        if crate::network::ip_family::dial_family(addr).is_none() {
            return false;
        }
        if self.listen_port != 0 && !self.has_explicit_external {
            let mut saw_port = false;
            for proto in addr.iter() {
                match proto {
                    libp2p::multiaddr::Protocol::Tcp(p) | libp2p::multiaddr::Protocol::Udp(p) => {
                        saw_port = true;
                        if p != self.listen_port {
                            return false;
                        }
                    }
                    _ => {}
                }
            }
            if !saw_port {
                return false;
            }
        }
        true
    }

    /// Record an externally confirmed (dial-back verified) direct address.
    /// Normalizes away any trailing `/p2p/<peer_id>` so `(ip, proto, port)` is stored once.
    /// Returns `true` if the address was accepted as a direct confirmable address.
    pub fn note_confirmed(&mut self, addr: &Multiaddr) -> bool {
        const MAX_CONFIRMED: usize = 16;
        let canonical = crate::network::address_hygiene::strip_trailing_p2p(addr);
        if !self.is_confirmable_public_addr(&canonical) {
            return false;
        }
        if self.confirmed.len() < MAX_CONFIRMED {
            self.confirmed.insert(canonical.clone());
        }
        self.v2_addr_failure_peers.remove(&canonical);
        true
    }

    /// Forget an address whose confirmation expired (`ExternalAddrExpired`).
    /// Returns `true` if the address was previously in `confirmed`.
    pub fn note_expired(&mut self, addr: &Multiaddr) -> bool {
        let canonical = crate::network::address_hygiene::strip_trailing_p2p(addr);
        let removed_canonical = self.confirmed.remove(&canonical);
        let removed_exact = self.confirmed.remove(addr);
        self.v2_addr_failure_peers.remove(&canonical);
        self.v2_addr_failure_peers.remove(addr);
        self.logged_confirmed_external.remove(&canonical);
        self.logged_confirmed_external.remove(addr);
        removed_canonical || removed_exact
    }

    /// Returns `true` the first time `addr` is confirmed (so `ExternalAddrConfirmed` logs once
    /// at `info!`), and `false` for unchanged repeat confirmations (logged at `debug!`).
    pub fn should_log_external_addr_confirmed(&mut self, addr: &Multiaddr) -> bool {
        const MAX_LOGGED: usize = 64;
        let canonical = crate::network::address_hygiene::strip_trailing_p2p(addr);
        if self.logged_confirmed_external.contains(&canonical) {
            return false;
        }
        if self.logged_confirmed_external.len() >= MAX_LOGGED {
            self.logged_confirmed_external.clear();
        }
        self.logged_confirmed_external.insert(canonical)
    }

    /// Returns a snapshot of all currently confirmed direct external addresses.
    pub fn confirmed_addrs(&self) -> Vec<Multiaddr> {
        self.confirmed.iter().cloned().collect()
    }

    /// Clears all confirmed direct external addresses (e.g., upon `PUBLIC -> PRIVATE` demotion).
    pub fn clear_confirmed(&mut self) {
        self.confirmed.clear();
        self.logged_confirmed_external.retain(|addr| {
            addr.iter()
                .any(|p| p == libp2p::multiaddr::Protocol::P2pCircuit)
        });
    }

    /// Clears all logged `/p2p-circuit` external addresses (e.g., upon `PRIVATE -> PUBLIC` promotion).
    pub fn clear_logged_circuit_externals(&mut self) {
        self.logged_relay_circuits.clear();
        self.logged_confirmed_external.retain(|addr| {
            !addr
                .iter()
                .any(|p| p == libp2p::multiaddr::Protocol::P2pCircuit)
        });
    }

    /// Record that our AutoNAT server is executing an inbound dial-back probe for `peer`.
    pub fn note_inbound_autonat_probe(&mut self, peer: PeerId, now: std::time::Instant) {
        const PROBE_TTL: std::time::Duration = std::time::Duration::from_secs(60);
        const MAX_TRACKED: usize = 256;
        self.inbound_autonat_probes
            .retain(|_, ts| now.saturating_duration_since(*ts) < PROBE_TTL);
        if self.inbound_autonat_probes.len() >= MAX_TRACKED
            && !self.inbound_autonat_probes.contains_key(&peer)
            && let Some(oldest) = self
                .inbound_autonat_probes
                .iter()
                .min_by_key(|(_, ts)| *ts)
                .map(|(p, _)| *p)
        {
            self.inbound_autonat_probes.remove(&oldest);
        }
        self.inbound_autonat_probes.insert(peer, now);
    }

    /// Returns `true` if `peer` recently triggered an AutoNAT server dial-back probe so
    /// probe dial failures do not penalize `DirectDialBackoff`.
    pub fn is_recent_inbound_autonat_probe(
        &mut self,
        peer: &PeerId,
        now: std::time::Instant,
    ) -> bool {
        const PROBE_TTL: std::time::Duration = std::time::Duration::from_secs(60);
        self.inbound_autonat_probes
            .retain(|_, ts| now.saturating_duration_since(*ts) < PROBE_TTL);
        self.inbound_autonat_probes.contains_key(peer)
    }

    /// Returns `true` if this `/p2p-circuit` listen address should be logged at `info!` level:
    /// - Filters out relay hops in IP families that are not locally routable.
    /// - Deduplicates to at most **1 canonical literal-IP address per `(relay, locally_routable_family)`**,
    ///   suppressing `/dns/` duplicates whenever a literal-IP variant is present for that relay.
    pub fn should_log_relay_circuit(&mut self, addr: &Multiaddr) -> bool {
        self.should_log_relay_circuit_with_gate(addr, crate::network::ip_family::global())
    }

    pub fn should_log_relay_circuit_with_gate(
        &mut self,
        addr: &Multiaddr,
        gate: &crate::network::ip_family::IpFamilyGate,
    ) -> bool {
        let Some(relay_peer) = crate::network::relay_addr::relay_peer_id(addr) else {
            return true;
        };
        let family = crate::network::ip_family::dial_family(addr);
        if let Some(fam) = family
            && !gate.is_family_routable(fam)
        {
            return false;
        }
        if family.is_none() {
            // Suppress `/dns/` duplicates whenever a literal-IP address for this relay is already
            // logged (or if a `/dns/` entry was already logged for this relay).
            if self
                .logged_relay_circuits
                .keys()
                .any(|(peer, _)| *peer == relay_peer)
            {
                return false;
            }
        }
        let key = (relay_peer, family);
        if self.logged_relay_circuits.contains_key(&key) {
            return false;
        }
        self.logged_relay_circuits.insert(key, addr.clone());
        true
    }

    /// Removes tracked relay circuit advertisement state when a relay listener expires.
    pub fn clear_relay_circuit(&mut self, addr: &Multiaddr) {
        if let Some(relay_peer) = crate::network::relay_addr::relay_peer_id(addr) {
            let family = crate::network::ip_family::dial_family(addr);
            self.logged_relay_circuits.remove(&(relay_peer, family));
        }
    }

    /// IP families (IPv4 / IPv6) that currently have at least one confirmed external address.
    pub fn confirmed_families(&self) -> HashSet<crate::network::ip_family::IpFamily> {
        self.confirmed
            .iter()
            .filter_map(crate::network::ip_family::dial_family)
            .collect()
    }

    pub fn with_listen_port(mut self, port: u16) -> Self {
        self.listen_port = port;
        self
    }

    /// Synthesize port-mapped external candidates (`<observed_ip>:<listen_port>` TCP + QUIC)
    /// for AutoNAT dial-back probing.
    ///
    /// Bootnodes and trusted peers trigger probing immediately; arbitrary open-mesh peers must
    /// reach 2 distinct peer votes on the same public IP to prevent candidate-set poisoning.
    pub fn candidates_for_observed_addr(
        &mut self,
        peer: PeerId,
        observed_addr: &Multiaddr,
        is_trusted_or_bootnode: bool,
    ) -> Vec<Multiaddr> {
        const MAX_TRACKED_OBSERVED_IPS: usize = 16;
        const MAX_PROBED_CANDIDATES: usize = 8;

        if self.is_bootstrap()
            || self.listen_port == 0
            || observed_addr
                .iter()
                .any(|p| p == libp2p::multiaddr::Protocol::P2pCircuit)
        {
            return Vec::new();
        }
        let Some(ip) = crate::network::address_hygiene::extract_global_ip(observed_addr) else {
            return Vec::new();
        };
        if !is_trusted_or_bootnode {
            if !self.observed_ip_voters.contains_key(&ip)
                && self.observed_ip_voters.len() >= MAX_TRACKED_OBSERVED_IPS
            {
                return Vec::new();
            }
            let voters = self.observed_ip_voters.entry(ip).or_default();
            voters.insert(peer);
            if voters.len() < 2 {
                return Vec::new();
            }
        }

        let mut fresh = Vec::new();
        for candidate in crate::network::address_hygiene::port_mapped_external_candidates(
            observed_addr,
            self.listen_port,
        ) {
            if self.probed_port_candidates.len() >= MAX_PROBED_CANDIDATES {
                break;
            }
            if self.probed_port_candidates.insert(candidate.clone()) {
                fresh.push(candidate);
            }
        }
        fresh
    }

    pub fn is_bootstrap(&self) -> bool {
        self.profile == NetworkProfile::Bootstrap
    }

    pub fn effective_status(&self) -> EffectiveNatStatus {
        self.effective
    }

    pub fn effective_nat_str(&self) -> &'static str {
        match self.effective {
            EffectiveNatStatus::Public => "public",
            EffectiveNatStatus::Private => "private",
            EffectiveNatStatus::Unknown => "unknown",
        }
    }

    pub fn effective_dht_mode(
        &self,
        has_routable_external: bool,
        has_connected_peers: bool,
    ) -> &'static str {
        if self.is_bootstrap() && (has_routable_external || self.has_explicit_external) {
            return "full";
        }
        match self.effective {
            EffectiveNatStatus::Public => "full",
            EffectiveNatStatus::Private => "partial",
            EffectiveNatStatus::Unknown => {
                if has_routable_external {
                    "full"
                } else if has_connected_peers {
                    "partial"
                } else {
                    "unknown"
                }
            }
        }
    }

    /// Record a successful AutoNAT outbound dial-back probe for `addr`.
    /// Rejects `/p2p-circuit`, ephemeral Cone-NAT ports, and addresses with no concrete IP family.
    /// Returns `true` if the node transitioned into `Public`.
    pub fn on_direct_probe_success(&mut self, addr: &Multiaddr) -> bool {
        if !self.note_confirmed(addr) || self.confirmed_families().is_empty() {
            return false;
        }
        self.on_probe_success()
    }

    /// Record a successful AutoNAT outbound dial-back probe from a remote peer.
    /// Returns `true` if the node transitioned into `Public`.
    pub fn on_probe_success(&mut self) -> bool {
        self.private_failure_peers.clear();
        self.v2_addr_failure_peers.clear();
        let promoted = self.effective != EffectiveNatStatus::Public;
        self.effective = EffectiveNatStatus::Public;
        promoted
    }

    /// Record a failed AutoNAT outbound dial-back probe from a specific remote peer.
    /// Returns `true` if persistent failures demoted `Public` back to `Private`.
    ///
    /// Dual-stack nodes with 2 independently confirmed IP families (`{V4, V6}`) are not demoted
    /// by a single-family v1 probe error; single-family nodes (or nodes with zero confirmed
    /// addresses) demote once 2 distinct remote peers fail dial-back.
    pub fn on_probe_failure(&mut self, peer: PeerId) -> bool {
        if !self.is_bootstrap() {
            self.private_failure_peers.insert(peer);
            if !self.has_explicit_external
                && self.confirmed_families().len() <= 1
                && self.effective == EffectiveNatStatus::Public
                && self.private_failure_peers.len() >= 2
            {
                self.confirmed.clear();
                self.effective = EffectiveNatStatus::Private;
                return true;
            }
        }
        false
    }

    /// Record a failed AutoNAT v2 dial-back probe for a specific `tested_addr`.
    ///
    /// Unlike AutoNAT v1 (which probes all external addresses together), v2 probes each
    /// candidate independently. A failure on an unconfirmed candidate (e.g. IPv4 CGNAT while
    /// IPv6 is confirmed, or an unforwarded UDP sibling while TCP is confirmed) MUST NOT
    /// demote a node that still has healthy confirmed direct addresses. A confirmed address is
    /// only evicted once 2 distinct servers report dial-back failure for that address, preventing
    /// a single transient failure followed by an unconfirmed sibling failure from bypassing
    /// 2-peer hysteresis.
    pub fn on_v2_probe_failure(&mut self, peer: PeerId, tested_addr: &Multiaddr) -> bool {
        let canonical = crate::network::address_hygiene::strip_trailing_p2p(tested_addr);
        if self.confirmed.contains(&canonical) {
            let failures = self
                .v2_addr_failure_peers
                .entry(canonical.clone())
                .or_default();
            failures.insert(peer);
            if failures.len() < 2 {
                return false;
            }
            let failing_peers: Vec<PeerId> = failures.iter().copied().collect();
            self.note_expired(&canonical);
            if !self.confirmed.is_empty() {
                return false;
            }
            for p in failing_peers {
                self.private_failure_peers.insert(p);
            }
            return self.on_probe_failure(peer);
        }
        if !self.confirmed.is_empty() {
            return false;
        }
        self.on_probe_failure(peer)
    }

    /// Record a routable UPnP external address mapping.
    pub fn on_upnp_external(&mut self, addr: &Multiaddr) {
        const MAX_CONFIRMED: usize = 16;
        self.private_failure_peers.clear();
        self.v2_addr_failure_peers.clear();
        let canonical = crate::network::address_hygiene::strip_trailing_p2p(addr);
        if crate::network::address_hygiene::is_direct_routable_external_addr(&canonical)
            && self.confirmed.len() < MAX_CONFIRMED
        {
            self.confirmed.insert(canonical);
        }
        self.effective = EffectiveNatStatus::Public;
    }

    /// Record expiry of a UPnP external address mapping.
    /// Returns `true` if no direct external addresses remain and the node demoted `Public -> Private`.
    pub fn on_upnp_expired(&mut self, addr: &Multiaddr, has_other_direct_external: bool) -> bool {
        self.note_expired(addr);
        if !self.is_bootstrap()
            && !self.has_explicit_external
            && self.confirmed.is_empty()
            && !has_other_direct_external
            && self.effective == EffectiveNatStatus::Public
        {
            self.effective = EffectiveNatStatus::Private;
            return true;
        }
        false
    }

    /// Apply a libp2p AutoNAT `StatusChanged` event and return whether the node should demote
    /// to `KadMode::Client` / private NAT mode (`true` means demote to Private).
    pub fn on_status_changed(
        &mut self,
        new: &autonat::NatStatus,
        routable_public: bool,
    ) -> EffectiveNatStatus {
        if self.is_bootstrap() {
            if (matches!(new, autonat::NatStatus::Public(_)) && routable_public)
                || self.has_explicit_external
            {
                self.effective = EffectiveNatStatus::Public;
            }
            return self.effective;
        }

        match new {
            autonat::NatStatus::Public(_) => {
                if routable_public {
                    self.private_failure_peers.clear();
                    self.effective = EffectiveNatStatus::Public;
                }
            }
            autonat::NatStatus::Private => {
                // AutoNAT v1 reports one global verdict and is blind to families it did not test.
                // On dual-stack hosts with both IPv4 and IPv6 independently confirmed, hold Public
                // until both families expire. On single-family hosts, persistent distinct-peer
                // failures allow clean PUBLIC -> PRIVATE demotion.
                if self.confirmed_families().len() > 1
                    && self.effective == EffectiveNatStatus::Public
                {
                    return self.effective;
                }
                let required_distinct_failures = if self.has_explicit_external {
                    3
                } else if self.effective == EffectiveNatStatus::Public {
                    2
                } else {
                    0
                };
                if self.private_failure_peers.len() >= required_distinct_failures {
                    self.confirmed.clear();
                    self.effective = EffectiveNatStatus::Private;
                }
            }
            autonat::NatStatus::Unknown => {
                if self.has_explicit_external {
                    self.effective = EffectiveNatStatus::Public;
                }
            }
        }
        self.effective
    }
}

/// Maximum distinct peers accepted per public `/24` or `/48` into Kademlia routing buckets.
pub(crate) const MAX_KAD_PEERS_PER_PUBLIC_SUBNET: usize = 2;
/// Maximum subnets tracked in `KademliaSubnetGuard`.
pub(crate) const KAD_SUBNET_LRU_CAP: usize = 4_096;

/// Lightweight LRU-bounded guard preventing single-subnet peers from flooding Kademlia buckets.
pub struct KademliaSubnetGuard {
    subnets: crate::common::lru::BoundedLruMap<
        crate::network::address_hygiene::SubnetPrefix,
        HashSet<PeerId>,
    >,
}

impl Default for KademliaSubnetGuard {
    fn default() -> Self {
        Self::with_capacity(KAD_SUBNET_LRU_CAP)
    }
}

impl KademliaSubnetGuard {
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            subnets: crate::common::lru::BoundedLruMap::new(capacity),
        }
    }

    pub(crate) fn allow_insert(
        &mut self,
        peer_id: PeerId,
        addr: &Multiaddr,
        trusted_peers: &HashSet<PeerId>,
        bootnode_peers: &HashSet<PeerId>,
        allow_local_addrs: bool,
        allow_auto_loopback: bool,
    ) -> bool {
        use crate::network::address_hygiene::{
            SubnetPrefix, classify_observed_subnet, is_loopback_multiaddr,
        };
        if trusted_peers.contains(&peer_id) || bootnode_peers.contains(&peer_id) {
            return true;
        }
        let Some(prefix) = classify_observed_subnet(addr) else {
            return true;
        };
        match prefix {
            SubnetPrefix::V4(_) | SubnetPrefix::V6(_) => {
                if !prefix.is_public_subnet()
                    && (allow_local_addrs || (allow_auto_loopback && is_loopback_multiaddr(addr)))
                {
                    return true;
                }
                let peers = self.subnets.get_or_insert_with(prefix, HashSet::new);
                if peers.contains(&peer_id) {
                    return true;
                }
                if peers.len() >= MAX_KAD_PEERS_PER_PUBLIC_SUBNET {
                    return false;
                }
                peers.insert(peer_id);
                true
            }
            SubnetPrefix::Relayed => true,
        }
    }
}

/// Type alias for pending DHT record queries (Kademlia).
type PendingRecordQueries =
    HashMap<kad::QueryId, oneshot::Sender<Result<Option<Vec<u8>>, NetworkError>>>;

/// Type alias for pending DHT provider queries (Kademlia).
type PendingProviderQueries = HashMap<
    kad::QueryId,
    (
        HashSet<PeerId>,
        oneshot::Sender<Result<HashSet<PeerId>, NetworkError>>,
    ),
>;

/// Type alias for pending start providing queries (Kademlia).
type PendingStartProvidingQueries =
    HashMap<kad::QueryId, oneshot::Sender<Result<(), NetworkError>>>;

/// Type alias for pending closest-peers Kademlia queries.
type PendingClosestPeersQueries = HashMap<kad::QueryId, oneshot::Sender<Vec<PeerId>>>;

/// Tracks pending outbound DHT queries awaiting responses.
#[derive(Default)]
pub struct PendingRequests {
    /// Pending `GetRecord` queries, keyed by Kademlia query ID.
    pub records: PendingRecordQueries,
    /// Pending `GetProviders` queries, accumulating found providers until query completes.
    pub providers: PendingProviderQueries,
    /// Pending `StartProviding` queries, keyed by Kademlia query ID.
    pub start_providing: PendingStartProvidingQueries,
    /// Pending `GetClosestPeers` fallback discovery queries.
    pub closest_peers: PendingClosestPeersQueries,
}

const RELIABLE_PEER_THROTTLE_SECS: u64 = 300;

/// Runtime consensus state for trusted peer build hashes.
#[derive(Default)]
pub struct BuildHashState {
    trusted_peer_hashes: HashMap<PeerId, String>,
    hash_counts: HashMap<String, usize>,
    logged_provenance: HashMap<PeerId, String>,
    reliable_peer_saved: HashMap<PeerId, (u64, Vec<Multiaddr>)>,
    zero_storage_peers: HashSet<PeerId>,
    pool_closed_peers: HashSet<PeerId>,
    peer_capacity_tiers: HashMap<PeerId, crate::network::pow::CapacityTier>,
    latest_bootnode_version: Option<(u64, u64, u64)>,
    /// Last-seen valid global direct + `/p2p-circuit` listen addresses per peer from Identify,
    /// used to prune dropped addresses from Kademlia on subsequent Identify updates.
    peer_identify_addrs: HashMap<PeerId, HashSet<Multiaddr>>,
}

fn parse_semver_triplet(raw: &str) -> Option<(u64, u64, u64)> {
    let clean = raw.trim().strip_prefix('v').unwrap_or(raw.trim());
    let core = clean.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

impl BuildHashState {
    pub fn should_persist_reliable_peer(
        &mut self,
        peer_id: PeerId,
        now: u64,
        addrs: &[Multiaddr],
    ) -> bool {
        if addrs.is_empty() {
            return false;
        }
        if let Some((last_saved, prev_addrs)) = self.reliable_peer_saved.get(&peer_id)
            && now.saturating_sub(*last_saved) < RELIABLE_PEER_THROTTLE_SECS
            && prev_addrs.as_slice() == addrs
        {
            return false;
        }
        if self.reliable_peer_saved.len() >= 512
            && !self.reliable_peer_saved.contains_key(&peer_id)
            && let Some(oldest) = self
                .reliable_peer_saved
                .iter()
                .min_by_key(|(_, (ts, _))| *ts)
                .map(|(k, _)| *k)
        {
            self.reliable_peer_saved.remove(&oldest);
        }
        self.reliable_peer_saved
            .insert(peer_id, (now, addrs.to_vec()));
        true
    }

    /// Record whether a peer advertised pure zero-storage (`;storage=0`) mode in Identify.
    pub fn record_peer_storage_role(&mut self, peer_id: PeerId, zero_storage: bool) {
        if zero_storage {
            self.zero_storage_peers.insert(peer_id);
        } else {
            self.zero_storage_peers.remove(&peer_id);
        }
    }

    pub fn zero_storage_peers(&self) -> HashSet<PeerId> {
        self.zero_storage_peers.clone()
    }

    /// Record whether a peer advertised `;pool=open` (`Some(true)`) or `;pool=closed` (`Some(false)`).
    pub fn record_peer_pool_status(&mut self, peer_id: PeerId, pool_open: Option<bool>) {
        if pool_open == Some(false) {
            self.pool_closed_peers.insert(peer_id);
        } else {
            self.pool_closed_peers.remove(&peer_id);
        }
    }

    pub fn pool_closed_peers(&self) -> HashSet<PeerId> {
        self.pool_closed_peers.clone()
    }

    pub fn record_peer_capacity_tier(
        &mut self,
        peer_id: PeerId,
        tier: Option<crate::network::pow::CapacityTier>,
    ) {
        if let Some(tier) = tier {
            self.peer_capacity_tiers.insert(peer_id, tier);
        } else {
            self.peer_capacity_tiers.remove(&peer_id);
        }
    }

    pub fn peer_capacity_tiers(&self) -> HashMap<PeerId, crate::network::pow::CapacityTier> {
        self.peer_capacity_tiers.clone()
    }

    /// Record a SemVer `crate_version` advertised by a configured bootnode.
    /// Keeps the highest observed version so the UI can show a dismissible update banner
    /// without phoning home to external APIs.
    pub fn record_bootnode_version(&mut self, version: &str) {
        let Some(parsed) = parse_semver_triplet(version) else {
            return;
        };
        if self
            .latest_bootnode_version
            .is_none_or(|current| parsed > current)
        {
            self.latest_bootnode_version = Some(parsed);
        }
    }

    pub fn latest_bootnode_version(&self) -> Option<String> {
        self.latest_bootnode_version
            .map(|(maj, min, pat)| format!("{maj}.{min}.{pat}"))
    }

    /// Returns `true` the first time a provenance digest is observed on this peer's
    /// active connection, or when the digest changes, so repeated Identify refreshes
    /// do not spam `INFO` logs.
    pub fn should_log_provenance(&mut self, peer_id: PeerId, digest: String) -> bool {
        if self.logged_provenance.get(&peer_id) == Some(&digest) {
            return false;
        }
        self.logged_provenance.insert(peer_id, digest);
        true
    }

    pub fn record_trusted_hash(&mut self, peer_id: PeerId, hash: String) {
        if let Some(prev) = self.trusted_peer_hashes.insert(peer_id, hash.clone())
            && let Some(count) = self.hash_counts.get_mut(&prev)
        {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.hash_counts.remove(&prev);
            }
        }

        *self.hash_counts.entry(hash).or_insert(0) += 1;
    }

    /// Replaces the tracked Identify global/circuit address set for `peer_id` and returns any
    /// addresses that were present previously but dropped in the new Identify update.
    pub fn replace_peer_identify_addrs(
        &mut self,
        peer_id: PeerId,
        next: HashSet<Multiaddr>,
    ) -> Vec<Multiaddr> {
        let dropped = self
            .peer_identify_addrs
            .get(&peer_id)
            .map(|prev| prev.difference(&next).cloned().collect())
            .unwrap_or_default();
        if next.is_empty() {
            self.peer_identify_addrs.remove(&peer_id);
        } else {
            if self.peer_identify_addrs.len() >= 2_048
                && !self.peer_identify_addrs.contains_key(&peer_id)
            {
                self.peer_identify_addrs.clear();
            }
            self.peer_identify_addrs.insert(peer_id, next);
        }
        dropped
    }

    pub fn remove_peer(&mut self, peer_id: &PeerId) {
        self.logged_provenance.remove(peer_id);
        self.zero_storage_peers.remove(peer_id);
        self.pool_closed_peers.remove(peer_id);
        self.peer_capacity_tiers.remove(peer_id);
        self.peer_identify_addrs.remove(peer_id);
        if let Some(prev) = self.trusted_peer_hashes.remove(peer_id)
            && let Some(count) = self.hash_counts.get_mut(&prev)
        {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.hash_counts.remove(&prev);
            }
        }
    }

    pub fn majority_hash(&self) -> Option<String> {
        let total: usize = self.hash_counts.values().sum();
        let (hash, count) = self.hash_counts.iter().max_by_key(|(_, count)| *count)?;
        if *count > total / 2 {
            Some(hash.clone())
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::NetworkConfig;
    use crate::network::builder::build_swarm_with_upnp;

    #[tokio::test]
    async fn kademlia_subnet_guard_caps_public_peers_and_exempts_friends_bootnodes_loopback() {
        let mut cfg = NetworkConfig {
            pow_difficulty: 8,
            enable_ipv6: false,
            ..NetworkConfig::default()
        };
        cfg.allow_local_peers = Some(true);
        let mut swarm =
            build_swarm_with_upnp(libp2p::identity::Keypair::generate_ed25519(), &cfg, false)
                .unwrap();

        let friend = PeerId::random();
        let bootnode = PeerId::random();
        let trusted_peers: HashSet<PeerId> = [friend].into_iter().collect();
        let bootnode_peers: HashSet<PeerId> = [bootnode].into_iter().collect();
        let banned_peers = HashSet::new();
        let trusted_build_hashes = HashSet::new();
        let loopback_peers = HashSet::new();
        let workers = crate::workers::WorkerSet::new(tokio_util::sync::CancellationToken::new());
        let mut pending = PendingRequests::default();
        let mut build_hash_state = BuildHashState::default();
        let mut kad_subnet_guard = KademliaSubnetGuard::default();
        let mut pow_verified_peers = HashSet::new();
        let mut upnp_unavailable_logged = false;
        let mut nat_hysteresis = NatHysteresis::new(NetworkProfile::Desktop, false);

        let mut ctx = EventHandlerContext {
            pow_difficulty: 8,
            pending: &mut pending,
            workers: &workers,
            metadata_db: None,
            trusted_peers: &trusted_peers,
            bootnode_peers: &bootnode_peers,
            banned_peers: &banned_peers,
            network_mode: NetworkMode::Open,
            build_hash_policy: BuildHashPolicy::Off,
            trusted_build_hashes: &trusted_build_hashes,
            build_hash_state: &mut build_hash_state,
            kad_subnet_guard: &mut kad_subnet_guard,
            allow_local_addrs: true,
            allow_auto_loopback: false,
            loopback_peers: &loopback_peers,
            pow_verified_peers: &mut pow_verified_peers,
            upnp_unavailable_logged: &mut upnp_unavailable_logged,
            nat_hysteresis: &mut nat_hysteresis,
        };

        let p1 = PeerId::random();
        let p2 = PeerId::random();
        let p3 = PeerId::random();
        handlers::try_add_kad_address(
            &mut swarm,
            &mut ctx,
            p1,
            "/ip4/203.0.113.1/tcp/9010".parse().unwrap(),
            false,
        );
        handlers::try_add_kad_address(
            &mut swarm,
            &mut ctx,
            p2,
            "/ip4/203.0.113.2/tcp/9010".parse().unwrap(),
            false,
        );
        // 3rd peer from same public /24 MUST be rejected from Kademlia routing buckets.
        handlers::try_add_kad_address(
            &mut swarm,
            &mut ctx,
            p3,
            "/ip4/203.0.113.3/tcp/9010".parse().unwrap(),
            false,
        );
        // Friend and bootnode from the same public /24 are exempted.
        handlers::try_add_kad_address(
            &mut swarm,
            &mut ctx,
            friend,
            "/ip4/203.0.113.4/tcp/9010".parse().unwrap(),
            false,
        );
        handlers::try_add_kad_address(
            &mut swarm,
            &mut ctx,
            bootnode,
            "/ip4/203.0.113.5/tcp/9010".parse().unwrap(),
            false,
        );

        // Loopback peers bypass when allow_local_addrs = true.
        let loopback_peers_added: Vec<PeerId> = (0..5).map(|_| PeerId::random()).collect();
        for p in &loopback_peers_added {
            handlers::try_add_kad_address(
                &mut swarm,
                &mut ctx,
                *p,
                "/ip4/127.0.0.1/tcp/9010".parse().unwrap(),
                true,
            );
        }

        let mut in_kad = HashSet::new();
        for bucket in swarm.behaviour_mut().kademlia.kbuckets() {
            for entry in bucket.iter() {
                in_kad.insert(*entry.node.key.preimage());
            }
        }
        assert!(in_kad.contains(&p1));
        assert!(in_kad.contains(&p2));
        assert!(
            !in_kad.contains(&p3),
            "3rd peer in same /24 must not enter Kademlia"
        );
        assert!(in_kad.contains(&friend));
        assert!(in_kad.contains(&bootnode));
        for p in &loopback_peers_added {
            assert!(in_kad.contains(p));
        }
    }

    #[tokio::test]
    async fn unverified_or_pow_failing_peer_is_excluded_from_pow_verified_and_kademlia() {
        let mut cfg = NetworkConfig {
            pow_difficulty: 8,
            enable_ipv6: false,
            ..NetworkConfig::default()
        };
        cfg.allow_local_peers = Some(true);
        let mut swarm =
            build_swarm_with_upnp(libp2p::identity::Keypair::generate_ed25519(), &cfg, false)
                .unwrap();

        let trusted_peers = HashSet::new();
        let bootnode_peers = HashSet::new();
        let banned_peers = HashSet::new();
        let trusted_build_hashes = HashSet::new();
        let loopback_peers = HashSet::new();
        let workers = crate::workers::WorkerSet::new(tokio_util::sync::CancellationToken::new());
        let mut pending = PendingRequests::default();
        let mut build_hash_state = BuildHashState::default();
        let mut kad_subnet_guard = KademliaSubnetGuard::default();
        let mut pow_verified_peers = HashSet::new();
        let mut upnp_unavailable_logged = false;
        let mut nat_hysteresis = NatHysteresis::new(NetworkProfile::Desktop, false);

        let mut ctx = EventHandlerContext {
            pow_difficulty: 8,
            pending: &mut pending,
            workers: &workers,
            metadata_db: None,
            trusted_peers: &trusted_peers,
            bootnode_peers: &bootnode_peers,
            banned_peers: &banned_peers,
            network_mode: NetworkMode::Open,
            build_hash_policy: BuildHashPolicy::Off,
            trusted_build_hashes: &trusted_build_hashes,
            build_hash_state: &mut build_hash_state,
            kad_subnet_guard: &mut kad_subnet_guard,
            allow_local_addrs: true,
            allow_auto_loopback: false,
            loopback_peers: &loopback_peers,
            pow_verified_peers: &mut pow_verified_peers,
            upnp_unavailable_logged: &mut upnp_unavailable_logged,
            nat_hysteresis: &mut nat_hysteresis,
        };

        let remote_kp = libp2p::identity::Keypair::generate_ed25519();
        let remote_peer = remote_kp.public().to_peer_id();
        let remote_addr: Multiaddr = "/ip4/203.0.113.42/tcp/9010".parse().unwrap();

        // 1. Identify with missing/invalid PoW must not add peer to pow_verified_peers or Kademlia.
        let bad_info = identify::Info {
            public_key: remote_kp.public(),
            protocol_version: "/backdit/1.0.0".into(),
            agent_version: "backdit/0.1.0".into(),
            listen_addrs: vec![remote_addr.clone()],
            protocols: vec![],
            observed_addr: remote_addr.clone(),
            signed_peer_record: None,
        };
        handlers::handle_identify_event(
            &mut swarm,
            identify::Event::Received {
                connection_id: libp2p::swarm::ConnectionId::new_unchecked(1),
                peer_id: remote_peer,
                info: bad_info,
            },
            &mut ctx,
        );
        assert!(
            !ctx.pow_verified_peers.contains(&remote_peer),
            "peer failing PoW must not be marked pow_verified"
        );
        let mut in_kad = HashSet::new();
        for bucket in swarm.behaviour_mut().kademlia.kbuckets() {
            for entry in bucket.iter() {
                in_kad.insert(*entry.node.key.preimage());
            }
        }
        assert!(
            !in_kad.contains(&remote_peer),
            "peer failing PoW must not enter Kademlia"
        );

        // 2. Identify with valid PoW marks peer verified and admits it to Kademlia.
        let valid_nonce = crate::network::pow::solve_puzzle(&remote_peer, 8);
        let good_info = identify::Info {
            public_key: remote_kp.public(),
            protocol_version: "/backdit/1.0.0".into(),
            agent_version: crate::network::pow::format_agent_version(valid_nonce, None, None, None),
            listen_addrs: vec![remote_addr.clone()],
            protocols: vec![],
            observed_addr: remote_addr,
            signed_peer_record: None,
        };
        handlers::handle_identify_event(
            &mut swarm,
            identify::Event::Received {
                connection_id: libp2p::swarm::ConnectionId::new_unchecked(2),
                peer_id: remote_peer,
                info: good_info,
            },
            &mut ctx,
        );
        assert!(ctx.pow_verified_peers.contains(&remote_peer));
        let mut in_kad_after = HashSet::new();
        for bucket in swarm.behaviour_mut().kademlia.kbuckets() {
            for entry in bucket.iter() {
                in_kad_after.insert(*entry.node.key.preimage());
            }
        }
        assert!(in_kad_after.contains(&remote_peer));
    }

    #[test]
    fn bootstrap_nat_hysteresis_locks_server_and_reports_full_dht() {
        let mut h = NatHysteresis::new(NetworkProfile::Bootstrap, true);
        assert_eq!(h.effective_status(), EffectiveNatStatus::Public);
        assert_eq!(h.effective_dht_mode(true, false), "full");

        // AutoNAT Private demotions and probe errors must never demote Bootstrap nodes.
        h.on_probe_failure(PeerId::random());
        h.on_probe_failure(PeerId::random());
        h.on_probe_failure(PeerId::random());
        let after = h.on_status_changed(&autonat::NatStatus::Private, false);
        assert_eq!(after, EffectiveNatStatus::Public);
        assert_eq!(h.effective_nat_str(), "public");
        assert_eq!(h.effective_dht_mode(true, true), "full");
    }

    #[test]
    fn desktop_nat_hysteresis_requires_distinct_peer_failures_before_demoting_public() {
        let mut h = NatHysteresis::new(NetworkProfile::Desktop, true);
        assert_eq!(h.effective_status(), EffectiveNatStatus::Public);

        let p1 = PeerId::random();
        let p2 = PeerId::random();
        let p3 = PeerId::random();

        // Repeated failures from the same peer or < 3 distinct peers hold Public when explicit external_addresses set.
        h.on_probe_failure(p1);
        h.on_probe_failure(p1);
        assert_eq!(
            h.on_status_changed(&autonat::NatStatus::Private, false),
            EffectiveNatStatus::Public
        );
        h.on_probe_failure(p2);
        assert_eq!(
            h.on_status_changed(&autonat::NatStatus::Private, false),
            EffectiveNatStatus::Public
        );

        // 3rd distinct peer failure allows demotion.
        h.on_probe_failure(p3);
        assert_eq!(
            h.on_status_changed(&autonat::NatStatus::Private, false),
            EffectiveNatStatus::Private
        );

        // A dial-back probe success immediately promotes back to Public and resets failure count.
        assert!(h.on_probe_success());
        assert_eq!(h.effective_status(), EffectiveNatStatus::Public);
    }

    #[test]
    fn confirmed_families_are_tracked_independently_and_outrank_v1_private_verdict() {
        use crate::network::ip_family::IpFamily;
        let mut hysteresis = NatHysteresis::new(NetworkProfile::Desktop, false);
        let v6: Multiaddr = "/ip6/2600:1900::7/udp/9010/quic-v1".parse().unwrap();
        let v4: Multiaddr = "/ip4/136.66.173.229/udp/9010/quic-v1".parse().unwrap();
        hysteresis.on_probe_success();
        hysteresis.note_confirmed(&v6);
        assert_eq!(
            hysteresis.confirmed_families(),
            HashSet::from([IpFamily::V6])
        );
        hysteresis.note_confirmed(&v4);
        assert_eq!(
            hysteresis.confirmed_families(),
            HashSet::from([IpFamily::V4, IpFamily::V6])
        );

        // AutoNAT v1 only tested one family and says Private even after 2 distinct peer failures:
        // confirmed addresses win.
        hysteresis.on_probe_failure(PeerId::random());
        hysteresis.on_probe_failure(PeerId::random());
        let after = hysteresis.on_status_changed(&autonat::NatStatus::Private, false);
        assert_eq!(after, EffectiveNatStatus::Public);

        // ExternalAddrExpired for both clears the guard so demotion works again.
        hysteresis.note_expired(&v6);
        hysteresis.note_expired(&v4);
        assert!(hysteresis.confirmed_families().is_empty());
        assert_eq!(
            hysteresis.on_status_changed(&autonat::NatStatus::Private, false),
            EffectiveNatStatus::Private
        );
    }

    #[test]
    fn nat_hysteresis_synthesizes_port_mapped_candidates_for_randomized_router_ports() {
        let mut h = NatHysteresis::new(NetworkProfile::Desktop, false).with_listen_port(9010);
        let bootnode = PeerId::random();
        let observed: Multiaddr = "/ip4/203.0.113.42/udp/51832/quic-v1".parse().unwrap();

        // Bootnode report immediately yields both QUIC (preferred) and TCP candidates on listen port 9010.
        let candidates = h.candidates_for_observed_addr(bootnode, &observed, true);
        assert_eq!(
            candidates,
            vec![
                "/ip4/203.0.113.42/udp/9010/quic-v1"
                    .parse::<Multiaddr>()
                    .unwrap(),
                "/ip4/203.0.113.42/tcp/9010".parse::<Multiaddr>().unwrap(),
            ]
        );
        // Repeat report for the same IP is deduplicated.
        assert!(
            h.candidates_for_observed_addr(bootnode, &observed, true)
                .is_empty()
        );

        // Private/CGNAT/relayed addresses are ignored.
        let private_obs: Multiaddr = "/ip4/192.168.30.96/tcp/54321".parse().unwrap();
        assert!(
            h.candidates_for_observed_addr(bootnode, &private_obs, true)
                .is_empty()
        );
        let cgnat_obs: Multiaddr = "/ip4/100.64.1.10/udp/54321/quic-v1".parse().unwrap();
        assert!(
            h.candidates_for_observed_addr(bootnode, &cgnat_obs, true)
                .is_empty()
        );

        // Untrusted open-mesh peers require 2 distinct peer votes on the same public IP.
        let other_obs: Multiaddr = "/ip4/198.51.100.7/tcp/44444".parse().unwrap();
        let p1 = PeerId::random();
        let p2 = PeerId::random();
        assert!(
            h.candidates_for_observed_addr(p1, &other_obs, false)
                .is_empty()
        );
        let voted = h.candidates_for_observed_addr(p2, &other_obs, false);
        assert_eq!(voted.len(), 2);
        assert_eq!(
            voted[0],
            "/ip4/198.51.100.7/udp/9010/quic-v1"
                .parse::<Multiaddr>()
                .unwrap()
        );
        // Sibling transport synthesis works symmetrically for both IPv4 and IPv6.
        let tcp_confirmed: Multiaddr = "/ip4/203.0.113.42/tcp/9010".parse().unwrap();
        assert_eq!(
            crate::network::address_hygiene::sibling_transport_addr(&tcp_confirmed),
            Some("/ip4/203.0.113.42/udp/9010/quic-v1".parse().unwrap())
        );
        let quic_v6: Multiaddr = "/ip6/2001:db8::1/udp/9010/quic-v1".parse().unwrap();
        assert_eq!(
            crate::network::address_hygiene::sibling_transport_addr(&quic_v6),
            Some("/ip6/2001:db8::1/tcp/9010".parse().unwrap())
        );
    }

    #[test]
    fn cross_version_bootnode_provenance_extracts_crate_version_on_protocol_mismatch() {
        let prov_json = r#"{"crate_version":"0.2.0","git_commit":"abc123"}"#;
        let prov_hex = hex::encode(prov_json);
        let future_agent = format!("backdit/2.0.0;pow=99999;prov={prov_hex};storage=0;pool=closed");

        // Strict current-protocol parsers reject the incompatible wire version.
        assert!(parse_pow_nonce(&future_agent).is_none());
        assert!(parse_provenance_hex(&future_agent).is_none());

        // Cross-version bootnode provenance parser still extracts the newer crate_version.
        let extracted_hex =
            parse_any_backdit_provenance_hex(&future_agent).expect("must extract future prov");
        let decoded = decode_provenance_hex(&extracted_hex).expect("valid utf8 json");
        let parsed: serde_json::Value = serde_json::from_str(&decoded).unwrap();
        assert_eq!(parsed["crate_version"].as_str(), Some("0.2.0"));
    }

    #[test]
    fn build_hash_state_clears_peer_eligibility_metadata_on_disconnect_for_clean_rehydration() {
        let peer = PeerId::random();
        let mut state = BuildHashState::default();
        state.record_peer_storage_role(peer, true);
        state.record_peer_pool_status(peer, Some(false));
        state.record_peer_capacity_tier(peer, Some(crate::network::pow::CapacityTier::Medium));
        assert!(state.zero_storage_peers().contains(&peer));
        assert!(state.pool_closed_peers().contains(&peer));
        assert_eq!(
            state.peer_capacity_tiers().get(&peer),
            Some(&crate::network::pow::CapacityTier::Medium)
        );

        state.remove_peer(&peer);
        assert!(!state.zero_storage_peers().contains(&peer));
        assert!(!state.pool_closed_peers().contains(&peer));
        assert!(!state.peer_capacity_tiers().contains_key(&peer));
    }

    #[test]
    fn single_family_public_demotes_to_private_after_two_distinct_probe_failures() {
        let mut h = NatHysteresis::new(NetworkProfile::Desktop, false).with_listen_port(9010);
        let local_peer = PeerId::random();
        let bare: Multiaddr = "/ip4/50.68.114.30/udp/9010/quic-v1".parse().unwrap();
        let with_p2p: Multiaddr = format!("/ip4/50.68.114.30/udp/9010/quic-v1/p2p/{local_peer}")
            .parse()
            .unwrap();

        assert!(h.on_direct_probe_success(&bare));
        assert_eq!(h.effective_status(), EffectiveNatStatus::Public);
        // Bare and /p2p-suffixed variants deduplicate to a single canonical entry.
        assert!(h.note_confirmed(&with_p2p));
        assert_eq!(h.confirmed_addrs(), vec![bare.clone()]);

        // First failure holds PUBLIC.
        assert!(!h.on_probe_failure(PeerId::random()));
        assert_eq!(h.effective_status(), EffectiveNatStatus::Public);

        // Second distinct peer failure demotes single-family PUBLIC -> PRIVATE and clears confirmed.
        assert!(h.on_probe_failure(PeerId::random()));
        assert_eq!(h.effective_status(), EffectiveNatStatus::Private);
        assert!(h.confirmed_addrs().is_empty());
    }

    #[test]
    fn relay_circuit_log_deduplicates_variants_and_renewals() {
        let mut h = NatHysteresis::new(NetworkProfile::Desktop, false);
        let v4_only = crate::network::ip_family::IpFamilyGate::with_capabilities(true, false);
        let relay = PeerId::random();
        let a1: Multiaddr = format!("/ip4/129.153.129.53/tcp/9010/p2p/{relay}/p2p-circuit")
            .parse()
            .unwrap();
        let a2: Multiaddr = format!("/ip4/129.153.129.53/udp/9010/quic-v1/p2p/{relay}/p2p-circuit")
            .parse()
            .unwrap();
        let a_v6: Multiaddr = format!("/ip6/2600:1900::2/tcp/9010/p2p/{relay}/p2p-circuit")
            .parse()
            .unwrap();
        let a_dns: Multiaddr =
            format!("/dns/boot2.backdit.org/udp/9010/quic-v1/p2p/{relay}/p2p-circuit")
                .parse()
                .unwrap();

        assert!(h.should_log_relay_circuit_with_gate(&a1, &v4_only));
        assert!(!h.should_log_relay_circuit_with_gate(&a1, &v4_only)); // renewal suppressed
        assert!(!h.should_log_relay_circuit_with_gate(&a2, &v4_only)); // duplicate transport on same relay+family suppressed
        assert!(!h.should_log_relay_circuit_with_gate(&a_v6, &v4_only)); // unroutable IPv6 filtered
        assert!(!h.should_log_relay_circuit_with_gate(&a_dns, &v4_only)); // /dns/ duplicate suppressed when literal-IP present

        h.clear_relay_circuit(&a1);
        assert!(h.should_log_relay_circuit_with_gate(&a2, &v4_only)); // logs again after listener expires
    }

    #[tokio::test]
    async fn autonat_unexpected_eof_never_demotes_public_while_real_dial_error_demotes_cleanly() {
        let cfg = NetworkConfig {
            pow_difficulty: 8,
            enable_ipv6: false,
            allow_local_peers: Some(true),
            ..NetworkConfig::default()
        };
        let mut swarm =
            build_swarm_with_upnp(libp2p::identity::Keypair::generate_ed25519(), &cfg, false)
                .unwrap();

        let boot1 = PeerId::random();
        let boot2 = PeerId::random();
        let private_vm_1 = PeerId::random();
        let private_vm_2 = PeerId::random();
        let trusted_peers = HashSet::new();
        let bootnode_peers: HashSet<PeerId> = [boot1, boot2].into_iter().collect();
        let banned_peers = HashSet::new();
        let trusted_build_hashes = HashSet::new();
        let loopback_peers = HashSet::new();
        let workers = crate::workers::WorkerSet::new(tokio_util::sync::CancellationToken::new());
        let mut pending = PendingRequests::default();
        let mut build_hash_state = BuildHashState::default();
        let mut kad_subnet_guard = KademliaSubnetGuard::default();
        let mut pow_verified_peers = HashSet::new();
        let mut upnp_unavailable_logged = false;
        let mut nat_hysteresis =
            NatHysteresis::new(NetworkProfile::Desktop, false).with_listen_port(9010);

        // Promote node to PUBLIC with a single-family direct external address and enable relay.
        let ext_v4: Multiaddr = "/ip4/50.68.114.30/udp/9010/quic-v1".parse().unwrap();
        assert!(nat_hysteresis.on_direct_probe_success(&ext_v4));
        swarm.add_external_address(ext_v4.clone());
        assert!(swarm.behaviour_mut().relay_server.set_public_enabled(true));
        assert!(swarm.behaviour().relay_server.is_enabled());

        let mut ctx = EventHandlerContext {
            pow_difficulty: 8,
            pending: &mut pending,
            workers: &workers,
            metadata_db: None,
            trusted_peers: &trusted_peers,
            bootnode_peers: &bootnode_peers,
            banned_peers: &banned_peers,
            network_mode: NetworkMode::Open,
            build_hash_policy: BuildHashPolicy::Off,
            trusted_build_hashes: &trusted_build_hashes,
            build_hash_state: &mut build_hash_state,
            kad_subnet_guard: &mut kad_subnet_guard,
            allow_local_addrs: true,
            allow_auto_loopback: false,
            loopback_peers: &loopback_peers,
            pow_verified_peers: &mut pow_verified_peers,
            upnp_unavailable_logged: &mut upnp_unavailable_logged,
            nat_hysteresis: &mut nat_hysteresis,
        };

        // 1. Non-dial-back probe errors (DialRefused, BadRequest, InternalError, NoServer,
        //    NoAddresses — and all OutboundRequest transport/protocol errors) from 2+ peers
        //    must NEVER demote a PUBLIC node.
        for (peer, err) in [
            (
                Some(private_vm_1),
                autonat::OutboundProbeError::Response(autonat::ResponseError::DialRefused),
            ),
            (
                Some(private_vm_2),
                autonat::OutboundProbeError::Response(autonat::ResponseError::BadRequest),
            ),
            (
                Some(PeerId::random()),
                autonat::OutboundProbeError::Response(autonat::ResponseError::InternalError),
            ),
            (None, autonat::OutboundProbeError::NoServer),
            (None, autonat::OutboundProbeError::NoAddresses),
        ] {
            handlers::handle_autonat_probe_error(&mut swarm, &mut ctx, peer, &err);
        }
        assert_eq!(
            ctx.nat_hysteresis.effective_status(),
            EffectiveNatStatus::Public,
            "non-dial-back transport/protocol errors must NOT demote PUBLIC -> PRIVATE"
        );
        assert!(swarm.external_addresses().any(|a| a == &ext_v4));

        // 2. Genuine Response(DialError) from 2 distinct public/bootnode servers DOES demote
        //    cleanly to PRIVATE and evicts direct external addresses.
        for server in [boot1, boot2] {
            handlers::handle_autonat_probe_error(
                &mut swarm,
                &mut ctx,
                Some(server),
                &autonat::OutboundProbeError::Response(autonat::ResponseError::DialError),
            );
        }
        assert_eq!(
            ctx.nat_hysteresis.effective_status(),
            EffectiveNatStatus::Private,
            "2 distinct Response(DialError) probes must demote single-family PUBLIC -> PRIVATE"
        );
        assert_eq!(
            swarm.external_addresses().count(),
            0,
            "demotion must evict unreachable direct external addresses"
        );
        assert!(
            swarm.behaviour_mut().relay_server.set_public_enabled(false),
            "demotion disables community relay serving"
        );
        assert!(!swarm.behaviour().relay_server.is_enabled());
    }

    #[tokio::test]
    async fn ephemeral_nat_udp_ports_are_rejected_from_identify_kademlia_routes_and_reliable_cache()
    {
        use crate::metadata::MetadataDb;
        use crate::network::address_hygiene::is_ephemeral_nat_udp_addr;
        use crate::network::placement_routes::PlacementRoutes;
        use tempfile::TempDir;

        let eph_1024: Multiaddr = "/ip4/34.4.210.149/udp/1024/quic-v1".parse().unwrap();
        let eph_52914: Multiaddr = "/ip4/35.211.176.102/udp/52914/quic-v1".parse().unwrap();
        let listen_9010: Multiaddr = "/ip4/34.4.210.149/udp/9010/quic-v1".parse().unwrap();
        let loopback_eph: Multiaddr = "/ip4/127.0.0.1/udp/52914/quic-v1".parse().unwrap();

        assert!(is_ephemeral_nat_udp_addr(&eph_1024));
        assert!(is_ephemeral_nat_udp_addr(&eph_52914));
        assert!(!is_ephemeral_nat_udp_addr(&listen_9010));
        assert!(!is_ephemeral_nat_udp_addr(&loopback_eph));

        // 1. FilteredIdentify rejects ephemeral NAT UDP candidates.
        assert!(
            !crate::network::support_behaviours::FilteredIdentify::should_forward_external_candidate(
                &eph_1024
            )
        );
        assert!(
            !crate::network::support_behaviours::FilteredIdentify::should_forward_external_candidate(
                &eph_52914
            )
        );

        // 2. Kademlia ingestion (try_add_kad_address) rejects :1024 and :52914.
        let cfg = NetworkConfig {
            pow_difficulty: 8,
            enable_ipv6: false,
            allow_local_peers: Some(true),
            ..NetworkConfig::default()
        };
        let mut swarm =
            build_swarm_with_upnp(libp2p::identity::Keypair::generate_ed25519(), &cfg, false)
                .unwrap();
        let trusted_peers = HashSet::new();
        let bootnode_peers = HashSet::new();
        let banned_peers = HashSet::new();
        let trusted_build_hashes = HashSet::new();
        let loopback_peers = HashSet::new();
        let workers = crate::workers::WorkerSet::new(tokio_util::sync::CancellationToken::new());
        let mut pending = PendingRequests::default();
        let mut build_hash_state = BuildHashState::default();
        let mut kad_subnet_guard = KademliaSubnetGuard::default();
        let mut pow_verified_peers = HashSet::new();
        let mut upnp_unavailable_logged = false;
        let mut nat_hysteresis = NatHysteresis::new(NetworkProfile::Desktop, false);
        let mut ctx = EventHandlerContext {
            pow_difficulty: 8,
            pending: &mut pending,
            workers: &workers,
            metadata_db: None,
            trusted_peers: &trusted_peers,
            bootnode_peers: &bootnode_peers,
            banned_peers: &banned_peers,
            network_mode: NetworkMode::Open,
            build_hash_policy: BuildHashPolicy::Off,
            trusted_build_hashes: &trusted_build_hashes,
            build_hash_state: &mut build_hash_state,
            kad_subnet_guard: &mut kad_subnet_guard,
            allow_local_addrs: true,
            allow_auto_loopback: false,
            loopback_peers: &loopback_peers,
            pow_verified_peers: &mut pow_verified_peers,
            upnp_unavailable_logged: &mut upnp_unavailable_logged,
            nat_hysteresis: &mut nat_hysteresis,
        };
        let remote = PeerId::random();
        handlers::try_add_kad_address(&mut swarm, &mut ctx, remote, eph_1024.clone(), false);
        handlers::try_add_kad_address(&mut swarm, &mut ctx, remote, eph_52914.clone(), false);
        let in_kad: usize = swarm
            .behaviour_mut()
            .kademlia
            .kbuckets()
            .map(|b| b.num_entries())
            .sum();
        assert_eq!(
            in_kad, 0,
            "ephemeral NAT UDP ports must never enter Kademlia"
        );

        // 3. PlacementRoutes rejects :1024 and :52914 from route cache.
        let mut routes = PlacementRoutes::default();
        routes.remember_route(remote, &eph_1024);
        routes.remember_route(remote, &eph_52914);
        assert!(routes.addresses(remote).is_empty());

        // 4. Reliable-peer persistent cache rejects :1024 and :52914.
        let dir = TempDir::new().unwrap();
        let db = MetadataDb::open(
            &dir.path().join("metadata.redb"),
            &crate::config::MetadataConfig::default(),
        )
        .unwrap();
        let saved = db
            .record_reliable_peer(&remote, &[eph_1024, eph_52914], 1_000)
            .unwrap();
        assert!(
            !saved,
            "ephemeral NAT UDP ports must never persist in reliable_peers"
        );
    }

    #[test]
    fn dial_failure_metric_excludes_pure_guard_skips_and_condition_races() {
        use libp2p::{TransportError, swarm::DialError};

        let addr: Multiaddr = "/ip4/50.64.38.216/udp/9010/quic-v1".parse().unwrap();
        let pure_guard_skip = DialError::Transport(vec![(
            addr.clone(),
            TransportError::MultiaddrNotSupported(addr.clone()),
        )]);
        assert!(!commands::should_count_dial_failure(&pure_guard_skip));

        let condition_race = DialError::DialPeerConditionFalse(
            libp2p::swarm::dial_opts::PeerCondition::Disconnected,
        );
        assert!(!commands::should_count_dial_failure(&condition_race));

        let genuine_timeout = DialError::Transport(vec![(
            addr,
            TransportError::Other(std::io::Error::from(std::io::ErrorKind::TimedOut)),
        )]);
        assert!(commands::should_count_dial_failure(&genuine_timeout));
    }

    #[tokio::test]
    async fn self_relay_and_dropped_identify_addrs_are_filtered_and_pruned() {
        let cfg = NetworkConfig {
            pow_difficulty: 8,
            enable_ipv6: false,
            allow_local_peers: Some(true),
            ..NetworkConfig::default()
        };
        let mut swarm =
            build_swarm_with_upnp(libp2p::identity::Keypair::generate_ed25519(), &cfg, false)
                .unwrap();
        let local_peer = *swarm.local_peer_id();
        let remote_kp = libp2p::identity::Keypair::generate_ed25519();
        let remote_peer = remote_kp.public().to_peer_id();
        let other_relay = PeerId::random();

        let trusted_peers = HashSet::new();
        let bootnode_peers = HashSet::new();
        let banned_peers = HashSet::new();
        let trusted_build_hashes = HashSet::new();
        let loopback_peers = HashSet::new();
        let workers = crate::workers::WorkerSet::new(tokio_util::sync::CancellationToken::new());
        let mut pending = PendingRequests::default();
        let mut build_hash_state = BuildHashState::default();
        let mut kad_subnet_guard = KademliaSubnetGuard::default();
        let mut pow_verified_peers = HashSet::new();
        let mut upnp_unavailable_logged = false;
        let mut nat_hysteresis = NatHysteresis::new(NetworkProfile::Desktop, false);
        let mut ctx = EventHandlerContext {
            pow_difficulty: 8,
            pending: &mut pending,
            workers: &workers,
            metadata_db: None,
            trusted_peers: &trusted_peers,
            bootnode_peers: &bootnode_peers,
            banned_peers: &banned_peers,
            network_mode: NetworkMode::Open,
            build_hash_policy: BuildHashPolicy::Off,
            trusted_build_hashes: &trusted_build_hashes,
            build_hash_state: &mut build_hash_state,
            kad_subnet_guard: &mut kad_subnet_guard,
            allow_local_addrs: true,
            allow_auto_loopback: false,
            loopback_peers: &loopback_peers,
            pow_verified_peers: &mut pow_verified_peers,
            upnp_unavailable_logged: &mut upnp_unavailable_logged,
            nat_hysteresis: &mut nat_hysteresis,
        };

        // 1. Self-relay circuit address is rejected before Kademlia admission.
        let self_relay_addr: Multiaddr = format!(
            "/ip4/136.87.183.246/udp/9010/quic-v1/p2p/{local_peer}/p2p-circuit/p2p/{remote_peer}"
        )
        .parse()
        .unwrap();
        handlers::try_add_kad_address(&mut swarm, &mut ctx, remote_peer, self_relay_addr, false);
        let kad_count: usize = swarm
            .behaviour_mut()
            .kademlia
            .kbuckets()
            .map(|b| b.num_entries())
            .sum();
        assert_eq!(kad_count, 0, "self-relay circuit must never enter Kademlia");

        // 2. Identify update dropping old public IP and old relay circuit prunes them from Kademlia.
        let pow_nonce = crate::network::pow::solve_puzzle(&remote_peer, 8);
        let agent = crate::network::pow::format_agent_version(pow_nonce, None, None, None);
        let old_public: Multiaddr = "/ip4/50.68.114.30/udp/9010/quic-v1".parse().unwrap();
        let new_circuit: Multiaddr = format!(
            "/ip4/198.51.100.2/udp/9010/quic-v1/p2p/{other_relay}/p2p-circuit/p2p/{remote_peer}"
        )
        .parse()
        .unwrap();

        let info_public = identify::Info {
            public_key: remote_kp.public(),
            protocol_version: "/backdit/1.2.0".into(),
            agent_version: agent.clone(),
            listen_addrs: vec![old_public.clone()],
            protocols: vec![],
            observed_addr: "/ip4/127.0.0.1/tcp/9010".parse().unwrap(),
            signed_peer_record: None,
        };
        handlers::handle_identify_event(
            &mut swarm,
            identify::Event::Received {
                connection_id: libp2p::swarm::ConnectionId::new_unchecked(1),
                peer_id: remote_peer,
                info: info_public,
            },
            &mut ctx,
        );

        let info_private = identify::Info {
            public_key: remote_kp.public(),
            protocol_version: "/backdit/1.2.0".into(),
            agent_version: agent,
            listen_addrs: vec![new_circuit.clone()],
            protocols: vec![],
            observed_addr: "/ip4/127.0.0.1/tcp/9010".parse().unwrap(),
            signed_peer_record: None,
        };
        handlers::handle_identify_event(
            &mut swarm,
            identify::Event::Received {
                connection_id: libp2p::swarm::ConnectionId::new_unchecked(1),
                peer_id: remote_peer,
                info: info_private,
            },
            &mut ctx,
        );

        let stored_addrs: Vec<Multiaddr> = swarm
            .behaviour_mut()
            .kademlia
            .kbuckets()
            .flat_map(|b| {
                b.iter()
                    .filter(|e| *e.node.key.preimage() == remote_peer)
                    .flat_map(|e| e.node.value.iter().cloned().collect::<Vec<_>>())
                    .collect::<Vec<_>>()
            })
            .collect();
        assert!(
            !stored_addrs.contains(&old_public),
            "dropped public IP must be pruned from Kademlia on Identify update"
        );
        assert!(
            stored_addrs.contains(&new_circuit),
            "new circuit address must remain in Kademlia"
        );
    }

    #[tokio::test]
    async fn unadvertised_nat_pinhole_not_cached_and_relayed_identify_does_not_reset_circuit_backoff()
     {
        use crate::network::placement_routes::PlacementRoutes;
        use libp2p::core::ConnectedPoint;
        use libp2p::swarm::ConnectionId;

        let cfg = NetworkConfig {
            pow_difficulty: 8,
            enable_ipv6: false,
            allow_local_peers: Some(true),
            ..NetworkConfig::default()
        };
        let mut swarm =
            build_swarm_with_upnp(libp2p::identity::Keypair::generate_ed25519(), &cfg, false)
                .unwrap();
        let policy = swarm.behaviour().keep_alive.dial_policy().clone();
        let mut routes = PlacementRoutes::with_dial_policy(policy.clone());

        let private_kp = libp2p::identity::Keypair::generate_ed25519();
        let private_peer = private_kp.public().to_peer_id();
        let public_kp = libp2p::identity::Keypair::generate_ed25519();
        let public_peer = public_kp.public().to_peer_id();
        let relay_peer = PeerId::random();

        // 1. PRIVATE peer connects via DCUtR over unadvertised NAT pinholes (`:1056`, `50.64.38.216:9010`).
        let nat_pinhole_1056: Multiaddr = "/ip4/35.207.4.4/udp/1056/quic-v1".parse().unwrap();
        let nat_pinhole_9010: Multiaddr = "/ip4/50.64.38.216/udp/9010/quic-v1".parse().unwrap();
        let lan_addr: Multiaddr = "/ip4/192.168.1.50/udp/9010/quic-v1".parse().unwrap();
        let circuit_addr: Multiaddr = format!(
            "/ip4/198.51.100.2/udp/9010/quic-v1/p2p/{relay_peer}/p2p-circuit/p2p/{private_peer}"
        )
        .parse()
        .unwrap();

        routes.event(
            &mut swarm,
            &SwarmEvent::ConnectionEstablished {
                peer_id: private_peer,
                connection_id: ConnectionId::new_unchecked(10),
                endpoint: ConnectedPoint::Dialer {
                    address: nat_pinhole_1056,
                    role_override: libp2p::core::Endpoint::Dialer,
                    port_use: libp2p::core::transport::PortUse::Reuse,
                },
                num_established: std::num::NonZeroU32::new(1).unwrap(),
                concurrent_dial_errors: None,
                established_in: std::time::Duration::from_millis(10),
            },
            |_| true,
        );
        routes.event(
            &mut swarm,
            &SwarmEvent::ConnectionEstablished {
                peer_id: private_peer,
                connection_id: ConnectionId::new_unchecked(11),
                endpoint: ConnectedPoint::Dialer {
                    address: nat_pinhole_9010,
                    role_override: libp2p::core::Endpoint::Dialer,
                    port_use: libp2p::core::transport::PortUse::Reuse,
                },
                num_established: std::num::NonZeroU32::new(2).unwrap(),
                concurrent_dial_errors: None,
                established_in: std::time::Duration::from_millis(10),
            },
            |_| true,
        );
        assert!(
            routes.addresses(private_peer).is_empty(),
            "unadvertised NAT pinholes (:1056 / 50.64.38.216:9010) must NOT be cached in PlacementRoutes"
        );

        // 2. PUBLIC peer explicitly advertises its direct global address in Identify -> cached.
        let public_addr: Multiaddr = "/ip4/203.0.113.42/udp/9010/quic-v1".parse().unwrap();
        routes.event(
            &mut swarm,
            &SwarmEvent::Behaviour(BackditBehaviourEvent::Identify(identify::Event::Received {
                connection_id: ConnectionId::new_unchecked(12),
                peer_id: public_peer,
                info: identify::Info {
                    public_key: public_kp.public(),
                    protocol_version: "/backdit/1.2.0".into(),
                    agent_version: "test".into(),
                    listen_addrs: vec![public_addr],
                    protocols: vec![],
                    observed_addr: "/ip4/127.0.0.1/tcp/9010".parse().unwrap(),
                    signed_peer_record: None,
                },
            })),
            |_| true,
        );
        assert!(
            routes
                .addresses(public_peer)
                .iter()
                .any(|a| a.starts_with("/ip4/203.0.113.42/udp/9010/quic-v1")),
            "PUBLIC peer advertised direct address must be cached"
        );

        // 3. Relayed connection + Identify must NOT reset CircuitDialBackoff OR DirectDialBackoff.
        let t0 = std::time::Instant::now();
        let d1 = routes.record_dcutr_failure(private_peer, t0);
        assert!(d1 >= std::time::Duration::from_secs(5 * 60));

        let stale_direct: Multiaddr = "/ip4/50.68.114.30/udp/9010/quic-v1".parse().unwrap();
        policy.record_direct_dial_failure(Some(private_peer), &stale_direct, t0);
        policy.record_direct_dial_failure(Some(private_peer), &stale_direct, t0);
        assert!(policy.is_direct_dial_blocked(Some(&private_peer), Some(&stale_direct), t0));

        // Real libp2p-relay 0.22.0 ConnectedPoint::Listener layout:
        // local_addr is `<relay_addr>/p2p-circuit`, send_back_addr is bare `/p2p/<peer>`.
        routes.event(
            &mut swarm,
            &SwarmEvent::ConnectionEstablished {
                peer_id: private_peer,
                connection_id: ConnectionId::new_unchecked(13),
                endpoint: ConnectedPoint::Listener {
                    local_addr: circuit_addr.clone(),
                    send_back_addr: format!("/p2p/{private_peer}").parse().unwrap(),
                },
                num_established: std::num::NonZeroU32::new(1).unwrap(),
                concurrent_dial_errors: None,
                established_in: std::time::Duration::from_millis(10),
            },
            |_| true,
        );
        assert!(
            policy.is_direct_dial_blocked(
                Some(&private_peer),
                Some(&stale_direct),
                t0 + std::time::Duration::from_secs(10)
            ),
            "inbound relayed ConnectionEstablished must NOT clear DirectDialBackoff"
        );
        assert!(
            policy.is_circuit_blocked(&private_peer, t0 + std::time::Duration::from_secs(10)),
            "inbound relayed ConnectionEstablished must NOT clear CircuitDialBackoff"
        );
        // Outbound relayed Dialer layout must also preserve both backoffs.
        routes.event(
            &mut swarm,
            &SwarmEvent::ConnectionEstablished {
                peer_id: private_peer,
                connection_id: ConnectionId::new_unchecked(14),
                endpoint: ConnectedPoint::Dialer {
                    address: circuit_addr.clone(),
                    role_override: libp2p::core::Endpoint::Dialer,
                    port_use: libp2p::core::transport::PortUse::Reuse,
                },
                num_established: std::num::NonZeroU32::new(2).unwrap(),
                concurrent_dial_errors: None,
                established_in: std::time::Duration::from_millis(10),
            },
            |_| true,
        );
        assert!(
            policy.is_direct_dial_blocked(
                Some(&private_peer),
                Some(&stale_direct),
                t0 + std::time::Duration::from_secs(10)
            ),
            "outbound relayed ConnectionEstablished must NOT clear DirectDialBackoff"
        );
        assert!(
            policy.is_circuit_blocked(&private_peer, t0 + std::time::Duration::from_secs(10)),
            "outbound relayed ConnectionEstablished must NOT clear CircuitDialBackoff"
        );
        routes.event(
            &mut swarm,
            &SwarmEvent::Behaviour(BackditBehaviourEvent::Identify(identify::Event::Received {
                connection_id: ConnectionId::new_unchecked(13),
                peer_id: private_peer,
                info: identify::Info {
                    public_key: private_kp.public(),
                    protocol_version: "/backdit/1.3.0".into(),
                    agent_version: "test".into(),
                    listen_addrs: vec![circuit_addr.clone(), lan_addr],
                    protocols: vec![],
                    observed_addr: "/ip4/127.0.0.1/tcp/9010".parse().unwrap(),
                    signed_peer_record: None,
                },
            })),
            |_| true,
        );
        assert!(
            policy.is_circuit_blocked(&private_peer, t0 + std::time::Duration::from_secs(10)),
            "relayed connection and LAN-only Identify must NOT clear CircuitDialBackoff"
        );
        assert!(
            policy.is_direct_dial_blocked(
                Some(&private_peer),
                Some(&stale_direct),
                t0 + std::time::Duration::from_secs(10)
            ),
            "LAN-only Identify must NOT clear DirectDialBackoff"
        );
        // Even if Identify advertises a new global direct address, CircuitDialBackoff must
        // persist until an actual direct connection establishes (only DirectDialBackoff clears).
        let new_direct: Multiaddr = "/ip4/198.51.100.77/udp/9010/quic-v1".parse().unwrap();
        routes.event(
            &mut swarm,
            &SwarmEvent::Behaviour(BackditBehaviourEvent::Identify(identify::Event::Received {
                connection_id: ConnectionId::new_unchecked(13),
                peer_id: private_peer,
                info: identify::Info {
                    public_key: private_kp.public(),
                    protocol_version: "/backdit/1.3.0".into(),
                    agent_version: "test".into(),
                    listen_addrs: vec![circuit_addr, new_direct],
                    protocols: vec![],
                    observed_addr: "/ip4/127.0.0.1/tcp/9010".parse().unwrap(),
                    signed_peer_record: None,
                },
            })),
            |_| true,
        );
        assert!(
            policy.is_circuit_blocked(&private_peer, t0 + std::time::Duration::from_secs(10)),
            "Identify refresh with new global direct addr must NOT clear CircuitDialBackoff"
        );
        assert!(
            !policy.is_direct_dial_blocked(
                Some(&private_peer),
                Some(&stale_direct),
                t0 + std::time::Duration::from_secs(10)
            ),
            "Identify refresh with genuinely new routable direct addr clears DirectDialBackoff"
        );
        let d2 = routes.record_dcutr_failure(private_peer, t0 + d1);
        assert!(
            d2 >= std::time::Duration::from_secs(15 * 60),
            "2nd circuit failure must escalate to 15m tier (got {:?})",
            d2
        );
        let d3 = routes.record_dcutr_failure(private_peer, t0 + d1 + d2);
        assert!(
            d3 >= std::time::Duration::from_secs(60 * 60),
            "3rd circuit failure must escalate to 60m tier (got {:?})",
            d3
        );
    }

    #[test]
    fn external_addr_confirmed_deduplicates_and_private_to_public_clears_circuit_logs() {
        let mut h = NatHysteresis::new(NetworkProfile::Desktop, false).with_listen_port(9010);
        let direct: Multiaddr = "/ip4/50.68.114.30/udp/9010/quic-v1".parse().unwrap();
        let relay_peer = PeerId::random();
        let local_peer = PeerId::random();
        let circuit: Multiaddr = format!(
            "/ip4/35.210.142.184/udp/9010/quic-v1/p2p/{relay_peer}/p2p-circuit/p2p/{local_peer}"
        )
        .parse()
        .unwrap();

        assert!(h.should_log_external_addr_confirmed(&direct));
        assert!(
            !h.should_log_external_addr_confirmed(&direct),
            "repeat confirmation of unchanged direct address must be deduplicated"
        );
        assert!(h.should_log_external_addr_confirmed(&circuit));

        // PRIVATE -> PUBLIC circuit eviction clears circuit logs but keeps direct dedup intact.
        h.clear_logged_circuit_externals();
        assert!(!h.should_log_external_addr_confirmed(&direct));
        assert!(h.should_log_external_addr_confirmed(&circuit));

        // Expiry re-arms INFO logging for the expired direct address.
        h.note_expired(&direct);
        assert!(h.should_log_external_addr_confirmed(&direct));
    }

    #[test]
    fn inbound_autonat_probe_grants_temporary_bypass_without_wiping_direct_backoff() {
        let mut h = NatHysteresis::new(NetworkProfile::Desktop, false);
        let peer = PeerId::random();
        let addr: Multiaddr = "/ip4/50.68.114.30/udp/9010/quic-v1".parse().unwrap();
        let t0 = std::time::Instant::now();

        // Engage DirectDialBackoff (3 consecutive failures -> tier 2 >= 2m).
        h.dial_policy()
            .record_direct_dial_failure(Some(peer), &addr, t0);
        h.dial_policy()
            .record_direct_dial_failure(Some(peer), &addr, t0);
        let d2 = h
            .dial_policy()
            .record_direct_dial_failure(Some(peer), &addr, t0)
            .expect("3rd failure must engage 2m tier");
        assert!(d2 >= std::time::Duration::from_secs(120));
        assert!(
            h.dial_policy()
                .is_direct_dial_blocked(Some(&peer), Some(&addr), t0)
        );

        // Inbound AutoNAT probe grants a temporary 15s bypass so the dial-back can run,
        // without permanently erasing DirectDialBackoff.
        h.note_inbound_autonat_probe(peer, t0);
        h.dial_policy()
            .allow_autonat_probe(peer, std::slice::from_ref(&addr), t0);
        assert!(h.is_recent_inbound_autonat_probe(&peer, t0 + std::time::Duration::from_secs(10)));
        assert!(
            !h.dial_policy().is_direct_dial_blocked(
                Some(&peer),
                Some(&addr),
                t0 + std::time::Duration::from_secs(5)
            ),
            "AutoNAT dial-back must be allowed during the short 15s probe window"
        );
        // Once the 15s probe window expires, DirectDialBackoff is STILL intact!
        assert!(
            h.dial_policy().is_direct_dial_blocked(
                Some(&peer),
                Some(&addr),
                t0 + std::time::Duration::from_secs(16)
            ),
            "DirectDialBackoff must persist after the AutoNAT probe bypass expires"
        );
        assert!(!h.is_recent_inbound_autonat_probe(&peer, t0 + std::time::Duration::from_secs(61)));
    }

    #[test]
    fn autonat_v2_unconfirmed_probe_failures_do_not_demote_confirmed_ipv6_or_tcp() {
        // Case A: IPv6 confirmed PUBLIC, IPv4 CGNAT probes fail on 2 distinct servers.
        let mut h = NatHysteresis::new(NetworkProfile::Desktop, false).with_listen_port(9010);
        let v6: Multiaddr = "/ip6/2001:db8::1/udp/9010/quic-v1".parse().unwrap();
        let v4_cgnat: Multiaddr = "/ip4/198.51.100.20/udp/9010/quic-v1".parse().unwrap();
        assert!(h.on_direct_probe_success(&v6));
        assert_eq!(h.effective_status(), EffectiveNatStatus::Public);
        assert!(!h.on_v2_probe_failure(PeerId::random(), &v4_cgnat));
        assert!(!h.on_v2_probe_failure(PeerId::random(), &v4_cgnat));
        assert_eq!(h.effective_status(), EffectiveNatStatus::Public);
        assert_eq!(h.confirmed_addrs().len(), 1);

        // Case B: TCP-only port forward confirmed, unforwarded UDP sibling fails on 2 servers.
        let mut h2 = NatHysteresis::new(NetworkProfile::Desktop, false).with_listen_port(9010);
        let v4_tcp: Multiaddr = "/ip4/203.0.113.10/tcp/9010".parse().unwrap();
        let v4_udp: Multiaddr = "/ip4/203.0.113.10/udp/9010/quic-v1".parse().unwrap();
        assert!(h2.on_direct_probe_success(&v4_tcp));
        assert!(!h2.on_v2_probe_failure(PeerId::random(), &v4_udp));
        assert!(!h2.on_v2_probe_failure(PeerId::random(), &v4_udp));
        assert_eq!(h2.effective_status(), EffectiveNatStatus::Public);

        // If the confirmed TCP address itself later fails across 2 servers, demotion succeeds.
        assert!(!h2.on_v2_probe_failure(PeerId::random(), &v4_tcp));
        assert!(h2.on_v2_probe_failure(PeerId::random(), &v4_tcp));
        assert_eq!(h2.effective_status(), EffectiveNatStatus::Private);
    }

    #[test]
    fn upnp_expiry_demotes_to_private_and_single_v2_failure_plus_unconfirmed_sibling_stays_public()
    {
        // AUD-047 (1): UPnP mapping registers in confirmed and expiry demotes Public -> Private
        // when no other direct external addresses remain.
        let mut h = NatHysteresis::new(NetworkProfile::Desktop, false).with_listen_port(9010);
        let upnp_addr: Multiaddr = "/ip4/203.0.113.55/tcp/41234".parse().unwrap();
        h.on_upnp_external(&upnp_addr);
        assert_eq!(h.effective_status(), EffectiveNatStatus::Public);
        assert_eq!(h.confirmed_addrs().len(), 1);
        assert!(h.on_upnp_expired(&upnp_addr, false));
        assert_eq!(h.effective_status(), EffectiveNatStatus::Private);
        assert!(h.confirmed_addrs().is_empty());

        // AUD-047 (2): Single-server failure on confirmed TCP followed by failure on an
        // unconfirmed UDP sibling must NOT evict TCP or demote Public -> Private.
        let mut h2 = NatHysteresis::new(NetworkProfile::Desktop, false).with_listen_port(9010);
        let v4_tcp: Multiaddr = "/ip4/203.0.113.10/tcp/9010".parse().unwrap();
        let v4_udp: Multiaddr = "/ip4/203.0.113.10/udp/9010/quic-v1".parse().unwrap();
        assert!(h2.on_direct_probe_success(&v4_tcp));
        assert!(!h2.on_v2_probe_failure(PeerId::random(), &v4_tcp));
        assert_eq!(h2.confirmed_addrs().len(), 1);
        assert!(!h2.on_v2_probe_failure(PeerId::random(), &v4_udp));
        assert_eq!(h2.effective_status(), EffectiveNatStatus::Public);
        assert_eq!(h2.confirmed_addrs().len(), 1);
    }
}
