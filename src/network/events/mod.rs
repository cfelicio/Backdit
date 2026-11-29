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

use crate::config::{BuildHashPolicy, NetworkMode};
use crate::metadata::MetadataDb;

use crate::network::behaviour::{BackditBehaviour, BackditBehaviourEvent};
use crate::network::command::NetworkCommand;
use crate::network::error::NetworkError;
use crate::network::pow::{
    decode_provenance_hex, parse_build_hash, parse_pow_nonce, parse_provenance_hex,
    parse_provenance_sha256, verify_puzzle_detailed,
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
    latest_bootnode_version: Option<(u64, u64, u64)>,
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

    pub fn remove_peer(&mut self, peer_id: &PeerId) {
        self.logged_provenance.remove(peer_id);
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
}
