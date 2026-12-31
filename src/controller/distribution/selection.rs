use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::Arc;

use futures::stream::{FuturesUnordered, StreamExt};
use libp2p::{Multiaddr, PeerId, multiaddr::Protocol};
use rand::seq::SliceRandom;

use crate::account::AccountId;
use crate::config::{NetworkMode, TOTAL_SHARDS};
use crate::metadata::{BanReason, MAX_ON_DEMAND_PARTNERS, MAX_STICKY_PARTNERS};
use crate::network::NetworkError;
use crate::network::protocol::HostEndpoint;

use super::super::{Controller, ControllerError};

/// Hard bound on host discovery (`Hello`) RPC probes emitted per host-selection request.
pub const MAX_DISCOVERY_CANDIDATES: usize = 48;
/// Share of `MAX_DISCOVERY_CANDIDATES` reserved for unmapped newly connected peers (25% = 12).
pub const UNMAPPED_DISCOVERY_SLOTS: usize = MAX_DISCOVERY_CANDIDATES / 4;
/// Bounded concurrency for candidate `discover_host` probes.
pub const DISCOVERY_PROBE_CONCURRENCY: usize = 8;
/// Early-stop target ceiling for candidate probes.
pub const DISCOVERY_EARLY_STOP_CAP: usize = 32;
/// Tight per-probe dial timeout for disconnected on-demand partners during candidate discovery.
pub const ON_DEMAND_PARTNER_DIAL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
/// Tight per-probe `Hello` timeout during candidate discovery (instead of 60s shard transfer timeout).
pub const DISCOVERY_HELLO_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(6);
/// Maximum supplementary Kademlia walk time when connected peers < `TOTAL_SHARDS`.
pub const DISCOVERY_KAD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);
/// Maximum supplementary Kademlia walk time in small-mesh degraded mode when connected peers exist.
pub const DISCOVERY_KAD_DEGRADED_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);
/// Maximum disconnected partners probed when degraded mode already has live connected hosts.
pub const DEGRADED_ON_DEMAND_PARTNER_CAP: usize = 4;
/// Overall cap for speculative on-demand partner probing when degraded mode already has live hosts.
pub const DEGRADED_ON_DEMAND_OVERALL_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(3);

/// Hard per-stripe cap on hosts sharing any observed public IPv4 `/24` or IPv6 `/48`.
pub const MAX_SHARDS_PER_PUBLIC_SUBNET: usize = 2;
/// Hard per-stripe cap on hosts sharing any observed public Autonomous System Number (ASN)
/// in strict `Open` mode (acts as a soft diversity preference in `DegradedAlpha` overflow mode).
pub const MAX_SHARDS_PER_ASN: usize = 2;
/// Minimum rolling availability samples (~1 week of audits) required before Least-Available-First
/// (LAF) tie-breaking activates in `FriendsOnly` mode.
pub const LAF_MIN_AVAILABILITY_SAMPLES: u8 = 14;

/// Mix discovery candidates 50/50 between peers in the same or adjacent coarse capacity tier
/// (`S`/`M`/`L`/`XL`) and random general-swarm peers.
pub(crate) fn mix_peers_by_capacity_tier(
    peers: Vec<PeerId>,
    local_tier: crate::network::pow::CapacityTier,
    peer_tiers: &HashMap<PeerId, crate::network::pow::CapacityTier>,
) -> Vec<PeerId> {
    if peers.len() <= 1 || peer_tiers.is_empty() {
        return peers;
    }
    let mut same_or_adjacent = Vec::new();
    let mut other = Vec::new();
    for peer in peers {
        if peer_tiers
            .get(&peer)
            .is_some_and(|tier| local_tier.is_same_or_adjacent(*tier))
        {
            same_or_adjacent.push(peer);
        } else {
            other.push(peer);
        }
    }
    let mut rng = rand::rng();
    same_or_adjacent.shuffle(&mut rng);
    other.shuffle(&mut rng);

    let mut mixed = Vec::with_capacity(same_or_adjacent.len() + other.len());
    let mut a = same_or_adjacent.into_iter();
    let mut b = other.into_iter();
    loop {
        match (a.next(), b.next()) {
            (Some(x), Some(y)) => {
                mixed.push(x);
                mixed.push(y);
            }
            (Some(x), None) => {
                mixed.push(x);
                mixed.extend(a);
                break;
            }
            (None, Some(y)) => {
                mixed.push(y);
                mixed.extend(b);
                break;
            }
            (None, None) => break,
        }
    }
    mixed
}

/// Input parameters for bounded candidate host selection.
pub(crate) struct CandidateDiscoveryInput<'a> {
    pub local_peer: PeerId,
    pub connected_peers: Vec<PeerId>,
    /// Disconnected positive-credit/active bilateral partners prioritized inside `MAX_DISCOVERY_CANDIDATES`.
    pub partner_peers: Vec<PeerId>,
    pub mode: NetworkMode,
    pub friends: &'a HashSet<PeerId>,
    pub banned_peers: &'a HashSet<PeerId>,
    pub owner_account: AccountId,
    pub excluded_accounts: &'a HashSet<AccountId>,
    pub enforce_distinct_accounts: bool,
    pub needed_slots: usize,
    /// When `true`, loopback and RFC1918/ULA local testnets bypass the hard subnet cap.
    pub allow_local_network: bool,
    /// Peers advertising `;pool=closed` via Identify (deprioritized on unbacked cold-start uploads).
    pub pool_closed_peers: &'a HashSet<PeerId>,
    /// Observed Sentinel audit pass counts per peer for soft tenure preference.
    pub peer_audit_counts: &'a HashMap<PeerId, u32>,
    /// Optional rolling availability `(availability_0_to_1, sample_count)` per peer for
    /// `FriendsOnly` Least-Available-First (LAF) tie-breaking.
    pub peer_availability: Option<&'a HashMap<PeerId, (f64, u8)>>,
    /// Optional pre-existing subnet counts from surviving shard holders (used during repair
    /// so replacement placements prefer `<= 1` shard per public `/24` or `/48` first).
    pub initial_subnet_counts: Option<&'a HashMap<SubnetPrefix, usize>>,
    /// Optional pre-existing public ASN counts from surviving shard holders (used during repair
    /// so replacement placements prefer distinct ASNs and enforce `<= 2` per ASN in strict mode).
    pub initial_asn_counts: Option<&'a HashMap<u32, usize>>,
}

pub(crate) use crate::network::address_hygiene::SubnetPrefix;

pub(crate) fn extract_subnet_prefixes(addrs: &[String]) -> Vec<SubnetPrefix> {
    let mut global_prefixes: Vec<SubnetPrefix> = Vec::new();
    let mut fallback_prefixes: Vec<SubnetPrefix> = Vec::new();

    let push_unique = |target: &mut Vec<SubnetPrefix>, prefix: SubnetPrefix| {
        if !target.contains(&prefix) {
            target.push(prefix);
        }
    };

    for raw in addrs {
        let Ok(addr) = raw.parse::<Multiaddr>() else {
            continue;
        };
        if addr.iter().any(|p| p == Protocol::P2pCircuit) {
            push_unique(&mut fallback_prefixes, SubnetPrefix::Relayed);
            continue;
        }
        for proto in addr.iter() {
            match proto {
                Protocol::Ip4(ip) => {
                    if ip.is_unspecified()
                        || ip.is_link_local()
                        || ip.is_multicast()
                        || ip.is_broadcast()
                    {
                        continue;
                    }
                    let prefix = SubnetPrefix::V4([ip.octets()[0], ip.octets()[1], ip.octets()[2]]);
                    if crate::network::address_hygiene::is_global_unicast_ip(std::net::IpAddr::V4(
                        ip,
                    )) {
                        push_unique(&mut global_prefixes, prefix);
                    } else {
                        push_unique(&mut fallback_prefixes, prefix);
                    }
                }
                Protocol::Ip6(ip) => {
                    if let Some(mapped_v4) = ip.to_ipv4_mapped() {
                        if !mapped_v4.is_unspecified()
                            && !mapped_v4.is_link_local()
                            && !mapped_v4.is_multicast()
                            && !mapped_v4.is_broadcast()
                        {
                            let o = mapped_v4.octets();
                            let prefix = SubnetPrefix::V4([o[0], o[1], o[2]]);
                            if crate::network::address_hygiene::is_global_unicast_ip(
                                std::net::IpAddr::V4(mapped_v4),
                            ) {
                                push_unique(&mut global_prefixes, prefix);
                            } else {
                                push_unique(&mut fallback_prefixes, prefix);
                            }
                        }
                        continue;
                    }
                    if crate::network::address_hygiene::is_always_invalid_v6(ip) {
                        continue;
                    }
                    let octets = ip.octets();
                    let prefix = SubnetPrefix::V6([
                        octets[0], octets[1], octets[2], octets[3], octets[4], octets[5],
                    ]);
                    if crate::network::address_hygiene::is_global_unicast_ip(std::net::IpAddr::V6(
                        ip,
                    )) {
                        push_unique(&mut global_prefixes, prefix);
                    } else {
                        push_unique(&mut fallback_prefixes, prefix);
                    }
                }
                _ => {}
            }
        }
    }

    if !global_prefixes.is_empty() {
        global_prefixes
    } else {
        fallback_prefixes
    }
}

#[cfg(test)]
pub(crate) fn extract_subnet_prefix(addrs: &[String]) -> Option<SubnetPrefix> {
    extract_subnet_prefixes(addrs).into_iter().next()
}

/// Ranked candidate metadata for host selection.
pub(super) struct RankedCandidate {
    pub balance: i128,
    pub host: HostEndpoint,
    pub subnets: Vec<SubnetPrefix>,
    pub asns: Vec<u32>,
    pub pool_open: bool,
    pub successful_audits: u32,
    pub rolling_availability: f64,
    pub availability_samples: u8,
}

/// Orders candidates by subnet diversity (preferring `<= 1` shard per public `/24` or `/48`
/// before overflowing to `MAX_SHARDS_PER_PUBLIC_SUBNET = 2`), public ASN diversity (preferring
/// distinct ASNs and capping at `MAX_SHARDS_PER_ASN = 2` in strict `Open` mode, softening to
/// preference in `DegradedAlpha` overflow mode), cold-start `;pool=open`, descending balance,
/// and soft tenure (`successful_audits > 0`). In `FriendsOnly` mode, applies Least-Available-First
/// (LAF) ordering among peers with `>= 14` availability samples.
#[cfg(test)]
pub(super) fn rank_candidates_with_policy(
    candidates: Vec<RankedCandidate>,
    allow_local_network: bool,
) -> Vec<HostEndpoint> {
    rank_candidates_with_policy_and_overflow(
        candidates,
        allow_local_network,
        false,
        NetworkMode::Open,
        None,
        None,
    )
}

pub(super) fn rank_candidates_with_policy_and_overflow(
    mut candidates: Vec<RankedCandidate>,
    allow_local_network: bool,
    allow_subnet_overflow: bool,
    mode: NetworkMode,
    initial_subnet_counts: Option<&HashMap<SubnetPrefix, usize>>,
    initial_asn_counts: Option<&HashMap<u32, usize>>,
) -> Vec<HostEndpoint> {
    // Shuffle before stable priority sort so equal-priority peers spread uniformly.
    candidates.shuffle(&mut rand::rng());
    match mode {
        NetworkMode::Open => {
            candidates.sort_by_key(|c| {
                let cold_start_ready = c.balance > 0 || c.pool_open;
                let proven_tenure = c.successful_audits > 0;
                std::cmp::Reverse((
                    cold_start_ready,
                    c.balance > 0,
                    c.balance,
                    proven_tenure,
                    c.successful_audits,
                ))
            });
        }
        NetworkMode::FriendsOnly => {
            // In `FriendsOnly` meshes with mixed friend uptime schedules, Least-Available-First
            // (LAF) uploads first to whichever currently-online friend has the lowest rolling
            // availability (gated on >= 14 samples), leaving higher-uptime friends available
            // when intermittent friends go offline.
            candidates.sort_by_key(|c| {
                let cold_start_ready = c.balance > 0 || c.pool_open;
                let proven_tenure = c.successful_audits > 0;
                let laf_bps = if c.availability_samples >= LAF_MIN_AVAILABILITY_SAMPLES {
                    (c.rolling_availability.clamp(0.0, 1.0) * 10_000.0).round() as u32
                } else {
                    u32::MAX
                };
                (
                    std::cmp::Reverse(cold_start_ready),
                    laf_bps,
                    std::cmp::Reverse((
                        c.balance > 0,
                        c.balance,
                        proven_tenure,
                        c.successful_audits,
                    )),
                )
            });
        }
    }
    let mut subnet_counts: HashMap<SubnetPrefix, usize> =
        initial_subnet_counts.cloned().unwrap_or_default();
    let mut asn_counts: HashMap<u32, usize> = initial_asn_counts.cloned().unwrap_or_default();
    let enforce_asn = mode == NetworkMode::Open;
    let mut ordered = Vec::with_capacity(candidates.len());

    while !candidates.is_empty() {
        let mut best_idx: Option<usize> = None;
        let mut best_tier: (usize, usize) = (usize::MAX, usize::MAX);
        for (idx, candidate) in candidates.iter().enumerate() {
            let blocked_by_subnet_cap = candidate.subnets.iter().any(|prefix| {
                let enforces_cap = match prefix {
                    SubnetPrefix::V4(_) | SubnetPrefix::V6(_) => {
                        !allow_local_network || prefix.is_public_subnet()
                    }
                    SubnetPrefix::Relayed => false,
                };
                enforces_cap
                    && *subnet_counts.get(prefix).unwrap_or(&0) >= MAX_SHARDS_PER_PUBLIC_SUBNET
            });
            if blocked_by_subnet_cap {
                continue;
            }
            let asn_tier = if enforce_asn {
                candidate
                    .asns
                    .iter()
                    .map(|asn| *asn_counts.get(asn).unwrap_or(&0))
                    .max()
                    .unwrap_or(0)
            } else {
                0
            };
            // In strict Open mode, enforce a hard cap of MAX_SHARDS_PER_ASN (2) per ASN.
            // In DegradedAlpha / overflow mode, treat ASN diversity as a soft preference so
            // multi-region seed fleets sharing one cloud ASN remain fully usable.
            if enforce_asn && !allow_subnet_overflow && asn_tier >= MAX_SHARDS_PER_ASN {
                continue;
            }
            // Tier 0 strictly prefers unused public `/24` or `/48` subnets (`count == 0`, i.e.,
            // `<= 1` shard per public subnet) and distinct ASNs (`asn_count == 0`) first.
            let subnet_tier = if candidate.subnets.is_empty() {
                1
            } else {
                candidate
                    .subnets
                    .iter()
                    .filter(|prefix| match prefix {
                        SubnetPrefix::V4(_) | SubnetPrefix::V6(_) => {
                            !allow_local_network || prefix.is_public_subnet()
                        }
                        SubnetPrefix::Relayed => false,
                    })
                    .map(|prefix| *subnet_counts.get(prefix).unwrap_or(&0))
                    .max()
                    .unwrap_or(0)
            };
            let tier = (subnet_tier, asn_tier);
            if tier < best_tier {
                best_tier = tier;
                best_idx = Some(idx);
                if tier == (0, 0) {
                    break;
                }
            }
        }
        let Some(pick_idx) = best_idx else {
            if !allow_subnet_overflow {
                break;
            }
            // Alpha / private degraded fallback: maximize distinct subnets and ASNs first, then
            // allow remaining distinct eligible accounts while minimizing concentration.
            let mut overflow_idx: Option<usize> = None;
            let mut overflow_tier: (usize, usize) = (usize::MAX, usize::MAX);
            for (idx, candidate) in candidates.iter().enumerate() {
                let subnet_tier = candidate
                    .subnets
                    .iter()
                    .map(|prefix| *subnet_counts.get(prefix).unwrap_or(&0))
                    .max()
                    .unwrap_or(0);
                let asn_tier = if enforce_asn {
                    candidate
                        .asns
                        .iter()
                        .map(|asn| *asn_counts.get(asn).unwrap_or(&0))
                        .max()
                        .unwrap_or(0)
                } else {
                    0
                };
                let tier = (subnet_tier, asn_tier);
                if tier < overflow_tier {
                    overflow_tier = tier;
                    overflow_idx = Some(idx);
                }
            }
            let Some(pick) = overflow_idx else {
                break;
            };
            let chosen = candidates.remove(pick);
            for prefix in chosen.subnets {
                *subnet_counts.entry(prefix).or_insert(0) += 1;
            }
            for asn in chosen.asns {
                *asn_counts.entry(asn).or_insert(0) += 1;
            }
            ordered.push(chosen.host);
            continue;
        };
        let chosen = candidates.remove(pick_idx);
        for prefix in chosen.subnets {
            *subnet_counts.entry(prefix).or_insert(0) += 1;
        }
        for asn in chosen.asns {
            *asn_counts.entry(asn).or_insert(0) += 1;
        }
        ordered.push(chosen.host);
    }

    ordered
}

#[cfg(test)]
pub(super) fn rank_candidates_with_subnet_diversity(
    candidates: Vec<(i128, HostEndpoint, Vec<SubnetPrefix>)>,
) -> Vec<HostEndpoint> {
    let wrapped = candidates
        .into_iter()
        .map(|(balance, host, subnets)| RankedCandidate {
            balance,
            host,
            subnets,
            asns: Vec::new(),
            pool_open: true,
            successful_audits: 0,
            rolling_availability: 0.0,
            availability_samples: 0,
        })
        .collect();
    rank_candidates_with_policy(wrapped, false)
}

/// Selects candidate storage hosts with zero-RPC pre-filtering, reserved unmapped peer slots,
/// Kademlia fallback when connected peers < `TOTAL_SHARDS`, bounded `<= 48` `discover_host`
/// probes with early stop around `min(needed * 2, 32)`, soft `/24`+`/48` subnet diversity,
/// and multi-stripe `reuse_pool` caching.
#[allow(clippy::too_many_arguments)]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) async fn select_candidate_hosts_with<
    KadFut,
    KadFn,
    CacheFn,
    ProbeFut,
    ProbeFn,
    BalFut,
    BalFn,
    AddrFut,
    AddrFn,
>(
    input: CandidateDiscoveryInput<'_>,
    reuse_pool: &mut Vec<HostEndpoint>,
    discover_kademlia: KadFn,
    cached_account: CacheFn,
    probe_host: ProbeFn,
    lookup_balances: BalFn,
    lookup_addrs_batch: AddrFn,
) -> Result<Vec<HostEndpoint>, ControllerError>
where
    KadFn: FnMut() -> KadFut,
    KadFut: Future<Output = Vec<PeerId>>,
    CacheFn: Fn(&PeerId) -> Option<AccountId>,
    ProbeFn: FnMut(PeerId) -> ProbeFut,
    ProbeFut: Future<Output = Result<HostEndpoint, ControllerError>>,
    BalFn: FnMut(Vec<AccountId>) -> BalFut,
    BalFut: Future<Output = HashMap<AccountId, i128>>,
    AddrFn: FnMut(Vec<PeerId>) -> AddrFut,
    AddrFut: Future<Output = HashMap<PeerId, Vec<String>>>,
{
    select_candidate_hosts_with_hard_exclusions(
        input,
        None,
        reuse_pool,
        discover_kademlia,
        cached_account,
        probe_host,
        lookup_balances,
        lookup_addrs_batch,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn select_candidate_hosts_with_hard_exclusions<
    KadFut,
    KadFn,
    CacheFn,
    ProbeFut,
    ProbeFn,
    BalFut,
    BalFn,
    AddrFut,
    AddrFn,
>(
    input: CandidateDiscoveryInput<'_>,
    hard_excluded_accounts: Option<&HashSet<AccountId>>,
    reuse_pool: &mut Vec<HostEndpoint>,
    mut discover_kademlia: KadFn,
    cached_account: CacheFn,
    mut probe_host: ProbeFn,
    mut lookup_balances: BalFn,
    mut lookup_addrs_batch: AddrFn,
) -> Result<Vec<HostEndpoint>, ControllerError>
where
    KadFn: FnMut() -> KadFut,
    KadFut: Future<Output = Vec<PeerId>>,
    CacheFn: Fn(&PeerId) -> Option<AccountId>,
    ProbeFn: FnMut(PeerId) -> ProbeFut,
    ProbeFut: Future<Output = Result<HostEndpoint, ControllerError>>,
    BalFn: FnMut(Vec<AccountId>) -> BalFut,
    BalFut: Future<Output = HashMap<AccountId, i128>>,
    AddrFn: FnMut(Vec<PeerId>) -> AddrFut,
    AddrFut: Future<Output = HashMap<PeerId, Vec<String>>>,
{
    let is_hard_excluded = |account: &AccountId| -> bool {
        *account == input.owner_account
            || hard_excluded_accounts.is_some_and(|set| set.contains(account))
    };
    let mut connected_set: HashSet<PeerId> = input.connected_peers.iter().copied().collect();

    // Keep still-connected reusable hosts verified earlier in the same multi-stripe transfer.
    let mut selected: Vec<HostEndpoint> = Vec::new();
    let mut selected_accounts: HashSet<AccountId> = HashSet::new();
    let mut reused_peers: HashSet<PeerId> = HashSet::new();
    for host in reuse_pool.iter().copied() {
        if !connected_set.contains(&host.peer)
            || is_hard_excluded(&host.account)
            || input.banned_peers.contains(&host.peer)
            || (input.mode == NetworkMode::FriendsOnly && !input.friends.contains(&host.peer))
        {
            continue;
        }
        if input.enforce_distinct_accounts
            && (input.excluded_accounts.contains(&host.account)
                || !selected_accounts.insert(host.account))
        {
            continue;
        }
        reused_peers.insert(host.peer);
        selected.push(host);
    }

    let need_probe = input.needed_slots > 0 && selected.len() < input.needed_slots;
    if need_probe {
        let mut raw_peers = input.connected_peers;
        if input.mode == NetworkMode::Open && raw_peers.len() < TOTAL_SHARDS {
            let kad_timeout = if !input.enforce_distinct_accounts && !raw_peers.is_empty() {
                DISCOVERY_KAD_DEGRADED_TIMEOUT
            } else {
                DISCOVERY_KAD_TIMEOUT
            };
            if let Ok(kad_peers) = tokio::time::timeout(kad_timeout, discover_kademlia()).await {
                raw_peers.extend(kad_peers);
            }
        }

        // Zero-RPC pre-filter: skip local self, banned peers, non-friends, already-reused peers,
        // and peers whose cached AccountId is owner, excluded, or a duplicate account.
        let mut seen_peers: HashSet<PeerId> = HashSet::new();
        seen_peers.insert(input.local_peer);
        seen_peers.extend(reused_peers.iter().copied());

        let mut seen_cached_accounts: HashSet<AccountId> = HashSet::new();
        seen_cached_accounts.insert(input.owner_account);
        if input.enforce_distinct_accounts {
            seen_cached_accounts.extend(input.excluded_accounts.iter().copied());
            seen_cached_accounts.extend(selected_accounts.iter().copied());
        }

        // Prioritize up to MAX_ON_DEMAND_PARTNERS disconnected positive-credit partners first so
        // clients reconnect to hosts holding their credit even across large swarms.
        let mut on_demand_partners: Vec<PeerId> = Vec::new();
        for peer in input.partner_peers {
            if on_demand_partners.len() >= MAX_ON_DEMAND_PARTNERS {
                break;
            }
            if connected_set.contains(&peer) || !seen_peers.insert(peer) {
                continue;
            }
            if input.mode == NetworkMode::FriendsOnly && !input.friends.contains(&peer) {
                continue;
            }
            if input.banned_peers.contains(&peer) {
                continue;
            }
            if let Some(account) = cached_account(&peer) {
                if is_hard_excluded(&account) {
                    continue;
                }
                if input.enforce_distinct_accounts && !seen_cached_accounts.insert(account) {
                    continue;
                }
            }
            on_demand_partners.push(peer);
        }

        let mut mapped_peers: Vec<PeerId> = Vec::new();
        let mut unmapped_peers: Vec<PeerId> = Vec::new();
        for peer in raw_peers {
            if !seen_peers.insert(peer) {
                continue;
            }
            if input.mode == NetworkMode::FriendsOnly && !input.friends.contains(&peer) {
                continue;
            }
            if input.banned_peers.contains(&peer) {
                continue;
            }
            if let Some(account) = cached_account(&peer) {
                if is_hard_excluded(&account) {
                    continue;
                }
                if input.enforce_distinct_accounts && !seen_cached_accounts.insert(account) {
                    continue;
                }
                mapped_peers.push(peer);
            } else {
                unmapped_peers.push(peer);
            }
        }

        {
            let mut rng = rand::rng();
            mapped_peers.shuffle(&mut rng);
            unmapped_peers.shuffle(&mut rng);
        }

        // Probe already-connected peers FIRST (reserving up to UNMAPPED_DISCOVERY_SLOTS for
        // unmapped newcomers so they are never starved), and only fall back to disconnected
        // on-demand bilateral partners if connected peers do not satisfy `target_total`.
        let max_unmapped_slots = MAX_DISCOVERY_CANDIDATES.min(UNMAPPED_DISCOVERY_SLOTS);
        let unmapped_reserved = unmapped_peers.len().min(max_unmapped_slots);

        let mut connected_plan: Vec<PeerId> = Vec::with_capacity(MAX_DISCOVERY_CANDIDATES);
        connected_plan.extend(unmapped_peers.iter().take(unmapped_reserved).copied());
        let mapped_take = (MAX_DISCOVERY_CANDIDATES - connected_plan.len()).min(mapped_peers.len());
        connected_plan.extend(mapped_peers.iter().take(mapped_take).copied());
        if connected_plan.len() < MAX_DISCOVERY_CANDIDATES
            && unmapped_reserved < unmapped_peers.len()
        {
            let remaining = MAX_DISCOVERY_CANDIDATES - connected_plan.len();
            connected_plan.extend(
                unmapped_peers
                    .iter()
                    .skip(unmapped_reserved)
                    .take(remaining)
                    .copied(),
            );
        }

        // Probe connected peers up to `2 * needed_slots` (clamped to `connected_plan.len()` and
        // `DISCOVERY_EARLY_STOP_CAP`) so public /24 subnet diversity has headroom on large meshes
        // while small meshes (< 14 peers) finish in a single batch without waiting for 28 hosts.
        let target_total = input
            .needed_slots
            .saturating_mul(2)
            .clamp(1, DISCOVERY_EARLY_STOP_CAP)
            .max(input.needed_slots);
        let connected_target = target_total.min(connected_plan.len().max(1));

        let mut next_idx = 0usize;
        let mut in_flight: FuturesUnordered<_> = FuturesUnordered::new();

        // Phase 1: Probe live connected peers first.
        while selected.len() < connected_target
            && (!in_flight.is_empty() || next_idx < connected_plan.len())
        {
            while in_flight.len() < DISCOVERY_PROBE_CONCURRENCY
                && next_idx < connected_plan.len()
                && selected.len() < connected_target
            {
                let peer = connected_plan[next_idx];
                next_idx += 1;
                in_flight.push(probe_host(peer));
            }
            let Some(result) = in_flight.next().await else {
                break;
            };
            match result {
                Ok(host) => {
                    if is_hard_excluded(&host.account) {
                        continue;
                    }
                    if input.enforce_distinct_accounts
                        && (input.excluded_accounts.contains(&host.account)
                            || !selected_accounts.insert(host.account))
                    {
                        continue;
                    }
                    connected_set.insert(host.peer);
                    selected.push(host);
                }
                Err(ControllerError::Network(
                    NetworkError::ChannelClosed | NetworkError::Shutdown(_),
                )) => return Err(NetworkError::ChannelClosed.into()),
                Err(_) => {}
            }
        }
        drop(in_flight);

        // Phase 2: Dial disconnected positive-credit on-demand partners after connected peers.
        // Whenever live connected hosts are already available, cap partner probing tightly
        // (`DEGRADED_ON_DEMAND_PARTNER_CAP` + `DEGRADED_ON_DEMAND_OVERALL_TIMEOUT`) so offline
        // partners never cause a 15-30s 0% stall while online credited partners still join fast.
        if !on_demand_partners.is_empty() {
            let remaining_budget = MAX_DISCOVERY_CANDIDATES.saturating_sub(next_idx);
            let has_live_hosts = !selected.is_empty();
            let partner_cap = if has_live_hosts {
                DEGRADED_ON_DEMAND_PARTNER_CAP.min(remaining_budget)
            } else {
                remaining_budget
            };
            let partner_plan: Vec<PeerId> =
                on_demand_partners.into_iter().take(partner_cap).collect();
            let overall_deadline = has_live_hosts
                .then(|| tokio::time::Instant::now() + DEGRADED_ON_DEMAND_OVERALL_TIMEOUT);
            let partner_target = if selected.len() >= target_total {
                selected.len().saturating_add(partner_plan.len())
            } else {
                target_total
            };
            let mut p_idx = 0usize;
            let mut partner_in_flight: FuturesUnordered<_> = FuturesUnordered::new();

            while selected.len() < partner_target
                && (!partner_in_flight.is_empty() || p_idx < partner_plan.len())
            {
                while partner_in_flight.len() < DISCOVERY_PROBE_CONCURRENCY
                    && p_idx < partner_plan.len()
                    && selected.len() < partner_target
                {
                    let peer = partner_plan[p_idx];
                    p_idx += 1;
                    partner_in_flight.push(probe_host(peer));
                }
                let next_res = if let Some(deadline) = overall_deadline {
                    match tokio::time::timeout_at(deadline, partner_in_flight.next()).await {
                        Ok(res) => res,
                        Err(_) => break,
                    }
                } else {
                    partner_in_flight.next().await
                };
                let Some(result) = next_res else {
                    break;
                };
                match result {
                    Ok(host) => {
                        if host.account == input.owner_account {
                            continue;
                        }
                        if input.enforce_distinct_accounts
                            && (input.excluded_accounts.contains(&host.account)
                                || !selected_accounts.insert(host.account))
                        {
                            continue;
                        }
                        connected_set.insert(host.peer);
                        selected.push(host);
                    }
                    Err(ControllerError::Network(
                        NetworkError::ChannelClosed | NetworkError::Shutdown(_),
                    )) => return Err(NetworkError::ChannelClosed.into()),
                    Err(_) => {}
                }
            }
            drop(partner_in_flight);
        }
    }

    // Batch-lookup bilateral balances and observed multiaddrs once per candidate selection.
    let selected_account_ids: Vec<AccountId> = selected.iter().map(|h| h.account).collect();
    let selected_peer_ids: Vec<PeerId> = selected.iter().map(|h| h.peer).collect();
    let balances_map = lookup_balances(selected_account_ids).await;
    let addrs_map = lookup_addrs_batch(selected_peer_ids).await;

    // Rank candidates economically with observed endpoint subnet diversity, ;pool=open
    // cold-start preference, soft tenure preference, and public /24 / /48 shard caps.
    let mut ranked: Vec<RankedCandidate> = Vec::with_capacity(selected.len());
    for host in selected {
        let balance = balances_map.get(&host.account).copied().unwrap_or(0);
        let subnets = addrs_map
            .get(&host.peer)
            .map(|addrs| extract_subnet_prefixes(addrs))
            .unwrap_or_default();
        let asns = addrs_map
            .get(&host.peer)
            .map(|addrs| crate::network::asn::extract_public_asns(addrs))
            .unwrap_or_default();
        let pool_open = !input.pool_closed_peers.contains(&host.peer);
        let successful_audits = input
            .peer_audit_counts
            .get(&host.peer)
            .copied()
            .unwrap_or(0);
        let (rolling_availability, availability_samples) = input
            .peer_availability
            .and_then(|m| m.get(&host.peer).copied())
            .unwrap_or((0.0, 0));
        ranked.push(RankedCandidate {
            balance,
            host,
            subnets,
            asns,
            pool_open,
            successful_audits,
            rolling_availability,
            availability_samples,
        });
    }
    let hosts: Vec<HostEndpoint> = rank_candidates_with_policy_and_overflow(
        ranked,
        input.allow_local_network,
        !input.enforce_distinct_accounts,
        input.mode,
        input.initial_subnet_counts,
        input.initial_asn_counts,
    );

    // Retain all usable connected verified hosts for subsequent stripes in the same upload.
    if hosts.is_empty() {
        reuse_pool
            .retain(|h| connected_set.contains(&h.peer) && !input.banned_peers.contains(&h.peer));
    } else {
        let mut updated_pool = hosts.clone();
        let mut seen: HashSet<PeerId> = updated_pool.iter().map(|h| h.peer).collect();
        for prev in reuse_pool.iter().copied() {
            if connected_set.contains(&prev.peer)
                && !input.banned_peers.contains(&prev.peer)
                && seen.insert(prev.peer)
            {
                updated_pool.push(prev);
            }
        }
        *reuse_pool = updated_pool;
    }

    Ok(hosts)
}

impl Controller {
    /// Selects bounded, pre-filtered, economically ranked candidate hosts for upload or repair.
    pub(crate) async fn select_candidate_hosts(
        &self,
        owner_account: AccountId,
        excluded_accounts: &HashSet<AccountId>,
        enforce_distinct_accounts: bool,
        needed_slots: usize,
        reuse_pool: &mut Vec<HostEndpoint>,
    ) -> Result<Vec<HostEndpoint>, ControllerError> {
        self.select_candidate_hosts_with_subnets(
            owner_account,
            excluded_accounts,
            enforce_distinct_accounts,
            needed_slots,
            None,
            None,
            reuse_pool,
        )
        .await
    }

    /// Selects bounded, pre-filtered, economically ranked candidate hosts while accounting for
    /// pre-existing subnet and ASN counts from surviving shard holders (used during repair).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn select_candidate_hosts_with_subnets(
        &self,
        owner_account: AccountId,
        excluded_accounts: &HashSet<AccountId>,
        enforce_distinct_accounts: bool,
        needed_slots: usize,
        initial_subnet_counts: Option<&HashMap<SubnetPrefix, usize>>,
        initial_asn_counts: Option<&HashMap<u32, usize>>,
        reuse_pool: &mut Vec<HostEndpoint>,
    ) -> Result<Vec<HostEndpoint>, ControllerError> {
        self.select_candidate_hosts_with_subnets_and_exclusions(
            owner_account,
            excluded_accounts,
            None,
            enforce_distinct_accounts,
            needed_slots,
            initial_subnet_counts,
            initial_asn_counts,
            reuse_pool,
        )
        .await
    }

    /// Variant of [`Self::select_candidate_hosts_with_subnets`] that always hard-excludes
    /// `hard_excluded_accounts` (such as failed accounts during `DegradedAlpha` repair)
    /// regardless of `enforce_distinct_accounts`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn select_candidate_hosts_with_subnets_and_exclusions(
        &self,
        owner_account: AccountId,
        excluded_accounts: &HashSet<AccountId>,
        hard_excluded_accounts: Option<&HashSet<AccountId>>,
        enforce_distinct_accounts: bool,
        needed_slots: usize,
        initial_subnet_counts: Option<&HashMap<SubnetPrefix, usize>>,
        initial_asn_counts: Option<&HashMap<u32, usize>>,
        reuse_pool: &mut Vec<HostEndpoint>,
    ) -> Result<Vec<HostEndpoint>, ControllerError> {
        let config = self.config.active();
        let mode = config.network.mode;
        let friends: HashSet<PeerId> = config
            .network
            .friends
            .iter()
            .filter_map(|id| id.parse::<PeerId>().ok())
            .collect();
        let mut banned_peers: HashSet<PeerId> = config
            .network
            .banned_peers
            .iter()
            .filter_map(|id| id.parse::<PeerId>().ok())
            .collect();
        let local_peer = self.network.local_peer_id().await?;
        let connected_peers = self.network.get_connected_peers().await?;

        // Single blocking read: check persistent soft/hard bans and gather top disconnected
        // positive-credit bilateral partners + route hints for on-demand dialing.
        let now = crate::common::time::unix_timestamp().unwrap_or(0);
        let allow_local_network =
            crate::network::address_hygiene::allow_local_network(&config.network)
                || (config.network.allow_local_peers.is_none()
                    && config.network.effective_bootnodes().is_empty()
                    && config.network.external_addresses.is_empty());
        let peers_for_ban_check = connected_peers.clone();
        let connected_lookup: HashSet<PeerId> = connected_peers.iter().copied().collect();
        let excluded_clone = excluded_accounts.clone();
        let friends_clone = friends.clone();
        let (db_banned, sticky_partners, peer_audit_counts, peer_availability) = self
            .metadata_work(move |db| {
                let mut flagged = Vec::new();
                let mut audit_counts = HashMap::new();
                let mut availability = HashMap::new();
                for peer in peers_for_ban_check {
                    if let Ok(Some(stats)) = db.get_peer(&peer.to_bytes()) {
                        if matches!(
                            stats.ban_state(now),
                            BanReason::SoftBan { .. } | BanReason::HardBan { .. }
                        ) || stats.is_draining_cooldown(now)
                        {
                            flagged.push(peer);
                        }
                        if stats.successful_audits > 0 {
                            audit_counts.insert(peer, stats.successful_audits);
                        }
                        if stats.audit_availability_samples > 0 {
                            availability.insert(
                                peer,
                                (
                                    stats.rolling_availability(),
                                    stats.audit_availability_samples,
                                ),
                            );
                        }
                    }
                }
                let partners = db
                    .list_sticky_bilateral_partners(now, MAX_STICKY_PARTNERS)
                    .unwrap_or_default();
                for p in &partners {
                    if (!audit_counts.contains_key(&p.peer_id)
                        || !availability.contains_key(&p.peer_id))
                        && let Ok(Some(stats)) = db.get_peer(&p.peer_id.to_bytes())
                    {
                        if stats.successful_audits > 0 {
                            audit_counts
                                .entry(p.peer_id)
                                .or_insert(stats.successful_audits);
                        }
                        if stats.audit_availability_samples > 0 {
                            availability.entry(p.peer_id).or_insert((
                                stats.rolling_availability(),
                                stats.audit_availability_samples,
                            ));
                        }
                    }
                }
                Ok((flagged, partners, audit_counts, availability))
            })
            .await
            .unwrap_or_default();
        let clients = self.owner_transfers.clients();
        for peer in &connected_peers {
            clients.clear_unreachable(peer);
        }
        let relayed_only_peers = self.network.relayed_only_peers().await;
        let zero_storage_peers = self.network.zero_storage_peers().await;
        let bootstrap_only_peers = clients.bootstrap_only_peers();
        let insufficient_credit_peers = clients.insufficient_credit_peers();
        let quota_exceeded_peers = clients.quota_exceeded_peers();
        let unreachable_peers = clients.unreachable_peers();
        banned_peers.extend(db_banned);
        banned_peers.extend(relayed_only_peers);
        banned_peers.extend(zero_storage_peers);
        banned_peers.extend(bootstrap_only_peers);
        banned_peers.extend(insufficient_credit_peers);
        banned_peers.extend(quota_exceeded_peers);
        banned_peers.extend(unreachable_peers);
        let mut pool_closed_peers = self.network.pool_closed_peers().await;
        pool_closed_peers.extend(clients.pool_closed_peers());
        let peer_tiers = self.network.peer_capacity_tiers().await;
        let active_cfg = self.config.active();
        let local_tier = crate::network::pow::CapacityTier::from_offered_gb(
            active_cfg
                .storage
                .effective_offered_storage_gb(active_cfg.network.profile),
        );
        let connected_peers = mix_peers_by_capacity_tier(connected_peers, local_tier, &peer_tiers);

        let mut partner_peers = Vec::new();
        let mut partner_hints: HashMap<PeerId, Vec<String>> = HashMap::new();
        for partner in sticky_partners {
            if partner.balance_byte_seconds <= 0 && partner.bytes_stored_by_peer == 0 {
                continue;
            }
            if connected_lookup.contains(&partner.peer_id)
                || partner.peer_id == local_peer
                || partner.account_id == owner_account
                || hard_excluded_accounts.is_some_and(|set| set.contains(&partner.account_id))
                || banned_peers.contains(&partner.peer_id)
                || (mode == NetworkMode::FriendsOnly && !friends_clone.contains(&partner.peer_id))
                || (enforce_distinct_accounts && excluded_clone.contains(&partner.account_id))
            {
                continue;
            }
            partner_hints.insert(partner.peer_id, partner.addresses);
            partner_peers.push(partner.peer_id);
            if partner_peers.len() >= MAX_ON_DEMAND_PARTNERS {
                break;
            }
        }

        let owner_transfers = self.owner_transfers.clone();
        let network = self.network.clone();
        let partner_hints = Arc::new(partner_hints);

        let hosts = select_candidate_hosts_with_hard_exclusions(
            CandidateDiscoveryInput {
                local_peer,
                connected_peers,
                partner_peers,
                mode,
                friends: &friends,
                banned_peers: &banned_peers,
                owner_account,
                excluded_accounts,
                enforce_distinct_accounts,
                needed_slots,
                allow_local_network,
                pool_closed_peers: &pool_closed_peers,
                peer_audit_counts: &peer_audit_counts,
                peer_availability: Some(&peer_availability),
                initial_subnet_counts,
                initial_asn_counts,
            },
            hard_excluded_accounts,
            reuse_pool,
            || {
                let net = network.clone();
                async move { net.discover_closest_peers(PeerId::random()).await }
            },
            |peer| owner_transfers.cached_peer_account(peer),
            |peer| {
                let transfers = owner_transfers.clone();
                let net = network.clone();
                let hints = partner_hints.get(&peer).cloned();
                async move {
                    if let Some(hints) = hints {
                        match tokio::time::timeout(
                            ON_DEMAND_PARTNER_DIAL_TIMEOUT,
                            net.connect_placement_peer(peer, hints),
                        )
                        .await
                        {
                            Ok(Ok(())) => {}
                            Ok(Err(err)) => return Err(err.into()),
                            Err(_) => {
                                return Err(NetworkError::PeerUnreachable(
                                    "On-demand partner dial timed out".into(),
                                )
                                .into());
                            }
                        }
                    }
                    match tokio::time::timeout(
                        DISCOVERY_HELLO_PROBE_TIMEOUT,
                        transfers.discover_host(peer),
                    )
                    .await
                    {
                        Ok(res) => res,
                        Err(_) => Err(NetworkError::PeerUnreachable(
                            "Host discovery probe timed out".into(),
                        )
                        .into()),
                    }
                }
            },
            |accounts| {
                let controller = self.clone();
                async move {
                    controller
                        .metadata_work(move |db| db.get_bilateral_balances(&accounts, now))
                        .await
                        .unwrap_or_default()
                }
            },
            |peers| {
                let net = network.clone();
                async move {
                    net.observed_peer_endpoints_batch(peers)
                        .await
                        .unwrap_or_default()
                }
            },
        )
        .await?;

        Ok(hosts)
    }
}
