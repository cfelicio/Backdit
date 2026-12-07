use super::selection::{MAX_DISCOVERY_CANDIDATES, UNMAPPED_DISCOVERY_SLOTS};
use super::*;
use crate::account::AccountId;
use crate::config::NetworkMode;
use crate::controller::ControllerError;
use crate::network::protocol::HostEndpoint;
use std::collections::HashMap;

mod tests_part2;

fn make_peer_id(_seed: u8) -> PeerId {
    use libp2p::identity::Keypair;
    // Generate deterministic peer IDs for testing
    let keypair = Keypair::generate_ed25519();
    keypair.public().to_peer_id()
}

#[test]
fn test_distributor_respects_max_peers() {
    let peers: Vec<PeerId> = (0..200).map(|i| make_peer_id(i as u8)).collect();
    let config = DistributionConfig {
        max_peers: 50,
        ..Default::default()
    };
    let distributor = ShardDistributor::new(peers, config);
    assert_eq!(distributor.len(), 50);
}

#[test]
fn test_distributor_handles_empty_peers() {
    let distributor = ShardDistributor::new(vec![], DistributionConfig::default());
    assert!(distributor.is_empty());
    assert_eq!(distributor.peer_order_for_shard(0).count(), 0);
}

#[test]
fn test_peer_order_wraps_around() {
    let peers: Vec<PeerId> = (0..5).map(make_peer_id).collect();
    let distributor = ShardDistributor::new(peers.clone(), DistributionConfig::default());

    // Should iterate all peers exactly once
    let order: Vec<_> = distributor.peer_order_for_shard(2).collect();
    assert_eq!(order.len(), distributor.len());
}

#[test]
fn test_jitter_within_bounds() {
    let distributor = ShardDistributor::new(vec![], DistributionConfig::default());
    for _ in 0..100 {
        let delay = distributor.jittered_delay(1000);
        let ms = delay.as_millis() as u64;
        assert!((900..=1100).contains(&ms), "Jitter out of bounds: {}ms", ms);
    }
}

#[tokio::test]
async fn test_skip_failed_peers() {
    let peers: Vec<PeerId> = (0..3).map(make_peer_id).collect();
    let distributor = ShardDistributor::new(peers.clone(), DistributionConfig::default());

    let peer = distributor.selected_peers()[0];
    assert!(!distributor.should_skip(&peer).await);

    distributor.mark_failed(peer).await;
    assert!(distributor.should_skip(&peer).await);
}

#[test]
fn test_with_excluded_filters_peers() {
    let peers: Vec<PeerId> = (0..5).map(make_peer_id).collect();
    let mut excluded = HashSet::new();
    excluded.insert(peers[0].to_bytes());
    excluded.insert(peers[2].to_bytes());

    let distributor =
        ShardDistributor::with_excluded(peers.clone(), &excluded, DistributionConfig::default());
    assert_eq!(distributor.len(), 3);
}

fn make_account_id() -> AccountId {
    let kp = libp2p::identity::Keypair::generate_ed25519();
    let bytes = kp.public().try_into_ed25519().unwrap().to_bytes();
    AccountId::from_public_key(bytes).unwrap()
}

#[tokio::test]
async fn test_select_candidate_hosts_bounded_to_48_probes_with_200_peers() {
    let local_peer = make_peer_id(0);
    let owner_account = make_account_id();
    let excluded_account = make_account_id();
    let dup_account = make_account_id();

    let mut connected_peers = Vec::with_capacity(200);
    connected_peers.push(local_peer);

    let mut banned_peers = HashSet::new();
    for i in 0..5u8 {
        let p = make_peer_id(10 + i);
        banned_peers.insert(p);
        connected_peers.push(p);
    }

    let mut peer_cache: HashMap<PeerId, AccountId> = HashMap::new();
    // 4 cached owner-account peers -> skipped before RPC
    for i in 0..4u8 {
        let p = make_peer_id(20 + i);
        peer_cache.insert(p, owner_account);
        connected_peers.push(p);
    }
    // 4 cached excluded-account peers -> skipped before RPC
    for i in 0..4u8 {
        let p = make_peer_id(30 + i);
        peer_cache.insert(p, excluded_account);
        connected_peers.push(p);
    }
    // 8 cached peers collapsing to 4 duplicate accounts -> 4 skipped pre-RPC
    let dup_pair_accounts: Vec<_> = (0..4).map(|_| make_account_id()).collect();
    for i in 0..8usize {
        let p = make_peer_id((40 + i) as u8);
        peer_cache.insert(p, dup_pair_accounts[i / 2]);
        connected_peers.push(p);
    }
    // 148 distinct mapped candidate peers
    let mut mapped_accounts: HashMap<PeerId, AccountId> = HashMap::new();
    for i in 0..148u16 {
        let p = make_peer_id((i % 250) as u8);
        if !connected_peers.contains(&p) {
            let acct = make_account_id();
            peer_cache.insert(p, acct);
            mapped_accounts.insert(p, acct);
            connected_peers.push(p);
        }
    }
    // Top up to 170 mapped/excluded + 30 unmapped = 200 connected peers.
    while connected_peers.len() < 170 {
        let p = make_peer_id(1);
        if !connected_peers.contains(&p) {
            let acct = make_account_id();
            peer_cache.insert(p, acct);
            mapped_accounts.insert(p, acct);
            connected_peers.push(p);
        }
    }
    let mut unmapped_set = HashSet::new();
    while connected_peers.len() < 200 {
        let p = make_peer_id(2);
        if !connected_peers.contains(&p) {
            let acct = make_account_id();
            mapped_accounts.insert(p, acct);
            unmapped_set.insert(p);
            connected_peers.push(p);
        }
    }
    assert_eq!(connected_peers.len(), 200);
    assert_eq!(unmapped_set.len(), 30);

    let friends = HashSet::new();
    let mut excluded_accounts = HashSet::new();
    excluded_accounts.insert(excluded_account);

    let probed = Arc::new(std::sync::Mutex::new(Vec::<PeerId>::new()));
    let mut reuse_pool = Vec::new();
    let kad_called = Arc::new(std::sync::atomic::AtomicBool::new(false));

    let selected = select_candidate_hosts_with(
        CandidateDiscoveryInput {
            local_peer,
            connected_peers: connected_peers.clone(),
            partner_peers: Vec::new(),
            mode: NetworkMode::Open,
            friends: &friends,
            banned_peers: &banned_peers,
            owner_account,
            excluded_accounts: &excluded_accounts,
            enforce_distinct_accounts: true,
            needed_slots: 14,
            allow_local_network: true,
            pool_closed_peers: &HashSet::new(),
            peer_audit_counts: &HashMap::new(),
            peer_availability: None,
            initial_subnet_counts: None,
            initial_asn_counts: None,
        },
        &mut reuse_pool,
        || {
            kad_called.store(true, std::sync::atomic::Ordering::Release);
            async { Vec::new() }
        },
        |peer| peer_cache.get(peer).copied(),
        |peer| {
            let probed = probed.clone();
            let mapped_accounts = &mapped_accounts;
            let peer_cache = &peer_cache;
            let banned_peers = &banned_peers;
            async move {
                assert_ne!(peer, local_peer, "local peer must be filtered pre-RPC");
                assert!(
                    !banned_peers.contains(&peer),
                    "banned peer must be filtered pre-RPC"
                );
                if let Some(acct) = peer_cache.get(&peer) {
                    assert_ne!(*acct, owner_account, "owner peer must be filtered pre-RPC");
                    assert_ne!(
                        *acct, excluded_account,
                        "excluded peer must be filtered pre-RPC"
                    );
                }
                probed.lock().unwrap().push(peer);
                let account = mapped_accounts
                    .get(&peer)
                    .or_else(|| peer_cache.get(&peer))
                    .copied()
                    .unwrap_or(dup_account);
                Ok(HostEndpoint { account, peer })
            }
        },
        |_accts| async move { HashMap::new() },
        |_peers| async move { HashMap::new() },
    )
    .await
    .unwrap();

    let probed_list = probed.lock().unwrap().clone();
    assert!(
        !kad_called.load(std::sync::atomic::Ordering::Acquire),
        "Kademlia fallback must not run when 200 peers are already connected"
    );
    assert!(
        probed_list.len() <= MAX_DISCOVERY_CANDIDATES,
        "expected <= {MAX_DISCOVERY_CANDIDATES} discover_host probes, got {}",
        probed_list.len()
    );
    assert!(
        selected.len() >= 14,
        "expected >= 14 verified distinct hosts, got {}",
        selected.len()
    );
    let unmapped_probed = probed_list
        .iter()
        .filter(|p| unmapped_set.contains(p))
        .count();
    assert!(
        unmapped_probed >= UNMAPPED_DISCOVERY_SLOTS.min(30),
        "expected reserved unmapped slots ({}), got {unmapped_probed}",
        UNMAPPED_DISCOVERY_SLOTS
    );

    // Multi-stripe reuse: second stripe reuses verified_pool with 0 discover_host probes.
    probed.lock().unwrap().clear();
    let reused = select_candidate_hosts_with(
        CandidateDiscoveryInput {
            local_peer,
            connected_peers,
            partner_peers: Vec::new(),
            mode: NetworkMode::Open,
            friends: &friends,
            banned_peers: &banned_peers,
            owner_account,
            excluded_accounts: &excluded_accounts,
            enforce_distinct_accounts: true,
            needed_slots: 14,
            allow_local_network: true,
            pool_closed_peers: &HashSet::new(),
            peer_audit_counts: &HashMap::new(),
            peer_availability: None,
            initial_subnet_counts: None,
            initial_asn_counts: None,
        },
        &mut reuse_pool,
        || async { Vec::new() },
        |peer| peer_cache.get(peer).copied(),
        |peer| {
            let probed = probed.clone();
            async move {
                probed.lock().unwrap().push(peer);
                Err(ControllerError::Internal("should not probe".into()))
            }
        },
        |_accts| async move { HashMap::new() },
        |_peers| async move { HashMap::new() },
    )
    .await
    .unwrap();
    assert!(
        probed.lock().unwrap().is_empty(),
        "subsequent stripe with healthy reuse_pool must issue 0 probes"
    );
    assert!(reused.len() >= 14);

    // Sparse network (< 14 connected peers) in Open mode triggers Kademlia fallback.
    let mut small_connected = Vec::new();
    let mut small_accounts = HashMap::new();
    for i in 0..5u16 {
        let p = make_peer_id(i as u8);
        small_accounts.insert(p, make_account_id());
        small_connected.push(p);
    }
    let mut kad_extra = Vec::new();
    for i in 0..12u16 {
        let p = make_peer_id((50 + i) as u8);
        small_accounts.insert(p, make_account_id());
        kad_extra.push(p);
    }
    let kad_triggered = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut sparse_pool = Vec::new();
    let sparse_selected = select_candidate_hosts_with(
        CandidateDiscoveryInput {
            local_peer,
            connected_peers: small_connected,
            partner_peers: Vec::new(),
            mode: NetworkMode::Open,
            friends: &friends,
            banned_peers: &banned_peers,
            owner_account,
            excluded_accounts: &excluded_accounts,
            enforce_distinct_accounts: true,
            needed_slots: 14,
            allow_local_network: true,
            pool_closed_peers: &HashSet::new(),
            peer_audit_counts: &HashMap::new(),
            peer_availability: None,
            initial_subnet_counts: None,
            initial_asn_counts: None,
        },
        &mut sparse_pool,
        || {
            kad_triggered.store(true, std::sync::atomic::Ordering::Release);
            let extras = kad_extra.clone();
            async move { extras }
        },
        |_| None,
        |peer| {
            let acct = small_accounts[&peer];
            async move {
                Ok(HostEndpoint {
                    account: acct,
                    peer,
                })
            }
        },
        |_accts| async move { HashMap::new() },
        |_peers| async move { HashMap::new() },
    )
    .await
    .unwrap();
    assert!(
        kad_triggered.load(std::sync::atomic::Ordering::Acquire),
        "expected Kademlia fallback when connected_peers < TOTAL_SHARDS"
    );
    assert!(sparse_selected.len() >= 14);
}

#[tokio::test]
async fn test_select_candidate_hosts_prefers_distinct_slash24_with_graceful_fallback() {
    let local_peer = make_peer_id(0);
    let owner_account = make_account_id();
    let friends = HashSet::new();
    let banned = HashSet::new();
    let excluded = HashSet::new();

    // Scenario A: 10 high-balance peers packed into 203.0.113.0/24 alongside 13 distinct
    // /24 and /48 hosts with neutral balance -> first 14 selected cover all 14 distinct subnets.
    let mut peers = Vec::new();
    let mut peer_to_account = HashMap::new();
    let mut peer_to_addrs: HashMap<PeerId, Vec<String>> = HashMap::new();
    let mut balances: HashMap<AccountId, i128> = HashMap::new();

    for i in 1..=10u8 {
        let p = make_peer_id(i);
        let a = make_account_id();
        peers.push(p);
        peer_to_account.insert(p, a);
        peer_to_addrs.insert(p, vec![format!("/ip4/203.0.113.{i}/tcp/9010")]);
        balances.insert(a, 1_000_000 + i as i128);
    }
    for i in 1..=11u8 {
        let p = make_peer_id(20 + i);
        let a = make_account_id();
        peers.push(p);
        peer_to_account.insert(p, a);
        peer_to_addrs.insert(p, vec![format!("/ip4/198.51.{i}.5/tcp/9010")]);
        balances.insert(a, 100);
    }
    for seg in 1..=2u8 {
        let p = make_peer_id(40 + seg);
        let a = make_account_id();
        peers.push(p);
        peer_to_account.insert(p, a);
        peer_to_addrs.insert(p, vec![format!("/ip6/2001:db8:{seg}::1/tcp/9010")]);
        balances.insert(a, 200);
    }

    let mut pool = Vec::new();
    let selected = select_candidate_hosts_with(
        CandidateDiscoveryInput {
            local_peer,
            connected_peers: peers,
            partner_peers: Vec::new(),
            mode: NetworkMode::Open,
            friends: &friends,
            banned_peers: &banned,
            owner_account,
            excluded_accounts: &excluded,
            enforce_distinct_accounts: true,
            needed_slots: 14,
            allow_local_network: true,
            pool_closed_peers: &HashSet::new(),
            peer_audit_counts: &HashMap::new(),
            peer_availability: None,
            initial_subnet_counts: None,
            initial_asn_counts: None,
        },
        &mut pool,
        || async { Vec::new() },
        |p| peer_to_account.get(p).copied(),
        |peer| {
            let account = peer_to_account[&peer];
            async move { Ok(HostEndpoint { account, peer }) }
        },
        |accts| {
            let out: HashMap<AccountId, i128> =
                accts.into_iter().map(|a| (a, balances[&a])).collect();
            async move { out }
        },
        |peers_req| {
            let out: HashMap<PeerId, Vec<String>> = peers_req
                .into_iter()
                .map(|p| (p, peer_to_addrs[&p].clone()))
                .collect();
            async move { out }
        },
    )
    .await
    .unwrap();

    assert!(selected.len() >= 14);
    let first_14_subnets: HashSet<SubnetPrefix> = selected[..14]
        .iter()
        .filter_map(|h| extract_subnet_prefix(&peer_to_addrs[&h.peer]))
        .collect();
    assert_eq!(
        first_14_subnets.len(),
        14,
        "first 14 selected hosts must span 14 distinct /24 or /48 subnets"
    );
    assert_eq!(
        extract_subnet_prefix(&peer_to_addrs[&selected[0].peer]),
        Some(SubnetPrefix::V4([203, 0, 113])),
        "highest-balance host in 203.0.113.0/24 must still rank #1"
    );

    // Scenario B: Loopback local cluster (all 14 hosts on 127.0.0.1) with allow_local_network = true
    // cleanly returns all 14 hosts in descending balance order.
    let mut single_peers = Vec::new();
    let mut single_accounts = HashMap::new();
    let mut single_addrs = HashMap::new();
    let mut single_balances = HashMap::new();
    for i in 1..=14u8 {
        let p = make_peer_id(100 + i);
        let a = make_account_id();
        single_peers.push(p);
        single_accounts.insert(p, a);
        single_addrs.insert(p, vec![format!("/ip4/127.0.0.1/tcp/{}", 10000 + i as u16)]);
        single_balances.insert(a, i as i128 * 10);
    }
    let mut single_pool = Vec::new();
    let fallback_selected = select_candidate_hosts_with(
        CandidateDiscoveryInput {
            local_peer,
            connected_peers: single_peers,
            partner_peers: Vec::new(),
            mode: NetworkMode::Open,
            friends: &friends,
            banned_peers: &banned,
            owner_account,
            excluded_accounts: &excluded,
            enforce_distinct_accounts: true,
            needed_slots: 14,
            allow_local_network: true,
            pool_closed_peers: &HashSet::new(),
            peer_audit_counts: &HashMap::new(),
            peer_availability: None,
            initial_subnet_counts: None,
            initial_asn_counts: None,
        },
        &mut single_pool,
        || async { Vec::new() },
        |p| single_accounts.get(p).copied(),
        |peer| {
            let account = single_accounts[&peer];
            async move { Ok(HostEndpoint { account, peer }) }
        },
        |accts| {
            let out: HashMap<AccountId, i128> = accts
                .into_iter()
                .map(|a| (a, single_balances[&a]))
                .collect();
            async move { out }
        },
        |peers_req| {
            let out: HashMap<PeerId, Vec<String>> = peers_req
                .into_iter()
                .map(|p| (p, single_addrs[&p].clone()))
                .collect();
            async move { out }
        },
    )
    .await
    .unwrap();

    assert_eq!(fallback_selected.len(), 14);
    assert_eq!(
        single_balances[&fallback_selected[0].account], 140,
        "loopback cluster tie-breaker must fall back to descending bilateral balance"
    );
}

#[tokio::test]
async fn test_public_subnet_hard_cap_relayed_bucket_tenure_and_pool_open_preference() {
    let local_peer = make_peer_id(0);
    let owner_account = make_account_id();
    let friends = HashSet::new();
    let banned = HashSet::new();
    let excluded = HashSet::new();

    let relayed_prefixes = extract_subnet_prefixes(&[
        "/ip4/203.0.113.50/tcp/9010/p2p/12D3KooWRBhwfeP2Y4TCx1SM6s9rUoHhR5STiGwxBhgFRm3U3d3U/p2p-circuit".to_string(),
    ]);
    assert_eq!(relayed_prefixes, vec![SubnetPrefix::Relayed]);

    let mut sybil_peers = Vec::new();
    let mut accts = HashMap::new();
    let mut addrs = HashMap::new();
    let mut pool_closed = HashSet::new();
    let mut audits = HashMap::new();
    for i in 1..=8u8 {
        let p = make_peer_id(10 + i);
        let a = make_account_id();
        sybil_peers.push(p);
        accts.insert(p, a);
        addrs.insert(p, vec![format!("/ip4/203.0.113.{i}/tcp/9010")]);
        if i <= 6 {
            pool_closed.insert(p);
        }
        if i == 7 {
            audits.insert(p, 25);
        }
    }
    let mut reuse = Vec::new();
    let chosen = select_candidate_hosts_with(
        CandidateDiscoveryInput {
            local_peer,
            connected_peers: sybil_peers.clone(),
            partner_peers: Vec::new(),
            mode: NetworkMode::Open,
            friends: &friends,
            banned_peers: &banned,
            owner_account,
            excluded_accounts: &excluded,
            enforce_distinct_accounts: true,
            needed_slots: 14,
            allow_local_network: false,
            pool_closed_peers: &pool_closed,
            peer_audit_counts: &audits,
            peer_availability: None,
            initial_subnet_counts: None,
            initial_asn_counts: None,
        },
        &mut reuse,
        || async { Vec::new() },
        |p| accts.get(p).copied(),
        |peer| {
            let account = accts[&peer];
            async move { Ok(HostEndpoint { account, peer }) }
        },
        |req| async move { req.into_iter().map(|a| (a, 0)).collect() },
        |req| {
            let out = req.into_iter().map(|p| (p, addrs[&p].clone())).collect();
            async move { out }
        },
    )
    .await
    .unwrap();
    assert_eq!(
        chosen.len(),
        2,
        "public /24 hard cap must admit at most 2 hosts from the same /24"
    );
    assert_eq!(chosen[0].peer, sybil_peers[6]);
    assert_eq!(chosen[1].peer, sybil_peers[7]);
}

#[tokio::test]
async fn connected_peers_probed_before_disconnected_partners_and_early_stop_at_needed_slots() {
    let local_peer = make_peer_id(0);
    let owner_account = make_account_id();
    let friends = HashSet::new();
    let banned = HashSet::new();
    let excluded = HashSet::new();

    // 14 live connected peers + 8 disconnected on-demand partners.
    let mut connected_peers = Vec::new();
    let mut partner_peers = Vec::new();
    let mut accts = HashMap::new();
    for i in 0..14u8 {
        let p = make_peer_id(10 + i);
        let a = make_account_id();
        connected_peers.push(p);
        accts.insert(p, a);
    }
    for i in 0..8u8 {
        let p = make_peer_id(50 + i);
        let a = make_account_id();
        partner_peers.push(p);
        accts.insert(p, a);
    }
    let partner_set: HashSet<PeerId> = partner_peers.iter().copied().collect();
    let probe_order = Arc::new(std::sync::Mutex::new(Vec::<PeerId>::new()));
    let mut reuse = Vec::new();

    let chosen = select_candidate_hosts_with(
        CandidateDiscoveryInput {
            local_peer,
            connected_peers: connected_peers.clone(),
            partner_peers,
            mode: NetworkMode::Open,
            friends: &friends,
            banned_peers: &banned,
            owner_account,
            excluded_accounts: &excluded,
            enforce_distinct_accounts: true,
            needed_slots: 14,
            allow_local_network: true,
            pool_closed_peers: &HashSet::new(),
            peer_audit_counts: &HashMap::new(),
            peer_availability: None,
            initial_subnet_counts: None,
            initial_asn_counts: None,
        },
        &mut reuse,
        || async { Vec::new() },
        |p| accts.get(p).copied(),
        |peer| {
            let account = accts[&peer];
            let probe_order = probe_order.clone();
            async move {
                probe_order.lock().unwrap().push(peer);
                Ok(HostEndpoint { account, peer })
            }
        },
        |req| async move { req.into_iter().map(|a| (a, 0)).collect() },
        |_| async move { HashMap::new() },
    )
    .await
    .unwrap();

    assert!(chosen.len() >= 14);
    let order = probe_order.lock().unwrap();
    assert!(
        order[..14].iter().all(|p| !partner_set.contains(p)),
        "all 14 live connected peers must be probed before any disconnected on-demand partners"
    );
    let partners_probed = order.iter().filter(|p| partner_set.contains(p)).count();
    assert!(
        partners_probed <= selection::DEGRADED_ON_DEMAND_PARTNER_CAP,
        "speculative disconnected partner probes must be capped when live hosts are already present"
    );
}

#[tokio::test]
async fn small_mesh_degraded_selection_finishes_fast_without_stalling_on_dead_partners() {
    let local_peer = make_peer_id(0);
    let owner_account = make_account_id();
    let friends = HashSet::new();
    let banned = HashSet::new();
    let excluded = HashSet::new();

    // 6 live connected peers + 12 unreachable disconnected partners.
    let mut connected_peers = Vec::new();
    let mut partner_peers = Vec::new();
    let mut accts = HashMap::new();
    for i in 0..6u8 {
        let p = make_peer_id(10 + i);
        let a = make_account_id();
        connected_peers.push(p);
        accts.insert(p, a);
    }
    for i in 0..12u8 {
        let p = make_peer_id(50 + i);
        let a = make_account_id();
        partner_peers.push(p);
        accts.insert(p, a);
    }
    let connected_set: HashSet<PeerId> = connected_peers.iter().copied().collect();
    let partner_probes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut reuse = Vec::new();

    let started = std::time::Instant::now();
    let chosen = select_candidate_hosts_with(
        CandidateDiscoveryInput {
            local_peer,
            connected_peers,
            partner_peers,
            mode: NetworkMode::Open,
            friends: &friends,
            banned_peers: &banned,
            owner_account,
            excluded_accounts: &excluded,
            enforce_distinct_accounts: false,
            needed_slots: 14,
            allow_local_network: true,
            pool_closed_peers: &HashSet::new(),
            peer_audit_counts: &HashMap::new(),
            peer_availability: None,
            initial_subnet_counts: None,
            initial_asn_counts: None,
        },
        &mut reuse,
        || async { Vec::new() },
        |p| accts.get(p).copied(),
        |peer| {
            let is_connected = connected_set.contains(&peer);
            let account = accts[&peer];
            let partner_probes = partner_probes.clone();
            async move {
                if is_connected {
                    Ok(HostEndpoint { account, peer })
                } else {
                    partner_probes.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    Err(ControllerError::Network(
                        crate::network::NetworkError::PeerUnreachable("offline partner".into()),
                    ))
                }
            }
        },
        |req| async move { req.into_iter().map(|a| (a, 0)).collect() },
        |_| async move { HashMap::new() },
    )
    .await
    .unwrap();

    assert_eq!(chosen.len(), 6);
    assert!(
        partner_probes.load(std::sync::atomic::Ordering::Relaxed)
            <= selection::DEGRADED_ON_DEMAND_PARTNER_CAP,
        "degraded small mesh must cap speculative dead partner probes"
    );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(2),
        "small-mesh candidate selection must finish promptly"
    );
}
