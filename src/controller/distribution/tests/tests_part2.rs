use super::selection::{MAX_DISCOVERY_CANDIDATES, rank_candidates_with_subnet_diversity};
use super::*;
use crate::account::AccountId;
use crate::config::NetworkMode;
use crate::metadata::MetadataDb;
use crate::network::protocol::HostEndpoint;
use libp2p::Multiaddr;
use std::collections::HashMap;

#[test]
fn test_dual_stack_ipv6_slash48_and_link_local_subnet_diversity() {
    // Link-local/ULA/multicast must be ignored when global unicast addresses are present,
    // and ::ffff: IPv4-mapped IPv6 must normalize to the same V4 /24 bucket as native IPv4.
    let peer_a_addrs = vec![
        "/ip6/fe80::1/tcp/9010".to_string(),
        "/ip6/2001:db8:11::10/tcp/9010".to_string(),
        "/ip4/203.0.113.1/tcp/9010".to_string(),
    ];
    let peer_b_addrs = vec![
        "/ip4/203.0.113.2/tcp/9010".to_string(),
        "/ip6/2001:db8:11::20/tcp/9010".to_string(),
    ];
    let mapped_v4_addrs = vec!["/ip6/::ffff:203.0.113.99/tcp/9010".to_string()];

    assert_eq!(
        extract_subnet_prefixes(&peer_a_addrs),
        vec![
            SubnetPrefix::V6([0x20, 0x01, 0x0d, 0xb8, 0x00, 0x11]),
            SubnetPrefix::V4([203, 0, 113]),
        ]
    );
    assert_eq!(
        extract_subnet_prefixes(&mapped_v4_addrs),
        vec![SubnetPrefix::V4([203, 0, 113])]
    );

    let dual_a = HostEndpoint {
        account: make_account_id(),
        peer: make_peer_id(1),
    };
    let dual_b_shared_v4_v6 = HostEndpoint {
        account: make_account_id(),
        peer: make_peer_id(2),
    };
    let v6_only_distinct = HostEndpoint {
        account: make_account_id(),
        peer: make_peer_id(3),
    };
    let ranked = rank_candidates_with_subnet_diversity(vec![
        (1000, dual_a, extract_subnet_prefixes(&peer_a_addrs)),
        (
            900,
            dual_b_shared_v4_v6,
            extract_subnet_prefixes(&peer_b_addrs),
        ),
        (
            100,
            v6_only_distinct,
            vec![SubnetPrefix::V6([0x20, 0x01, 0x0d, 0xb8, 0x00, 0x22])],
        ),
    ]);
    // Regardless of IPv4 vs IPv6 multiaddr ordering, dual_b shares both V4 /24 & V6 /48 with
    // dual_a, so the distinct-subnet IPv6-only peer ranks ahead of dual_b on the 2nd pick.
    assert_eq!(ranked[0].peer, dual_a.peer);
    assert_eq!(ranked[1].peer, v6_only_distinct.peer);
    assert_eq!(ranked[2].peer, dual_b_shared_v4_v6.peer);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_startup_rejoins_swarm_via_cached_reliable_peers_when_bootnode_offline() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let temp = tempfile::tempdir().unwrap();
        let db_path = temp.path().join("reliable_rejoin.redb");

        let next_node_cfg = |dir_name: &str, bootnodes: Vec<String>| {
            let base = temp.path().join(dir_name);
            std::fs::create_dir_all(&base).unwrap();
            let mut cfg = crate::config::BackditConfig::default();
            let port = loop {
                let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                let p = tcp.local_addr().unwrap().port();
                if std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, p)).is_ok() {
                    break p;
                }
            };
            cfg.network.port = port;
            cfg.network.enable_ipv6 = false;
            cfg.network.pow_difficulty = 8;
            cfg.network.bootnodes = bootnodes;
            cfg.storage.data_dir = base.join("data");
            cfg.storage.chunks_dir = base.join("chunks");
            let rc = Arc::new(
                crate::runtime_config::RuntimeConfig::new(cfg, &base.join("config.toml")).unwrap(),
            );
            let kp = libp2p::identity::Keypair::generate_ed25519();
            let peer_id = kp.public().to_peer_id();
            let cancel = tokio_util::sync::CancellationToken::new();
            (rc, kp, peer_id, cancel)
        };

        let (boot_rc, boot_kp, boot_peer, boot_cancel) = next_node_cfg("bootnode", vec![]);
        let boot_rt = crate::network::start_network_runtime(
            boot_kp,
            boot_rc.clone(),
            None,
            boot_cancel.clone(),
        )
        .await
        .unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while boot_rt
                .handle
                .listening_addresses()
                .await
                .unwrap()
                .is_empty()
            {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .unwrap();
        let boot_addr = format!(
            "/ip4/127.0.0.1/tcp/{}/p2p/{boot_peer}",
            boot_rc.active().network.port
        );

        let (peer_b_rc, peer_b_kp, peer_b_id, peer_b_cancel) =
            next_node_cfg("peer_b", vec![boot_addr.clone()]);
        let peer_b_rt = crate::network::start_network_runtime(
            peer_b_kp,
            peer_b_rc.clone(),
            None,
            peer_b_cancel.clone(),
        )
        .await
        .unwrap();

        let db_session1 = Arc::new(
            MetadataDb::open(&db_path, &crate::config::MetadataConfig::default()).unwrap(),
        );
        let (mut cl_rc, cl_kp, _cl_id, cl_cancel) =
            next_node_cfg("client_s1", vec![boot_addr.clone()]);
        let cl_port = cl_rc.active().network.port;
        let cl_rt = crate::network::start_network_runtime(
            cl_kp.clone(),
            cl_rc.clone(),
            Some(Arc::clone(&db_session1)),
            cl_cancel.clone(),
        )
        .await
        .unwrap();

        // Wait for peer_b to join bootnode and client to connect & cache peer_b via Identify.
        let peer_b_addr = format!(
            "/ip4/127.0.0.1/tcp/{}/p2p/{peer_b_id}",
            peer_b_rc.active().network.port
        );
        cl_rt
            .handle
            .connect_placement_peer(peer_b_id, vec![peer_b_addr])
            .await
            .unwrap();

        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let cached = db_session1
                    .list_reliable_peers(crate::common::time::unix_timestamp().unwrap_or(0), 64)
                    .unwrap();
                if cached.iter().any(|entry| entry.peer_id == peer_b_id) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .unwrap();

        // Shut down BOTH the bootnode and client cleanly, then persist across reboot.
        cl_cancel.cancel();
        boot_cancel.cancel();
        let _ = cl_rt.task.await;
        let _ = boot_rt.task.await;
        drop(db_session1);

        let db_session2 = Arc::new(
            MetadataDb::open(&db_path, &crate::config::MetadataConfig::default()).unwrap(),
        );
        let mut cl2_cfg = cl_rc.active();
        cl2_cfg.network.port = loop {
            let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let p = tcp.local_addr().unwrap().port();
            if p != cl_port && std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, p)).is_ok()
            {
                break p;
            }
        };
        cl_rc = Arc::new(
            crate::runtime_config::RuntimeConfig::new(
                cl2_cfg,
                &temp.path().join("client_s2_config.toml"),
            )
            .unwrap(),
        );
        let cl2_cancel = tokio_util::sync::CancellationToken::new();
        let cl2_rt = crate::network::start_network_runtime(
            cl_kp,
            cl_rc.clone(),
            Some(Arc::clone(&db_session2)),
            cl2_cancel.clone(),
        )
        .await
        .unwrap();

        // Even with the bootnode offline, cached reliable peer dialing reconnects to peer_b.
        let dialed = dial_cached_reliable_peers(
            db_session2.clone(),
            &cl2_rt.handle,
            &HashSet::new(),
            &HashSet::new(),
            cl_rc.active().network.mode,
        )
        .await
        .unwrap();
        assert!(dialed >= 1, "expected cached peer dial to succeed");

        let connected: HashSet<PeerId> = cl2_rt
            .handle
            .get_connected_peers()
            .await
            .unwrap()
            .into_iter()
            .collect();
        assert!(connected.contains(&peer_b_id));
        assert!(!connected.contains(&boot_peer));

        cl2_cancel.cancel();
        peer_b_cancel.cancel();
        let _ = cl2_rt.task.await;
        let _ = peer_b_rt.task.await;
    })
    .await
    .expect("reliable peer cache restart test timed out");
}

#[tokio::test]
async fn bootstrap_only_and_zero_storage_peers_filtered_from_candidate_selection() {
    use crate::identity::IdentityBundle;
    use crate::network::pow::{format_agent_version_with_storage, parse_is_zero_storage};
    use crate::network::protocol::PlacementClientPool;

    // 1. Identify zero-storage signaling round-trip.
    let boot_agent = format_agent_version_with_storage(7, None, None, None, true);
    let full_agent = format_agent_version_with_storage(7, None, None, None, false);
    assert!(parse_is_zero_storage(&boot_agent));
    assert!(!parse_is_zero_storage(&full_agent));

    // 2. PlacementClientPool BootstrapOnly 6h TTL cache.
    let now = crate::common::time::unix_timestamp().unwrap();
    let owner_bundle = Arc::new(
        IdentityBundle::from_mnemonic(&bip39::Mnemonic::from_entropy(&[21u8; 16]).unwrap(), now)
            .unwrap(),
    );
    let temp = tempfile::tempdir().unwrap();
    let mut cfg = crate::config::BackditConfig::default();
    cfg.storage.data_dir = temp.path().join("data");
    cfg.storage.chunks_dir = temp.path().join("chunks");
    let runtime_cfg = Arc::new(
        crate::runtime_config::RuntimeConfig::new(cfg, &temp.path().join("cfg.toml")).unwrap(),
    );
    let cancel = tokio_util::sync::CancellationToken::new();
    let workers = crate::workers::WorkerSet::new(cancel.clone());
    let rt = crate::network::start_network_runtime(
        owner_bundle.device_keypair().clone(),
        runtime_cfg,
        None,
        cancel.clone(),
    )
    .await
    .unwrap();
    let pool = PlacementClientPool::new(owner_bundle.clone(), rt.handle.clone(), workers.clone());

    let boot_peer = PeerId::random();
    let storage_peer = PeerId::random();
    let boot_acc =
        IdentityBundle::from_mnemonic(&bip39::Mnemonic::from_entropy(&[22u8; 16]).unwrap(), now)
            .unwrap()
            .account()
            .account_id();
    let storage_acc =
        IdentityBundle::from_mnemonic(&bip39::Mnemonic::from_entropy(&[23u8; 16]).unwrap(), now)
            .unwrap()
            .account()
            .account_id();

    let t0 = std::time::Instant::now();
    pool.mark_bootstrap_only_at(boot_peer, t0);
    assert!(pool.is_bootstrap_only_at(&boot_peer, t0));
    assert!(pool.bootstrap_only_peers().contains(&boot_peer));

    // Also verify InsufficientCredit 15m TTL cache marks, excludes, and expires cleanly.
    let credit_rejected_peer = PeerId::random();
    pool.mark_insufficient_credit_at(credit_rejected_peer, t0);
    assert!(pool.is_insufficient_credit_at(&credit_rejected_peer, t0));
    assert!(
        pool.insufficient_credit_peers()
            .contains(&credit_rejected_peer)
    );

    // 3. Upfront candidate selection skips cached BootstrapOnly & InsufficientCredit peers without probing them.
    let probed = Arc::new(std::sync::Mutex::new(Vec::<PeerId>::new()));
    let mut excluded = HashSet::new();
    excluded.extend(pool.bootstrap_only_peers());
    excluded.extend(pool.insufficient_credit_peers());
    assert!(!pool.is_bootstrap_only_at(
        &boot_peer,
        t0 + std::time::Duration::from_secs(crate::network::protocol::BOOTSTRAP_ONLY_TTL_SECS + 1),
    ));
    assert!(!pool.is_insufficient_credit_at(
        &credit_rejected_peer,
        t0 + std::time::Duration::from_secs(
            crate::network::protocol::INSUFFICIENT_CREDIT_TTL_SECS + 1
        ),
    ));
    let mut reuse_pool = vec![HostEndpoint {
        account: boot_acc,
        peer: boot_peer,
    }];
    let selected = select_candidate_hosts_with(
        CandidateDiscoveryInput {
            local_peer: PeerId::random(),
            connected_peers: vec![boot_peer, credit_rejected_peer, storage_peer],
            partner_peers: vec![boot_peer, credit_rejected_peer],
            mode: NetworkMode::Open,
            friends: &HashSet::new(),
            banned_peers: &excluded,
            owner_account: owner_bundle.account().account_id(),
            excluded_accounts: &HashSet::new(),
            enforce_distinct_accounts: true,
            needed_slots: 1,
            allow_local_network: true,
            pool_closed_peers: &HashSet::new(),
            peer_audit_counts: &HashMap::new(),
            peer_availability: None,
            initial_subnet_counts: None,
            initial_asn_counts: None,
        },
        &mut reuse_pool,
        || async { Vec::new() },
        |_| None,
        |peer| {
            let probed = probed.clone();
            async move {
                probed.lock().unwrap().push(peer);
                Ok(HostEndpoint {
                    account: storage_acc,
                    peer,
                })
            }
        },
        |_| async { HashMap::new() },
        |_| async { HashMap::new() },
    )
    .await
    .unwrap();

    assert_eq!(probed.lock().unwrap().as_slice(), &[storage_peer]);
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].peer, storage_peer);

    cancel.cancel();
    let _ = rt.task.await;
    workers
        .shutdown(std::time::Duration::from_secs(2))
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_reboot_reconnects_bilateral_cohort_and_prefers_credited_partners_over_random_swarm() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let temp = tempfile::tempdir().unwrap();
        let db_path = temp.path().join("reboot_cohort.redb");

        let spawn_node = |dir_name: &str| {
            let base = temp.path().join(dir_name);
            std::fs::create_dir_all(&base).unwrap();
            let mut cfg = crate::config::BackditConfig::default();
            let port = loop {
                let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                let p = tcp.local_addr().unwrap().port();
                if std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, p)).is_ok() {
                    break p;
                }
            };
            cfg.network.port = port;
            cfg.network.pow_difficulty = 8;
            cfg.network.bootnodes.clear();
            cfg.storage.data_dir = base.join("data");
            cfg.storage.chunks_dir = base.join("chunks");
            let rc = Arc::new(
                crate::runtime_config::RuntimeConfig::new(cfg, &base.join("config.toml"))
                    .unwrap(),
            );
            let kp = libp2p::identity::Keypair::generate_ed25519();
            let peer_id = kp.public().to_peer_id();
            let ed_pub = kp.public().try_into_ed25519().unwrap().to_bytes();
            let account_id = AccountId::from_public_key(ed_pub).unwrap();
            let cancel = tokio_util::sync::CancellationToken::new();
            (rc, kp, peer_id, account_id, cancel)
        };

        let (p1_rc, p1_kp, p1_peer, p1_acct, p1_cancel) = spawn_node("partner_1");
        let (p2_rc, p2_kp, p2_peer, p2_acct, p2_cancel) = spawn_node("partner_2");
        let (st_rc, st_kp, st_peer, _st_acct, st_cancel) = spawn_node("stranger");
        let (cl_rc, cl_kp, _cl_peer, _cl_acct, cl_cancel) = spawn_node("client");

        let p1_rt = crate::network::start_network_runtime(
            p1_kp,
            p1_rc.clone(),
            None,
            p1_cancel.clone(),
        )
        .await
        .unwrap();
        let p2_rt = crate::network::start_network_runtime(
            p2_kp,
            p2_rc.clone(),
            None,
            p2_cancel.clone(),
        )
        .await
        .unwrap();
        let st_rt = crate::network::start_network_runtime(
            st_kp,
            st_rc.clone(),
            None,
            st_cancel.clone(),
        )
        .await
        .unwrap();

        let p1_addr = format!("/ip4/127.0.0.1/tcp/{}/p2p/{p1_peer}", p1_rc.active().network.port);
        let p2_addr = format!("/ip4/127.0.0.1/tcp/{}/p2p/{p2_peer}", p2_rc.active().network.port);
        let st_addr: Multiaddr = format!("/ip4/127.0.0.1/tcp/{}/p2p/{st_peer}", st_rc.active().network.port)
            .parse()
            .unwrap();

        // Wait until listeners are ready before dialing.
        for h in [&p1_rt.handle, &p2_rt.handle, &st_rt.handle] {
            tokio::time::timeout(Duration::from_secs(5), async {
                while h.listening_addresses().await.unwrap().is_empty() {
                    tokio::time::sleep(Duration::from_millis(15)).await;
                }
            })
            .await
            .unwrap();
        }

        // Before reboot: persist positive-credit ledgers + partner route hints, then reopen DB.
        let now = crate::common::time::unix_timestamp().unwrap();
        {
            let db = MetadataDb::open(&db_path, &crate::config::MetadataConfig::default()).unwrap();
            db.update_bilateral_ledger(p1_acct, now - 100, |l| l.bytes_hosted_for_peer = 8_192)
                .unwrap();
            db.update_bilateral_ledger(p2_acct, now - 100, |l| l.bytes_hosted_for_peer = 4_096)
                .unwrap();
            db.record_partner_route_hint(p1_acct, &p1_peer.to_bytes(), &[p1_addr], now)
                .unwrap();
            db.record_partner_route_hint(p2_acct, &p2_peer.to_bytes(), &[p2_addr], now)
                .unwrap();
            db.shutdown().unwrap();
        }
        let reopened_db =
            Arc::new(MetadataDb::open(&db_path, &crate::config::MetadataConfig::default()).unwrap());

        let cl_rt = crate::network::start_network_runtime(
            cl_kp,
            cl_rc,
            Some(reopened_db.clone()),
            cl_cancel.clone(),
        )
        .await
        .unwrap();
        // Initially connected only to an unrelated random peer (`st_peer`).
        cl_rt.handle.dial(st_addr).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while !cl_rt.handle.get_connected_peers().await.unwrap().contains(&st_peer) {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .unwrap();
        assert!(!cl_rt.handle.get_connected_peers().await.unwrap().contains(&p1_peer));

        // Reboot cohort re-dialer must reconnect both persisted partners automatically.
        let dialed = dial_sticky_bilateral_partners(
            reopened_db.clone(),
            &cl_rt.handle,
            &HashSet::new(),
            &HashSet::new(),
            NetworkMode::Open,
        )
        .await
        .unwrap();
        assert_eq!(dialed, 2);
        let connected = cl_rt.handle.get_connected_peers().await.unwrap();
        assert!(connected.contains(&p1_peer));
        assert!(connected.contains(&p2_peer));

        cl_cancel.cancel();
        st_cancel.cancel();
        p2_cancel.cancel();
        p1_cancel.cancel();
        let _ = cl_rt.task.await;
        let _ = st_rt.task.await;
        let _ = p2_rt.task.await;
        let _ = p1_rt.task.await;

        // Verify partner-first on-demand dialing amidst 60 connected zero-credit random strangers:
        // disconnected positive-credit partners must be dialed and ranked #1..#4 ahead of all strangers.
        let local_peer = make_peer_id(0);
        let owner_account = make_account_id();
        let mut stranger_peers = Vec::with_capacity(60);
        let mut peer_accounts = HashMap::new();
        let mut partner_balances = HashMap::new();
        for i in 0..60u8 {
            let sp = PeerId::random();
            let sa = make_account_id();
            stranger_peers.push(sp);
            peer_accounts.insert(sp, sa);
            partner_balances.insert(sa, 0i128);
            let _ = i;
        }
        let mut credited_partners = Vec::new();
        let mut credited_set = HashSet::new();
        for rank in 1..=4i128 {
            let pp = PeerId::random();
            let pa = make_account_id();
            credited_partners.push(pp);
            credited_set.insert(pp);
            peer_accounts.insert(pp, pa);
            partner_balances.insert(pa, rank * 1_000_000);
        }

        let probed = Arc::new(std::sync::Mutex::new(Vec::<PeerId>::new()));
        let mut reuse_pool = Vec::new();
        let selected = select_candidate_hosts_with(
            CandidateDiscoveryInput {
                local_peer,
                connected_peers: stranger_peers,
                partner_peers: credited_partners.clone(),
                mode: NetworkMode::Open,
                friends: &HashSet::new(),
                banned_peers: &HashSet::new(),
                owner_account,
                excluded_accounts: &HashSet::new(),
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
            |_| None,
            |peer| {
                let probed = probed.clone();
                let acct = peer_accounts[&peer];
                async move {
                    probed.lock().unwrap().push(peer);
                    Ok(HostEndpoint { account: acct, peer })
                }
            },
            |accts| {
                let out = accts
                    .into_iter()
                    .map(|a| (a, partner_balances[&a]))
                    .collect();
                async move { out }
            },
            |peers_req| {
                // Local private /24 subnet with allow_local_network=true validates balance priority + unmapped slot diversity.
                let out = peers_req
                    .into_iter()
                    .map(|p| (p, vec!["/ip4/10.0.0.1/tcp/9010".into()]))
                    .collect();
                async move { out }
            },
        )
        .await
        .unwrap();

        assert_eq!(selected.len().min(4), 4);
        let top_4: HashSet<PeerId> = selected[..4].iter().map(|h| h.peer).collect();
        assert_eq!(
            top_4, credited_set,
            "positive-credit disconnected partners must be dialed and ranked ahead of 60 random swarm peers"
        );
        assert!(
            probed.lock().unwrap().len() <= MAX_DISCOVERY_CANDIDATES,
            "probe count must stay within MAX_DISCOVERY_CANDIDATES"
        );
    })
    .await
    .unwrap();
}

fn test_account_id(seed: u8) -> AccountId {
    let pk = ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
        .verifying_key()
        .to_bytes();
    AccountId::from_public_key(pk).unwrap()
}

#[test]
fn subnet_diversity_prefers_strictly_one_per_public_subnet_and_respects_surviving_repair_holders() {
    use super::super::selection::{
        RankedCandidate, SubnetPrefix, rank_candidates_with_policy_and_overflow,
    };

    let make_candidate = |octet3: u8, balance: i128, audits: u32| RankedCandidate {
        balance,
        host: HostEndpoint {
            account: test_account_id(octet3.wrapping_mul(7).wrapping_add(audits as u8)),
            peer: PeerId::random(),
        },
        subnets: vec![SubnetPrefix::V4([198, 51, octet3])],
        asns: Vec::new(),
        pool_open: true,
        successful_audits: audits,
        rolling_availability: 0.95,
        availability_samples: 20,
    };

    // 14 distinct public /24 subnets PLUS a super-high-balance second peer on subnet 1.
    // The first 14 picks must be strictly <= 1 per public /24 subnet.
    let mut candidates: Vec<RankedCandidate> =
        (1u8..=14).map(|s| make_candidate(s, 100, 1)).collect();
    candidates.push(make_candidate(1, 999_999_999, 500));
    candidates.push(make_candidate(2, 999_999_999, 500));

    // First 14 must come from 14 strictly distinct public /24 subnets (<= 1 per subnet),
    // selecting the higher-balance peer for subnets 1 and 2 and deferring the duplicates to 14..16.
    let mut subnet_by_peer: HashMap<PeerId, SubnetPrefix> = HashMap::new();
    for c in &candidates {
        subnet_by_peer.insert(c.host.peer, c.subnets[0]);
    }
    let ordered = rank_candidates_with_policy_and_overflow(
        candidates,
        false,
        false,
        NetworkMode::Open,
        None,
        None,
    );
    assert_eq!(ordered.len(), 16);
    let first14_subnets: HashSet<SubnetPrefix> = ordered[..14]
        .iter()
        .map(|h| subnet_by_peer[&h.peer])
        .collect();
    assert_eq!(first14_subnets.len(), 14);

    // Repair case: subnet 10 already has 1 surviving shard holder. Between a high-balance peer on
    // subnet 10 and a lower-balance peer on unused subnet 20, repair must pick subnet 20 first.
    let mut surviving = HashMap::new();
    surviving.insert(SubnetPrefix::V4([198, 51, 10]), 1);
    let peer_used = make_candidate(10, 500_000, 50);
    let peer_used_id = peer_used.host.peer;
    let peer_fresh = make_candidate(20, 10, 1);
    let peer_fresh_id = peer_fresh.host.peer;
    let repair_ordered = rank_candidates_with_policy_and_overflow(
        vec![peer_used, peer_fresh],
        false,
        false,
        NetworkMode::Open,
        Some(&surviving),
        None,
    );
    assert_eq!(repair_ordered[0].peer, peer_fresh_id);
    assert_eq!(repair_ordered[1].peer, peer_used_id);

    // Fallback case: only 8 distinct public /24 subnets (2 peers each = 16 peers).
    // All 16 peers are eligible (first 8 strictly 1/subnet, next 8 gracefully fall back to 2/subnet).
    let mut sparse = Vec::new();
    for s in 1u8..=8 {
        sparse.push(make_candidate(s, 100, 1));
        sparse.push(make_candidate(s, 50, 2));
    }
    let sparse_ordered = rank_candidates_with_policy_and_overflow(
        sparse,
        false,
        false,
        NetworkMode::Open,
        None,
        None,
    );
    assert_eq!(sparse_ordered.len(), 16);
}

#[test]
fn friends_only_laf_prefers_least_available_qualified_friend_without_affecting_open_mode() {
    use super::super::selection::{
        LAF_MIN_AVAILABILITY_SAMPLES, RankedCandidate, SubnetPrefix,
        rank_candidates_with_policy_and_overflow,
    };

    let make = |id_byte: u8, balance: i128, avail: f64, samples: u8| RankedCandidate {
        balance,
        host: HostEndpoint {
            account: test_account_id(id_byte),
            peer: PeerId::random(),
        },
        subnets: vec![SubnetPrefix::V4([203, 0, id_byte])],
        asns: Vec::new(),
        pool_open: true,
        successful_audits: 10,
        rolling_availability: avail,
        availability_samples: samples,
    };

    let low_avail_friend = make(1, 10, 0.50, LAF_MIN_AVAILABILITY_SAMPLES);
    let high_avail_friend = make(2, 50_000, 0.99, LAF_MIN_AVAILABILITY_SAMPLES);
    let under_sampled_friend = make(3, 99_999, 0.20, LAF_MIN_AVAILABILITY_SAMPLES - 1);

    let low_id = low_avail_friend.host.peer;
    let high_id = high_avail_friend.host.peer;
    let under_id = under_sampled_friend.host.peer;

    // FriendsOnly: LAF picks 50% (qualified) -> 99% (qualified) -> 20% (under-sampled < 14).
    let friends_ranked = rank_candidates_with_policy_and_overflow(
        vec![
            make(1, 10, 0.50, LAF_MIN_AVAILABILITY_SAMPLES),
            make(2, 50_000, 0.99, LAF_MIN_AVAILABILITY_SAMPLES),
            make(3, 99_999, 0.20, LAF_MIN_AVAILABILITY_SAMPLES - 1),
        ],
        false,
        false,
        NetworkMode::FriendsOnly,
        None,
        None,
    );
    assert_eq!(friends_ranked[0].account, test_account_id(1));
    assert_eq!(friends_ranked[1].account, test_account_id(2));
    assert_eq!(friends_ranked[2].account, test_account_id(3));

    // Open mode: completely unchanged (descending bilateral balance: 99_999 -> 50_000 -> 10).
    let open_ranked = rank_candidates_with_policy_and_overflow(
        vec![low_avail_friend, high_avail_friend, under_sampled_friend],
        false,
        false,
        NetworkMode::Open,
        None,
        None,
    );
    assert_eq!(open_ranked[0].peer, under_id);
    assert_eq!(open_ranked[1].peer, high_id);
    assert_eq!(open_ranked[2].peer, low_id);
}

#[test]
fn asn_diversity_enforces_cap_in_strict_open_mode_softens_in_degraded_alpha_and_handles_dual_stack()
{
    use super::super::selection::{
        MAX_SHARDS_PER_ASN, RankedCandidate, SubnetPrefix, rank_candidates_with_policy_and_overflow,
    };

    let make = |id_byte: u8, octet3: u8, asns: Vec<u32>, balance: i128| RankedCandidate {
        balance,
        host: HostEndpoint {
            account: test_account_id(id_byte),
            peer: PeerId::random(),
        },
        subnets: vec![SubnetPrefix::V4([198, 51, octet3])],
        asns,
        pool_open: true,
        successful_audits: 10,
        rolling_availability: 0.99,
        availability_samples: 20,
    };

    // 1. Strict Open mode: 3 peers across distinct /24s in the SAME ASN (AS15169) + 1 peer in AS13335.
    //    Must reject the 3rd peer in AS15169 (<= MAX_SHARDS_PER_ASN = 2) and pick AS13335 among top 2.
    let strict_candidates = vec![
        make(1, 1, vec![15169], 1000),
        make(2, 2, vec![15169], 900),
        make(3, 3, vec![15169], 800),
        make(4, 4, vec![13335], 100),
    ];
    let strict_ranked = rank_candidates_with_policy_and_overflow(
        strict_candidates,
        false,
        false,
        NetworkMode::Open,
        None,
        None,
    );
    assert_eq!(
        strict_ranked.len(),
        3,
        "3rd peer in same ASN must be rejected in strict mode"
    );
    assert!(
        strict_ranked
            .iter()
            .any(|h| h.account == test_account_id(4))
    );
    assert_eq!(MAX_SHARDS_PER_ASN, 2);

    // 2. Repair initial_asn_counts: AS15169 already has 2 surviving shards -> strict repair must
    //    reject a new peer in AS15169 and select AS13335 instead.
    let mut surviving_asns = HashMap::new();
    surviving_asns.insert(15169, 2);
    let repair_ranked = rank_candidates_with_policy_and_overflow(
        vec![
            make(10, 10, vec![15169], 999_999),
            make(11, 11, vec![13335], 10),
        ],
        false,
        false,
        NetworkMode::Open,
        None,
        Some(&surviving_asns),
    );
    assert_eq!(repair_ranked.len(), 1);
    assert_eq!(repair_ranked[0].account, test_account_id(11));

    // 3. Day-1 GCP seed fleet (DegradedAlpha / allow_subnet_overflow = true):
    //    4 peers in AS15169 + 1 peer in AS13335 -> ALL 5 peers remain usable, preferring distinct ASNs first.
    let alpha_candidates = vec![
        make(20, 20, vec![15169], 500),
        make(21, 21, vec![15169], 400),
        make(22, 22, vec![15169], 300),
        make(23, 23, vec![15169], 200),
        make(24, 24, vec![13335], 100),
    ];
    let alpha_ranked = rank_candidates_with_policy_and_overflow(
        alpha_candidates,
        false,
        true,
        NetworkMode::Open,
        None,
        None,
    );
    assert_eq!(
        alpha_ranked.len(),
        5,
        "all 5 seed peers must remain usable in DegradedAlpha"
    );
    // Both distinct ASNs (15169 and 13335) must appear in the first 2 picks.
    assert!(
        alpha_ranked[..2]
            .iter()
            .any(|h| h.account == test_account_id(24))
    );

    // 4. Dual-stack candidate with two observed public ASNs [15169, 6939]:
    //    When AS15169 already has 2 shards, the dual-stack peer is rejected in strict mode
    //    (cannot bypass IPv4 ASN cap via an IPv6 tunnelbroker ASN).
    let dual_stack_ranked = rank_candidates_with_policy_and_overflow(
        vec![
            make(30, 30, vec![15169, 6939], 500_000),
            make(31, 31, vec![6939], 10),
        ],
        false,
        false,
        NetworkMode::Open,
        None,
        Some(&surviving_asns),
    );
    assert_eq!(dual_stack_ranked.len(), 1);
    assert_eq!(dual_stack_ranked[0].account, test_account_id(31));
}
