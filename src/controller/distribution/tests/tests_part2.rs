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
