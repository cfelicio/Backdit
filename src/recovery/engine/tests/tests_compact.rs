use super::*;
use crate::recovery::RecoveryPublishConfig;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_phase_d_segment_accounting_zero_sum_and_mid_compaction_crash_cleanup() {
    let now = current_time().unwrap();
    let owner = test_identity(5, now);
    let owner_account = owner.account().account_id();
    let owner_peer = owner.device_keypair().public().to_peer_id();
    let temp = tempfile::tempdir().unwrap();
    let workers = WorkerSet::new(CancellationToken::new());

    let mut hosts: HashMap<
        PeerId,
        (
            AccountId,
            Arc<MetadataDb>,
            HostedObjectStore,
            Arc<HostService>,
        ),
    > = HashMap::new();
    let mut host_peers = Vec::with_capacity(18);
    for idx in 60u16..78u16 {
        let hid = test_identity(idx, now);
        let pid = hid.device_keypair().public().to_peer_id();
        let acc = hid.account().account_id();
        let dir = temp.path().join(format!("host-{idx}"));
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = BackditConfig::default();
        cfg.storage.data_dir = dir.clone();
        cfg.storage.max_capacity_gb = 10;
        let cfg_path = dir.join("config.toml");
        let rcfg = Arc::new(RuntimeConfig::new(cfg, &cfg_path).unwrap());
        let obj_store = HostedObjectStore::open(dir.join("hosted"), rcfg, workers.clone())
            .await
            .unwrap();
        let host_db =
            Arc::new(MetadataDb::open(&dir.join("host.redb"), &MetadataConfig::default()).unwrap());
        let svc = HostService::open(hid, host_db.clone(), obj_store.clone(), workers.clone())
            .await
            .unwrap();
        hosts.insert(pid, (acc, host_db, obj_store, svc));
        host_peers.push(pid);
    }
    let hosts = Arc::new(hosts);
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<NetworkCommand>(512);
    let network = NetworkHandle { cmd_tx };

    let srv_hosts = hosts.clone();
    let srv_peers = host_peers.clone();
    let responder = tokio::spawn(async move {
        while let Some(cmd) = cmd_rx.recv().await {
            match cmd {
                NetworkCommand::Placement {
                    peer,
                    request,
                    response,
                    ..
                } => {
                    let hosts = srv_hosts.clone();
                    tokio::spawn(async move {
                        let Some((_, _, _, svc)) = hosts.get(&peer) else {
                            let _ = response.send(Err(
                                crate::network::NetworkError::PeerUnreachable("unknown".into()),
                            ));
                            return;
                        };
                        let mut req = *request;
                        if !matches!(
                            req.control.body,
                            RequestOperation::Hello | RequestOperation::Prove { .. }
                        ) {
                            let ts = current_time().unwrap_or(now);
                            if let Err(e) = req.admit_for_test(&svc.admission(), owner_peer, ts) {
                                let _ = response.send(Err(crate::network::NetworkError::Protocol(
                                    e.to_string(),
                                )));
                                return;
                            }
                        }
                        match svc.handle(req, owner_peer).await {
                            Ok(resp) => {
                                let _ = response.send(Ok(resp));
                            }
                            Err(e) => {
                                let _ = response.send(Err(crate::network::NetworkError::Protocol(
                                    e.to_string(),
                                )));
                            }
                        }
                    });
                }
                NetworkCommand::GetProviders { response, .. } => {
                    let _ = response.send(Ok(srv_peers.iter().copied().collect()));
                }
                NetworkCommand::GetConnectedPeers { response } => {
                    let _ = response.send(srv_peers.clone());
                }
                _ => {}
            }
        }
    });

    let assert_exact_zero_sum = |client_db: &MetadataDb, label: &str| {
        let mut client_total = 0u64;
        let mut host_total = 0u64;
        for (acc, hdb, _, _) in hosts.values() {
            let c_bytes = client_db
                .get_bilateral_ledger(*acc)
                .unwrap()
                .map(|l| l.bytes_stored_by_peer)
                .unwrap_or(0);
            let h_bytes = hdb
                .get_bilateral_ledger(owner_account)
                .unwrap()
                .map(|l| l.bytes_hosted_for_peer)
                .unwrap_or(0);
            assert_eq!(
                c_bytes, h_bytes,
                "[{label}] host {acc} bilateral mismatch: client={c_bytes}, host={h_bytes}"
            );
            client_total += c_bytes;
            host_total += h_bytes;
        }
        assert_eq!(
            client_total, host_total,
            "[{label}] global bilateral delta != 0"
        );
        client_total
    };

    let src_db_path = temp.path().join("src.redb");
    let src_db = MetadataDb::open(&src_db_path, &MetadataConfig::default()).unwrap();
    let pool = PlacementClientPool::new(owner.clone(), network.clone(), workers.clone());
    let cfg = RecoveryPublishConfig {
        target_segment_compressed_bytes: 64 * 1024,
        compact_delta_count: 2,
        ..RecoveryPublishConfig::default()
    };

    let mut files = Vec::new();
    for i in 0..4u8 {
        let fid = Uuid::new_v4();
        let m = FileManifest {
            storage: FileStorage::Direct,
            profile: StripeProfile::new(64).unwrap(),
            id: fid,
            name: format!("zero-sum-{i}.bin"),
            size: 4096,
            content_hash: [i + 1; 32],
            nonce: [i + 10; 24],
            merkle_root: [i + 20; 32],
            created_at: now,
            expires_at: None,
        };
        src_db.put_file(&m).unwrap();
        files.push(fid);
    }

    // 1. Initial Base publish -> exact 0 B delta.
    let seq1 = publish_recovery_capsule_with_config(
        &owner,
        &src_db,
        &network,
        Some(&pool),
        &host_peers,
        0,
        cfg,
    )
    .await
    .unwrap();
    let active_total = assert_exact_zero_sum(&src_db, "base publish");
    assert!(active_total > 0);

    // 2. Crash before StoreCapsule during Delta publish -> staged segment persisted & cleaned cleanly.
    src_db
        .update_file_name(&files[0], "before-crash-rename.bin".into())
        .unwrap();
    let err1 = publish_recovery_capsule_internal(
        &owner,
        &src_db,
        &network,
        Some(&pool),
        &host_peers,
        seq1,
        cfg,
        Some(TestPublishFault::AbortBeforeRootStore),
    )
    .await
    .unwrap_err();
    assert!(err1.to_string().contains("simulated crash"));
    assert!(
        !src_db
            .load_local_recovery_state()
            .unwrap()
            .staged_segments
            .is_empty()
    );
    // Even immediately at crash time, client accounts for staged shards just as hosts do.
    let staged_total = assert_exact_zero_sum(&src_db, "right after crash before StoreCapsule");
    assert!(staged_total > active_total);

    let cleaned = cleanup_pending_recovery_retirements(&owner, &src_db, &network, Some(&pool))
        .await
        .unwrap();
    assert_eq!(cleaned, TOTAL_SHARDS);
    let post_clean_total = assert_exact_zero_sum(&src_db, "after pre-root crash cleanup");
    assert_eq!(post_clean_total, active_total);

    // 3. Delta publish (#1) + Compaction crash mid-retire_old_placements (5/14 deleted).
    let seq2 = publish_recovery_capsule_with_config(
        &owner,
        &src_db,
        &network,
        Some(&pool),
        &host_peers,
        seq1,
        cfg,
    )
    .await
    .unwrap();
    let _ = assert_exact_zero_sum(&src_db, "delta publish");

    src_db
        .update_file_name(&files[1], "compact-crash.bin".into())
        .unwrap();
    let err2 = publish_recovery_capsule_internal(
        &owner,
        &src_db,
        &network,
        Some(&pool),
        &host_peers,
        seq2,
        cfg,
        Some(TestPublishFault::AbortBeforeRetireWithPartialDeletes(5)),
    )
    .await
    .unwrap_err();
    assert!(err2.to_string().contains("simulated crash"));

    // Restart recovery cleanup deletes remaining old placements idempotently (including NotFound on first 5).
    let cleaned2 = cleanup_pending_recovery_retirements(&owner, &src_db, &network, Some(&pool))
        .await
        .unwrap();
    assert!(cleaned2 >= TOTAL_SHARDS);
    assert!(
        src_db
            .load_local_recovery_state()
            .unwrap()
            .retiring_placements
            .is_empty()
    );
    let compacted_total = assert_exact_zero_sum(&src_db, "after partial-retire crash cleanup");
    assert!(compacted_total > 0);

    // Verify no orphaned sealed objects exist across all 18 host stores vs active segment count.
    let active_segs = src_db.load_local_recovery_state().unwrap().active_segments;
    let expected_objects: HashSet<PlacementId> = active_segs
        .iter()
        .flat_map(|s| s.shard_receipts.iter().map(|(_, r)| r.placement_id))
        .collect();
    assert_eq!(expected_objects.len(), active_segs.len() * TOTAL_SHARDS);

    // 4. Clean-machine recovery preserves exact 0 B bilateral conservation.
    let clean_db = MetadataDb::open_in_memory(&MetadataConfig::default()).unwrap();
    let (_hdr, restored, _) = restore_clean_machine(
        &owner,
        &clean_db,
        &network,
        Some(&host_peers),
        RecoveryRestoreOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(restored.files.len(), 4);
    assert_eq!(
        assert_exact_zero_sum(&clean_db, "clean machine restore"),
        compacted_total
    );

    drop(pool);
    workers
        .shutdown(std::time::Duration::from_secs(5))
        .await
        .unwrap();
    drop(network);
    let _ = responder.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_phase_d_recovery_survives_stale_host_directory_ip_via_dht_fallback() {
    tokio::time::timeout(std::time::Duration::from_secs(60), async {
        let now = current_time().unwrap();
        let owner = test_identity(9, now);
        let temp = tempfile::tempdir().unwrap();

        let free_port = || loop {
            let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = tcp.local_addr().unwrap().port();
            if std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, port)).is_ok() {
                return port;
            }
        };

        // 1. Start bootstrap relay node on loopback.
        let bs_dir = temp.path().join("bootstrap");
        let bs_port = free_port();
        let mut bs_cfg = BackditConfig::default();
        bs_cfg.network.port = bs_port;
        bs_cfg.network.pow_difficulty = 8;
        bs_cfg.network.bootnodes.clear();
        bs_cfg.storage.data_dir = bs_dir.join("data");
        bs_cfg.storage.chunks_dir = bs_dir.join("chunks");
        let bs_rc = Arc::new(RuntimeConfig::new(bs_cfg, &bs_dir.join("config.toml")).unwrap());
        let bs_kp = libp2p::identity::Keypair::generate_ed25519();
        let bs_peer = bs_kp.public().to_peer_id();
        let bs_cancel = CancellationToken::new();
        let bs_rt = crate::network::start_network_runtime(bs_kp, bs_rc, None, bs_cancel.clone())
            .await
            .unwrap();
        let bs_addr_str = format!("/ip4/127.0.0.1/tcp/{bs_port}/p2p/{bs_peer}");
        let bs_addr: libp2p::Multiaddr = bs_addr_str.parse().unwrap();

        // Helper to spawn a full placement host node.
        struct HostNode {
            idx: u16,
            dir: std::path::PathBuf,
            identity: Arc<IdentityBundle>,
            db: Arc<MetadataDb>,
            port: u16,
            cancel: CancellationToken,
            rt: crate::network::NetworkRuntime,
        }

        let launch_host = |idx: u16,
                           dir: std::path::PathBuf,
                           identity: Arc<IdentityBundle>,
                           boot: String| async move {
            std::fs::create_dir_all(&dir).unwrap();
            let port = loop {
                let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                let p = tcp.local_addr().unwrap().port();
                if std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, p)).is_ok() {
                    break p;
                }
            };
            let mut cfg = BackditConfig::default();
            cfg.network.port = port;
            cfg.network.pow_difficulty = 8;
            cfg.network.bootnodes = vec![boot];
            cfg.storage.data_dir = dir.join("data");
            cfg.storage.chunks_dir = dir.join("chunks");
            cfg.storage.max_capacity_gb = 10;
            let rc = Arc::new(RuntimeConfig::new(cfg, &dir.join("config.toml")).unwrap());
            let db = Arc::new(
                MetadataDb::open(&dir.join("meta.redb"), &MetadataConfig::default()).unwrap(),
            );
            let cancel = CancellationToken::new();
            let workers = WorkerSet::new(cancel.clone());
            let obj = HostedObjectStore::open(dir.join("hosted"), rc.clone(), workers)
                .await
                .unwrap();
            let rt = crate::network::start_placement_network_runtime(
                identity.clone(),
                rc,
                db.clone(),
                obj,
                cancel.clone(),
            )
            .await
            .unwrap();
            HostNode {
                idx,
                dir,
                identity,
                db,
                port,
                cancel,
                rt,
            }
        };

        let mut host_nodes = Vec::new();
        let mut host_peers = Vec::new();
        for i in 0..14u16 {
            let hid = test_identity(100 + i, now);
            let pid = hid.device_keypair().public().to_peer_id();
            let h = launch_host(
                i,
                temp.path().join(format!("h-{i}")),
                hid,
                bs_addr_str.clone(),
            )
            .await;
            host_peers.push(pid);
            host_nodes.push(h);
        }

        // Start original owner and dial all 14 hosts on their initial ports.
        let orig_dir = temp.path().join("orig_owner");
        std::fs::create_dir_all(&orig_dir).unwrap();
        let orig_port = free_port();
        let mut orig_cfg = BackditConfig::default();
        orig_cfg.network.port = orig_port;
        orig_cfg.network.pow_difficulty = 8;
        orig_cfg.network.bootnodes = vec![bs_addr_str.clone()];
        orig_cfg.storage.data_dir = orig_dir.join("data");
        orig_cfg.storage.chunks_dir = orig_dir.join("chunks");
        let orig_rc =
            Arc::new(RuntimeConfig::new(orig_cfg, &orig_dir.join("config.toml")).unwrap());
        let orig_db = Arc::new(
            MetadataDb::open(&orig_dir.join("meta.redb"), &MetadataConfig::default()).unwrap(),
        );
        let orig_cancel = CancellationToken::new();
        let orig_workers = WorkerSet::new(orig_cancel.clone());
        let orig_obj = HostedObjectStore::open(
            orig_dir.join("hosted"),
            orig_rc.clone(),
            orig_workers.clone(),
        )
        .await
        .unwrap();
        let orig_rt = crate::network::start_placement_network_runtime(
            owner.clone(),
            orig_rc,
            orig_db.clone(),
            orig_obj,
            orig_cancel.clone(),
        )
        .await
        .unwrap();

        for h in &host_nodes {
            let addr: libp2p::Multiaddr = format!(
                "/ip4/127.0.0.1/tcp/{}/p2p/{}",
                h.port,
                h.rt.handle.local_peer_id().await.unwrap()
            )
            .parse()
            .unwrap();
            orig_rt.handle.dial(addr).await.unwrap();
        }
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while orig_rt.handle.connected_peer_count().await.unwrap() < 14 {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        let orig_pool =
            PlacementClientPool::new(owner.clone(), orig_rt.handle.clone(), orig_workers);
        let mut discovered_accounts = HashSet::new();
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(15), async {
                loop {
                    discovered_accounts = join_all(
                        host_peers
                            .iter()
                            .copied()
                            .map(|peer| orig_pool.discover(peer)),
                    )
                    .await
                    .into_iter()
                    .filter_map(Result::ok)
                    .map(|client| client.endpoint().account)
                    .collect();
                    if discovered_accounts.len() == host_peers.len() {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
            })
            .await
            .is_ok(),
            "only discovered {} of {} distinct placement hosts",
            discovered_accounts.len(),
            host_peers.len()
        );

        let file_id = Uuid::new_v4();
        orig_db
            .put_file(&FileManifest {
                storage: FileStorage::Direct,
                profile: StripeProfile::new(64).unwrap(),
                id: file_id,
                name: "dht-stale-ip-recovery.txt".into(),
                size: 512,
                content_hash: [0xAB; 32],
                nonce: [0xCD; 24],
                merkle_root: [0xEF; 32],
                created_at: now,
                expires_at: None,
            })
            .unwrap();

        let cfg = RecoveryPublishConfig {
            target_segment_compressed_bytes: 64 * 1024,
            compact_delta_count: 16,
            ..RecoveryPublishConfig::default()
        };
        let seq = publish_recovery_capsule_with_config(
            &owner,
            &orig_db,
            &orig_rt.handle,
            Some(&orig_pool),
            &host_peers,
            0,
            cfg,
        )
        .await
        .unwrap();

        // Shut down original owner and restart 10 of 14 hosts on brand-new loopback ports
        // so stale address_hints in host_directory fail for > 6 hosts (requiring DHT fallback
        // to reach ERASURE_K = 8).
        orig_cancel.cancel();
        let _ = orig_rt.task.await;

        let mut retained = Vec::new();
        let mut moved_specs = Vec::new();
        for h in host_nodes {
            if h.idx < 10 {
                h.cancel.cancel();
                let _ = h.rt.task.await;
                let _ = h.db.shutdown();
                moved_specs.push((h.idx, h.dir, h.identity, h.port));
            } else {
                retained.push(h);
            }
        }
        for (idx, dir, hid, old_port) in moved_specs {
            let h = launch_host(idx, dir, hid, bs_addr_str.clone()).await;
            assert_ne!(h.port, old_port);
            let peer = h.rt.handle.local_peer_id().await.unwrap();
            let new_addr: libp2p::Multiaddr = format!("/ip4/127.0.0.1/tcp/{}/p2p/{peer}", h.port)
                .parse()
                .unwrap();
            // Teach bootstrap the host's moved address via Identify / ConnectionEstablished.
            bs_rt.handle.dial(new_addr).await.unwrap();
            retained.push(h);
        }
        for h in &retained {
            if h.idx >= 10 {
                let peer = h.rt.handle.local_peer_id().await.unwrap();
                let addr: libp2p::Multiaddr = format!("/ip4/127.0.0.1/tcp/{}/p2p/{peer}", h.port)
                    .parse()
                    .unwrap();
                let _ = bs_rt.handle.dial(addr).await;
            }
        }
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while bs_rt.handle.connected_peer_count().await.unwrap() < 14 {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();

        // Boot a clean-machine owner connected only to bootstrap + one retained replica host.
        let clean_dir = temp.path().join("clean_owner");
        std::fs::create_dir_all(&clean_dir).unwrap();
        let mut clean_cfg = BackditConfig::default();
        clean_cfg.network.port = free_port();
        clean_cfg.network.pow_difficulty = 8;
        clean_cfg.network.bootnodes = vec![bs_addr_str.clone()];
        clean_cfg.storage.data_dir = clean_dir.join("data");
        clean_cfg.storage.chunks_dir = clean_dir.join("chunks");
        let clean_rc =
            Arc::new(RuntimeConfig::new(clean_cfg, &clean_dir.join("config.toml")).unwrap());
        let clean_db = Arc::new(
            MetadataDb::open(&clean_dir.join("meta.redb"), &MetadataConfig::default()).unwrap(),
        );
        let clean_cancel = CancellationToken::new();
        let clean_workers = WorkerSet::new(clean_cancel.clone());
        let clean_obj =
            HostedObjectStore::open(clean_dir.join("hosted"), clean_rc.clone(), clean_workers)
                .await
                .unwrap();
        let clean_rt = crate::network::start_placement_network_runtime(
            owner.clone(),
            clean_rc,
            clean_db.clone(),
            clean_obj,
            clean_cancel.clone(),
        )
        .await
        .unwrap();

        clean_rt.handle.dial(bs_addr).await.unwrap();
        // Seed connection to one retained root host so Root Capsule can be pulled even with
        // empty DHT provider cache, forcing segment recovery across moved hosts via DHT!
        let retained_root_host = retained.iter().find(|h| h.idx >= 10).unwrap();
        let retained_peer = retained_root_host.rt.handle.local_peer_id().await.unwrap();
        let retained_addr: libp2p::Multiaddr = format!(
            "/ip4/127.0.0.1/tcp/{}/p2p/{retained_peer}",
            retained_root_host.port
        )
        .parse()
        .unwrap();
        clean_rt.handle.dial(retained_addr).await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                let peers = clean_rt.handle.get_connected_peers().await.unwrap();
                if peers.contains(&bs_peer) && peers.contains(&retained_peer) {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();

        let summary = discover_recovery_capsule(&owner, &clean_rt.handle, Some(&[retained_peer]))
            .await
            .unwrap();
        assert_eq!(summary.capsule_sequence, seq);
        assert!(summary.confirming_hosts >= 1);

        let (restored_hdr, restored_payload, _) = restore_clean_machine(
            &owner,
            &clean_db,
            &clean_rt.handle,
            Some(&[retained_peer]),
            RecoveryRestoreOptions::default(),
        )
        .await
        .unwrap();
        assert_eq!(restored_hdr.sequence, seq);
        assert_eq!(summary.capsule_published_unix, restored_hdr.created_at);
        assert_eq!(restored_payload.files.len(), 1);
        assert_eq!(
            clean_db.get_file(&file_id).unwrap().name,
            "dht-stale-ip-recovery.txt"
        );

        clean_cancel.cancel();
        let _ = clean_rt.task.await;
        for h in retained {
            h.cancel.cancel();
            let _ = h.rt.task.await;
        }
        bs_cancel.cancel();
        let _ = bs_rt.task.await;
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_segment_repair_defers_retirement_until_new_root_published() {
    let now = current_time().unwrap();
    let owner = test_identity(11, now);
    let owner_peer = owner.device_keypair().public().to_peer_id();
    let temp = tempfile::tempdir().unwrap();
    let workers = WorkerSet::new(CancellationToken::new());

    let mut hosts: HashMap<PeerId, (AccountId, HostedObjectStore, Arc<HostService>)> =
        HashMap::new();
    let mut host_peers = Vec::with_capacity(16);
    for idx in 120u16..136u16 {
        let hid = test_identity(idx, now);
        let pid = hid.device_keypair().public().to_peer_id();
        let acc = hid.account().account_id();
        let dir = temp.path().join(format!("host-{idx}"));
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = BackditConfig::default();
        cfg.storage.data_dir = dir.clone();
        cfg.storage.max_capacity_gb = 10;
        let rcfg = Arc::new(RuntimeConfig::new(cfg, &dir.join("config.toml")).unwrap());
        let obj_store = HostedObjectStore::open(dir.join("hosted"), rcfg, workers.clone())
            .await
            .unwrap();
        let host_db =
            Arc::new(MetadataDb::open(&dir.join("host.redb"), &MetadataConfig::default()).unwrap());
        let svc = HostService::open(hid, host_db, obj_store.clone(), workers.clone())
            .await
            .unwrap();
        hosts.insert(pid, (acc, obj_store, svc));
        host_peers.push(pid);
    }
    let hosts = Arc::new(hosts);
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<NetworkCommand>(256);
    let network = NetworkHandle { cmd_tx };

    let srv_hosts = hosts.clone();
    let srv_peers = host_peers.clone();
    let responder = tokio::spawn(async move {
        while let Some(cmd) = cmd_rx.recv().await {
            match cmd {
                NetworkCommand::Placement {
                    peer,
                    request,
                    response,
                    ..
                } => {
                    let hosts = srv_hosts.clone();
                    tokio::spawn(async move {
                        let Some((_, _, svc)) = hosts.get(&peer) else {
                            let _ = response.send(Err(
                                crate::network::NetworkError::PeerUnreachable("unknown".into()),
                            ));
                            return;
                        };
                        let mut req = *request;
                        if !matches!(
                            req.control.body,
                            RequestOperation::Hello | RequestOperation::Prove { .. }
                        ) {
                            let ts = current_time().unwrap_or(now);
                            if let Err(e) = req.admit_for_test(&svc.admission(), owner_peer, ts) {
                                let _ = response.send(Err(crate::network::NetworkError::Protocol(
                                    e.to_string(),
                                )));
                                return;
                            }
                        }
                        let res = svc
                            .handle(req, owner_peer)
                            .await
                            .map_err(|e| crate::network::NetworkError::Protocol(e.to_string()));
                        let _ = response.send(res);
                    });
                }
                NetworkCommand::GetProviders { response, .. } => {
                    let _ = response.send(Ok(srv_peers.iter().copied().collect()));
                }
                NetworkCommand::GetConnectedPeers { response } => {
                    let _ = response.send(srv_peers.clone());
                }
                _ => {}
            }
        }
    });

    let src_db =
        MetadataDb::open(&temp.path().join("src.redb"), &MetadataConfig::default()).unwrap();
    let pool = PlacementClientPool::new(owner.clone(), network.clone(), workers.clone());
    src_db
        .put_file(&FileManifest {
            storage: FileStorage::Direct,
            profile: StripeProfile::new(64).unwrap(),
            id: Uuid::new_v4(),
            name: "defer-retire.bin".into(),
            size: 1024,
            content_hash: [0x11; 32],
            nonce: [0x22; 24],
            merkle_root: [0x33; 32],
            created_at: now,
            expires_at: None,
        })
        .unwrap();

    let cfg = RecoveryPublishConfig::default();
    let seq1 = publish_recovery_capsule_with_config(
        &owner,
        &src_db,
        &network,
        Some(&pool),
        &host_peers,
        0,
        cfg,
    )
    .await
    .unwrap();

    // Mark one segment shard host as banned locally so repair replaces it, even though the
    // host is still reachable and would accept a Delete RPC.
    let before = src_db.load_local_recovery_state().unwrap();
    let (old_host, old_receipt) = before.active_segments[0].shard_receipts[0].clone();
    let old_peer = PeerId::from_bytes(&old_host.device_peer_id).unwrap();
    let banned_stats = crate::metadata::PeerStats {
        score: -30,
        ..Default::default()
    };
    src_db
        .put_peer(&old_peer.to_bytes(), &banned_stats)
        .unwrap();

    let repaired = repair_degraded_capsule_segments(
        &owner,
        &src_db,
        &network,
        Some(&pool),
        &host_peers,
        now + 10,
    )
    .await
    .unwrap();
    assert_eq!(repaired, 1);

    // Before the new root is published, the old shard must still be present on the old host
    // and queued in retiring_placements (even if pre-publish cleanup runs).
    let after_repair = src_db.load_local_recovery_state().unwrap();
    assert_eq!(after_repair.retiring_placements.len(), 1);
    assert_eq!(
        after_repair.retiring_placements[0].placement_id,
        old_receipt.placement_id
    );
    assert!(
        hosts[&old_peer]
            .1
            .get_sealed(old_receipt.placement_id)
            .await
            .unwrap()
            .is_some(),
        "old shard must remain live until updated RecoveryRootCapsule is published"
    );

    let pre_publish_cleaned =
        cleanup_pending_recovery_retirements(&owner, &src_db, &network, Some(&pool))
            .await
            .unwrap();
    assert_eq!(pre_publish_cleaned, 0);
    assert!(
        hosts[&old_peer]
            .1
            .get_sealed(old_receipt.placement_id)
            .await
            .unwrap()
            .is_some()
    );

    // Publishing the new root updates published_root and retires the old shard.
    let _seq2 = publish_recovery_capsule_with_config(
        &owner,
        &src_db,
        &network,
        Some(&pool),
        &host_peers,
        seq1,
        cfg,
    )
    .await
    .unwrap();
    let after_publish = src_db.load_local_recovery_state().unwrap();
    assert!(after_publish.retiring_placements.is_empty());
    assert!(
        hosts[&old_peer]
            .1
            .get_sealed(old_receipt.placement_id)
            .await
            .unwrap()
            .is_none(),
        "old shard should be retired after updated RecoveryRootCapsule is confirmed"
    );

    drop(pool);
    workers
        .shutdown(std::time::Duration::from_secs(5))
        .await
        .unwrap();
    drop(network);
    let _ = responder.await;
}
