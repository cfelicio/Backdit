use super::*;
use crate::recovery::capsule::RecoveryCapsuleHeader;
use crate::recovery::segment::RecoveryPublishConfig;

#[tokio::test]
async fn test_delta_chain_recovery_and_sentinel_segment_repair() {
    let now = current_time().unwrap();
    let owner = test_identity(2, now);
    let owner_account = owner.account().account_id();
    let owner_peer = owner.device_keypair().public().to_peer_id();
    let temp = tempfile::tempdir().unwrap();
    let workers = WorkerSet::new(CancellationToken::new());

    let mut hosts: HashMap<PeerId, Arc<HostService>> = HashMap::new();
    let mut host_peers = Vec::with_capacity(18);
    for idx in 40u16..58u16 {
        let hid = test_identity(idx, now);
        let pid = hid.device_keypair().public().to_peer_id();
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
        let host_db = Arc::new(MetadataDb::open_in_memory(&MetadataConfig::default()).unwrap());
        let svc = HostService::open(hid.clone(), host_db, obj_store, workers.clone())
            .await
            .unwrap();
        hosts.insert(pid, svc);
        host_peers.push(pid);
    }
    let hosts = Arc::new(hosts);
    let failed_audit_peers: Arc<StdMutex<HashSet<PeerId>>> =
        Arc::new(StdMutex::new(HashSet::new()));
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<NetworkCommand>(256);
    let network = NetworkHandle { cmd_tx };

    let srv_hosts = hosts.clone();
    let srv_failed = failed_audit_peers.clone();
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
                    let failed = srv_failed.clone();
                    tokio::spawn(async move {
                        if failed.lock().unwrap().contains(&peer)
                            && matches!(
                                request.control.body,
                                RequestOperation::Audit { .. } | RequestOperation::Get { .. }
                            )
                        {
                            let _ =
                                response.send(Err(crate::network::NetworkError::PeerUnreachable(
                                    "simulated failed host".into(),
                                )));
                            return;
                        }
                        let Some(svc) = hosts.get(&peer).cloned() else {
                            let _ =
                                response.send(Err(crate::network::NetworkError::PeerUnreachable(
                                    "unknown host".into(),
                                )));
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

    let src_db =
        MetadataDb::open(&temp.path().join("src.redb"), &MetadataConfig::default()).unwrap();
    let f1 = Uuid::new_v4();
    let f2 = Uuid::new_v4();
    src_db
        .put_file(&FileManifest {
            storage: FileStorage::Direct,
            profile: StripeProfile::new(64).unwrap(),
            id: f1,
            name: "alpha.txt".into(),
            size: 1024,
            content_hash: [11u8; 32],
            nonce: [12u8; 24],
            merkle_root: [13u8; 32],
            created_at: now - 50,
            expires_at: None,
        })
        .unwrap();
    src_db
        .put_file(&FileManifest {
            storage: FileStorage::Direct,
            profile: StripeProfile::new(64).unwrap(),
            id: f2,
            name: "beta.txt".into(),
            size: 2048,
            content_hash: [21u8; 32],
            nonce: [22u8; 24],
            merkle_root: [23u8; 32],
            created_at: now - 50,
            expires_at: None,
        })
        .unwrap();

    let cfg = RecoveryPublishConfig::default();
    let pool = PlacementClientPool::new(owner.clone(), network.clone(), workers.clone());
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

    // Emit 2 uncompacted Deltas: rename f1 + delete f2.
    src_db
        .update_file_name(&f1, "alpha-renamed.txt".into())
        .unwrap();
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
    src_db.delete_file(&f2).unwrap();
    let seq3 = publish_recovery_capsule_with_config(
        &owner,
        &src_db,
        &network,
        Some(&pool),
        &host_peers,
        seq2,
        cfg,
    )
    .await
    .unwrap();

    let st = src_db.load_local_recovery_state().unwrap();
    let root = st.published_root.as_ref().unwrap();
    assert_eq!(root.account_id, owner_account);
    assert_eq!(root.segments.len(), 3); // [Base, Delta1, Delta2]
    assert_eq!(root.segments[0].kind, CapsuleSegmentKind::Base);
    assert_eq!(root.segments[1].kind, CapsuleSegmentKind::Delta);
    assert_eq!(root.segments[2].kind, CapsuleSegmentKind::Delta);

    // Fail 2 hosts holding segment shards and invoke Sentinel self-healing.
    let base_hosts: Vec<PeerId> = root.segments[0]
        .placements
        .iter()
        .take(2)
        .map(|p| {
            PeerId::from_bytes(&root.host_directory[p.host_idx as usize].device_peer_id).unwrap()
        })
        .collect();
    failed_audit_peers.lock().unwrap().extend(base_hosts);
    let healthy_candidates: Vec<PeerId> = host_peers
        .iter()
        .copied()
        .filter(|p| !failed_audit_peers.lock().unwrap().contains(p))
        .collect();
    let repaired = repair_degraded_capsule_segments(
        &owner,
        &src_db,
        &network,
        Some(&pool),
        &healthy_candidates,
        now + 5,
    )
    .await
    .unwrap();
    assert!(
        repaired >= 2,
        "Sentinel must repair degraded capsule segment shards"
    );
    assert!(src_db.is_capsule_dirty().unwrap());

    let seq4 = publish_recovery_capsule_with_config(
        &owner,
        &src_db,
        &network,
        Some(&pool),
        &healthy_candidates,
        seq3,
        cfg,
    )
    .await
    .unwrap();

    // Clean-machine recovery across [Base, Delta1, Delta2] chain.
    let clean_db =
        MetadataDb::open(&temp.path().join("clean.redb"), &MetadataConfig::default()).unwrap();
    let (hdr, payload, _) = restore_clean_machine(
        &owner,
        &clean_db,
        &network,
        Some(&healthy_candidates),
        RecoveryRestoreOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(hdr.sequence, seq4);
    assert_eq!(payload.files.len(), 1);
    assert_eq!(clean_db.get_file(&f1).unwrap().name, "alpha-renamed.txt");
    assert!(clean_db.get_file(&f2).is_err());

    drop(pool);
    workers
        .shutdown(std::time::Duration::from_secs(5))
        .await
        .unwrap();
    drop(network);
    let _ = responder.await;
}

#[test]
fn discover_deduplicates_confirming_accounts_breaks_ties_and_flags_equivocation() {
    let now = current_time().unwrap();
    let owner = test_identity(71, now);
    let host_a = test_identity(72, now);
    let host_b = test_identity(73, now);
    let host_c = test_identity(74, now);
    let locator = compute_capsule_locator(owner.account());

    let make_header = |seq: u64, created_at: u64, hash_byte: u8| -> RecoveryCapsuleHeader {
        let mut h = RecoveryCapsuleHeader {
            magic: crate::recovery::capsule::CAPSULE_MAGIC,
            version: crate::recovery::capsule::CAPSULE_VERSION,
            subtype: crate::recovery::capsule::CAPSULE_SUBTYPE_ROOT,
            owner_account_id: owner.account().account_id(),
            locator,
            sequence: seq,
            created_at,
            prev_sequence: 0,
            prev_capsule_hash: [0u8; 32],
            nonce: [hash_byte; 24],
            ciphertext_len: 128,
            ciphertext_hash: [hash_byte; 32],
            signature: [0u8; 64],
        };
        let sig = owner.account().sign(&h.signing_message()).unwrap();
        h.signature.copy_from_slice(&sig);
        h
    };

    let make_session = |acc: AccountId, peer: PeerId| ClientSession {
        peer,
        host: acc,
        session: [1u8; 32],
    };

    // Two conflicting valid headers at the same (sequence, created_at):
    // - hash_a (0x10) confirmed by 2 distinct PeerIds under the SAME host_a AccountId (= 1 account)
    // - hash_b (0x20) confirmed by 2 distinct AccountIds (host_b, host_c) (= 2 accounts)
    let h_a = make_header(100, now, 0x10);
    let h_b = make_header(100, now, 0x20);
    let peer_a1 = host_a.device_keypair().public().to_peer_id();
    let peer_a2 = libp2p::identity::Keypair::generate_ed25519()
        .public()
        .to_peer_id();

    let mut replicas = vec![
        (
            make_session(host_a.account().account_id(), peer_a1),
            h_a.clone(),
        ),
        (make_session(host_a.account().account_id(), peer_a2), h_a),
        (
            make_session(
                host_b.account().account_id(),
                host_b.device_keypair().public().to_peer_id(),
            ),
            h_b.clone(),
        ),
        (
            make_session(
                host_c.account().account_id(),
                host_c.device_keypair().public().to_peer_id(),
            ),
            h_b.clone(),
        ),
    ];

    discover::sort_valid_replicas(&mut replicas);
    let summary = discover::summarize_discovered_replicas(&replicas).unwrap();
    // hash_b must win because it has 2 distinct confirming AccountIds (vs 1 for hash_a).
    assert_eq!(replicas[0].1.ciphertext_hash, h_b.ciphertext_hash);
    assert_eq!(summary.capsule_sequence, 100);
    assert_eq!(summary.confirming_hosts, 2);
    assert!(
        summary.equivocation_detected,
        "conflicting ciphertext_hash at winning (sequence, created_at) must flag equivocation"
    );
}

#[tokio::test]
async fn restore_fails_closed_on_silent_rollback_and_local_monotonic_floor() {
    let now = current_time().unwrap();
    let owner = test_identity(80, now);
    let owner_peer = owner.device_keypair().public().to_peer_id();
    let temp = tempfile::tempdir().unwrap();
    let workers = WorkerSet::new(CancellationToken::new());

    // Launch 2 hosts: host_new holds seq 200 (but drops GetCapsule), host_old holds seq 100.
    let mut hosts: HashMap<PeerId, Arc<HostService>> = HashMap::new();
    let mut stores: HashMap<PeerId, HostedObjectStore> = HashMap::new();
    let mut host_peers = Vec::new();
    for idx in 81u16..83u16 {
        let hid = test_identity(idx, now);
        let pid = hid.device_keypair().public().to_peer_id();
        let dir = temp.path().join(format!("rb-host-{idx}"));
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = BackditConfig::default();
        cfg.storage.data_dir = dir.clone();
        cfg.storage.max_capacity_gb = 10;
        let cfg_path = dir.join("config.toml");
        let rcfg = Arc::new(RuntimeConfig::new(cfg, &cfg_path).unwrap());
        let obj_store = HostedObjectStore::open(dir.join("hosted"), rcfg, workers.clone())
            .await
            .unwrap();
        stores.insert(pid, obj_store.clone());
        let host_db = Arc::new(MetadataDb::open_in_memory(&MetadataConfig::default()).unwrap());
        let svc = HostService::open(hid.clone(), host_db, obj_store, workers.clone())
            .await
            .unwrap();
        hosts.insert(pid, svc);
        host_peers.push(pid);
    }
    let peer_old = host_peers[0];
    let peer_new = host_peers[1];

    let body_old = crate::recovery::segment::RecoveryRootBody {
        format_version: crate::recovery::segment::ROOT_BODY_VERSION,
        account_id: owner.account().account_id(),
        sequence: 100,
        timestamp: now,
        host_directory: vec![],
        segments: vec![],
    };
    let cap_old =
        crate::recovery::segment::seal_root_capsule(&body_old, owner.account(), 100, 0, [0u8; 32])
            .unwrap();

    let body_new = crate::recovery::segment::RecoveryRootBody {
        format_version: crate::recovery::segment::ROOT_BODY_VERSION,
        account_id: owner.account().account_id(),
        sequence: 200,
        timestamp: now + 10,
        host_directory: vec![],
        segments: vec![],
    };
    let cap_new =
        crate::recovery::segment::seal_root_capsule(&body_new, owner.account(), 200, 0, [0u8; 32])
            .unwrap();

    // Seed capsules directly into each host's HostedObjectStore.
    let locator = compute_capsule_locator(owner.account());
    stores[&peer_old]
        .store_capsule(locator, cap_old)
        .await
        .unwrap();
    stores[&peer_new]
        .store_capsule(locator, cap_new)
        .await
        .unwrap();

    let hosts = Arc::new(hosts);
    let drop_get_capsule_for: Arc<StdMutex<HashSet<PeerId>>> =
        Arc::new(StdMutex::new(HashSet::from([peer_new])));
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<NetworkCommand>(128);
    let network = NetworkHandle { cmd_tx };

    let srv_hosts = hosts.clone();
    let srv_drop = drop_get_capsule_for.clone();
    let srv_peers = host_peers.clone();
    let responder = tokio::spawn(async move {
        while let Some(cmd) = cmd_rx.recv().await {
            match cmd {
                NetworkCommand::GetProviders { response, .. } => {
                    let _ = response.send(Ok(srv_peers.iter().copied().collect()));
                }
                NetworkCommand::GetConnectedPeers { response } => {
                    let _ = response.send(srv_peers.clone());
                }
                NetworkCommand::PlacementAddresses { response, .. } => {
                    let _ = response.send(vec![]);
                }
                NetworkCommand::Placement {
                    peer,
                    request,
                    response,
                    ..
                } => {
                    if matches!(request.control.body, RequestOperation::GetCapsule { .. })
                        && srv_drop.lock().unwrap().contains(&peer)
                    {
                        let _ = response.send(Err(crate::network::NetworkError::PeerUnreachable(
                            "simulated GetCapsule drop".into(),
                        )));
                        continue;
                    }
                    let svc = srv_hosts[&peer].clone();
                    tokio::spawn(async move {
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
                        let res = svc.handle(req, owner_peer).await;
                        let _ =
                            response.send(res.map_err(|e| {
                                crate::network::NetworkError::Protocol(e.to_string())
                            }));
                    });
                }
                _ => {}
            }
        }
    });

    // 1. Default restore_clean_machine MUST fail closed instead of silently rolling back to seq 100.
    let clean_db = MetadataDb::open(
        &temp.path().join("rb-clean.redb"),
        &MetadataConfig::default(),
    )
    .unwrap();
    let err = restore_clean_machine(
        &owner,
        &clean_db,
        &network,
        Some(&host_peers),
        RecoveryRestoreOptions::default(),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, RecoveryError::CapsuleResolutionFailed),
        "expected fail-closed CapsuleResolutionFailed, got: {err:?}"
    );

    // 2. Explicit allow_stale = true allows hydrating seq 100.
    let (hdr, _, _) = restore_clean_machine(
        &owner,
        &clean_db,
        &network,
        Some(&host_peers),
        RecoveryRestoreOptions {
            allow_stale: true,
            ..RecoveryRestoreOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(hdr.sequence, 100);

    // 3. Local monotonic floor: if DB already recorded seq 250 (> 200), default restore must fail.
    clean_db.set_last_published_capsule_seq(250).unwrap();
    let err = restore_clean_machine(
        &owner,
        &clean_db,
        &network,
        Some(&[peer_old]),
        RecoveryRestoreOptions::default(),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, RecoveryError::InvalidBackup(_)),
        "expected local monotonic floor rejection, got: {err:?}"
    );

    workers
        .shutdown(std::time::Duration::from_secs(5))
        .await
        .unwrap();
    drop(network);
    let _ = responder.await;
}

#[tokio::test]
async fn poisoned_capsule_segment_shard_is_skipped_on_restore_and_penalized() {
    let now = current_time().unwrap();
    let owner = test_identity(90, now);
    let owner_account = owner.account().account_id();
    let owner_peer = owner.device_keypair().public().to_peer_id();
    let temp = tempfile::tempdir().unwrap();
    let workers = WorkerSet::new(CancellationToken::new());

    let mut hosts: HashMap<PeerId, Arc<HostService>> = HashMap::new();
    let mut stores: HashMap<PeerId, HostedObjectStore> = HashMap::new();
    let mut host_peers = Vec::with_capacity(14);
    for idx in 91u16..105u16 {
        let hid = test_identity(idx, now);
        let pid = hid.device_keypair().public().to_peer_id();
        let dir = temp.path().join(format!("ps-host-{idx}"));
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = BackditConfig::default();
        cfg.storage.data_dir = dir.clone();
        cfg.storage.max_capacity_gb = 10;
        let cfg_path = dir.join("config.toml");
        let rcfg = Arc::new(RuntimeConfig::new(cfg, &cfg_path).unwrap());
        let obj_store = HostedObjectStore::open(dir.join("hosted"), rcfg, workers.clone())
            .await
            .unwrap();
        stores.insert(pid, obj_store.clone());
        let host_db = Arc::new(MetadataDb::open_in_memory(&MetadataConfig::default()).unwrap());
        let svc = HostService::open(hid.clone(), host_db, obj_store, workers.clone())
            .await
            .unwrap();
        hosts.insert(pid, svc);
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
                NetworkCommand::GetProviders { response, .. } => {
                    let _ = response.send(Ok(srv_peers.iter().copied().collect()));
                }
                NetworkCommand::GetConnectedPeers { response } => {
                    let _ = response.send(srv_peers.clone());
                }
                NetworkCommand::PlacementAddresses { response, .. } => {
                    let _ = response.send(vec![]);
                }
                NetworkCommand::StartProviding { response, .. } => {
                    let _ = response.send(Ok(()));
                }
                NetworkCommand::Placement {
                    peer,
                    request,
                    response,
                    ..
                } => {
                    let svc = srv_hosts[&peer].clone();
                    tokio::spawn(async move {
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
                        let res = svc.handle(req, owner_peer).await;
                        let _ =
                            response.send(res.map_err(|e| {
                                crate::network::NetworkError::Protocol(e.to_string())
                            }));
                    });
                }
                _ => {}
            }
        }
    });

    let owner_db = MetadataDb::open(
        &temp.path().join("ps-owner.redb"),
        &MetadataConfig::default(),
    )
    .unwrap();
    let f1 = Uuid::new_v4();
    owner_db
        .put_file(&FileManifest {
            storage: FileStorage::Direct,
            profile: StripeProfile::new(64).unwrap(),
            id: f1,
            name: "important.bin".into(),
            size: 1024,
            content_hash: [41u8; 32],
            nonce: [42u8; 24],
            merkle_root: [43u8; 32],
            created_at: now - 50,
            expires_at: None,
        })
        .unwrap();
    owner_db.set_capsule_dirty(true).unwrap();

    let pool = PlacementClientPool::new(owner.clone(), network.clone(), workers.clone());
    let seq = publish_recovery_capsule_with_config(
        &owner,
        &owner_db,
        &network,
        Some(&pool),
        &host_peers,
        0,
        RecoveryPublishConfig::default(),
    )
    .await
    .unwrap();
    assert!(seq >= 1);

    let state = owner_db.load_local_recovery_state().unwrap();
    let poisoned_slot = 0usize;
    let poisoned_host_peer = PeerId::from_bytes(
        &state.active_segments[0].shard_receipts[poisoned_slot]
            .0
            .device_peer_id,
    )
    .unwrap();
    let mut tampered_body = crate::recovery::segment::RecoveryRootBody {
        format_version: crate::recovery::segment::ROOT_BODY_VERSION,
        account_id: owner_account,
        sequence: seq + 1,
        timestamp: now + 5,
        host_directory: state.active_segments[0]
            .shard_receipts
            .iter()
            .map(|(h, _)| crate::recovery::segment::CapsuleHostDirEntry {
                account_id: h.account_id,
                device_peer_id: h.device_peer_id.clone(),
                address_hints: vec![],
            })
            .collect(),
        segments: vec![state.active_segments[0].segment_ref.clone()],
    };
    for (idx, p) in tampered_body.segments[0].placements.iter_mut().enumerate() {
        p.host_idx = idx as u32;
    }
    // Flip slot 0's expected source_hash so host 0's unsealed bytes fail source_hash verification
    // even though its sealed_root + HPKE AEAD pass!
    tampered_body.segments[0].placements[poisoned_slot].source_hash[0] ^= 0xFF;
    let tampered_cap = crate::recovery::segment::seal_root_capsule(
        &tampered_body,
        owner.account(),
        seq + 1,
        0,
        [0u8; 32],
    )
    .unwrap();
    let locator = compute_capsule_locator(owner.account());
    for peer in &host_peers {
        stores[peer]
            .store_capsule(locator, tampered_cap.clone())
            .await
            .unwrap();
    }

    // Clean-machine restore MUST skip the poisoned slot 0 shard, penalize poisoned_host_peer
    // with FullFetchFail, and still recover cleanly using the remaining honest shards!
    let clean_db = MetadataDb::open(
        &temp.path().join("ps-clean.redb"),
        &MetadataConfig::default(),
    )
    .unwrap();
    let (hdr, payload, _) = restore_clean_machine(
        &owner,
        &clean_db,
        &network,
        Some(&host_peers),
        RecoveryRestoreOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(hdr.sequence, seq + 1);
    assert_eq!(payload.files.len(), 1);
    assert_eq!(clean_db.get_file(&f1).unwrap().name, "important.bin");

    // If slot 0 was polled before 8 other honest shards finished, verify it was penalized.
    if let Some(stats) = clean_db.get_peer(&poisoned_host_peer.to_bytes()).unwrap() {
        assert!(
            stats.full_fetch_audits_fail >= 1,
            "poisoned host should have FullFetchFail recorded"
        );
    }

    drop(pool);
    workers
        .shutdown(std::time::Duration::from_secs(5))
        .await
        .unwrap();
    drop(network);
    let _ = responder.await;
}

#[tokio::test]
async fn post_restore_repair_and_failed_publish_preserve_live_segments_for_second_restore() {
    let now = current_time().unwrap();
    let owner = test_identity(31, now);
    let owner_peer = owner.device_keypair().public().to_peer_id();
    let temp = tempfile::tempdir().unwrap();
    let workers = WorkerSet::new(CancellationToken::new());

    let mut hosts: HashMap<PeerId, Arc<HostService>> = HashMap::new();
    let mut host_peers = Vec::with_capacity(16);
    for idx in 140u16..156u16 {
        let hid = test_identity(idx, now);
        let pid = hid.device_keypair().public().to_peer_id();
        let dir = temp.path().join(format!("pr-host-{idx}"));
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = BackditConfig::default();
        cfg.storage.data_dir = dir.clone();
        cfg.storage.max_capacity_gb = 10;
        let cfg_path = dir.join("config.toml");
        let rcfg = Arc::new(RuntimeConfig::new(cfg, &cfg_path).unwrap());
        let obj_store = HostedObjectStore::open(dir.join("hosted"), rcfg, workers.clone())
            .await
            .unwrap();
        let host_db = Arc::new(MetadataDb::open_in_memory(&MetadataConfig::default()).unwrap());
        let svc = HostService::open(hid, host_db, obj_store, workers.clone())
            .await
            .unwrap();
        hosts.insert(pid, svc);
        host_peers.push(pid);
    }
    let hosts = Arc::new(hosts);
    let reject_stores = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<NetworkCommand>(256);
    let network = NetworkHandle { cmd_tx };

    let srv_hosts = hosts.clone();
    let srv_peers = host_peers.clone();
    let srv_reject_stores = reject_stores.clone();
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
                    let reject = srv_reject_stores.clone();
                    tokio::spawn(async move {
                        if reject.load(std::sync::atomic::Ordering::Relaxed)
                            && matches!(request.control.body, RequestOperation::Store { .. })
                        {
                            let _ = response.send(Err(
                                crate::network::NetworkError::PlacementRejected(
                                    crate::network::protocol::RemoteError::QuotaExceeded,
                                ),
                            ));
                            return;
                        }
                        let Some(svc) = hosts.get(&peer).cloned() else {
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

    let src_db =
        MetadataDb::open(&temp.path().join("pr-src.redb"), &MetadataConfig::default()).unwrap();
    let f1 = Uuid::new_v4();
    src_db
        .put_file(&FileManifest {
            storage: FileStorage::Direct,
            profile: StripeProfile::new(64).unwrap(),
            id: f1,
            name: "post-restore-survivor.bin".into(),
            size: 4096,
            content_hash: [0xAB; 32],
            nonce: [0xCD; 24],
            merkle_root: [0; 32],
            created_at: now,
            expires_at: None,
        })
        .unwrap();
    let pool = PlacementClientPool::new(owner.clone(), network.clone(), workers.clone());
    let seq =
        publish_recovery_capsule_with_pool(&owner, &src_db, &network, Some(&pool), &host_peers, 0)
            .await
            .unwrap();

    // First clean-machine restore.
    let restored_db = MetadataDb::open(
        &temp.path().join("pr-restored.redb"),
        &MetadataConfig::default(),
    )
    .unwrap();
    let (hdr1, payload1, _) = restore_clean_machine(
        &owner,
        &restored_db,
        &network,
        Some(&host_peers),
        RecoveryRestoreOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(hdr1.sequence, seq);
    assert_eq!(payload1.files.len(), 1);
    assert!(
        restored_db
            .load_local_recovery_state()
            .unwrap()
            .published_root
            .is_some()
    );

    // Running Sentinel segment repair on the restored DB MUST NOT delete live restored shards.
    let repaired = repair_degraded_capsule_segments(
        &owner,
        &restored_db,
        &network,
        Some(&pool),
        &host_peers,
        now,
    )
    .await
    .unwrap();
    assert_eq!(repaired, 0);

    // A failing replacement publish (e.g. InsufficientCreditOrHosts on a clean machine) MUST NOT
    // delete the live restored shards either.
    reject_stores.store(true, std::sync::atomic::Ordering::Relaxed);
    let pub_err = publish_recovery_capsule_with_pool(
        &owner,
        &restored_db,
        &network,
        Some(&pool),
        &host_peers,
        seq,
    )
    .await;
    assert!(pub_err.is_err());

    // A second clean-machine restore MUST still succeed from the intact remote shards!
    let second_db = MetadataDb::open(
        &temp.path().join("pr-second.redb"),
        &MetadataConfig::default(),
    )
    .unwrap();
    let (hdr2, payload2, _) = restore_clean_machine(
        &owner,
        &second_db,
        &network,
        Some(&host_peers),
        RecoveryRestoreOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(hdr2.sequence, seq);
    assert_eq!(payload2.files.len(), 1);
    assert_eq!(
        second_db.get_file(&f1).unwrap().name,
        "post-restore-survivor.bin"
    );

    drop(pool);
    workers
        .shutdown(std::time::Duration::from_secs(5))
        .await
        .unwrap();
    drop(network);
    let _ = responder.await;
}
