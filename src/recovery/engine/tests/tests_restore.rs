use super::*;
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
    let (hdr, payload) =
        restore_clean_machine(&owner, &clean_db, &network, Some(&healthy_candidates))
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
