use super::*;
use crate::recovery::segment::RecoveryPublishConfig;

#[tokio::test]
async fn test_publish_recovery_capsule_bounded_to_24_replicas_with_200_peers() {
    let now = current_time().unwrap();
    let owner = test_identity(1, now);
    let owner_peer = owner.device_keypair().public().to_peer_id();
    let temp = tempfile::tempdir().unwrap();
    let db = Arc::new(
        MetadataDb::open(
            &temp.path().join("recovery-scale.redb"),
            &Default::default(),
        )
        .unwrap(),
    );

    let mut mock_hosts: HashMap<PeerId, Arc<InMemMockHost>> = HashMap::with_capacity(200);
    let mut connected_peers = Vec::with_capacity(200);
    for idx in 10u16..210u16 {
        let id = test_identity(idx, now);
        let pid = id.device_keypair().public().to_peer_id();
        let admission =
            crate::network::protocol::Admission::new(id.account().account_id(), vec![]).unwrap();
        mock_hosts.insert(
            pid,
            Arc::new(InMemMockHost {
                id,
                admission,
                objects: StdMutex::new(HashMap::new()),
            }),
        );
        connected_peers.push(pid);
    }
    let mock_hosts = Arc::new(mock_hosts);

    let store_attempts = Arc::new(AtomicUsize::new(0));
    let in_flight = Arc::new(AtomicUsize::new(0));
    let max_in_flight = Arc::new(AtomicUsize::new(0));
    let start_providing_calls = Arc::new(AtomicUsize::new(0));
    let failing_peers: Arc<StdMutex<HashSet<PeerId>>> = Arc::new(StdMutex::new(HashSet::new()));

    let (cmd_tx, mut cmd_rx) = mpsc::channel::<NetworkCommand>(512);
    let network = NetworkHandle { cmd_tx };

    let server_hosts = mock_hosts.clone();
    let server_attempts = store_attempts.clone();
    let server_in_flight = in_flight.clone();
    let server_max = max_in_flight.clone();
    let server_dht = start_providing_calls.clone();
    let server_failing = failing_peers.clone();

    let responder = tokio::spawn(async move {
        while let Some(cmd) = cmd_rx.recv().await {
            match cmd {
                NetworkCommand::Placement {
                    peer,
                    mut request,
                    response,
                    ..
                } => {
                    let hosts = server_hosts.clone();
                    let attempts = server_attempts.clone();
                    let in_flight = server_in_flight.clone();
                    let max_in_flight = server_max.clone();
                    let failing = server_failing.clone();
                    tokio::spawn(async move {
                        let Some(host) = hosts.get(&peer) else {
                            let _ =
                                response.send(Err(crate::network::NetworkError::PeerUnreachable(
                                    "unknown peer".into(),
                                )));
                            return;
                        };
                        let ts = current_time().unwrap_or(now);
                        let reply = match &request.control.body {
                            RequestOperation::Hello => {
                                match host.admission.hello(&request.control, owner_peer, ts) {
                                    Ok(ch) => Response::signed(
                                        &host.id,
                                        &request.control,
                                        ch.session,
                                        ResponseOperation::Challenge { challenge: ch },
                                        vec![],
                                        ts,
                                    )
                                    .map_err(|e| {
                                        crate::network::NetworkError::Protocol(e.to_string())
                                    }),
                                    Err(e) => {
                                        Err(crate::network::NetworkError::Protocol(e.to_string()))
                                    }
                                }
                            }
                            RequestOperation::Prove { .. } => {
                                match host.admission.prove(&request.control, owner_peer, ts) {
                                    Ok(expires_at) => Response::signed(
                                        &host.id,
                                        &request.control,
                                        request.control.auth.session,
                                        ResponseOperation::Ready {
                                            expires_at,
                                            pool_open: Some(true),
                                        },
                                        vec![],
                                        ts,
                                    )
                                    .map_err(|e| {
                                        crate::network::NetworkError::Protocol(e.to_string())
                                    }),
                                    Err(e) => {
                                        Err(crate::network::NetworkError::Protocol(e.to_string()))
                                    }
                                }
                            }
                            RequestOperation::Store {
                                placement,
                                length,
                                digest,
                                sealed_length,
                                sealed_root,
                            } => {
                                let placement = *placement;
                                let length = *length;
                                let digest = *digest;
                                let sealed_length = *sealed_length;
                                let sealed_root = *sealed_root;
                                let res: Result<(ResponseOperation, Vec<u8>), String> = (|| {
                                    let permit = host
                                        .admission
                                        .admit(&request.control, ts)
                                        .map_err(|e| e.to_string())?;
                                    let payload = request
                                        .payload
                                        .take()
                                        .ok_or_else(|| "missing store payload".to_string())?;
                                    if payload.len() as u64 != sealed_length {
                                        return Err("length mismatch".into());
                                    }
                                    let store_fingerprint =
                                        crate::metadata::placement_store_fingerprint(
                                            placement,
                                            permit.owner(),
                                            permit.recipient(),
                                            length,
                                            digest,
                                        );
                                    let obj = host
                                        .admission
                                        .admit_sealed(
                                            &permit,
                                            owner_peer,
                                            placement,
                                            length,
                                            sealed_root,
                                            payload,
                                            ts,
                                        )
                                        .map_err(|e| e.to_string())?;
                                    let binding = crate::metadata::ReceiptBinding {
                                        placement_id: obj.placement_id(),
                                        owner_account_id: obj.owner(),
                                        storage_recipient_public_key: *obj.storage_recipient(),
                                        source_size: length,
                                        sealed_size: obj.sealed_bytes().len() as u64,
                                        sealed_root: obj.sealed_root(),
                                        sealed_audit_root: obj.sealed_audit_root(),
                                        store_fingerprint,
                                    };
                                    let receipt = StorageReceipt::sign(
                                        binding,
                                        ts,
                                        host.id.certificate(),
                                        host.id.device_keypair(),
                                    )
                                    .map_err(|e| e.to_string())?;
                                    host.objects.lock().unwrap().insert(
                                        placement,
                                        (receipt.clone(), obj.sealed_bytes().to_vec()),
                                    );
                                    Ok((ResponseOperation::Stored { receipt }, vec![]))
                                })(
                                );
                                match res {
                                    Ok((body, p)) => Response::signed(
                                        &host.id,
                                        &request.control,
                                        request.control.auth.session,
                                        body,
                                        p,
                                        ts,
                                    )
                                    .map_err(|e| {
                                        crate::network::NetworkError::Protocol(e.to_string())
                                    }),
                                    Err(e) => Err(crate::network::NetworkError::Protocol(e)),
                                }
                            }
                            RequestOperation::Get { placement } => {
                                let entry = host.objects.lock().unwrap().get(placement).cloned();
                                match entry {
                                    Some((receipt, sealed_bytes)) => Response::signed(
                                        &host.id,
                                        &request.control,
                                        request.control.auth.session,
                                        ResponseOperation::Found { receipt },
                                        sealed_bytes,
                                        ts,
                                    )
                                    .map_err(|e| {
                                        crate::network::NetworkError::Protocol(e.to_string())
                                    }),
                                    None => Response::signed(
                                        &host.id,
                                        &request.control,
                                        request.control.auth.session,
                                        ResponseOperation::Error {
                                            code: crate::network::protocol::RemoteError::NotFound,
                                        },
                                        vec![],
                                        ts,
                                    )
                                    .map_err(|e| {
                                        crate::network::NetworkError::Protocol(e.to_string())
                                    }),
                                }
                            }
                            RequestOperation::StoreCapsule { locator, .. } => {
                                attempts.fetch_add(1, Ordering::Relaxed);
                                let active = in_flight.fetch_add(1, Ordering::AcqRel) + 1;
                                server_update_max(&max_in_flight, active);
                                tokio::time::sleep(std::time::Duration::from_millis(8)).await;
                                in_flight.fetch_sub(1, Ordering::AcqRel);

                                if failing.lock().unwrap().contains(&peer) {
                                    Err(crate::network::NetworkError::PeerUnreachable(
                                        "replica decayed".into(),
                                    ))
                                } else {
                                    Response::signed(
                                        &host.id,
                                        &request.control,
                                        request.control.auth.session,
                                        ResponseOperation::CapsuleStored { locator: *locator },
                                        vec![],
                                        ts,
                                    )
                                    .map_err(|e| {
                                        crate::network::NetworkError::Protocol(e.to_string())
                                    })
                                }
                            }
                            _ => Err(crate::network::NetworkError::Protocol(
                                "unexpected operation".into(),
                            )),
                        };
                        let _ = response.send(reply);
                    });
                }
                NetworkCommand::StartProviding { response, .. } => {
                    server_dht.fetch_add(1, Ordering::Relaxed);
                    let _ = response.send(Ok(()));
                }
                _ => {}
            }
        }
    });

    db.set_capsule_dirty(true).unwrap();
    let seq1 = publish_recovery_capsule(&owner, &db, &network, &connected_peers, 0)
        .await
        .unwrap();

    let attempts_1 = store_attempts.load(Ordering::Relaxed);
    let peak_concurrency = max_in_flight.load(Ordering::Relaxed);
    let replicas_1 = db.get_recovery_replicas().unwrap();

    assert!(
        attempts_1 <= MAX_CAPSULE_REPLICAS,
        "expected <= {MAX_CAPSULE_REPLICAS} StoreCapsule attempts across 200 peers, got {attempts_1}"
    );
    assert!(
        (16..=TARGET_CONFIRMED_REPLICAS).contains(&replicas_1.len()),
        "expected 16..={TARGET_CONFIRMED_REPLICAS} confirmed replicas, got {}",
        replicas_1.len()
    );
    assert!(
        peak_concurrency <= CAPSULE_PUBLISH_CONCURRENCY,
        "expected concurrency <= {CAPSULE_PUBLISH_CONCURRENCY}, got {peak_concurrency}"
    );
    assert_eq!(start_providing_calls.load(Ordering::Relaxed), 0);
    assert!(!db.is_capsule_dirty().unwrap());
    assert_eq!(db.last_published_capsule_seq().unwrap(), seq1);

    let decayed: Vec<PeerId> = replicas_1
        .iter()
        .take(3)
        .filter_map(|b| PeerId::from_bytes(b).ok())
        .collect();
    assert_eq!(decayed.len(), 3);
    failing_peers
        .lock()
        .unwrap()
        .extend(decayed.iter().copied());
    store_attempts.store(0, Ordering::Relaxed);
    db.set_capsule_dirty(true).unwrap();

    let seq2 = publish_recovery_capsule(&owner, &db, &network, &connected_peers, seq1)
        .await
        .unwrap();
    assert!(seq2 > seq1);
    let attempts_2 = store_attempts.load(Ordering::Relaxed);
    let replicas_2 = db.get_recovery_replicas().unwrap();
    assert!(attempts_2 <= MAX_CAPSULE_REPLICAS);
    assert_eq!(replicas_2.len(), TARGET_CONFIRMED_REPLICAS);
    for bad in &decayed {
        assert!(
            !replicas_2.contains(&bad.to_bytes()),
            "failed replica {bad} must be pruned after StoreCapsule failure"
        );
    }

    drop(network);
    let _ = responder.await;
}

#[tokio::test]
async fn test_chunked_capsule_5tb_catalog_and_delta_recovery() {
    let now = current_time().unwrap();
    let owner = test_identity(1, now);
    let owner_account = owner.account().account_id();
    let owner_peer = owner.device_keypair().public().to_peer_id();
    let recipient_key = owner.account().storage_recipient_public();

    let temp = tempfile::tempdir().unwrap();
    let workers = WorkerSet::new(CancellationToken::new());

    // 20 genuine HostService + disk HostedObjectStore instances on TempDir.
    let mut hosts: HashMap<PeerId, Arc<HostService>> = HashMap::new();
    let mut host_infos = Vec::with_capacity(20);
    let mut host_peers = Vec::with_capacity(20);
    for idx in 10u16..30u16 {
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
        let host_db = Arc::new(MetadataDb::open_in_memory(&MetadataConfig::default()).unwrap());
        let svc = HostService::open(hid.clone(), host_db, obj_store, workers.clone())
            .await
            .unwrap();
        hosts.insert(pid, svc);
        host_infos.push(PlacementHost {
            account_id: acc,
            device_peer_id: pid.to_bytes(),
            addresses: Vec::new(),
        });
        host_peers.push(pid);
    }
    let hosts = Arc::new(hosts);

    let store_segment_ops = Arc::new(AtomicUsize::new(0));
    let store_capsule_bytes = Arc::new(AtomicUsize::new(0));
    let delete_ops = Arc::new(AtomicUsize::new(0));
    let dropped_segment_hosts: Arc<StdMutex<HashSet<PeerId>>> =
        Arc::new(StdMutex::new(HashSet::new()));

    let (cmd_tx, mut cmd_rx) = mpsc::channel::<NetworkCommand>(1024);
    let network = NetworkHandle { cmd_tx };

    let srv_hosts = hosts.clone();
    let srv_stores = store_segment_ops.clone();
    let srv_capsule_bytes = store_capsule_bytes.clone();
    let srv_deletes = delete_ops.clone();
    let srv_dropped = dropped_segment_hosts.clone();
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
                    let stores = srv_stores.clone();
                    let cap_bytes = srv_capsule_bytes.clone();
                    let deletes = srv_deletes.clone();
                    let dropped = srv_dropped.clone();
                    tokio::spawn(async move {
                        let is_get = matches!(request.control.body, RequestOperation::Get { .. });
                        if is_get && dropped.lock().unwrap().contains(&peer) {
                            let _ =
                                response.send(Err(crate::network::NetworkError::PeerUnreachable(
                                    "simulated dead shard host".into(),
                                )));
                            return;
                        }
                        match &request.control.body {
                            RequestOperation::Store { .. } => {
                                stores.fetch_add(1, Ordering::Relaxed);
                            }
                            RequestOperation::StoreCapsule { length, .. } => {
                                cap_bytes.fetch_add(*length as usize, Ordering::Relaxed);
                            }
                            RequestOperation::Delete { .. } => {
                                deletes.fetch_add(1, Ordering::Relaxed);
                            }
                            _ => {}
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
                    let set: HashSet<PeerId> = srv_peers.iter().copied().collect();
                    let _ = response.send(Ok(set));
                }
                NetworkCommand::GetConnectedPeers { response } => {
                    let _ = response.send(srv_peers.clone());
                }
                _ => {}
            }
        }
    });

    // Construct synthetic 5 TiB catalog: 81,920 stripes @ 64 MiB (= 1,146,880 placements).
    // Distributed across 16 files (5,120 stripes each = 320 GiB/file = 5.00 TiB total).
    let total_stripes: usize = 81_920;
    let files_count: usize = 16;
    let stripes_per_file = total_stripes / files_count;
    let stripe_bytes: u64 = 64 * 1024 * 1024;
    let shard_size: u64 = stripe_bytes / (ERASURE_K as u64);

    let mut files = Vec::with_capacity(files_count);
    let mut placements = Vec::with_capacity(total_stripes * TOTAL_SHARDS);

    for f_idx in 0..files_count {
        let file_id = Uuid::from_u128(0x5000_0000_0000_0000 + f_idx as u128 + 1);
        let version_id = Uuid::from_u128(0x6000_0000_0000_0000 + f_idx as u128 + 1);
        let file_size = (stripes_per_file as u64) * stripe_bytes;

        for c_idx in 0..stripes_per_file {
            let global_stripe = f_idx * stripes_per_file + c_idx;

            for (s_idx, host_info) in host_infos.iter().enumerate().take(TOTAL_SHARDS) {
                let mut pid_bytes = [0u8; 32];
                pid_bytes[..8].copy_from_slice(&(global_stripe as u64).to_be_bytes());
                pid_bytes[8] = s_idx as u8;
                pid_bytes[31] = 1;
                let mut sh = [0u8; 32];
                sh[..8].copy_from_slice(&(global_stripe as u64).to_le_bytes());
                sh[8] = s_idx as u8;
                sh[31] = 1;
                placements.push(PlacementRecord {
                    id: PlacementId::from_bytes(pid_bytes),
                    owner_account_id: owner_account,
                    file_id,
                    file_version_id: version_id,
                    chunk_index: c_idx as u64,
                    shard_index: s_idx as u16,
                    source_size: shard_size,
                    source_hash: sh,
                    storage_recipient_public_key: recipient_key,
                    host: Some(host_info.clone()),
                    state: PlacementState::Committed,
                    receipt: None,
                    created_at: now - 100,
                    updated_at: now - 100,
                });
            }
        }

        let mut content_hash = [0u8; 32];
        content_hash[0] = f_idx as u8 + 1;
        let file_manifest = FileManifest {
            storage: FileStorage::Direct,
            profile: StripeProfile::new(64).unwrap(),
            id: file_id,
            name: format!("dataset-{f_idx:02}.bin"),
            size: file_size,
            content_hash,
            nonce: [f_idx as u8 + 1; 24],
            merkle_root: content_hash,
            created_at: now - 100,
            expires_at: None,
        };
        files.push(crate::recovery::capsule::CapsuleFileEntry {
            manifest: file_manifest,
        });
    }
    assert_eq!(placements.len(), 1_146_880);

    let initial_payload = RecoveryCapsulePayload::new(files, vec![], placements, vec![], vec![]);

    let t_test_start = std::time::Instant::now();
    let src_db = MetadataDb::open_in_memory(&MetadataConfig::default()).unwrap();
    src_db.hydrate_recovery_capsule(&initial_payload).unwrap();
    let hydrate_ms = t_test_start.elapsed().as_millis();
    drop(initial_payload);

    let publish_cfg = RecoveryPublishConfig {
        target_segment_compressed_bytes: DEFAULT_CAPSULE_SEGMENT_TARGET_BYTES,
        compact_delta_count: 16,
        ..RecoveryPublishConfig::default()
    };
    let pool = PlacementClientPool::new(owner.clone(), network.clone(), workers.clone());

    // 1. Initial publish: Base segments + compact Root Capsule (< 256 KiB)
    let t_pub1 = std::time::Instant::now();
    store_capsule_bytes.store(0, Ordering::Relaxed);
    let seq1 = publish_recovery_capsule_with_config(
        &owner,
        &src_db,
        &network,
        Some(&pool),
        &host_peers,
        0,
        publish_cfg,
    )
    .await
    .unwrap();
    let publish1_ms = t_pub1.elapsed().as_millis();

    let state1 = src_db.load_local_recovery_state().unwrap();
    let root1 = state1.published_root.as_ref().unwrap();
    assert!(!root1.segments.is_empty());
    assert!(
        root1
            .segments
            .iter()
            .all(|s| s.kind == CapsuleSegmentKind::Base)
    );
    let root1_encoded = seal_root_capsule(root1, owner.account(), root1.sequence, 0, [0u8; 32])
        .unwrap()
        .encode();
    assert!(
        root1_encoded.len() < 256 * 1024,
        "Root capsule at 5 TiB must remain < 256 KiB (got {} bytes)",
        root1_encoded.len()
    );

    // 2. Incremental file edit: assert ONLY 1 small Delta segment (14 shards) + Root hits wire
    let edited_file_id = Uuid::from_u128(0x5000_0000_0000_0001);
    store_segment_ops.store(0, Ordering::Relaxed);
    src_db
        .update_file_name(&edited_file_id, "renamed-5tb-dataset-00.bin".into())
        .unwrap();

    let seq2 = publish_recovery_capsule_with_config(
        &owner,
        &src_db,
        &network,
        Some(&pool),
        &host_peers,
        seq1,
        publish_cfg,
    )
    .await
    .unwrap();
    assert_eq!(
        store_segment_ops.load(Ordering::Relaxed),
        TOTAL_SHARDS,
        "Incremental file edit must upload ONLY 1 Delta segment (14 shards)"
    );
    let state2 = src_db.load_local_recovery_state().unwrap();
    let deltas_after_edit: Vec<_> = state2
        .published_root
        .as_ref()
        .unwrap()
        .segments
        .iter()
        .filter(|s| s.kind == CapsuleSegmentKind::Delta)
        .collect();
    assert_eq!(deltas_after_edit.len(), 1);
    assert!(deltas_after_edit[0].compressed_len < 16 * 1024);

    // 3. Apply 15 more edits so delta #16 crosses DEFAULT_CAPSULE_DELTA_COMPACTION_COUNT (= 16)
    // and triggers automatic Base compaction + old placement Delete cleanup.
    let mut last_seq = seq2;
    delete_ops.store(0, Ordering::Relaxed);
    let t_deltas = std::time::Instant::now();
    for round in 2..=16usize {
        src_db
            .update_file_name(
                &edited_file_id,
                format!("compacted-5tb-dataset-00-r{round}.bin"),
            )
            .unwrap();
        last_seq = publish_recovery_capsule_with_config(
            &owner,
            &src_db,
            &network,
            Some(&pool),
            &host_peers,
            last_seq,
            publish_cfg,
        )
        .await
        .unwrap();
    }
    let deltas_and_compact_ms = t_deltas.elapsed().as_millis();
    let state_compacted = src_db.load_local_recovery_state().unwrap();
    let compacted_root = state_compacted.published_root.as_ref().unwrap();
    assert!(
        compacted_root
            .segments
            .iter()
            .all(|s| s.kind == CapsuleSegmentKind::Base),
        "Automatic compaction at delta #16 must collapse all deltas back into Base segments"
    );
    assert!(
        delete_ops.load(Ordering::Relaxed) >= TOTAL_SHARDS * 15,
        "Superseded Base+Delta segment placements must be deleted on hosts"
    );

    // Enforce strict total test disk footprint < 250 MiB across all 20 host directories.
    let disk_footprint = dir_bytes(temp.path());
    assert!(
        disk_footprint < 250 * 1024 * 1024,
        "Total 5 TiB test disk footprint must stay < 250 MiB (actual: {disk_footprint} bytes)"
    );

    // 4. Clean-machine recovery with 6 dead shard hosts per segment (surviving K=8 of N=14).
    dropped_segment_hosts
        .lock()
        .unwrap()
        .extend(host_peers.iter().take(6).copied());

    let t_restore = std::time::Instant::now();
    let clean_db = MetadataDb::open_in_memory(&MetadataConfig::default()).unwrap();
    let (restored_hdr, restored_payload, _) = restore_clean_machine(
        &owner,
        &clean_db,
        &network,
        Some(&host_peers[6..]),
        RecoveryRestoreOptions::default(),
    )
    .await
    .unwrap();
    let restore_ms = t_restore.elapsed().as_millis();
    println!(
        "5 TiB Chunked Capsule Telemetry:\n  hydrate_ms={hydrate_ms}\n  publish1_ms={publish1_ms}\n  deltas_and_compact_ms={deltas_and_compact_ms}\n  restore_ms={restore_ms}\n  base_segments_initial={}\n  root_capsule_bytes={}\n  delta_compressed_bytes={}\n  compacted_base_segments={}\n  total_disk_bytes={}\n  deleted_retired_shards={}",
        root1.segments.len(),
        root1_encoded.len(),
        deltas_after_edit[0].compressed_len,
        compacted_root.segments.len(),
        disk_footprint,
        delete_ops.load(Ordering::Relaxed),
    );
    assert_eq!(restored_hdr.sequence, last_seq);
    assert_eq!(restored_payload.files.len(), files_count);
    assert_eq!(
        restored_payload.placements.len(),
        total_stripes * TOTAL_SHARDS
    );

    let restored_edited = clean_db.get_file(&edited_file_id).unwrap();
    assert_eq!(restored_edited.name, "compacted-5tb-dataset-00-r16.bin");
    assert_eq!(clean_db.list_files().unwrap().len(), files_count);

    drop(pool);
    workers
        .shutdown(std::time::Duration::from_secs(5))
        .await
        .unwrap();
    drop(network);
    let _ = responder.await;
}

#[tokio::test]
async fn recovery_publish_filters_uneligible_peers_fails_over_past_24_and_reports_insufficient_credit_or_hosts()
 {
    use crate::metadata::{ReceiptBinding, placement_store_fingerprint};
    use crate::network::protocol::RemoteError;
    use crate::recovery::segment::RecoveryPublishConfig;

    let now = current_time().unwrap();
    let owner = test_identity(5, now);
    let owner_peer = owner.device_keypair().public().to_peer_id();
    let temp = tempfile::tempdir().unwrap();
    let db = Arc::new(
        MetadataDb::open(
            &temp.path().join("recovery-filter.redb"),
            &Default::default(),
        )
        .unwrap(),
    );

    // Hydrate 1 small file so publish must store a Base segment (14 shards).
    let file_id = Uuid::new_v4();
    let payload = RecoveryCapsulePayload::new(
        vec![crate::recovery::capsule::CapsuleFileEntry {
            manifest: FileManifest {
                storage: FileStorage::Direct,
                profile: StripeProfile::new(64).unwrap(),
                id: file_id,
                name: "capsule.bin".into(),
                size: 1024,
                content_hash: [1u8; 32],
                nonce: [2u8; 24],
                merkle_root: [3u8; 32],
                created_at: now - 10,
                expires_at: None,
            },
        }],
        vec![],
        vec![],
        vec![],
        vec![],
    );
    db.hydrate_recovery_capsule(&payload).unwrap();

    // 32 hosts total: first 18 reject Store with InsufficientCredit, remaining 14 accept!
    let mut mock_hosts: HashMap<PeerId, Arc<InMemMockHost>> = HashMap::new();
    let mut all_peers = Vec::new();
    for idx in 10u16..42u16 {
        let id = test_identity(idx, now);
        let pid = id.device_keypair().public().to_peer_id();
        let admission =
            crate::network::protocol::Admission::new(id.account().account_id(), vec![]).unwrap();
        mock_hosts.insert(
            pid,
            Arc::new(InMemMockHost {
                id,
                admission,
                objects: StdMutex::new(HashMap::new()),
            }),
        );
        all_peers.push(pid);
    }

    // Verify prioritize_replica_candidates_filtered excludes zero-credit pool_closed peers and does not truncate at 24.
    let zero_storage: HashSet<PeerId> = [all_peers[0]].into_iter().collect();
    let pool_closed: HashSet<PeerId> = [all_peers[1], all_peers[2]].into_iter().collect();
    db.update_bilateral_ledger(
        mock_hosts[&all_peers[1]].id.account().account_id(),
        now,
        |l| {
            l.balance_byte_seconds = 10_000;
        },
    )
    .unwrap();
    db.record_partner_route_hint(
        mock_hosts[&all_peers[1]].id.account().account_id(),
        &all_peers[1].to_bytes(),
        &[],
        now,
    )
    .unwrap();
    let ordered = super::super::prioritize_replica_candidates_filtered(
        &owner,
        &db,
        &all_peers,
        &zero_storage,
        &pool_closed,
    );
    assert!(
        !ordered.contains(&all_peers[0]),
        "zero-storage peer must be excluded"
    );
    assert!(
        ordered.contains(&all_peers[1]),
        "pool-closed peer with positive credit must stay eligible"
    );
    assert!(
        !ordered.contains(&all_peers[2]),
        "pool-closed peer without credit must be excluded"
    );
    assert_eq!(ordered.len(), 30, "must keep overflow candidates past 24");

    // Now test publish failover past 24: give host_peers[0..18] InsufficientCredit rejections,
    // leaving 14 healthy hosts across overflow indices 18..32.
    let credit_rejected: Arc<HashSet<PeerId>> =
        Arc::new(all_peers.iter().take(18).copied().collect());
    let mock_hosts = Arc::new(mock_hosts);
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<NetworkCommand>(128);
    let network = NetworkHandle { cmd_tx };

    let server_hosts = mock_hosts.clone();
    let server_rejected = credit_rejected.clone();
    let server_owner = owner.clone();
    let responder = tokio::spawn(async move {
        while let Some(cmd) = cmd_rx.recv().await {
            if let NetworkCommand::GetZeroStoragePeers { response }
            | NetworkCommand::GetPoolClosedPeers { response } = cmd
            {
                let _ = response.send(HashSet::new());
            } else if let NetworkCommand::ConnectPlacementPeer { response, .. } = cmd {
                let _ = response.send(Ok(()));
            } else if let NetworkCommand::PlacementAddresses { response, .. } = cmd {
                let _ = response.send(Vec::new());
            } else if let NetworkCommand::Placement {
                peer,
                request,
                response,
                ..
            } = cmd
            {
                let host = server_hosts[&peer].clone();
                let ts = current_time().unwrap_or(now);
                let reply = match &request.control.body {
                    RequestOperation::Hello => {
                        let ch = host
                            .admission
                            .hello(&request.control, owner_peer, ts)
                            .unwrap();
                        Response::signed(
                            &host.id,
                            &request.control,
                            ch.session,
                            ResponseOperation::Challenge { challenge: ch },
                            vec![],
                            ts,
                        )
                        .unwrap()
                    }
                    RequestOperation::Prove { .. } => {
                        let exp = host
                            .admission
                            .prove(&request.control, owner_peer, ts)
                            .unwrap();
                        Response::signed(
                            &host.id,
                            &request.control,
                            request.control.auth.session,
                            ResponseOperation::Ready {
                                expires_at: exp,
                                pool_open: Some(!server_rejected.contains(&peer)),
                            },
                            vec![],
                            ts,
                        )
                        .unwrap()
                    }
                    RequestOperation::Store { .. } if server_rejected.contains(&peer) => {
                        Response::signed(
                            &host.id,
                            &request.control,
                            request.control.auth.session,
                            ResponseOperation::Error {
                                code: RemoteError::InsufficientCredit,
                            },
                            vec![],
                            ts,
                        )
                        .unwrap()
                    }
                    RequestOperation::Store {
                        placement,
                        length,
                        digest,
                        sealed_root,
                        ..
                    } => {
                        let payload = request.payload.unwrap();
                        let permit = host.admission.admit(&request.control, ts).unwrap();
                        let obj = host
                            .admission
                            .admit_sealed(
                                &permit,
                                owner_peer,
                                *placement,
                                *length,
                                *sealed_root,
                                payload,
                                ts,
                            )
                            .unwrap();
                        let receipt = StorageReceipt::sign(
                            ReceiptBinding {
                                placement_id: *placement,
                                owner_account_id: server_owner.account().account_id(),
                                storage_recipient_public_key: server_owner
                                    .account()
                                    .storage_recipient_public(),
                                source_size: *length,
                                sealed_size: obj.sealed_bytes().len() as u64,
                                sealed_root: obj.sealed_root(),
                                sealed_audit_root: obj.sealed_audit_root(),
                                store_fingerprint: placement_store_fingerprint(
                                    *placement,
                                    server_owner.account().account_id(),
                                    server_owner.account().storage_recipient_public(),
                                    *length,
                                    *digest,
                                ),
                            },
                            ts,
                            host.id.certificate(),
                            host.id.device_keypair(),
                        )
                        .unwrap();
                        host.objects
                            .lock()
                            .unwrap()
                            .insert(*placement, (receipt.clone(), obj.sealed_bytes().to_vec()));
                        Response::signed(
                            &host.id,
                            &request.control,
                            request.control.auth.session,
                            ResponseOperation::Stored { receipt },
                            vec![],
                            ts,
                        )
                        .unwrap()
                    }
                    RequestOperation::Get { placement } => {
                        let entry = host.objects.lock().unwrap().get(placement).cloned();
                        match entry {
                            Some((receipt, sealed_bytes)) => Response::signed(
                                &host.id,
                                &request.control,
                                request.control.auth.session,
                                ResponseOperation::Found { receipt },
                                sealed_bytes,
                                ts,
                            )
                            .unwrap(),
                            None => Response::signed(
                                &host.id,
                                &request.control,
                                request.control.auth.session,
                                ResponseOperation::Error {
                                    code: RemoteError::NotFound,
                                },
                                vec![],
                                ts,
                            )
                            .unwrap(),
                        }
                    }
                    RequestOperation::StoreCapsule { locator, .. } => Response::signed(
                        &host.id,
                        &request.control,
                        request.control.auth.session,
                        ResponseOperation::CapsuleStored { locator: *locator },
                        vec![],
                        ts,
                    )
                    .unwrap(),
                    _ => Response::signed(
                        &host.id,
                        &request.control,
                        request.control.auth.session,
                        ResponseOperation::Error {
                            code: RemoteError::InvalidRequest,
                        },
                        vec![],
                        ts,
                    )
                    .unwrap(),
                };
                let _ = response.send(Ok(reply));
            }
        }
    });

    let workers = WorkerSet::new(CancellationToken::new());
    let pool = PlacementClientPool::new(owner.clone(), network.clone(), workers.clone());
    let seq = publish_recovery_capsule_with_config(
        &owner,
        &db,
        &network,
        Some(&pool),
        &all_peers,
        0,
        RecoveryPublishConfig::default(),
    )
    .await
    .unwrap();
    assert!(seq >= 1);

    // With only 12 remaining healthy hosts (< 14), a delta publish must return InsufficientCreditOrHosts.
    db.update_file_name(&file_id, "capsule2.bin".into())
        .unwrap();
    let err = publish_recovery_capsule_with_config(
        &owner,
        &db,
        &network,
        Some(&pool),
        &all_peers[..30],
        seq,
        RecoveryPublishConfig::default(),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            err,
            crate::recovery::RecoveryError::InsufficientCreditOrHosts { .. }
        ),
        "expected InsufficientCreditOrHosts, got {err:?}"
    );

    drop(pool);
    workers
        .shutdown(std::time::Duration::from_secs(2))
        .await
        .unwrap();
    drop(network);
    let _ = responder.await;
}
