//! Unit tests for controller module.

use super::error::ControllerError;

#[test]
fn test_controller_error_display() {
    let err = ControllerError::InsufficientPeers {
        needed: 14,
        have: 5,
    };
    assert!(err.to_string().contains("14"));
    assert!(err.to_string().contains("5"));
}

#[test]
fn test_quota_error() {
    let err = ControllerError::QuotaExceeded {
        current_gb: 9.5,
        max_gb: 10,
    };
    assert!(err.to_string().contains("9.50"));
}

#[tokio::test]
async fn local_command_pipe_closure_ends_distribution_without_remote_retries() {
    use crate::{
        config::BackditConfig,
        metadata::MetadataDb,
        network::{NetworkCommand, NetworkHandle},
        runtime_config::RuntimeConfig,
        storage::OwnedShardStore,
    };
    use std::{sync::Arc, time::Duration};
    let dir = tempfile::tempdir().unwrap();
    let mut config = BackditConfig::default();
    config.storage.data_dir = dir.path().join("data");
    config.storage.chunks_dir = dir.path().join("data/chunks");
    let db =
        Arc::new(MetadataDb::open(&dir.path().join("metadata.redb"), &config.metadata).unwrap());
    let owner = Arc::new(RuntimeConfig::new(config, &dir.path().join("config.toml")).unwrap());
    let identity = Arc::new(
        crate::identity::IdentityBundle::from_mnemonic(
            &crate::identity::generate_mnemonic().unwrap(),
            crate::common::time::unix_timestamp().unwrap(),
        )
        .unwrap(),
    );
    let remote_peer = libp2p::identity::Keypair::generate_ed25519()
        .public()
        .to_peer_id();
    let (commands, mut incoming) = tokio::sync::mpsc::channel(32);
    let network = NetworkHandle { cmd_tx: commands };
    let mock = tokio::spawn(async move {
        while let Some(command) = incoming.recv().await {
            match command {
                NetworkCommand::ConnectPlacementPeer { response, .. } => {
                    let _ = response.send(Ok(()));
                }
                NetworkCommand::Placement { response, .. } => {
                    // The node stops while a request is pending: command and
                    // reply channels close, without any remote refusal.
                    drop(response);
                    break;
                }
                other => panic!("unexpected command: {other:?}"),
            }
        }
    });
    let controller = super::Controller::new(
        network,
        db.clone(),
        Arc::new(
            OwnedShardStore::open(
                dir.path().join("owned"),
                crate::workers::WorkerSet::new(tokio_util::sync::CancellationToken::new()),
            )
            .await
            .unwrap(),
        ),
        owner,
        identity,
        crate::workers::WorkerSet::new(tokio_util::sync::CancellationToken::new()),
    );
    let bytes: Arc<[u8]> = Arc::from(b"shutdown regression".as_slice());
    use sha2::{Digest, Sha256};
    let remote_account =
        crate::account::AccountKeys::from_mnemonic(&crate::identity::generate_mnemonic().unwrap())
            .unwrap()
            .account_id();
    let journal = controller
        .owner_transfers()
        .prepare_store(super::placements::OwnerPlacementIntent {
            file_id: uuid::Uuid::new_v4(),
            file_version_id: uuid::Uuid::new_v4(),
            chunk_index: 0,
            shard_index: 0,
            source_size: bytes.len() as u64,
            source_hash: Sha256::digest(&bytes).into(),
            host: crate::metadata::PlacementHost {
                account_id: remote_account,
                device_peer_id: remote_peer.to_bytes(),
                addresses: vec![],
            },
            kind: crate::metadata::JournalKind::Upload,
        })
        .await
        .unwrap();
    let result = tokio::time::timeout(
        Duration::from_secs(1),
        controller.owner_transfers().apply_store(journal, bytes),
    )
    .await
    .unwrap();
    assert!(matches!(
        controller
            .handle_store_request([0; 32], b"malicious remote plaintext".to_vec())
            .await,
        Err(ControllerError::Network(
            crate::network::NetworkError::Protocol(_)
        ))
    ));
    assert!(controller.shard_store.list_all().await.unwrap().is_empty());
    mock.await.unwrap();
    assert!(matches!(
        result,
        Err(ControllerError::Network(
            crate::network::NetworkError::ChannelClosed
        ))
    ));
    assert_eq!(
        db.get_journal(journal).unwrap().unwrap().state,
        crate::metadata::JournalState::Applying
    );
    assert!(db.get_peer(&remote_peer.to_bytes()).unwrap().is_none());
    db.shutdown().unwrap();
}

#[tokio::test]
async fn test_controller_file_health_and_repair_workflow() {
    use crate::{
        config::BackditConfig, metadata::MetadataDb, network::NetworkHandle,
        runtime_config::RuntimeConfig, storage::OwnedShardStore,
    };
    use std::sync::Arc;

    let dir = tempfile::tempdir().unwrap();
    let mut config = BackditConfig::default();
    config.storage.data_dir = dir.path().join("data");
    config.storage.chunks_dir = dir.path().join("data/chunks");
    let db =
        Arc::new(MetadataDb::open(&dir.path().join("metadata.redb"), &config.metadata).unwrap());
    let owner = Arc::new(RuntimeConfig::new(config, &dir.path().join("config.toml")).unwrap());
    let identity = Arc::new(
        crate::identity::IdentityBundle::from_mnemonic(
            &crate::identity::generate_mnemonic().unwrap(),
            crate::common::time::unix_timestamp().unwrap(),
        )
        .unwrap(),
    );
    let (commands, incoming) = tokio::sync::mpsc::channel(32);
    drop(incoming);
    let network = NetworkHandle { cmd_tx: commands };
    let controller = super::Controller::new(
        network,
        db.clone(),
        Arc::new(
            OwnedShardStore::open(
                dir.path().join("owned"),
                crate::workers::WorkerSet::new(tokio_util::sync::CancellationToken::new()),
            )
            .await
            .unwrap(),
        ),
        owner,
        identity.clone(),
        crate::workers::WorkerSet::new(tokio_util::sync::CancellationToken::new()),
    );

    let (key, _committed) = crate::metadata::tests::repair_metadata_fixture(&db);

    let health = controller.get_file_health(&key.file).await.unwrap();
    assert!(matches!(
        health,
        super::repair::FileHealth::Healthy
            | super::repair::FileHealth::Degraded { .. }
            | super::repair::FileHealth::Critical { .. }
    ));

    let repair_result = controller.repair_stripe(key).await;
    assert!(matches!(
        repair_result,
        Err(ControllerError::DownloadFailed { .. })
    ));

    db.shutdown().unwrap();
}

#[tokio::test]
async fn distribute_shards_fails_over_on_insufficient_credit_and_aborts_stale_journal() {
    use crate::{
        config::{BackditConfig, TOTAL_SHARDS},
        metadata::{
            BackupPolicy, JournalKind, JournalState, MetadataDb, PlacementState, StripeProfile,
        },
        network::{
            NetworkCommand, NetworkHandle,
            protocol::{
                Admission, HostEndpoint, RemoteError, RequestOperation, Response,
                ResponseOperation, wire::current_time,
            },
        },
        runtime_config::RuntimeConfig,
        storage::{HostedObjectStore, OwnedShardStore},
        vault::ChunkManifest,
    };
    use sha2::{Digest, Sha256};
    use std::{collections::HashMap, sync::Arc};

    let dir = tempfile::tempdir().unwrap();
    let mut cfg = BackditConfig::default();
    cfg.storage.data_dir = dir.path().join("data");
    cfg.storage.chunks_dir = dir.path().join("data/chunks");
    cfg.network.allow_local_peers = Some(true);
    let db = Arc::new(MetadataDb::open(&dir.path().join("meta.redb"), &cfg.metadata).unwrap());
    let runtime_cfg = Arc::new(RuntimeConfig::new(cfg, &dir.path().join("config.toml")).unwrap());
    let now = current_time().unwrap();
    let owner = Arc::new(
        crate::identity::IdentityBundle::from_mnemonic(
            &bip39::Mnemonic::from_entropy(&[41u8; 32]).unwrap(),
            now - 10,
        )
        .unwrap(),
    );
    let owner_peer = owner.device_keypair().public().to_peer_id();
    let workers = crate::workers::WorkerSet::new(tokio_util::sync::CancellationToken::new());

    // Build 15 real HostServices; host 0 rejects Store with InsufficientCredit, hosts 1..15 succeed.
    let mut host_services = HashMap::new();
    let mut host_endpoints = Vec::new();
    let mut rejected_peer = None;
    for i in 0..15u8 {
        let host_id = Arc::new(
            crate::identity::IdentityBundle::from_mnemonic(
                &bip39::Mnemonic::from_entropy(&[100 + i; 32]).unwrap(),
                now - 10,
            )
            .unwrap(),
        );
        let pid = host_id.device_keypair().public().to_peer_id();
        if i == 0 {
            rejected_peer = Some(pid);
        }
        let h_dir = dir.path().join(format!("h_{i}"));
        let h_cfg = Arc::new(
            RuntimeConfig::new(BackditConfig::default(), &h_dir.join("config.toml")).unwrap(),
        );
        let h_db = Arc::new(MetadataDb::open(&h_dir.join("m.redb"), &Default::default()).unwrap());
        let objects = HostedObjectStore::open(h_dir.join("obj"), h_cfg, workers.clone())
            .await
            .unwrap();
        let svc = crate::network::protocol::HostService::open(
            host_id.clone(),
            h_db,
            objects,
            workers.clone(),
        )
        .await
        .unwrap();
        host_endpoints.push(HostEndpoint {
            account: host_id.account().account_id(),
            peer: pid,
        });
        host_services.insert(pid, (host_id, svc));
    }
    let rejected_peer = rejected_peer.unwrap();
    // Ensure rejected_peer ranks inside the initial 14 candidates so failover is deterministic
    // rather than depending on random equal-priority shuffling across 15 hosts.
    let rejected_stats = crate::metadata::PeerStats {
        successful_audits: 5,
        ..Default::default()
    };
    db.put_peer(&rejected_peer.to_bytes(), &rejected_stats)
        .unwrap();
    let peers_list: Vec<_> = host_endpoints.iter().map(|e| e.peer).collect();
    let (cmd_tx, mut cmd_rx) = tokio::sync::mpsc::channel::<NetworkCommand>(128);
    let network = NetworkHandle { cmd_tx };

    let resp_handle = tokio::spawn(async move {
        while let Some(cmd) = cmd_rx.recv().await {
            match cmd {
                NetworkCommand::LocalPeerId { response } => {
                    let _ = response.send(owner_peer);
                }
                NetworkCommand::GetConnectedPeers { response } => {
                    let _ = response.send(peers_list.clone());
                }
                NetworkCommand::GetZeroStoragePeers { response }
                | NetworkCommand::GetPoolClosedPeers { response } => {
                    let _ = response.send(Default::default());
                }
                NetworkCommand::ConnectPlacementPeer { response, .. } => {
                    let _ = response.send(Ok(()));
                }
                NetworkCommand::PlacementAddresses { response, .. } => {
                    let _ = response.send(Vec::new());
                }
                NetworkCommand::PlacementAddressesBatch { response, .. } => {
                    let _ = response.send(HashMap::new());
                }
                NetworkCommand::ObservedPeerEndpointsBatch { peers, response } => {
                    let mut map = HashMap::new();
                    for (idx, p) in peers.into_iter().enumerate() {
                        map.insert(p, vec![format!("/ip4/10.{}.10.1/tcp/9010", idx + 1)]);
                    }
                    let _ = response.send(map);
                }
                NetworkCommand::Placement {
                    peer,
                    request,
                    response,
                    ..
                } => {
                    let Some((host_id, svc)) = host_services.get(&peer) else {
                        let _ = response.send(Err(crate::network::NetworkError::PeerUnreachable(
                            "missing".into(),
                        )));
                        continue;
                    };
                    if peer == rejected_peer
                        && matches!(request.control.body, RequestOperation::Store { .. })
                    {
                        let ts = current_time().unwrap_or(now);
                        let reply = Response::signed(
                            host_id,
                            &request.control,
                            request.control.auth.session,
                            ResponseOperation::Error {
                                code: RemoteError::InsufficientCredit,
                            },
                            vec![],
                            ts,
                        )
                        .unwrap();
                        let _ = response.send(Ok(reply));
                        continue;
                    }
                    let svc = svc.clone();
                    tokio::spawn(async move {
                        let mut buf = futures::io::Cursor::new(Vec::new());
                        crate::network::protocol::PlacementCodec::default()
                            .write_request(&mut buf, *request)
                            .await
                            .unwrap();
                        let decoded = crate::network::protocol::PlacementCodec::with_admission(
                            svc.admission(),
                        )
                        .read_request(&mut futures::io::Cursor::new(buf.into_inner()))
                        .await
                        .unwrap();
                        let reply = svc.handle(decoded, owner_peer).await.unwrap();
                        let _ = response.send(Ok(reply));
                    });
                }
                _ => {}
            }
        }
    });

    let controller = super::Controller::new(
        network.clone(),
        db.clone(),
        Arc::new(
            OwnedShardStore::open(dir.path().join("owned"), workers.clone())
                .await
                .unwrap(),
        ),
        runtime_cfg,
        owner.clone(),
        workers.clone(),
    );

    let file_id = uuid::Uuid::new_v4();
    let version_id = uuid::Uuid::new_v4();
    let profile = StripeProfile::new(64).unwrap();
    let intent = crate::metadata::BackupIntent {
        file_id,
        file_version_id: version_id,
        owner_account_id: owner.account().account_id(),
        source_size: 1024,
        source_hash: [1u8; 32],
        nonce: [2u8; 24],
        profile,
        policy: BackupPolicy::IndependentHosts,
        created_at: now,
    };
    let transfer = crate::metadata::TransferProgress {
        id: file_id,
        file_id: Some(file_id),
        file_name: "failover.bin".into(),
        file_size: 1024,
        total_chunks: 1,
        chunks_completed: 0,
        bytes_transferred: 0,
        direction: crate::metadata::TransferDirection::Upload,
        status: crate::metadata::TransferStatus::InProgress,
        error: None,
        source_path: None,
        nonce: Some(intent.nonce),
        content_hash: Some(intent.source_hash),
        started_at: now,
        updated_at: now,
    };
    db.begin_backup(&intent, &transfer).unwrap();

    let shards: Vec<crate::vault::Shard> = (0..TOTAL_SHARDS)
        .map(|i| crate::vault::Shard {
            chunk_index: 0,
            shard_index: i as u8,
            data: vec![i as u8 + 1; 256],
        })
        .collect();
    let shard_hashes: Vec<[u8; 32]> = shards
        .iter()
        .map(|s| Sha256::digest(&s.data).into())
        .collect();
    let manifest = ChunkManifest {
        chunk_index: 0,
        shard_hashes,
        data_len: 1024,
    };
    let permit = Arc::new(
        controller
            .stripe_budget
            .clone()
            .acquire_owned()
            .await
            .unwrap(),
    );
    let mut verified_pool = Vec::new();
    let committed = controller
        .distribute_shards(shards, &manifest, &intent, permit, &mut verified_pool, None)
        .await
        .unwrap();
    assert_eq!(committed, TOTAL_SHARDS);
    assert!(
        controller
            .placement_clients()
            .insufficient_credit_peers()
            .contains(&rejected_peer)
    );
    assert!(db.unfinished_journals().unwrap().is_empty());

    let committed_hosts: Vec<_> = db
        .placements_for_chunk(file_id, version_id, 0)
        .unwrap()
        .into_iter()
        .filter(|(_, p)| p.state == PlacementState::Committed)
        .map(|(_, p)| p.host.unwrap().account_id)
        .collect();
    assert_eq!(committed_hosts.len(), TOTAL_SHARDS);
    let _ = (
        Admission::new,
        JournalKind::Upload,
        JournalState::RolledBack,
    );

    drop(controller);
    drop(network);
    let _ = workers.shutdown(std::time::Duration::from_secs(2)).await;
    let _ = resp_handle.await;
    db.shutdown().unwrap();
}

#[test]
fn repair_failure_classifier_separates_remote_failures_from_local_pressure() {
    use super::repair::execute::is_remote_repair_failure;

    assert!(is_remote_repair_failure(
        &ControllerError::InsufficientPeers { needed: 3, have: 1 }
    ));
    assert!(is_remote_repair_failure(&ControllerError::DownloadFailed {
        chunk_index: 0,
        fetched: 5,
        needed: 8,
    }));
    assert!(is_remote_repair_failure(&ControllerError::Network(
        crate::network::NetworkError::PlacementRejected(
            crate::network::protocol::RemoteError::InsufficientCredit,
        )
    )));
    assert!(is_remote_repair_failure(&ControllerError::Network(
        crate::network::NetworkError::PeerUnreachable("timeout".into())
    )));
    assert!(!is_remote_repair_failure(&ControllerError::Internal(
        "local repair bandwidth saturated".into()
    )));
}

#[tokio::test]
async fn resume_upload_marks_missing_local_source_as_failed() {
    use crate::{
        config::BackditConfig,
        metadata::{MetadataDb, TransferDirection, TransferProgress, TransferStatus},
        network::NetworkHandle,
        runtime_config::RuntimeConfig,
        storage::OwnedShardStore,
    };
    use std::sync::Arc;

    let dir = tempfile::tempdir().unwrap();
    let mut config = BackditConfig::default();
    config.storage.data_dir = dir.path().join("data");
    config.storage.chunks_dir = dir.path().join("data/chunks");
    let db =
        Arc::new(MetadataDb::open(&dir.path().join("metadata.redb"), &config.metadata).unwrap());
    let owner = Arc::new(RuntimeConfig::new(config, &dir.path().join("config.toml")).unwrap());
    let identity = Arc::new(
        crate::identity::IdentityBundle::from_mnemonic(
            &crate::identity::generate_mnemonic().unwrap(),
            crate::common::time::unix_timestamp().unwrap(),
        )
        .unwrap(),
    );
    let (tx, _rx) = tokio::sync::mpsc::channel(8);
    let network = NetworkHandle { cmd_tx: tx };
    let workers = crate::workers::WorkerSet::new(tokio_util::sync::CancellationToken::new());
    let controller = super::Controller::new(
        network,
        db.clone(),
        Arc::new(
            OwnedShardStore::open(dir.path().join("owned"), workers.clone())
                .await
                .unwrap(),
        ),
        owner,
        identity,
        workers.clone(),
    );

    let transfer_id = uuid::Uuid::new_v4();
    let missing_path = dir.path().join("deleted_before_resume.bin");
    let now = crate::common::time::unix_timestamp().unwrap();
    let intent = crate::metadata::BackupIntent {
        file_id: transfer_id,
        file_version_id: uuid::Uuid::new_v4(),
        owner_account_id: controller.owner_transfers.account_id(),
        source_size: 4096,
        source_hash: [6u8; 32],
        nonce: [5u8; 24],
        profile: crate::metadata::StripeProfile::default(),
        policy: crate::metadata::BackupPolicy::IndependentHosts,
        created_at: now,
    };
    let mut progress = TransferProgress {
        id: transfer_id,
        file_id: Some(transfer_id),
        file_name: "deleted_before_resume.bin".into(),
        file_size: 4096,
        total_chunks: 1,
        chunks_completed: 0,
        bytes_transferred: 0,
        direction: TransferDirection::Upload,
        status: TransferStatus::InProgress,
        error: None,
        source_path: Some(missing_path.to_string_lossy().into_owned()),
        nonce: Some(intent.nonce),
        content_hash: Some(intent.source_hash),
        started_at: now,
        updated_at: now,
    };
    db.begin_backup(&intent, &progress).unwrap();
    progress.status = TransferStatus::Paused;
    db.put_transfer(&progress).unwrap();

    let err = controller.resume_upload(transfer_id).await.unwrap_err();
    assert!(matches!(err, ControllerError::FileNotFound { .. }));
    let updated = db.get_transfer(&transfer_id).unwrap().unwrap();
    assert_eq!(updated.status, TransferStatus::Failed);
    assert_eq!(
        updated.error.as_deref(),
        Some("Local source file no longer exists")
    );
    assert!(controller.list_resumable_uploads().unwrap().is_empty());

    drop(controller);
    let _ = workers.shutdown(std::time::Duration::from_secs(2)).await;
    db.shutdown().unwrap();
}

#[tokio::test]
async fn cancel_transfer_cleans_up_paused_upload_intent_and_record() {
    use crate::{
        config::BackditConfig,
        metadata::{MetadataDb, TransferDirection, TransferProgress, TransferStatus},
        network::NetworkHandle,
        runtime_config::RuntimeConfig,
        storage::OwnedShardStore,
    };
    use std::sync::Arc;

    let dir = tempfile::tempdir().unwrap();
    let mut config = BackditConfig::default();
    config.storage.data_dir = dir.path().join("data");
    config.storage.chunks_dir = dir.path().join("data/chunks");
    let db = Arc::new(MetadataDb::open(&dir.path().join("meta.redb"), &config.metadata).unwrap());
    let owner = Arc::new(RuntimeConfig::new(config, &dir.path().join("config.toml")).unwrap());
    let identity = Arc::new(
        crate::identity::IdentityBundle::from_mnemonic(
            &crate::identity::generate_mnemonic().unwrap(),
            crate::common::time::unix_timestamp().unwrap(),
        )
        .unwrap(),
    );
    let (tx, _rx) = tokio::sync::mpsc::channel(8);
    let network = NetworkHandle { cmd_tx: tx };
    let workers = crate::workers::WorkerSet::new(tokio_util::sync::CancellationToken::new());
    let controller = super::Controller::new(
        network,
        db.clone(),
        Arc::new(
            OwnedShardStore::open(dir.path().join("owned"), workers.clone())
                .await
                .unwrap(),
        ),
        owner,
        identity.clone(),
        workers.clone(),
    );

    let file_id = uuid::Uuid::new_v4();
    let transfer_id = uuid::Uuid::new_v4();
    let now = crate::common::time::unix_timestamp().unwrap();
    let intent = crate::metadata::BackupIntent {
        file_id,
        file_version_id: uuid::Uuid::new_v4(),
        owner_account_id: controller.owner_transfers.account_id(),
        source_size: 4096,
        source_hash: [7u8; 32],
        nonce: [9u8; 24],
        profile: crate::metadata::StripeProfile::default(),
        policy: crate::metadata::BackupPolicy::IndependentHosts,
        created_at: now,
    };
    let mut progress = TransferProgress {
        id: transfer_id,
        file_id: Some(file_id),
        file_name: "paused_upload.bin".into(),
        file_size: 4096,
        total_chunks: 1,
        chunks_completed: 0,
        bytes_transferred: 0,
        direction: TransferDirection::Upload,
        status: TransferStatus::InProgress,
        error: None,
        source_path: Some(
            dir.path()
                .join("paused_upload.bin")
                .to_string_lossy()
                .into_owned(),
        ),
        nonce: Some(intent.nonce),
        content_hash: Some(intent.source_hash),
        started_at: now,
        updated_at: now,
    };
    db.begin_backup(&intent, &progress).unwrap();
    progress.status = TransferStatus::Paused;
    progress.error = Some("Backup interrupted; resume requires the original source.".into());
    db.put_transfer(&progress).unwrap();
    db.set_local_source_path(&file_id, &dir.path().join("paused_upload.bin"))
        .unwrap();

    controller.cancel_transfer(transfer_id).await.unwrap();

    assert!(db.get_transfer(&transfer_id).unwrap().is_none());
    assert!(db.is_backup_deleting(file_id).unwrap());
    assert!(db.get_local_source_path(&file_id).unwrap().is_none());

    let msg = crate::controller::upload::pause_message_for_error(
        &ControllerError::InsufficientCredit {
            needed: 14,
            eligible: 13,
            credit_limited: 7,
        },
        true,
    );
    assert!(msg.to_lowercase().contains("insufficient storage credit"));

    drop(controller);
    let _ = workers.shutdown(std::time::Duration::from_secs(2)).await;
    db.shutdown().unwrap();
}
