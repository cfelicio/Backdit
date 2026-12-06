use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_large_stripes_restore_across_restart_and_reject_profile_changes() {
    use rand::{Rng, SeedableRng};
    tokio::time::timeout(Duration::from_secs(180), async {
        let started = std::time::Instant::now();
        let checkpoint = |stage| {
            eprintln!(
                "phase7-large: {stage} at {:.2}s",
                started.elapsed().as_secs_f64()
            )
        };
        let host = Disk::new(132).launch(true).await;
        let owner = private_owner_disk(133, &host).launch(true).await;
        // Allow large unbacked 2-stripe (~112 MiB) upload to this single test host via trusted quota.
        host.disk
            .config
            .update(|cfg| {
                cfg.economy
                    .trusted_accounts
                    .push(crate::config::TrustedAccountQuota {
                        account_id: owner.endpoint().account.to_string(),
                        label: "large-stripe-test".to_string(),
                        max_hosted_gb: 2,
                        gc_exempt: true,
                    });
                Ok(())
            })
            .unwrap();
        owner_pool(&owner, &host)
            .await
            .discover(host.peer())
            .await
            .unwrap();
        let controller = file_controller(&owner).await;
        let profile = crate::metadata::StripeProfile::default();
        let mut source = vec![0; profile.stripe_bytes as usize + 37];
        rand::rngs::StdRng::seed_from_u64(0x53545249504537).fill_bytes(&mut source);
        let input = owner.disk.temp.path().join("large-stripes.bin");
        tokio::fs::write(&input, &source).await.unwrap();
        let held = controller.test_hold_stripe(profile).await;
        let worker = controller.clone();
        let path = input.clone();
        let call = tokio::spawn(async move { worker.upload_file(path).await });
        let transfer = tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                if let Some(transfer) = owner.db.list_active_transfers().unwrap().into_iter().next()
                {
                    break transfer;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(host.objects.usage().await.unwrap().object_count, 0);
        call.abort();
        assert!(call.await.unwrap_err().is_cancelled());
        drop(held);
        checkpoint("upload starting");
        let file = controller.resume_upload(transfer.id).await.unwrap();
        checkpoint("upload finished");
        let upload_stats = owner
            .network
            .handle
            .placement_transport_stats()
            .await
            .unwrap();
        assert_eq!(upload_stats.outbound_streams, 1, "{upload_stats:?}");
        eprintln!("stream-large: upload {upload_stats:?}");
        let manifest = owner.db.get_file(&file).unwrap();
        assert_eq!(manifest.profile, profile);
        assert_eq!(host.objects.usage().await.unwrap().object_count, 28);
        let intent = owner.db.get_backup_intent(file).unwrap().unwrap();
        let rows = owner
            .db
            .placements_for_chunk(file, intent.file_version_id, 0)
            .unwrap();
        assert!(rows[0].1.source_size * crate::config::ERASURE_K as u64 > 64 * 1024 * 1024);
        // Existing immutable intent prevents silently reinterpreting this source.
        let mut altered = manifest.clone();
        altered.profile = crate::metadata::StripeProfile::new(16).unwrap();
        assert!(matches!(
            controller.fetch_and_reconstruct_chunk(&altered, 0).await,
            Err(crate::controller::ControllerError::Identity(_))
        ));
        drop(controller);
        let owner = owner.stop().await.launch(true).await;
        checkpoint("owner restarted");
        let controller = file_controller(&owner).await;
        assert!(controller.shard_store.list_all().await.unwrap().is_empty());
        let output = owner.disk.temp.path().join("large-restored.bin");
        controller
            .download_file(file, output.clone())
            .await
            .unwrap();
        checkpoint("restore finished");
        assert_eq!(tokio::fs::read(output).await.unwrap(), source);
        let facts = controller
            .observe_file_durability(file, source.len() as u64)
            .await
            .unwrap();
        checkpoint("health finished");
        assert_eq!(facts.total_chunks, 2);
        assert_eq!(facts.total_shards, 28);
        assert_eq!(facts.min_independent_hosts, Some(1));
        assert_eq!(
            facts.state,
            crate::controller::durability::DurabilityState::Degraded
        );
        controller.delete_file_from_network(file).await.unwrap();
        checkpoint("delete finished");
        let restore_stats = owner
            .network
            .handle
            .placement_transport_stats()
            .await
            .unwrap();
        assert_eq!(restore_stats.outbound_streams, 1, "{restore_stats:?}");
        eprintln!("stream-large: restart/restore/health/delete {restore_stats:?}");
        assert_eq!(host.objects.usage().await.unwrap().object_count, 0);
        drop(controller);
        owner.stop().await;
        host.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn production_file_same_account_devices_cannot_satisfy_public_host_diversity() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let host = Disk::new(116).launch(false).await;
        let second = Disk::new(116).launch(false).await;
        assert_ne!(host.peer(), second.peer());
        assert_eq!(host.endpoint().account, second.endpoint().account);
        let owner = Disk::new(122).launch(false).await;
        for target in [&host, &second] {
            owner_pool(&owner, target)
                .await
                .discover(target.peer())
                .await
                .unwrap();
        }
        assert!(
            owner
                .disk
                .config
                .update(|config| {
                    config.network.allow_degraded_backups = true;
                    Ok(())
                })
                .is_err()
        );
        // Disable alpha degraded open-mesh mode to verify strict 14-host fault isolation.
        owner
            .disk
            .config
            .update(|config| {
                config.network.allow_degraded_open_mesh = false;
                Ok(())
            })
            .unwrap();
        let controller = file_controller(&owner).await;
        let input = owner.disk.temp.path().join("insufficient.bin");
        tokio::fs::write(
            &input,
            b"two devices are still one independent host account",
        )
        .await
        .unwrap();
        assert!(matches!(
            controller.upload_file(input).await,
            Err(crate::controller::ControllerError::InsufficientPeers {
                needed: 14,
                have: 1
            } | crate::controller::ControllerError::InsufficientPeersWithBreakdown {
                needed: 14,
                have: 1,
                ..
            })
        ));
        assert!(owner.db.list_files().unwrap().is_empty());
        assert_eq!(host.objects.usage().await.unwrap().object_count, 0);
        assert_eq!(second.objects.usage().await.unwrap().object_count, 0);
        assert_eq!(
            controller.list_resumable_uploads().unwrap()[0].status,
            crate::metadata::TransferStatus::Paused
        );
        drop(controller);
        owner.stop().await;
        host.stop().await;
        second.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn production_owner_journal_verifies_source_before_commit_and_authorized_delete() {
    use crate::{
        controller::placements::OwnerTransfers,
        metadata::{JournalState, PlacementState},
    };
    tokio::time::timeout(Duration::from_secs(30), async {
        let host = Disk::new(68).launch(true).await;
        let owner = Disk::new(34).launch(true).await;
        let pool = owner_pool(&owner, &host).await;
        let (first, second) = tokio::join!(pool.discover(host.peer()), pool.discover(host.peer()));
        let first = first.unwrap();
        assert!(Arc::ptr_eq(&first, &second.unwrap()));
        assert_eq!(first.endpoint(), host.endpoint());
        assert!(matches!(
            pool.pinned(
                HostEndpoint {
                    account: owner.endpoint().account,
                    peer: host.peer()
                },
                vec![]
            )
            .await,
            Err(NetworkError::PlacementAuthenticationFailed)
        ));
        let transfers = OwnerTransfers::new(
            owner.disk.identity.clone(),
            owner.db.clone(),
            pool,
            owner.workers.clone(),
        );
        let bytes: Arc<[u8]> = Arc::from(b"OWNER_JOURNALED_NETWORK_SOURCE_7df142".repeat(3));
        let intent = owner_intent(&host, &bytes);
        let journal = transfers.prepare_store(intent).await.unwrap();
        let entry = owner.db.get_journal(journal).unwrap().unwrap();
        let id = entry.placements[0];
        assert_eq!(entry.state, JournalState::Prepared);
        assert!(
            transfers
                .apply_store(journal, Arc::from(b"different source".as_slice()))
                .await
                .is_err()
        );
        assert_eq!(host.objects.usage().await.unwrap().object_count, 0);
        let record = transfers.apply_store(journal, bytes.clone()).await.unwrap();
        assert_eq!(record.state, PlacementState::Committed);
        assert_eq!(
            owner.db.get_journal(journal).unwrap().unwrap().state,
            JournalState::Committed
        );
        assert_eq!(
            transfers.apply_store(journal, bytes.clone()).await.unwrap(),
            record
        );
        assert_eq!(
            transfers.get_verified(id).await.unwrap().as_slice(),
            bytes.as_ref()
        );
        let deletion = transfers.prepare_delete(id).await.unwrap();
        assert_eq!(
            owner.db.get_placement(id).unwrap().unwrap().state,
            PlacementState::DeletePending
        );
        assert!(transfers.get_verified(id).await.is_err());
        transfers.apply_delete(deletion).await.unwrap();
        transfers.apply_delete(deletion).await.unwrap();
        assert_eq!(
            owner.db.get_placement(id).unwrap().unwrap().state,
            PlacementState::Deleted
        );
        assert_eq!(
            host.db.get_hosted_placement(id).unwrap().unwrap().state,
            HostedPlacementState::Deleted
        );
        assert!(owner.db.unfinished_journals().unwrap().is_empty());
        drop(transfers);
        drop(first);
        owner.stop().await;
        let disk = host.stop().await;
        scan(disk.temp.path(), &bytes);
        scan(disk.temp.path(), &Sha256::digest(&bytes));
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_stale_discovery_challenge_falls_back_to_fresh_hello() {
    use crate::network::protocol::wire::{
        Request, RequestOperation, Response, ResponseOperation, WireChallenge,
    };

    tokio::time::timeout(Duration::from_secs(30), async {
        let host = Disk::new(120).launch(false).await;
        let owner = Disk::new(121).launch(false).await;
        let pool = owner_pool(&owner, &host).await;
        let client = pool.discover(host.peer()).await.unwrap();
        let now = crate::common::time::unix_timestamp().unwrap();

        let expired_hello = Request::signed(
            &owner.disk.identity,
            Some(host.endpoint().account),
            [0; 32],
            RequestOperation::Hello,
            None,
            now,
        )
        .unwrap();
        let expired_reply = Response::signed(
            &host.disk.identity,
            &expired_hello.control,
            [11u8; 32],
            ResponseOperation::Challenge {
                challenge: WireChallenge {
                    id: [12u8; 32],
                    host: host.endpoint().account,
                    owner: owner.endpoint().account,
                    peer: owner.peer().to_string(),
                    session: [11u8; 32],
                    device_public_key: owner
                        .disk
                        .identity
                        .device_keypair()
                        .public()
                        .try_into_ed25519()
                        .unwrap()
                        .to_bytes(),
                    certificate_serial: owner.disk.identity.certificate().serial,
                    recipient: [13u8; 32],
                    issued_at: now - 120,
                    expires_at: now - 1,
                    encapsulation: [14u8; 32],
                    ciphertext: vec![15u8; 48],
                },
            },
            vec![],
            now,
        )
        .unwrap();
        client.set_discovery_challenge_for_test(expired_reply).await;
        client.authenticate().await.unwrap();

        // Also test a cryptographically valid cached discovery challenge whose session
        // was evicted when the host restarted before the owner first authenticated.
        let pool2 = owner_pool(&owner, &host).await;
        let client2 = pool2.discover(host.peer()).await.unwrap();
        let host = host.stop().await.launch(false).await;
        owner
            .network
            .handle
            .connect_placement_peer(host.peer(), vec![host.address.to_string()])
            .await
            .unwrap();
        client2.authenticate().await.unwrap();

        owner.stop().await;
        host.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_owner_metadata_failure_after_remote_store_retries_original_placement() {
    use crate::{
        controller::placements::OwnerTransfers,
        metadata::{JournalState, PlacementState},
    };
    tokio::time::timeout(Duration::from_secs(30), async {
        let host = Disk::new(69).launch(false).await;
        let owner = Disk::new(35).launch(false).await;
        let pool = owner_pool(&owner, &host).await;
        let disk = tempfile::tempdir().unwrap();
        let path = disk.path().join("owner.redb");
        let db = Arc::new(MetadataDb::open(&path, &Default::default()).unwrap());
        let transfers = OwnerTransfers::new(
            owner.disk.identity.clone(),
            db.clone(),
            pool.clone(),
            owner.workers.clone(),
        );
        let bytes: Arc<[u8]> =
            Arc::from(b"REMOTE_STORE_SUCCEEDS_OWNER_COMMIT_FAILS_546aa2".repeat(3));
        let journal = transfers
            .prepare_store(owner_intent(&host, &bytes))
            .await
            .unwrap();
        let id = db.get_journal(journal).unwrap().unwrap().placements[0];
        let (started_tx, started) = tokio::sync::oneshot::channel();
        let (release, held) = std::sync::mpsc::channel();
        host.host.test_after_publication(move || {
            let _ = started_tx.send(());
            held.recv().unwrap();
            Ok(())
        });
        let worker = transfers.clone();
        let input = bytes.clone();
        let call = tokio::spawn(async move { worker.apply_store(journal, input).await });
        started.await.unwrap();
        db.shutdown().unwrap();
        release.send(()).unwrap();
        assert!(matches!(
            call.await.unwrap(),
            Err(crate::controller::ControllerError::Metadata(_))
        ));
        let receipt = host.db.get_hosted_placement(id).unwrap().unwrap().receipt;
        assert_eq!(
            db.get_journal(journal).unwrap().unwrap().state,
            JournalState::Applying
        );
        let pending = db.get_placement(id).unwrap().unwrap();
        assert_eq!(pending.state, PlacementState::Pending);
        assert!(pending.receipt.is_none());
        assert!(transfers.prepare_delete(id).await.is_err());
        drop(transfers);
        drop(db);
        let db = Arc::new(MetadataDb::open(&path, &Default::default()).unwrap());
        let transfers = OwnerTransfers::new(
            owner.disk.identity.clone(),
            db.clone(),
            pool,
            owner.workers.clone(),
        );
        let committed = transfers.apply_store(journal, bytes.clone()).await.unwrap();
        assert_eq!(committed.id, id);
        assert_eq!(committed.receipt.as_ref(), Some(&receipt));
        assert_eq!(host.objects.usage().await.unwrap().object_count, 1);
        assert!(db.unfinished_journals().unwrap().is_empty());
        drop(transfers);
        db.shutdown().unwrap();
        drop(db);
        owner.stop().await;
        let disk = host.stop().await;
        scan(disk.temp.path(), &bytes);
        scan(disk.temp.path(), &Sha256::digest(&bytes));
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_owner_cancelled_after_receipt_resumes_verification_without_new_placement() {
    use crate::{
        controller::placements::OwnerTransfers,
        metadata::{JournalState, PlacementState},
    };
    tokio::time::timeout(Duration::from_secs(30), async {
        let host = Disk::new(70).launch(false).await;
        let owner = Disk::new(36).launch(false).await;
        let pool = owner_pool(&owner, &host).await;
        let disk = tempfile::tempdir().unwrap();
        let path = disk.path().join("owner.redb");
        let db = Arc::new(MetadataDb::open(&path, &Default::default()).unwrap());
        let transfers = OwnerTransfers::new(
            owner.disk.identity.clone(),
            db.clone(),
            pool.clone(),
            owner.workers.clone(),
        );
        let bytes: Arc<[u8]> = Arc::from(b"RECEIPT_IS_NOT_VERIFIED_BACKUP_81be42".repeat(3));
        let journal = transfers
            .prepare_store(owner_intent(&host, &bytes))
            .await
            .unwrap();
        let id = db.get_journal(journal).unwrap().unwrap().placements[0];
        let (started_tx, started) = tokio::sync::oneshot::channel();
        let (release, held) = std::sync::mpsc::channel();
        let (finished_tx, finished) = tokio::sync::oneshot::channel();
        transfers.test_after_receipt(move || {
            let _ = started_tx.send(());
            held.recv().unwrap();
            let _ = finished_tx.send(());
        });
        let worker = transfers.clone();
        let input = bytes.clone();
        let call = tokio::spawn(async move { worker.apply_store(journal, input).await });
        started.await.unwrap();
        let pending = db.get_placement(id).unwrap().unwrap();
        assert_eq!(pending.state, PlacementState::Pending);
        assert!(pending.receipt.is_some());
        assert_eq!(
            db.get_journal(journal).unwrap().unwrap().state,
            JournalState::Applying
        );
        call.abort();
        assert!(call.await.unwrap_err().is_cancelled());
        release.send(()).unwrap();
        finished.await.unwrap();
        drop(transfers);
        db.shutdown().unwrap();
        drop(db);
        let db = Arc::new(MetadataDb::open(&path, &Default::default()).unwrap());
        let transfers = OwnerTransfers::new(
            owner.disk.identity.clone(),
            db.clone(),
            pool,
            owner.workers.clone(),
        );
        let committed = transfers.apply_store(journal, bytes).await.unwrap();
        assert_eq!(committed.id, id);
        assert_eq!(committed.receipt, pending.receipt);
        assert_eq!(host.objects.usage().await.unwrap().object_count, 1);
        assert!(db.unfinished_journals().unwrap().is_empty());
        drop(transfers);
        db.shutdown().unwrap();
        drop(db);
        owner.stop().await;
        host.stop().await;
    })
    .await
    .unwrap();
}
