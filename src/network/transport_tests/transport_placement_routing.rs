use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_owner_unrestorable_receipt_remains_pending_until_authorized_cleanup() {
    use crate::{
        controller::placements::OwnerTransfers,
        metadata::{JournalState, PlacementState},
    };
    tokio::time::timeout(Duration::from_secs(30), async {
        let host = Disk::new(71).launch(false).await;
        let owner = Disk::new(37).launch(false).await;
        let pool = owner_pool(&owner, &host).await;
        let transfers = OwnerTransfers::new(
            owner.disk.identity.clone(),
            owner.db.clone(),
            pool,
            owner.workers.clone(),
        );
        let bytes: Arc<[u8]> =
            Arc::from(b"SIGNED_RECEIPT_WITHOUT_RESTORABLE_DATA_9c4810".repeat(3));
        let journal = transfers
            .prepare_store(owner_intent(&host, &bytes))
            .await
            .unwrap();
        let id = owner.db.get_journal(journal).unwrap().unwrap().placements[0];
        let (started_tx, started) = tokio::sync::oneshot::channel();
        let (release, held) = std::sync::mpsc::channel();
        transfers.test_after_receipt(move || {
            let _ = started_tx.send(());
            held.recv().unwrap();
        });
        let worker = transfers.clone();
        let mut call = tokio::spawn(async move { worker.apply_store(journal, bytes).await });
        // Report an early Store failure instead of waiting for a hook that never ran.
        tokio::select! {
            result = &mut call => panic!("Store ended before its receipt checkpoint: {result:?}"),
            result = started => result.unwrap(),
        }
        host.objects
            .delete_for_owner(id, owner.endpoint().account)
            .await
            .unwrap();
        release.send(()).unwrap();
        assert!(call.await.unwrap().is_err());
        let pending = owner.db.get_placement(id).unwrap().unwrap();
        assert_eq!(pending.state, PlacementState::Pending);
        assert!(pending.receipt.is_some());
        assert_eq!(
            owner.db.get_journal(journal).unwrap().unwrap().state,
            JournalState::Applying
        );
        let deletion = transfers.prepare_delete(id).await.unwrap();
        transfers.apply_delete(deletion).await.unwrap();
        assert_eq!(
            owner.db.get_placement(id).unwrap().unwrap().state,
            PlacementState::Deleted
        );
        assert_eq!(
            host.db.get_hosted_placement(id).unwrap().unwrap().state,
            HostedPlacementState::Deleted
        );
        // The upload's cleanup/rollback remains an explicit unfinished operation.
        assert_eq!(owner.db.unfinished_journals().unwrap().len(), 1);
        drop(transfers);
        owner.stop().await;
        host.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn production_shared_client_permanent_revocation_cannot_be_rolled_back_by_stale_route_lookup()
{
    tokio::time::timeout(Duration::from_secs(30), async {
        let host = Disk::new(72).launch(false).await;
        let owner = Disk::new(38).launch(false).await;
        let pool = owner_pool(&owner, &host).await;
        let client = pool.discover(host.peer()).await.unwrap();
        let bytes = b"host receipt is invalidated by a signed historical device cutoff";
        let receipt = client
            .store(PlacementId::random(), bytes, Sha256::digest(bytes).into())
            .await
            .unwrap();
        let cutoff = crate::device::DeviceRevocation::issue(
            host.disk.identity.account(),
            host.peer(),
            receipt.stored_at,
        )
        .unwrap();
        let refreshed = pool
            .pinned(host.endpoint(), vec![cutoff.clone()])
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&client, &refreshed));
        assert!(matches!(
            refreshed.get_sealed(&receipt).await,
            Err(NetworkError::CorruptedPlacement)
        ));
        let stale = pool.pinned(host.endpoint(), vec![]).await.unwrap();
        assert!(Arc::ptr_eq(&client, &stale));
        assert!(matches!(
            stale.get_sealed(&receipt).await,
            Err(NetworkError::CorruptedPlacement)
        ));
        let later = crate::device::DeviceRevocation::issue(
            host.disk.identity.account(),
            host.peer(),
            cutoff.revoked_at + 10,
        )
        .unwrap();
        let delayed = pool.pinned(host.endpoint(), vec![later]).await.unwrap();
        assert!(matches!(
            delayed.get_sealed(&receipt).await,
            Err(NetworkError::CorruptedPlacement)
        ));
        drop(client);
        drop(refreshed);
        drop(stale);
        drop(delayed);
        drop(pool);
        owner.stop().await;
        host.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_file_upload_rejects_same_size_rewrite_between_stripes() {
    tokio::time::timeout(Duration::from_secs(90), async {
        let host = Disk::new(144).launch(true).await;
        let owner = private_owner_disk(145, &host).launch(true).await;
        owner_pool(&owner, &host)
            .await
            .discover(host.peer())
            .await
            .unwrap();
        let controller = file_controller(&owner).await;
        let profile = crate::metadata::StripeProfile::new(16).unwrap();
        let length = profile.stripe_bytes as usize + 37;
        let input = owner.disk.temp.path().join("rewritten.bin");
        std::fs::write(&input, vec![1u8; length]).unwrap();
        let old_mtime = std::fs::metadata(&input).unwrap().modified().unwrap();
        let (started_tx, started) = tokio::sync::oneshot::channel();
        let (release, held) = std::sync::mpsc::channel();
        host.host.test_after_publication(move || {
            let _ = started_tx.send(());
            held.recv().unwrap();
            Ok(())
        });
        let worker = controller.clone();
        let path = input.clone();
        let call =
            tokio::spawn(async move { worker.upload_file_with_profile(path, None, profile).await });
        started.await.unwrap();
        // The first stripe has been read; the second one has not.
        std::fs::write(&input, vec![2u8; length]).unwrap();
        std::fs::File::options()
            .write(true)
            .open(&input)
            .unwrap()
            .set_modified(old_mtime + Duration::from_secs(5))
            .unwrap();
        release.send(()).unwrap();
        let result = call.await.unwrap();
        assert!(
            matches!(
                result,
                Err(crate::controller::ControllerError::FileModified)
            ),
            "a backup mixing old and new contents was accepted: {result:?}"
        );
        assert!(owner.db.list_files().unwrap().is_empty());
        drop(controller);
        owner.stop().await;
        host.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_file_public_backup_restores_from_fourteen_independent_accounts() {
    tokio::time::timeout(Duration::from_secs(300), async {
        let mut hosts = Vec::new();
        for entropy in 100..114 {
            hosts.push(Disk::new(entropy).launch(false).await);
        }
        let owner = Disk::new(120).launch(false).await;
        for host in &hosts {
            owner_pool(&owner, host)
                .await
                .discover(host.peer())
                .await
                .unwrap();
        }
        let controller = file_controller(&owner).await;
        let marker = b"V2_PUBLIC_FILE_ORIGINAL_NOT_HOST_PERSISTENCE_85c30";
        let bytes = marker.repeat(65);
        let input = owner.disk.temp.path().join("source.bin");
        tokio::fs::write(&input, &bytes).await.unwrap();
        let file = controller.upload_file(input).await.unwrap();
        let facts = controller
            .observe_file_durability(file, bytes.len() as u64)
            .await
            .unwrap();
        assert_eq!(
            facts.state,
            crate::controller::durability::DurabilityState::Durable
        );
        assert_eq!(facts.reconstructable, Some(true));
        assert_eq!(facts.min_independent_hosts, Some(14));
        let backup = owner.db.get_backup_intent(file).unwrap().unwrap();
        assert_ne!(backup.file_id, backup.file_version_id);
        assert_eq!(
            backup.policy,
            crate::metadata::BackupPolicy::IndependentHosts
        );
        assert_eq!(
            owner
                .db
                .placements_for_chunk(file, backup.file_version_id, 0)
                .unwrap()
                .len(),
            14
        );
        assert_eq!(
            owner.db.compute_file_health(&file).unwrap().status,
            crate::metadata::HealthStatus::Healthy
        );
        for host in &hosts {
            assert_eq!(host.objects.usage().await.unwrap().object_count, 1);
        }
        assert!(controller.shard_store.list_all().await.unwrap().is_empty());
        let output = owner.disk.temp.path().join("restored.bin");
        controller
            .download_file(file, output.clone())
            .await
            .unwrap();
        assert_eq!(tokio::fs::read(output).await.unwrap(), bytes);
        let original_rows = owner
            .db
            .placements_for_chunk(file, backup.file_version_id, 0)
            .unwrap();
        let hashes = owner.db.get_shard_hashes_for_chunk(&file, 0).unwrap();
        for (_, row) in original_rows.iter().take(6) {
            let account = row.host.as_ref().unwrap().account_id;
            let host = hosts
                .iter()
                .find(|host| host.disk.identity.account().account_id() == account)
                .unwrap();
            host.objects
                .delete_for_owner(row.id, row.owner_account_id)
                .await
                .unwrap();
        }
        for hash in &hashes {
            controller.shard_store.delete(hash).await.unwrap();
        }
        assert!(controller.shard_store.list_all().await.unwrap().is_empty());
        let restored = controller
            .fetch_and_reconstruct_chunk(&owner.db.get_file(&file).unwrap(), 0)
            .await
            .unwrap();
        assert_eq!(restored.as_ref(), bytes);
        drop(restored);
        // Seven valid remote pieces must fail even though all fourteen receipts remain.
        let row = &original_rows[6].1;
        let account = row.host.as_ref().unwrap().account_id;
        let host = hosts
            .iter()
            .find(|host| host.disk.identity.account().account_id() == account)
            .unwrap();
        host.objects
            .delete_for_owner(row.id, row.owner_account_id)
            .await
            .unwrap();
        for hash in &hashes {
            controller.shard_store.delete(hash).await.unwrap();
        }
        assert!(matches!(
            controller
                .fetch_and_reconstruct_chunk(&owner.db.get_file(&file).unwrap(), 0)
                .await,
            Err(crate::controller::ControllerError::DownloadFailed {
                fetched: 7,
                needed: 8,
                ..
            })
        ));
        assert_eq!(
            owner
                .db
                .placements_for_chunk(file, backup.file_version_id, 0)
                .unwrap(),
            original_rows
        );
        controller.delete_file_from_network(file).await.unwrap();
        controller.delete_file_from_network(file).await.unwrap();
        for host in &hosts {
            assert_eq!(host.objects.usage().await.unwrap().object_count, 0);
        }
        drop(controller);
        owner.stop().await;
        for host in hosts {
            let disk = host.stop().await;
            scan(disk.temp.path(), marker);
            scan(disk.temp.path(), &Sha256::digest(&bytes));
        }
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_file_private_resume_preserves_unknown_placement_and_rejects_changed_source() {
    tokio::time::timeout(Duration::from_secs(90), async {
        let host = Disk::new(115).launch(true).await;
        let owner = private_owner_disk(121, &host).launch(true).await;
        owner_pool(&owner, &host)
            .await
            .discover(host.peer())
            .await
            .unwrap();
        let controller = file_controller(&owner).await;
        let profile = crate::metadata::StripeProfile::new(16).unwrap();
        let marker = b"V2_PRIVATE_TWO_CHUNK_RESUME_SOURCE_58a701";
        let length = profile.stripe_bytes as usize + 37;
        let mut bytes = marker.repeat(length.div_ceil(marker.len()));
        bytes.truncate(length);
        let input = owner.disk.temp.path().join("resume.bin");
        tokio::fs::write(&input, &bytes).await.unwrap();
        let orig_mtime = std::fs::metadata(&input).unwrap().modified().unwrap();
        let (started_tx, started) = tokio::sync::oneshot::channel();
        let (release, held) = std::sync::mpsc::channel();
        host.host.test_after_publication(move || {
            let _ = started_tx.send(());
            held.recv().unwrap();
            Ok(())
        });
        let worker = controller.clone();
        let path = input.clone();
        let call =
            tokio::spawn(async move { worker.upload_file_with_profile(path, None, profile).await });
        started.await.unwrap();
        let transfer = owner
            .db
            .list_active_transfers()
            .unwrap()
            .into_iter()
            .find(|t| t.direction == crate::metadata::TransferDirection::Upload)
            .unwrap();
        let file = transfer.file_id.unwrap();
        let backup = owner.db.get_backup_intent(file).unwrap().unwrap();
        let row = first_hosted_row(&owner, &host, file, backup.file_version_id);
        let original = host
            .db
            .get_hosted_placement(row.id)
            .unwrap()
            .unwrap()
            .receipt;
        call.abort();
        assert!(call.await.unwrap_err().is_cancelled());
        release.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if host.db.get_hosted_placement(row.id).unwrap().unwrap().state
                    == HostedPlacementState::Committed
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let mut changed = bytes.clone();
        changed[0] ^= 1;
        tokio::fs::write(&input, changed).await.unwrap();
        assert!(matches!(
            controller.resume_upload(transfer.id).await,
            Err(crate::controller::ControllerError::FileModified)
        ));
        assert_eq!(host.objects.usage().await.unwrap().object_count, 1);
        tokio::fs::write(&input, &bytes).await.unwrap();
        std::fs::File::options()
            .write(true)
            .open(&input)
            .unwrap()
            .set_modified(orig_mtime)
            .unwrap();
        assert_eq!(controller.resume_upload(transfer.id).await.unwrap(), file);
        assert_eq!(
            owner
                .db
                .get_placement(row.id)
                .unwrap()
                .unwrap()
                .receipt
                .as_ref(),
            Some(&original)
        );
        assert_eq!(host.objects.usage().await.unwrap().object_count, 28);
        assert_eq!(owner.db.get_file(&file).unwrap().profile, profile);
        let health = owner.db.compute_file_health(&file).unwrap();
        assert_eq!(health.healthy_shards, 28);
        assert_eq!(health.status, crate::metadata::HealthStatus::Critical);
        // Reopen the actual owner daemon state and restore with an empty cache;
        // no explicit redial supplies a hidden address book for this journey.
        drop(controller);
        let disk = owner.stop().await;
        let owner = disk.launch(true).await;
        let controller = file_controller(&owner).await;
        assert!(controller.shard_store.list_all().await.unwrap().is_empty());
        let output = owner.disk.temp.path().join("private-restore.bin");
        controller
            .download_file(file, output.clone())
            .await
            .unwrap();
        assert_eq!(tokio::fs::read(output).await.unwrap(), bytes);
        assert!(owner.db.unfinished_journals().unwrap().is_empty());
        drop(controller);
        owner.stop().await;
        let disk = host.stop().await;
        scan(
            disk.temp.path(),
            b"V2_PRIVATE_TWO_CHUNK_RESUME_SOURCE_58a701",
        );
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_store_wave_failure_drains_siblings_and_restarts_with_every_original_id() {
    use crate::metadata::{JournalState, PlacementState};
    tokio::time::timeout(Duration::from_secs(300), async {
        let mut hosts = Vec::new();
        for entropy in 180..194 {
            hosts.push(Disk::new(entropy).launch(false).await);
        }
        let owner = Disk::new(194).launch(false).await;
        for host in &hosts {
            owner_pool(&owner, host)
                .await
                .discover(host.peer())
                .await
                .unwrap();
        }
        let controller = file_controller(&owner).await;
        let (started_tx, mut started) = tokio::sync::mpsc::channel(14);
        let once = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut releases = Vec::new();
        for host in &hosts {
            let (release, held) = std::sync::mpsc::channel();
            releases.push(release);
            let started = started_tx.clone();
            let once = once.clone();
            host.host.test_after_publication(move || {
                started.blocking_send(()).unwrap();
                held.recv().unwrap();
                if !once.swap(true, std::sync::atomic::Ordering::SeqCst) {
                    return Err(std::io::Error::other(
                        "injected first-wave uncertain publication",
                    ));
                }
                Ok(())
            });
        }
        drop(started_tx);
        let bytes = b"bounded store wave with independent receipts and retry handles".repeat(13);
        let input = owner.disk.temp.path().join("wave.bin");
        tokio::fs::write(&input, &bytes).await.unwrap();
        let worker = controller.clone();
        let upload = tokio::spawn(async move { worker.upload_file(input).await });
        for _ in 0..4 {
            started.recv().await.unwrap();
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(20), started.recv())
                .await
                .is_err()
        );
        let transfer = owner
            .db
            .list_active_transfers()
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        let file = transfer.file_id.unwrap();
        let backup = owner.db.get_backup_intent(file).unwrap().unwrap();
        let before = owner
            .db
            .placements_for_chunk(file, backup.file_version_id, 0)
            .unwrap();
        assert_eq!(before.len(), 14);
        assert_eq!(
            before
                .iter()
                .filter(|(journal, _)| journal.state == JournalState::Applying)
                .count(),
            4
        );
        assert_eq!(
            before
                .iter()
                .filter(|(journal, _)| journal.state == JournalState::Prepared)
                .count(),
            10
        );
        assert!(
            before
                .iter()
                .all(|(_, row)| row.state == PlacementState::Pending && row.receipt.is_none())
        );
        let stats = owner
            .network
            .handle
            .placement_transport_stats()
            .await
            .unwrap();
        assert_eq!(stats.active_outbound, 4, "{stats:?}");
        for release in releases {
            release.send(()).unwrap();
        }
        assert!(upload.await.unwrap().is_err());
        let after = owner
            .db
            .placements_for_chunk(file, backup.file_version_id, 0)
            .unwrap();
        assert_eq!(
            after
                .iter()
                .filter(|(journal, row)| journal.state == JournalState::Committed
                    && row.state == PlacementState::Committed)
                .count(),
            3
        );
        assert_eq!(
            after
                .iter()
                .filter(|(journal, _)| journal.state == JournalState::Applying)
                .count(),
            1
        );
        assert_eq!(
            after
                .iter()
                .filter(|(journal, _)| journal.state == JournalState::Prepared)
                .count(),
            10
        );
        assert!(owner.db.list_files().unwrap().is_empty());
        let mut hosted = std::collections::HashMap::new();
        for (_, row) in &after {
            for host in &hosts {
                if let Some(record) = host.db.get_hosted_placement(row.id).unwrap() {
                    hosted.insert(row.id, record.receipt);
                }
            }
        }
        assert_eq!(
            hosted.len(),
            4,
            "no later wave publishes after the first-wave error"
        );
        drop(controller);
        let owner = owner.stop().await.launch(false).await;
        let controller = file_controller(&owner).await;
        assert_eq!(controller.resume_upload(transfer.id).await.unwrap(), file);
        let resumed = owner
            .db
            .placements_for_chunk(file, backup.file_version_id, 0)
            .unwrap();
        assert_eq!(resumed.len(), 14);
        for (journal, row) in resumed {
            assert!(
                before
                    .iter()
                    .any(|(old_journal, old_row)| old_journal.id == journal.id
                        && old_row.id == row.id)
            );
            assert_eq!(journal.state, JournalState::Committed);
            if let Some(receipt) = hosted.get(&row.id) {
                assert_eq!(row.receipt.as_ref(), Some(receipt));
            }
        }
        let output = owner.disk.temp.path().join("wave-restored.bin");
        controller
            .download_file(file, output.clone())
            .await
            .unwrap();
        assert_eq!(tokio::fs::read(output).await.unwrap(), bytes);
        controller.delete_file_from_network(file).await.unwrap();
        drop(controller);
        owner.stop().await;
        for host in hosts {
            assert_eq!(host.objects.usage().await.unwrap().object_count, 0);
            host.stop().await;
        }
    })
    .await
    .unwrap();
}
