//! Real restores use verified pieces rather than historical receipts as availability.
use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_restore_hedges_a_held_get_without_fetching_every_piece() {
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
        let bytes = b"HEDGE_RESTORES_BEFORE_SLOW_GET_REPLY_5297ce".repeat(71);
        let input = owner.disk.temp.path().join("hedged-source.bin");
        tokio::fs::write(&input, &bytes).await.unwrap();
        let file = controller.upload_file(input).await.unwrap();
        let backup = owner.db.get_backup_intent(file).unwrap().unwrap();
        let original_rows = owner
            .db
            .placements_for_chunk(file, backup.file_version_id, 0)
            .unwrap();
        assert_eq!(original_rows.len(), 14);
        assert!(controller.shard_store.list_all().await.unwrap().is_empty());
        // Corrupt optional owner cache cannot abort a remote restore, and
        // failed publication must neither accept nor overwrite these bytes.
        let hashes = owner.db.get_shard_hashes_for_chunk(&file, 0).unwrap();
        let name = hex::encode(hashes[1]);
        let cache_entry = controller
            .shard_store
            .root()
            .join(&name[..2])
            .join(format!("{name}.owned"));
        tokio::fs::create_dir_all(cache_entry.parent().unwrap())
            .await
            .unwrap();
        let corrupt_cache = b"CORRUPT_OPTIONAL_OWNER_CACHE";
        tokio::fs::write(&cache_entry, corrupt_cache).await.unwrap();
        let slow_account = original_rows
            .iter()
            .find(|(_, row)| row.shard_index == 0)
            .unwrap()
            .1
            .host
            .as_ref()
            .unwrap()
            .account_id;
        let slow_host = hosts
            .iter()
            .find(|host| host.endpoint().account == slow_account)
            .unwrap();
        let (started_tx, started) = tokio::sync::oneshot::channel();
        let (release, held) = std::sync::mpsc::channel();
        slow_host.host.test_before_read_reply(move || {
            let _ = started_tx.send(());
            held.recv_timeout(Duration::from_secs(60))
                .map_err(std::io::Error::other)
        });
        // Upload already authenticated the sessions; these deltas count Get exchanges.
        let before = owner
            .network
            .handle
            .placement_transport_stats()
            .await
            .unwrap();
        let output = owner.disk.temp.path().join("hedged-restored.bin");
        let worker = controller.clone();
        let path = output.clone();
        let restore = tokio::spawn(async move { worker.download_file(file, path).await });
        tokio::time::timeout(Duration::from_secs(10), started)
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(20), restore)
            .await
            .expect("restore must finish while the first Get reply is still held")
            .unwrap()
            .unwrap();
        assert_eq!(tokio::fs::read(&output).await.unwrap(), bytes);
        assert_eq!(tokio::fs::read(&cache_entry).await.unwrap(), corrupt_cache);
        let after = owner
            .network
            .handle
            .placement_transport_stats()
            .await
            .unwrap();
        let completed = after.outbound_exchanges - before.outbound_exchanges;
        assert!(
            (8..=9).contains(&completed),
            "restore should complete eight pieces with at most one hedge: {before:?} -> {after:?}"
        );
        assert_eq!(
            owner
                .db
                .placements_for_chunk(file, backup.file_version_id, 0)
                .unwrap(),
            original_rows
        );
        release.send(()).unwrap();
        for host in &hosts {
            assert_eq!(host.objects.usage().await.unwrap().object_count, 1);
        }
        drop(controller);
        owner.stop().await;
        for host in hosts {
            host.stop().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_restore_after_restart_requires_eight_live_hosts_despite_fourteen_receipts() {
    tokio::time::timeout(Duration::from_secs(300), async {
        let mut hosts = Vec::new();
        for entropy in 200..214 {
            hosts.push(Disk::new(entropy).launch(false).await);
        }
        let owner = Disk::new(215).launch(false).await;
        for host in &hosts {
            owner_pool(&owner, host)
                .await
                .discover(host.peer())
                .await
                .unwrap();
        }
        let controller = file_controller(&owner).await;
        let bytes = b"RESTART_WITH_EIGHT_LIVE_HOSTS_AND_IMMUTABLE_RECEIPTS_6ae38f".repeat(59);
        let input = owner.disk.temp.path().join("eight-host-source.bin");
        tokio::fs::write(&input, &bytes).await.unwrap();
        let file = controller.upload_file(input).await.unwrap();
        let backup = owner.db.get_backup_intent(file).unwrap().unwrap();
        let original_rows = owner
            .db
            .placements_for_chunk(file, backup.file_version_id, 0)
            .unwrap();
        assert_eq!(original_rows.len(), 14);
        assert!(original_rows.iter().all(|(_, row)| row.receipt.is_some()));
        assert!(controller.shard_store.list_all().await.unwrap().is_empty());

        // Holding all local operation slots beyond the host stall minimum
        // must not burn healthy routes or claim unavailable remote pieces.
        let held = controller.owner_transfers().test_hold_operations(8);
        let worker = controller.clone();
        let blocked_output = owner.disk.temp.path().join("admission-restored.bin");
        let path = blocked_output.clone();
        let mut restore = tokio::spawn(async move { worker.download_file(file, path).await });
        assert!(
            tokio::time::timeout(Duration::from_secs(31), &mut restore)
                .await
                .is_err()
        );
        drop(held);
        tokio::time::timeout(Duration::from_secs(30), restore)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(tokio::fs::read(blocked_output).await.unwrap(), bytes);
        for hash in owner.db.get_shard_hashes_for_chunk(&file, 0).unwrap() {
            controller.shard_store.delete(&hash).await.unwrap();
        }
        assert!(controller.shard_store.list_all().await.unwrap().is_empty());

        // Preserve stopped hosts' disks: this models unavailable hosts, not deleted data.
        let mut stopped_disks = Vec::new();
        for shard in 0..6 {
            let account = original_rows
                .iter()
                .find(|(_, row)| row.shard_index == shard)
                .unwrap()
                .1
                .host
                .as_ref()
                .unwrap()
                .account_id;
            let index = hosts
                .iter()
                .position(|host| host.endpoint().account == account)
                .unwrap();
            stopped_disks.push(hosts.swap_remove(index).stop().await);
        }
        assert_eq!(hosts.len(), 8);
        drop(controller);
        let owner = owner.stop().await.launch(false).await;
        let controller = file_controller(&owner).await;
        assert!(controller.shard_store.list_all().await.unwrap().is_empty());
        let output = owner.disk.temp.path().join("eight-host-restored.bin");
        controller
            .download_file(file, output.clone())
            .await
            .unwrap();
        assert_eq!(tokio::fs::read(output).await.unwrap(), bytes);
        assert_eq!(
            owner
                .db
                .placements_for_chunk(file, backup.file_version_id, 0)
                .unwrap(),
            original_rows
        );

        let seventh_account = original_rows
            .iter()
            .find(|(_, row)| row.shard_index == 6)
            .unwrap()
            .1
            .host
            .as_ref()
            .unwrap()
            .account_id;
        let index = hosts
            .iter()
            .position(|host| host.endpoint().account == seventh_account)
            .unwrap();
        stopped_disks.push(hosts.swap_remove(index).stop().await);
        assert_eq!(hosts.len(), 7);
        for hash in owner.db.get_shard_hashes_for_chunk(&file, 0).unwrap() {
            controller.shard_store.delete(&hash).await.unwrap();
        }
        assert!(controller.shard_store.list_all().await.unwrap().is_empty());
        assert!(matches!(
            controller
                .fetch_and_reconstruct_chunk(&owner.db.get_file(&file).unwrap(), 0)
                .await,
            Err(crate::controller::ControllerError::DownloadFailed {
                chunk_index: 0,
                fetched: 7,
                needed: 8,
            })
        ));
        assert_eq!(
            owner
                .db
                .placements_for_chunk(file, backup.file_version_id, 0)
                .unwrap(),
            original_rows
        );
        assert_eq!(stopped_disks.len(), 7);
        let published_capsule_segments = owner
            .db
            .load_local_recovery_state()
            .map(|state| state.active_segments.len() as u64)
            .unwrap_or(0);
        for host in &hosts {
            // Each surviving host retains 1 data shard plus 1 Phase D recovery segment shard per published segment.
            assert_eq!(
                host.objects.usage().await.unwrap().object_count,
                1 + published_capsule_segments
            );
        }
        drop(controller);
        owner.stop().await;
        for host in hosts {
            host.stop().await;
        }
        drop(stopped_disks);
    })
    .await
    .unwrap();
}
