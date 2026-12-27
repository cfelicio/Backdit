use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_batch_pack_restores_members_after_restart_and_preserves_shared_objects_on_delete()
 {
    use tower::ServiceExt;
    tokio::time::timeout(Duration::from_secs(90), async {
        let host = Disk::new(134).launch(true).await;
        let owner = private_owner_disk(135, &host).launch(true).await;
        owner_pool(&owner, &host)
            .await
            .discover(host.peer())
            .await
            .unwrap();
        let controller = file_controller(&owner).await;
        let (app, token) = file_api(&owner, controller.clone());
        let originals = [
            b"PACK_MEMBER_FIRST_89dc21".repeat(500),
            b"PACK_MEMBER_SECOND_a139d4".repeat(700),
            Vec::new(),
        ];
        let src_dir = owner.disk.temp.path().join("pack-members");
        std::fs::create_dir_all(&src_dir).unwrap();
        let mut builder = crate::controller::packs::PackBuilder::new(&controller)
            .await
            .unwrap();
        for (i, bytes) in originals.iter().enumerate() {
            let p = src_dir.join(format!("member-{i}.bin"));
            std::fs::write(&p, bytes).unwrap();
            builder
                .append_path(&p, format!("member-{i}.bin"))
                .await
                .unwrap();
        }
        let (mut source, record) = builder.seal(&controller).await.unwrap();
        let ids = record.member_ids.clone();
        source.hand_off();
        controller
            .upload_pack_file(source.path().to_path_buf(), record)
            .await
            .unwrap();
        let _ = source.settle().await;
        drop(source);

        let pack = owner.db.pack_for_member(ids[0]).unwrap().unwrap();
        assert_eq!(pack.state, crate::packs::PackState::Committed);
        assert_eq!(owner.db.list_files().unwrap().len(), 3);
        assert_eq!(owner.db.list_all_file_manifests().unwrap().len(), 4);
        assert_eq!(host.objects.usage().await.unwrap().object_count, 14);
        let hidden = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri(format!("/api/v1/files/{}", pack.id))
                    .header("Authorization", format!("Bearer {}", token.as_str()))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(hidden.status(), axum::http::StatusCode::NOT_FOUND);
        drop(hidden);
        assert!(controller.delete_file_from_network(pack.id).await.is_err());
        assert!(owner.db.delete_file(&ids[0]).is_err());
        assert!(
            pack.encrypted_index
                .windows(b"member-0.bin".len())
                .all(|w| w != b"member-0.bin")
        );
        drop(app);
        drop(controller);
        let owner = owner.stop().await.launch(true).await;
        let controller = file_controller(&owner).await;
        assert!(controller.shard_store.list_all().await.unwrap().is_empty());
        for (id, original) in ids.iter().zip(&originals) {
            let output = owner.disk.temp.path().join(format!("{id}.restored"));
            controller.download_file(*id, output.clone()).await.unwrap();
            assert_eq!(tokio::fs::read(output).await.unwrap(), *original);
        }
        let manifest = owner.db.get_file(&ids[0]).unwrap();
        let mut altered = manifest.clone();
        altered.content_hash[0] ^= 1;
        assert!(
            controller
                .fetch_and_reconstruct_chunk(&altered, 0)
                .await
                .is_err()
        );
        let facts = controller
            .observe_file_durability(ids[2], pack.size)
            .await
            .unwrap();
        assert_eq!(facts.total_chunks, 1);
        assert_eq!(facts.min_reachable_shards, Some(14));
        assert_eq!(facts.min_independent_hosts, Some(1));
        assert_eq!(
            facts.state,
            crate::controller::durability::DurabilityState::Degraded
        );
        controller.delete_file_from_network(ids[0]).await.unwrap();
        controller.delete_file_from_network(ids[0]).await.unwrap();
        assert!(owner.db.get_file(&ids[0]).is_err());
        assert_eq!(host.objects.usage().await.unwrap().object_count, 14);
        let output = owner.disk.temp.path().join("remaining.bin");
        controller
            .download_file(ids[1], output.clone())
            .await
            .unwrap();
        assert_eq!(tokio::fs::read(output).await.unwrap(), originals[1]);
        controller.delete_file_from_network(ids[1]).await.unwrap();
        assert_eq!(host.objects.usage().await.unwrap().object_count, 14);
        // Losing one route must retain the final member and deletion intent,
        // rather than treating the remaining index as the complete object set.
        let row = owner
            .db
            .placements_for_chunk(pack.id, pack.pack_version, 0)
            .unwrap()
            .remove(0)
            .1;
        let mut key = [0; 74];
        key[..16].copy_from_slice(pack.id.as_bytes());
        key[16..32].copy_from_slice(pack.pack_version.as_bytes());
        key[32..40].copy_from_slice(&0u64.to_be_bytes());
        key[40..42].copy_from_slice(&row.shard_index.to_be_bytes());
        key[42..].copy_from_slice(row.id.as_bytes());
        let index_value = {
            let transaction = owner.db.db.begin_write().unwrap();
            let value = transaction
                .open_table(crate::metadata::TABLE_PLACEMENT_INDEX)
                .unwrap()
                .remove(key.as_slice())
                .unwrap()
                .unwrap()
                .value()
                .to_vec();
            transaction.commit().unwrap();
            value
        };
        assert!(controller.delete_file_from_network(ids[2]).await.is_err());
        assert_eq!(host.objects.usage().await.unwrap().object_count, 1);
        assert!(owner.db.get_file(&ids[2]).is_ok());
        assert_eq!(
            owner.db.get_pack(pack.id).unwrap().unwrap().state,
            crate::packs::PackState::DeletePending
        );
        {
            let transaction = owner.db.db.begin_write().unwrap();
            transaction
                .open_table(crate::metadata::TABLE_PLACEMENT_INDEX)
                .unwrap()
                .insert(key.as_slice(), index_value.as_slice())
                .unwrap();
            transaction.commit().unwrap();
        }
        controller.delete_file_from_network(ids[2]).await.unwrap();
        controller.delete_file_from_network(ids[2]).await.unwrap();
        assert_eq!(host.objects.usage().await.unwrap().object_count, 0);
        assert!(owner.db.list_files().unwrap().is_empty());
        assert_eq!(
            owner.db.get_pack(pack.id).unwrap().unwrap().state,
            crate::packs::PackState::Deleted
        );
        drop(controller);
        owner.stop().await;
        let disk = host.stop().await;
        scan(disk.temp.path(), b"PACK_MEMBER_FIRST_89dc21");
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_batch_pack_member_limit_splits_without_per_file_objects() {
    use tower::ServiceExt;
    tokio::time::timeout(Duration::from_secs(240), async {
        let host = Disk::new(138).launch(true).await;
        let owner = private_owner_disk(139, &host).launch(true).await;
        owner_pool(&owner, &host)
            .await
            .discover(host.peer())
            .await
            .unwrap();
        let controller = file_controller(&owner).await;
        let (app, token) = file_api(&owner, controller.clone());
        let count = crate::packs::MAX_PACK_MEMBERS + 1;
        let upload_temp = tempfile::tempdir().unwrap();
        let src_dir = upload_temp.path().join("many-tiny");
        std::fs::create_dir_all(&src_dir).unwrap();
        for index in 0..count {
            std::fs::write(src_dir.join(format!("tiny-{index}.bin")), [index as u8]).unwrap();
        }
        let response = app
            .clone()
            .oneshot(post_auth_request(
                &token,
                "/api/v1/files/upload-local",
                axum::body::Body::from(
                    serde_json::json!({ "path": src_dir.to_string_lossy() }).to_string(),
                ),
                "application/json",
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::ACCEPTED);
        let json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), 16384)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(json["queued_files"], count);

        tokio::time::timeout(Duration::from_secs(120), async {
            while owner.db.list_files().unwrap().len() < count {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();

        let files = owner.db.list_files().unwrap();
        assert_eq!(files.len(), count);
        let packs = owner.db.list_packs().unwrap();
        assert_eq!(packs.len(), 2);
        let mut sizes: Vec<_> = packs.iter().map(|pack| pack.member_ids.len()).collect();
        sizes.sort();
        assert_eq!(sizes, [1, crate::packs::MAX_PACK_MEMBERS]);
        assert_eq!(host.objects.usage().await.unwrap().object_count, 28);
        for index in [0, crate::packs::MAX_PACK_MEMBERS] {
            let name = format!("tiny-{index}.bin");
            let file = files.iter().find(|f| f.name == name).unwrap();
            let output = owner.disk.temp.path().join(format!("boundary-{index}.bin"));
            controller
                .download_file(file.id, output.clone())
                .await
                .unwrap();
            assert_eq!(std::fs::read(output).unwrap(), [index as u8]);
        }
        for file in files {
            controller.delete_file_from_network(file.id).await.unwrap();
        }
        assert_eq!(host.objects.usage().await.unwrap().object_count, 0);
        assert!(owner.db.list_files().unwrap().is_empty());
        drop(app);
        drop(controller);
        owner.stop().await;
        host.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_batch_pack_lost_waiter_restart_resumes_original_members_and_receipt() {
    use tower::ServiceExt;
    tokio::time::timeout(Duration::from_secs(90), async {
        let host = Disk::new(136).launch(true).await;
        let owner = private_owner_disk(137, &host).launch(true).await;
        owner_pool(&owner, &host)
            .await
            .discover(host.peer())
            .await
            .unwrap();
        let controller = file_controller(&owner).await;
        let originals = [
            b"PACK_RESUME_FIRST_736ae9".repeat(200),
            b"PACK_RESUME_SECOND_c546db".repeat(300),
        ];
        let src_dir = owner.disk.temp.path().join("resume-pack");
        std::fs::create_dir_all(&src_dir).unwrap();
        let p0 = src_dir.join("first.bin");
        let p1 = src_dir.join("second.bin");
        std::fs::write(&p0, &originals[0]).unwrap();
        std::fs::write(&p1, &originals[1]).unwrap();
        let mut builder = crate::controller::packs::PackBuilder::new(&controller)
            .await
            .unwrap();
        builder.append_path(&p0, "first.bin".into()).await.unwrap();
        builder.append_path(&p1, "second.bin".into()).await.unwrap();
        let (mut pack_source, pack_record) = builder.seal(&controller).await.unwrap();

        let (ready, started) = tokio::sync::oneshot::channel();
        let (release, held) = std::sync::mpsc::channel();
        host.host.test_after_publication(move || {
            let _ = ready.send(());
            held.recv().unwrap();
            Ok(())
        });

        pack_source.hand_off();
        let call = tokio::spawn({
            let controller = controller.clone();
            let path = pack_source.path().to_path_buf();
            let record = pack_record.clone();
            async move {
                let result = controller.upload_pack_file(path, record).await;
                let _ = pack_source.settle().await;
                result
            }
        });
        started.await.unwrap();
        let transfer = owner
            .db
            .list_active_transfers()
            .unwrap()
            .into_iter()
            .find(|t| t.direction == crate::metadata::TransferDirection::Upload)
            .unwrap();
        let source = std::path::PathBuf::from(transfer.source_path.as_ref().unwrap());
        let physical = transfer.file_id.unwrap();
        let record = owner.db.get_pack(physical).unwrap().unwrap();
        assert_eq!(record.state, crate::packs::PackState::Prepared);
        assert_eq!(record.member_ids.len(), 2);
        assert!(owner.db.list_all_file_manifests().unwrap().is_empty());
        let bytes = std::fs::read(&source).unwrap();
        assert_eq!(
            crate::vault::compute_stripe_root_hash(
                bytes.len() as u64,
                &[Sha256::digest(&bytes).into()],
            ),
            record.source_hash
        );
        assert!(bytes.ends_with(&originals[1]));
        let row = first_hosted_row(&owner, &host, physical, record.pack_version);
        let receipt = host
            .db
            .get_hosted_placement(row.id)
            .unwrap()
            .unwrap()
            .receipt;
        call.abort();
        assert!(call.await.unwrap_err().is_cancelled());
        drop(controller);
        let disk = owner.stop().await;
        assert!(source.is_file());
        release.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while host.db.get_hosted_placement(row.id).unwrap().unwrap().state
                != HostedPlacementState::Committed
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let owner = disk.launch(true).await;
        assert_eq!(owner.db.get_pack(physical).unwrap(), Some(record.clone()));
        assert!(owner.db.list_files().unwrap().is_empty());
        let controller = file_controller(&owner).await;
        let (app, token) = file_api(&owner, controller.clone());
        let response = app
            .clone()
            .oneshot(post_auth_request(
                &token,
                &format!("/api/v1/transfers/{}/resume", transfer.id),
                axum::body::Body::empty(),
                "application/json",
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), 8192)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            json["file_ids"],
            serde_json::json!(
                record
                    .member_ids
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
            )
        );
        assert_eq!(json["file_id"], record.member_ids[0].to_string());
        assert_eq!(
            owner.db.get_pack(physical).unwrap().unwrap().state,
            crate::packs::PackState::Committed
        );
        assert_eq!(owner.db.list_files().unwrap().len(), 2);
        assert_eq!(host.objects.usage().await.unwrap().object_count, 14);
        assert_eq!(
            owner.db.get_placement(row.id).unwrap().unwrap().receipt,
            Some(receipt)
        );
        tokio::time::timeout(Duration::from_secs(5), async {
            while source.exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        for (id, original) in record.member_ids.iter().zip(&originals) {
            let output = owner.disk.temp.path().join(format!("{id}.restored"));
            controller.download_file(*id, output.clone()).await.unwrap();
            assert_eq!(std::fs::read(output).unwrap(), *original);
        }
        drop(app);
        drop(controller);
        owner.stop().await;
        let disk = host.stop().await;
        scan(disk.temp.path(), b"PACK_RESUME_FIRST_736ae9");
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_api_batch_pack_failure_retains_prepared_source() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let owner = Disk::new(123).launch(false).await;
        let controller = file_controller(&owner).await;
        let src_dir = owner.disk.temp.path().join("failed-pack");
        std::fs::create_dir_all(&src_dir).unwrap();
        let p0 = src_dir.join("first.bin");
        let p1 = src_dir.join("second.bin");
        std::fs::write(&p0, b"first original").unwrap();
        std::fs::write(&p1, b"second original").unwrap();
        let mut builder = crate::controller::packs::PackBuilder::new(&controller)
            .await
            .unwrap();
        builder.append_path(&p0, "first.bin".into()).await.unwrap();
        builder.append_path(&p1, "second.bin".into()).await.unwrap();
        let (mut source, record) = builder.seal(&controller).await.unwrap();
        source.hand_off();
        assert!(
            controller
                .upload_pack_file(source.path().to_path_buf(), record)
                .await
                .is_err()
        );
        let _ = source.settle().await;
        drop(source);
        let transfers = owner.db.list_all_transfers().unwrap();
        assert_eq!(transfers.len(), 1);
        for transfer in transfers {
            assert_eq!(transfer.status, crate::metadata::TransferStatus::Paused);
            let source_bytes = std::fs::read(transfer.source_path.unwrap()).unwrap();
            assert!(source_bytes.ends_with(b"first originalsecond original"));
            let pack = owner
                .db
                .get_pack(transfer.file_id.unwrap())
                .unwrap()
                .unwrap();
            assert_eq!(pack.state, crate::packs::PackState::Prepared);
            assert_eq!(pack.member_ids.len(), 2);
            assert!(owner.db.list_files().unwrap().is_empty());
        }
        drop(controller);
        owner.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_batch_pack_failed_append_leaves_other_members_restorable() {
    tokio::time::timeout(Duration::from_secs(90), async {
        let host = Disk::new(140).launch(true).await;
        let owner = private_owner_disk(141, &host).launch(true).await;
        owner_pool(&owner, &host)
            .await
            .discover(host.peer())
            .await
            .unwrap();
        let controller = file_controller(&owner).await;
        let src_dir = owner.disk.temp.path().join("partial-pack");
        std::fs::create_dir_all(&src_dir).unwrap();
        let first = b"PACK_KEEP_FIRST".repeat(500);
        let second = b"PACK_KEEP_SECOND".repeat(300);
        std::fs::write(src_dir.join("first.bin"), &first).unwrap();
        std::fs::write(src_dir.join("rejected.bin"), b"PACK_REJECTED".repeat(900)).unwrap();
        std::fs::write(src_dir.join("second.bin"), &second).unwrap();

        let mut builder = crate::controller::packs::PackBuilder::new(&controller)
            .await
            .unwrap();
        builder
            .append_path(&src_dir.join("first.bin"), "first.bin".into())
            .await
            .unwrap();
        // Fails before any byte is copied.
        assert!(
            builder
                .append_path(&src_dir.join("missing.bin"), "missing.bin".into())
                .await
                .is_err()
        );
        // Fails after every byte was copied, so the staged bytes must be rolled back.
        assert!(
            builder
                .append_path(&src_dir.join("rejected.bin"), "rejected/name".into())
                .await
                .is_err()
        );
        builder
            .append_path(&src_dir.join("second.bin"), "second.bin".into())
            .await
            .unwrap();

        let (mut source, record) = builder.seal(&controller).await.unwrap();
        let ids = record.member_ids.clone();
        assert_eq!(ids.len(), 2);
        source.hand_off();
        controller
            .upload_pack_file(source.path().to_path_buf(), record)
            .await
            .unwrap();
        let _ = source.settle().await;
        drop(source);
        for (id, original) in ids.iter().zip([&first, &second]) {
            let output = owner.disk.temp.path().join(format!("{id}.restored"));
            controller.download_file(*id, output.clone()).await.unwrap();
            assert_eq!(std::fs::read(output).unwrap(), *original);
        }
        drop(controller);
        owner.stop().await;
        host.stop().await;
    })
    .await
    .unwrap();
}

// A backslash is a legal filename character on Unix but not in a pack index, which
// makes one file fail to join its pack without relying on timing or permissions.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_local_folder_backup_keeps_other_files_when_one_cannot_be_packed() {
    use tower::ServiceExt;
    tokio::time::timeout(Duration::from_secs(90), async {
        let host = Disk::new(142).launch(true).await;
        let owner = private_owner_disk(143, &host).launch(true).await;
        owner_pool(&owner, &host)
            .await
            .discover(host.peer())
            .await
            .unwrap();
        let controller = file_controller(&owner).await;
        let (app, token) = file_api(&owner, controller.clone());
        let upload_temp = tempfile::tempdir().unwrap();
        let src_dir = upload_temp.path().join("mixed");
        std::fs::create_dir_all(&src_dir).unwrap();
        let names = ["a.txt", "b.txt", "c\\odd.txt", "d.txt"];
        for name in names {
            std::fs::write(src_dir.join(name), format!("contents of {name}")).unwrap();
        }
        let response = app
            .clone()
            .oneshot(post_auth_request(
                &token,
                "/api/v1/files/upload-local",
                axum::body::Body::from(
                    serde_json::json!({ "path": src_dir.to_string_lossy() }).to_string(),
                ),
                "application/json",
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::ACCEPTED);

        let stored = || {
            let mut stored: Vec<_> = owner
                .db
                .list_files()
                .unwrap()
                .into_iter()
                .map(|file| file.name)
                .collect();
            stored.sort();
            stored
        };
        let _ = tokio::time::timeout(Duration::from_secs(30), async {
            while stored().len() < names.len() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await;
        assert_eq!(stored(), names);
        for file in owner.db.list_files().unwrap() {
            let output = owner.disk.temp.path().join(format!("{}.restored", file.id));
            controller
                .download_file(file.id, output.clone())
                .await
                .unwrap();
            assert_eq!(
                std::fs::read(output).unwrap(),
                format!("contents of {}", file.name).into_bytes()
            );
        }
        drop(app);
        drop(controller);
        owner.stop().await;
        host.stop().await;
    })
    .await
    .unwrap();
}

// Paused uploads keep their staged packs, so a full staging area is an ordinary state.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_local_folder_backup_survives_full_pack_staging() {
    use tower::ServiceExt;
    tokio::time::timeout(Duration::from_secs(90), async {
        let host = Disk::new(146).launch(true).await;
        let owner = private_owner_disk(147, &host).launch(true).await;
        owner_pool(&owner, &host)
            .await
            .discover(host.peer())
            .await
            .unwrap();
        let controller = file_controller(&owner).await;
        let (app, token) = file_api(&owner, controller.clone());
        let mut held = Vec::new();
        while let Ok(pack) = crate::controller::packs::PackBuilder::new(&controller).await {
            held.push(pack);
        }
        assert_eq!(held.len(), crate::config::MAX_CONCURRENT_UPLOADS);

        let upload_temp = tempfile::tempdir().unwrap();
        let src_dir = upload_temp.path().join("staging-full");
        std::fs::create_dir_all(&src_dir).unwrap();
        let names = ["a.txt", "b.txt", "c.txt"];
        for name in names {
            std::fs::write(src_dir.join(name), name).unwrap();
        }
        let response = app
            .clone()
            .oneshot(post_auth_request(
                &token,
                "/api/v1/files/upload-local",
                axum::body::Body::from(
                    serde_json::json!({ "path": src_dir.to_string_lossy() }).to_string(),
                ),
                "application/json",
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::ACCEPTED);
        let _ = tokio::time::timeout(Duration::from_secs(20), async {
            while owner.db.list_files().unwrap().len() < names.len() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await;
        let mut stored: Vec<_> = owner
            .db
            .list_files()
            .unwrap()
            .into_iter()
            .map(|file| file.name)
            .collect();
        stored.sort();
        assert_eq!(stored, names);
        drop(held);
        drop(app);
        drop(controller);
        owner.stop().await;
        host.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_incomplete_local_folder_backup_is_listed_as_failed() {
    use tower::ServiceExt;
    tokio::time::timeout(Duration::from_secs(90), async {
        // No host: every upload pauses, and there is no staging space for packs.
        let owner = Disk::new(148).launch(false).await;
        let controller = file_controller(&owner).await;
        let (app, token) = file_api(&owner, controller.clone());
        let mut held = Vec::new();
        while let Ok(pack) = crate::controller::packs::PackBuilder::new(&controller).await {
            held.push(pack);
        }
        let upload_temp = tempfile::tempdir().unwrap();
        let src_dir = upload_temp.path().join("offline");
        std::fs::create_dir_all(&src_dir).unwrap();
        for index in 0..8 {
            std::fs::write(src_dir.join(format!("{index}.txt")), b"offline").unwrap();
        }
        let response = app
            .clone()
            .oneshot(post_auth_request(
                &token,
                "/api/v1/files/upload-local",
                axum::body::Body::from(
                    serde_json::json!({ "path": src_dir.to_string_lossy() }).to_string(),
                ),
                "application/json",
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::ACCEPTED);
        let failed = tokio::time::timeout(Duration::from_secs(60), async {
            loop {
                if let Some(transfer) = owner
                    .db
                    .list_all_transfers()
                    .unwrap()
                    .into_iter()
                    .find(|t| t.status == crate::metadata::TransferStatus::Failed)
                {
                    return transfer;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(failed.file_name, "offline");
        let error = failed.error.unwrap();
        assert!(error.starts_with("3 of 8 files"), "{error}");
        // The five attempted files stay resumable and are not counted as missed.
        assert_eq!(
            owner
                .db
                .list_all_transfers()
                .unwrap()
                .iter()
                .filter(|t| t.status == crate::metadata::TransferStatus::Paused)
                .count(),
            5
        );
        drop(held);
        drop(app);
        drop(controller);
        owner.stop().await;
    })
    .await
    .unwrap();
}
