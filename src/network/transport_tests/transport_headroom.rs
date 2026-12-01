use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_api_live_durability_distinguishes_restore_from_host_diversity_and_missing_objects()
 {
    tokio::time::timeout(Duration::from_secs(90), async {
        let host = Disk::new(130).launch(true).await;
        let owner = private_owner_disk(131, &host).launch(true).await;
        owner_pool(&owner, &host)
            .await
            .discover(host.peer())
            .await
            .unwrap();
        let controller = file_controller(&owner).await;
        let input = owner.disk.temp.path().join("live-durability.bin");
        let bytes = b"LIVE_RESTORE_PROOF_PRIVATE_ONE_ACCOUNT_97c3".repeat(55);
        tokio::fs::write(&input, &bytes).await.unwrap();
        let file = controller.upload_file(input).await.unwrap();
        let backup = owner.db.get_backup_intent(file).unwrap().unwrap();
        let rows = owner
            .db
            .placements_for_chunk(file, backup.file_version_id, 0)
            .unwrap();
        let (app, token) = file_api(&owner, controller.clone());
        let url = format!("/api/v1/files/{file}");
        let audit_url = format!("/api/v1/files/{file}/audit");

        // Passive GET endpoints remain honest (committed-unverified -> unknown) and send 0 outbound audits.
        let before_poll_stats = owner
            .network
            .handle
            .placement_transport_stats()
            .await
            .unwrap();
        let first = file_api_get(&app, &token, &url).await;
        assert_eq!(first["health_status"], "unknown");
        assert!(first["durability"]["reconstructable"].is_null());
        let _ = file_api_get(&app, &token, "/api/v1/files").await;
        let _ = file_api_get(&app, &token, "/api/v1/status").await;
        let after_poll_stats = owner
            .network
            .handle
            .placement_transport_stats()
            .await
            .unwrap();
        assert_eq!(
            after_poll_stats.outbound_exchanges, before_poll_stats.outbound_exchanges,
            "passive GET polls must trigger 0 outbound P2P exchanges"
        );

        let audit_full = file_api_post(&app, &token, &audit_url).await;
        assert_eq!(audit_full["placements_audited"], 14);
        assert_eq!(audit_full["placements_passed"], 14);
        let full = file_api_get(&app, &token, &url).await;
        assert_eq!(full["durability"]["state"], "degraded");
        assert_eq!(full["durability"]["reconstructable"], true);
        assert_eq!(full["durability"]["durable"], false);
        assert_eq!(full["durability"]["min_reachable_shards"], 14);
        assert_eq!(full["durability"]["min_independent_hosts"], 1);
        assert!(
            full["health_details"]["reason"]
                .as_str()
                .unwrap()
                .contains("across 1 private hosts")
        );
        assert!(
            !full["health_details"]["reason"]
                .as_str()
                .unwrap()
                .contains("Sentinel repair is queued")
        );
        controller.invalidate_file_durability(file);
        assert_eq!(
            file_api_get(&app, &token, &url).await["durability"]["state"],
            "unknown"
        );
        let _ = file_api_post(&app, &token, &audit_url).await;
        let full = file_api_get(&app, &token, &url).await;
        let listing = file_api_get(&app, &token, "/api/v1/files").await;
        assert_eq!(listing["files"][0]["durability"], full["durability"]);
        let status = file_api_get(&app, &token, "/api/v1/status").await;
        // All 14/14 pieces are intact under intentional DegradedPrivate policy; must not raise active degraded alarm counter.
        assert_eq!(status["durability"]["degraded_files"], 0);
        assert_eq!(status["durability"]["durable_files"], 1);
        assert!(status.get("survival_window_hours").is_none());
        for (_, row) in rows.iter().take(6) {
            host.objects
                .delete_for_owner(row.id, row.owner_account_id)
                .await
                .unwrap();
        }
        controller.invalidate_file_durability(file);
        let _ = file_api_post(&app, &token, &audit_url).await;
        let partial = file_api_get(&app, &token, &url).await;
        assert_eq!(partial["durability"]["min_reachable_shards"], 8);
        assert_eq!(partial["durability"]["state"], "degraded");
        let row = &rows[6].1;
        host.objects
            .delete_for_owner(row.id, row.owner_account_id)
            .await
            .unwrap();
        controller.invalidate_file_durability(file);
        let _ = file_api_post(&app, &token, &audit_url).await;
        let unavailable = file_api_get(&app, &token, &url).await;
        assert_eq!(unavailable["durability"]["min_reachable_shards"], 7);
        assert_eq!(unavailable["durability"]["state"], "unavailable");
        assert_eq!(
            file_api_get(&app, &token, "/api/v1/status").await["durability"]["unavailable_files"],
            1
        );
        let empty_path = owner.disk.temp.path().join("empty.bin");
        tokio::fs::write(&empty_path, []).await.unwrap();
        let empty = controller.upload_file(empty_path).await.unwrap();
        let empty_info = file_api_get(&app, &token, &format!("/api/v1/files/{empty}")).await;
        assert_eq!(empty_info["durability"]["state"], "durable");
        assert_eq!(empty_info["durability"]["total_chunks"], 0);
        assert_eq!(
            file_api_get(&app, &token, "/api/v1/status").await["weakest_file_id"],
            file.to_string()
        );
        // Owner rows still carry all 14 receipts; live checks must not trust them alone.
        assert_eq!(
            owner
                .db
                .placements_for_chunk(file, backup.file_version_id, 0)
                .unwrap()
                .len(),
            14
        );
        drop(app);
        drop(controller);
        owner.stop().await;
        host.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_passive_status_and_files_poll_500_files_zero_outbound_audits() {
    tokio::time::timeout(Duration::from_secs(90), async {
        let host = Disk::new(140).launch(true).await;
        let owner = private_owner_disk(141, &host).launch(true).await;
        owner_pool(&owner, &host)
            .await
            .discover(host.peer())
            .await
            .unwrap();
        let controller = file_controller(&owner).await;

        // Upload 1 real seed file so we have authentic account/chunk commitments,
        // then replicate into 500 distinct files with valid signed host placements.
        let seed_path = owner.disk.temp.path().join("seed-500.bin");
        let seed_bytes = b"SCALE_PASSIVE_POLL_SEED_".repeat(128);
        tokio::fs::write(&seed_path, &seed_bytes).await.unwrap();
        let _seed_file = controller.upload_file(seed_path).await.unwrap();

        let base_payload = owner.db.export_recovery_payload().unwrap();
        let template_file = base_payload
            .files
            .first()
            .expect("seed file manifest")
            .manifest
            .clone();
        assert!(!base_payload.placements.is_empty());

        let mut synthetic_files = Vec::with_capacity(499);

        for idx in 1..500usize {
            let file_id = uuid::Uuid::new_v4();
            let version_id = uuid::Uuid::new_v4();

            let mut manifest = template_manifest_for_test(&template_file, file_id, idx);
            let storage = match template_file.storage {
                crate::metadata::FileStorage::Packed {
                    pack_id,
                    pack_version,
                    pack_size,
                    ..
                } => crate::metadata::FileStorage::Packed {
                    pack_id,
                    pack_version,
                    member_version: version_id,
                    pack_size,
                },
                other => other,
            };
            manifest.storage = storage;
            synthetic_files.push(crate::recovery::capsule::CapsuleFileEntry { manifest });
        }

        let batch = crate::recovery::capsule::RecoveryCapsulePayload {
            version: base_payload.version,
            files: synthetic_files,
            packs: vec![],
            placements: vec![],
            tombstones: vec![],
            revocations: vec![],
        };
        owner.db.hydrate_recovery_capsule(&batch).unwrap();
        assert_eq!(owner.db.list_files().unwrap().len(), 500);

        let (app, token) = file_api(&owner, controller.clone());
        let before_stats = owner
            .network
            .handle
            .placement_transport_stats()
            .await
            .unwrap();

        // Repeatedly poll passive UI endpoints across all 500 files (> old MAX_CACHED_FILES=256).
        let status_1 = file_api_get(&app, &token, "/api/v1/status").await;
        let mut observed_files = 0usize;
        for page in 1..=5 {
            let res = file_api_get(
                &app,
                &token,
                &format!("/api/v1/files?page={page}&limit=100"),
            )
            .await;
            let items = res["files"].as_array().unwrap();
            observed_files += items.len();
            assert_eq!(items[0]["health_status"], "unknown");
            assert!(items[0]["durability"]["reconstructable"].is_null());
        }
        let status_2 = file_api_get(&app, &token, "/api/v1/status").await;
        let files_p1 = file_api_get(&app, &token, "/api/v1/files?page=1&limit=100").await;

        let after_stats = owner
            .network
            .handle
            .placement_transport_stats()
            .await
            .unwrap();

        assert_eq!(observed_files, 500);
        assert_eq!(files_p1["total"], 500);
        assert_eq!(
            after_stats.outbound_exchanges, before_stats.outbound_exchanges,
            "passive /status and /files polls must emit zero outbound audit exchanges"
        );
        assert_eq!(status_1["durability"]["total_files"], 500);
        assert_eq!(status_2["durability"]["total_files"], 500);
        assert_eq!(
            status_1["durability"]["durable_files"], 0,
            "passive poll must not claim files durable without active verification"
        );
        assert_eq!(status_1["durability"]["unknown_files"], 500);

        drop(app);
        drop(controller);
        owner.stop().await;
        host.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_connection_pruner_evicts_idle_non_partners_to_preserve_partner_headroom() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let hub = Disk::new(220)
            .launch_with_watermarks(
                true,
                crate::network::headroom::Watermarks {
                    incoming: 2,
                    outgoing: 2,
                    total: 2,
                    discovery_cap: 2,
                    grace: Duration::from_millis(150),
                },
            )
            .await;
        let partner = Disk::new(221).launch(true).await;
        let idle_1 = Disk::new(222).launch(true).await;
        let idle_2 = Disk::new(223).launch(true).await;

        hub.network
            .handle
            .update_active_partners([partner.peer()].into_iter().collect())
            .await
            .unwrap();

        let hub_addr = hub.address.clone().with(Protocol::P2p(hub.peer()));
        idle_1.network.handle.dial(hub_addr.clone()).await.unwrap();
        partner.network.handle.dial(hub_addr.clone()).await.unwrap();

        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let peers = hub.network.handle.get_connected_peers().await.unwrap();
                if peers.contains(&idle_1.peer()) && peers.contains(&partner.peer()) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();

        // Allow both initial connections to pass the idle grace window.
        tokio::time::sleep(Duration::from_millis(220)).await;

        // Establishing a 3rd inbound connection pushes total > 2, forcing the pruner to evict
        // the stalest idle non-partner (`idle_1`) while protecting `partner`.
        idle_2.network.handle.dial(hub_addr).await.unwrap();

        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let peers = hub.network.handle.get_connected_peers().await.unwrap();
                if peers.contains(&idle_2.peer())
                    && peers.contains(&partner.peer())
                    && !peers.contains(&idle_1.peer())
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .unwrap();

        let final_peers = hub.network.handle.get_connected_peers().await.unwrap();
        assert!(final_peers.contains(&partner.peer()));
        assert!(!final_peers.contains(&idle_1.peer()));

        idle_2.stop().await;
        idle_1.stop().await;
        partner.stop().await;
        hub.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_inbound_connection_per_subnet_cap_closes_fifth_connection_and_exempts_friends() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let friend_disk = Disk::new(235);
        let friend_peer = friend_disk.identity.device_keypair().public().to_peer_id();
        let friend = friend_disk.launch(false).await;

        let mut hub_disk = Disk::new(230);
        {
            let mut cfg = hub_disk.config.active();
            // Explicitly disable local bypass so 127.0.0.1 exercises the 4-connection /24 cap.
            cfg.network.allow_local_peers = Some(false);
            cfg.network.friends = vec![friend_peer.to_string()];
            hub_disk.config = Arc::new(
                RuntimeConfig::new(cfg, &hub_disk.temp.path().join("config.toml")).unwrap(),
            );
        }
        let hub = hub_disk.launch(false).await;
        let hub_addr = hub.address.clone().with(Protocol::P2p(hub.peer()));

        let mut peers = Vec::new();
        for idx in 1u8..=4 {
            let p = Disk::new(230 + idx).launch(false).await;
            p.network.handle.dial(hub_addr.clone()).await.unwrap();
            peers.push(p);
        }

        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let connected = hub.network.handle.get_connected_peers().await.unwrap();
                if peers.iter().all(|p| connected.contains(&p.peer())) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();

        // 5th inbound connection from same subnet is immediately closed via swarm.close_connection.
        let fifth = Disk::new(236).launch(false).await;
        let _ = fifth.network.handle.dial(hub_addr.clone()).await;

        // Configured friend peer bypasses the cap and stays connected.
        friend.network.handle.dial(hub_addr).await.unwrap();

        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let connected = hub.network.handle.get_connected_peers().await.unwrap();
                if connected.contains(&friend.peer()) && !connected.contains(&fifth.peer()) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();

        // Brief settle window to confirm the 5th peer remains excluded.
        tokio::time::sleep(Duration::from_millis(150)).await;
        let connected = hub.network.handle.get_connected_peers().await.unwrap();
        assert!(connected.contains(&friend.peer()));
        assert!(!connected.contains(&fifth.peer()));

        fifth.stop().await;
        friend.stop().await;
        for p in peers {
            p.stop().await;
        }
        hub.stop().await;
    })
    .await
    .unwrap();
}
