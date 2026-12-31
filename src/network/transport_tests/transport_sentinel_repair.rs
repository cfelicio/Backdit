use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_audit_background_verifies_and_enforces_metered_mode() {
    use crate::{
        bandwidth::{BandwidthManager, TransferVolumeTracker},
        config::BackditConfig,
        controller::{ControllerError, placements::OwnerTransfers},
        runtime_config::RuntimeConfig,
    };

    tokio::time::timeout(Duration::from_secs(30), async {
        let host = Disk::new(122).launch(false).await;
        let owner = Disk::new(123).launch(false).await;
        let pool = owner_pool(&owner, &host).await;
        let dir = tempfile::tempdir().unwrap();
        let cfg = Arc::new(
            RuntimeConfig::new(BackditConfig::default(), &dir.path().join("config.toml")).unwrap(),
        );
        let now = crate::common::time::unix_timestamp().unwrap();
        let tracker = Arc::new(TransferVolumeTracker::new(now));
        let bw = Arc::new(BandwidthManager::new(tracker, &cfg.active().bandwidth, now));
        let transfers = OwnerTransfers::new(
            owner.disk.identity.clone(),
            owner.db.clone(),
            pool,
            owner.workers.clone(),
        )
        .with_bandwidth(bw)
        .with_config(cfg.clone());

        let bytes: Arc<[u8]> = Arc::from(b"BACKGROUND_AUDIT_METERED_MODE_CHECK_2026".repeat(64));
        let journal = transfers
            .prepare_store(owner_intent(&host, &bytes))
            .await
            .unwrap();
        let id = owner.db.get_journal(journal).unwrap().unwrap().placements[0];
        transfers.apply_store(journal, bytes).await.unwrap();

        assert!(!transfers.is_metered());
        transfers.audit_background(id).await.unwrap();

        cfg.update(|c| {
            c.bandwidth.metered_mode = true;
            Ok(())
        })
        .unwrap();
        assert!(transfers.is_metered());
        assert!(matches!(
            transfers.audit_background(id).await,
            Err(ControllerError::Network(NetworkError::ResourceUnavailable))
        ));

        cfg.update(|c| {
            c.bandwidth.metered_mode = false;
            Ok(())
        })
        .unwrap();
        transfers.audit_background(id).await.unwrap();

        drop(transfers);
        owner.stop().await;
        host.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sentinel_risk_audits_populate_stats_hosts_health_and_audit_coverage() {
    tokio::time::timeout(Duration::from_secs(180), async {
        let mut hosts = Vec::new();
        for entropy in 180..194 {
            hosts.push(Disk::new(entropy).launch(false).await);
        }
        let owner = Disk::new(195).launch(false).await;
        for host in &hosts {
            owner_pool(&owner, host)
                .await
                .discover(host.peer())
                .await
                .unwrap();
        }
        let controller = file_controller(&owner).await;
        let input = owner.disk.temp.path().join("sentinel-pass.bin");
        let bytes = b"SENTINEL_V2_PASS_REGRESSION_".repeat(128);
        tokio::fs::write(&input, &bytes).await.unwrap();
        let file = controller.upload_file(input).await.unwrap();

        let (app, token) = file_api(&owner, controller.clone());
        let pre_file = file_api_get(&app, &token, &format!("/api/v1/files/{file}")).await;
        assert_eq!(pre_file["health_status"], "unknown");
        let pre_metrics = file_api_get(&app, &token, "/api/v1/metrics").await;
        assert_eq!(pre_metrics["percent_recently_audited"], 0.0);

        let sentinel = crate::sentinel::Sentinel::new(
            owner.db.clone(),
            owner.network.handle.clone(),
            owner.disk.config.clone(),
        )
        .with_identity_bundle(owner.disk.identity.clone())
        .with_placement_pool(controller.placement_clients())
        .with_durability_monitor(controller.durability_monitor());

        let now = crate::common::time::unix_timestamp().unwrap();
        sentinel.run_risk_based_audits(now).await;

        // Every host peer now has populated PeerStats with last_successful_audit >= now.
        for host in &hosts {
            let stats = owner
                .db
                .get_peer(&host.peer().to_bytes())
                .unwrap()
                .expect("sentinel audit must persist PeerStats");
            assert!(stats.last_successful_audit >= now);
            assert!(stats.successful_audits >= 1);
            assert!(stats.score >= 1);
            assert!(stats.merkle_audits_pass + stats.full_fetch_audits_pass >= 1);
        }

        // /api/v1/peers/hosting-my-data is populated from active placement records.
        let hosts_resp = file_api_get(&app, &token, "/api/v1/peers/hosting-my-data").await;
        assert_eq!(hosts_resp["total"], 14);
        for peer_info in hosts_resp["peers"].as_array().unwrap() {
            assert_eq!(peer_info["shards_hosted"], 1);
            let passes = peer_info["quick_check_pass"].as_u64().unwrap()
                + peer_info["data_proof_pass"].as_u64().unwrap();
            assert!(passes >= 1);
            assert!(peer_info["last_audit_timestamp"].as_u64().unwrap() >= now);
        }

        // Uploaded file transitions from "unknown" to "healthy", and percent_recently_audited hits 100%.
        let post_file = file_api_get(&app, &token, &format!("/api/v1/files/{file}")).await;
        assert_eq!(post_file["health_status"], "healthy");
        assert_eq!(post_file["durability"]["state"], "durable");
        let post_metrics = file_api_get(&app, &token, "/api/v1/metrics").await;
        assert_eq!(post_metrics["percent_recently_audited"], 100.0);

        drop(app);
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
async fn sentinel_risk_audits_penalize_and_enqueue_repair_on_missing_or_corrupt_shard() {
    tokio::time::timeout(Duration::from_secs(180), async {
        let mut hosts = Vec::new();
        for entropy in 196..210 {
            hosts.push(Disk::new(entropy).launch(false).await);
        }
        let owner = Disk::new(211).launch(false).await;
        for host in &hosts {
            owner_pool(&owner, host)
                .await
                .discover(host.peer())
                .await
                .unwrap();
        }
        let controller = file_controller(&owner).await;
        let input = owner.disk.temp.path().join("sentinel-fail.bin");
        let bytes = b"SENTINEL_V2_FAIL_REGRESSION_".repeat(128);
        tokio::fs::write(&input, &bytes).await.unwrap();
        let file = controller.upload_file(input).await.unwrap();
        let backup = owner.db.get_backup_intent(file).unwrap().unwrap();
        let rows = owner
            .db
            .placements_for_chunk(file, backup.file_version_id, 0)
            .unwrap();
        let (_, victim_row) = &rows[0];
        let victim_host = hosts
            .iter()
            .find(|h| {
                h.disk.identity.account().account_id()
                    == victim_row.host.as_ref().unwrap().account_id
            })
            .unwrap();
        let victim_peer = victim_host.peer();

        // Remove the sealed shard on victim_host so its PlacementStreams RPC fails immediately.
        victim_host
            .objects
            .delete_for_owner(victim_row.id, victim_row.owner_account_id)
            .await
            .unwrap();

        let sentinel = crate::sentinel::Sentinel::new(
            owner.db.clone(),
            owner.network.handle.clone(),
            owner.disk.config.clone(),
        )
        .with_identity_bundle(owner.disk.identity.clone())
        .with_placement_pool(controller.placement_clients())
        .with_durability_monitor(controller.durability_monitor());

        let now = crate::common::time::unix_timestamp().unwrap();
        sentinel.run_risk_based_audits(now).await;

        // Victim peer was penalized immediately (-10) and marked Suspect.
        let victim_stats = owner
            .db
            .get_peer(&victim_peer.to_bytes())
            .unwrap()
            .expect("victim peer stats must exist");
        // Victim host holds both file_a (corrupt: -10) and file_b (healthy: +1), so net score <= -9.
        assert!(victim_stats.score <= -9, "score={}", victim_stats.score);
        assert_eq!(
            victim_stats.risk_level(),
            crate::metadata::RiskLevel::Suspect
        );
        assert!(
            victim_stats.merkle_audits_fail + victim_stats.full_fetch_audits_fail >= 1,
            "fail counters should increment"
        );

        // Repair job was enqueued for the degraded stripe.
        let key = crate::metadata::repair_policy::RepairKey {
            file,
            version: backup.file_version_id,
            stripe: 0,
        };
        assert!(
            owner.db.repair_job(key).unwrap().is_some(),
            "sentinel failure must enqueue stripe repair"
        );

        // File health reflects degraded/at_risk status (13/14 verified).
        let (app, token) = file_api(&owner, controller.clone());
        let file_info = file_api_get(&app, &token, &format!("/api/v1/files/{file}")).await;
        assert_eq!(file_info["health_status"], "at_risk");
        assert_eq!(file_info["durability"]["state"], "degraded");

        drop(app);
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
async fn local_source_repair_avoids_wan_fetch_and_falls_back_when_modified() {
    tokio::time::timeout(Duration::from_secs(180), async {
        // Launch 16 hosts so we have 14 initial hosts + 2 fresh replacement hosts.
        let mut hosts = Vec::new();
        for entropy in 212..228 {
            hosts.push(Disk::new(entropy).launch(false).await);
        }
        let owner = Disk::new(228).launch(false).await;
        for host in &hosts {
            owner_pool(&owner, host)
                .await
                .discover(host.peer())
                .await
                .unwrap();
        }
        let controller = file_controller(&owner).await;
        let input = owner.disk.temp.path().join("local-repair.bin");
        let original_bytes = b"LOCAL_SOURCE_REPAIR_DATA_".repeat(256);
        tokio::fs::write(&input, &original_bytes).await.unwrap();
        let file = controller.upload_file(input.clone()).await.unwrap();
        let canonical_input = std::fs::canonicalize(&input).unwrap();

        // 1. Local source path is persisted locally and never included in Recovery Capsules.
        assert_eq!(
            owner.db.get_local_source_path(&file).unwrap(),
            Some(canonical_input)
        );
        let backup = owner.db.get_backup_intent(file).unwrap().unwrap();
        let key = crate::metadata::repair_policy::RepairKey {
            file,
            version: backup.file_version_id,
            stripe: 0,
        };

        // Delete 1 shard on a host to trigger repair onto a fresh host.
        let rows = owner
            .db
            .placements_for_chunk(file, backup.file_version_id, 0)
            .unwrap();
        let (_, victim1_row) = &rows[0];
        let victim1_host = hosts
            .iter()
            .find(|h| {
                h.disk.identity.account().account_id()
                    == victim1_row.host.as_ref().unwrap().account_id
            })
            .unwrap();
        victim1_host
            .objects
            .delete_for_owner(victim1_row.id, victim1_row.owner_account_id)
            .await
            .unwrap();

        let before_local = crate::metrics::snapshot().repairs_from_local_source_total;
        let before_ctrl_local = controller
            .local_source_repairs
            .load(std::sync::atomic::Ordering::Relaxed);
        let before_ctrl_p2p = controller
            .p2p_repairs
            .load(std::sync::atomic::Ordering::Relaxed);
        let before_ctrl_fetched = controller
            .repair_p2p_bytes_fetched
            .load(std::sync::atomic::Ordering::Relaxed);

        let published1 = controller.repair_stripe(key).await.unwrap();
        assert_eq!(
            published1,
            crate::controller::repair::RepairOutcome::Repaired(1)
        );

        let after1 = crate::metrics::snapshot();
        assert!(
            after1.repairs_from_local_source_total > before_local,
            "global local-source repair metric must increment"
        );
        assert_eq!(
            controller
                .local_source_repairs
                .load(std::sync::atomic::Ordering::Relaxed),
            before_ctrl_local + 1,
            "untouched local source must repair via local source"
        );
        assert_eq!(
            controller
                .p2p_repairs
                .load(std::sync::atomic::Ordering::Relaxed),
            before_ctrl_p2p,
            "untouched local source must not trigger P2P reconstruction"
        );
        assert_eq!(
            controller
                .repair_p2p_bytes_fetched
                .load(std::sync::atomic::Ordering::Relaxed),
            before_ctrl_fetched,
            "zero WAN reconstruction fetches should occur when local source matches"
        );

        // 2. Modify 1 byte on disk and delete another surviving shard -> must seamlessly fall back to 8-of-14 P2P repair.
        let mut modified = original_bytes.clone();
        modified[42] ^= 0xFF;
        tokio::fs::write(&input, &modified).await.unwrap();

        let rows_after1 = owner
            .db
            .placements_for_chunk(file, backup.file_version_id, 0)
            .unwrap();
        let (_, victim2_row) = rows_after1
            .iter()
            .find(|(j, r)| {
                j.state == crate::metadata::JournalState::Committed
                    && r.state == crate::metadata::PlacementState::Committed
                    && r.shard_index != victim1_row.shard_index
            })
            .unwrap()
            .clone();
        let victim2_host = hosts
            .iter()
            .find(|h| {
                h.disk.identity.account().account_id()
                    == victim2_row.host.as_ref().unwrap().account_id
            })
            .unwrap();
        victim2_host
            .objects
            .delete_for_owner(victim2_row.id, victim2_row.owner_account_id)
            .await
            .unwrap();

        let before2 = crate::metrics::snapshot();
        let before2_ctrl_local = controller
            .local_source_repairs
            .load(std::sync::atomic::Ordering::Relaxed);
        let before2_ctrl_p2p = controller
            .p2p_repairs
            .load(std::sync::atomic::Ordering::Relaxed);
        let before2_ctrl_fetched = controller
            .repair_p2p_bytes_fetched
            .load(std::sync::atomic::Ordering::Relaxed);
        let published2 = controller.repair_stripe(key).await.unwrap();
        assert_eq!(
            published2,
            crate::controller::repair::RepairOutcome::Repaired(1)
        );

        let after2 = crate::metrics::snapshot();
        assert!(
            after2.repairs_from_p2p_total > before2.repairs_from_p2p_total,
            "global P2P repair metric must increment on fallback"
        );
        assert_eq!(
            controller
                .local_source_repairs
                .load(std::sync::atomic::Ordering::Relaxed),
            before2_ctrl_local,
            "modified local source must not be used for repair"
        );
        assert_eq!(
            controller
                .p2p_repairs
                .load(std::sync::atomic::Ordering::Relaxed),
            before2_ctrl_p2p + 1,
            "modified local source must fall back to 8-of-14 P2P reconstruction"
        );
        assert!(
            controller
                .repair_p2p_bytes_fetched
                .load(std::sync::atomic::Ordering::Relaxed)
                > before2_ctrl_fetched,
            "P2P reconstruction fallback must reconstruct stripe bytes from peers"
        );

        // Download still restores the exact original unmodified content.
        let restored_path = owner.disk.temp.path().join("restored-local-repair.bin");
        controller
            .download_file(file, restored_path.clone())
            .await
            .unwrap();
        assert_eq!(std::fs::read(&restored_path).unwrap(), original_bytes);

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
async fn audit_file_and_healthy_repair_clear_stale_pressure_and_worker_keeps_manual_false() {
    tokio::time::timeout(Duration::from_secs(180), async {
        let mut hosts = Vec::new();
        for entropy in 230..244 {
            hosts.push(Disk::new(entropy).launch(false).await);
        }
        let owner = Disk::new(245).launch(false).await;
        for host in &hosts {
            owner_pool(&owner, host)
                .await
                .discover(host.peer())
                .await
                .unwrap();
        }
        let controller = file_controller(&owner).await;
        let input = owner.disk.temp.path().join("stale-pressure-sync.bin");
        tokio::fs::write(&input, b"AUDIT_AND_REPAIR_LIFECYCLE_".repeat(128))
            .await
            .unwrap();
        let file = controller.upload_file(input).await.unwrap();
        let backup = owner.db.get_backup_intent(file).unwrap().unwrap();
        let key = crate::metadata::repair_policy::RepairKey {
            file,
            version: backup.file_version_id,
            stripe: 0,
        };
        let rows: Vec<_> = owner
            .db
            .placements_for_chunk(file, backup.file_version_id, 0)
            .unwrap()
            .into_iter()
            .map(|(_, row)| row)
            .collect();
        assert_eq!(rows.len(), crate::config::TOTAL_SHARDS);

        let row_base = rows
            .iter()
            .map(|r| r.updated_at)
            .max()
            .unwrap_or_else(|| crate::common::time::unix_timestamp().unwrap());
        let mut policy = crate::metadata::repair_policy::RepairPolicy {
            confirmation_spacing_secs: 1,
            evidence_fresh_secs: 15,
            cooldown_secs: 1,
            critical_grace_secs: 1,
            urgent_grace_secs: 1,
            watch_grace_secs: 60,
            healthy_grace_secs: 60,
            ..crate::metadata::repair_policy::RepairPolicy::default()
        };
        owner
            .disk
            .config
            .update(|cfg| {
                cfg.repair.policy = policy.clone();
                Ok(())
            })
            .unwrap();
        let degraded_probes =
            |observed_at: u64| -> Vec<crate::metadata::repair_records::PlacementObservation> {
                rows.iter()
                    .enumerate()
                    .map(
                        |(i, row)| crate::metadata::repair_records::PlacementObservation {
                            placement: row.clone(),
                            outcome: if i < 3 {
                                crate::metadata::repair_records::ProbeOutcome::Unavailable
                            } else {
                                crate::metadata::repair_records::ProbeOutcome::VerifiedAudit
                            },
                            observed_at,
                        },
                    )
                    .collect()
            };

        // 1. Stale non-due automatic job (`manual_requested = false`): worker path respects grace
        // (`DeferredLocalPressure`, preserves `manual_requested = false`), then manual Verify
        // (`audit_file`) reconciles 14/14 health and clears the unclaimed stale job & pressure.
        let t0 = row_base;
        let t1 = row_base + 1;
        owner
            .db
            .record_repair_assessment(key, &degraded_probes(t0), t0, &policy)
            .unwrap();
        owner
            .db
            .record_repair_assessment(key, &degraded_probes(t1), t1, &policy)
            .unwrap();
        assert!(!owner.db.repair_job(key).unwrap().unwrap().manual_requested);
        tokio::time::sleep(Duration::from_secs(2)).await;

        let worker_deferred = controller.repair_stripe_for_worker(key).await.unwrap();
        assert_eq!(
            worker_deferred,
            crate::controller::repair::RepairOutcome::DeferredLocalPressure
        );
        assert!(!owner.db.repair_job(key).unwrap().unwrap().manual_requested);
        assert_eq!(
            owner
                .db
                .redundancy_repair_pressure_summary(
                    t1 + 2,
                    86_400,
                    &std::collections::HashSet::new(),
                )
                .unwrap()
                .stripes_below_target_redundancy,
            1
        );

        let audit = controller.audit_file(file).await.unwrap();
        assert_eq!(audit.placements_audited, crate::config::TOTAL_SHARDS);
        assert_eq!(audit.placements_passed, crate::config::TOTAL_SHARDS);
        assert_eq!(audit.placements_failed, 0);
        assert!(owner.db.repair_job(key).unwrap().is_none());
        let after_audit = owner
            .db
            .redundancy_repair_pressure_summary(t1 + 3, 86_400, &std::collections::HashSet::new())
            .unwrap();
        assert_eq!(after_audit.shards_pending_repair, 0);
        assert_eq!(after_audit.stripes_below_target_redundancy, 0);

        // 2. Due automatic job (`manual_requested = false`): worker claims it, verifies 14/14 health,
        // returns `AlreadyHealthy`, releases claim/job via `complete_healthy_repair_claim`, and clears pressure.
        policy.watch_grace_secs = 1;
        policy.healthy_grace_secs = 1;
        owner
            .disk
            .config
            .update(|cfg| {
                cfg.repair.policy = policy.clone();
                Ok(())
            })
            .unwrap();
        let now2 = crate::common::time::unix_timestamp().unwrap().max(t1 + 2);
        let t2 = now2;
        let t3 = now2 + 1;
        owner
            .db
            .record_repair_assessment(key, &degraded_probes(t2), t2, &policy)
            .unwrap();
        owner
            .db
            .record_repair_assessment(key, &degraded_probes(t3), t3, &policy)
            .unwrap();
        assert!(!owner.db.repair_job(key).unwrap().unwrap().manual_requested);
        tokio::time::sleep(Duration::from_secs(4)).await;

        let worker_healthy = controller.repair_stripe_for_worker(key).await.unwrap();
        assert_eq!(
            worker_healthy,
            crate::controller::repair::RepairOutcome::AlreadyHealthy
        );
        assert!(owner.db.repair_job(key).unwrap().is_none());
        assert!(owner.db.repair_claim(key).unwrap().is_none());
        let after_worker = owner
            .db
            .redundancy_repair_pressure_summary(t3 + 3, 86_400, &std::collections::HashSet::new())
            .unwrap();
        assert_eq!(after_worker.shards_pending_repair, 0);
        assert_eq!(after_worker.stripes_below_target_redundancy, 0);

        // 3. Healthy jobless stripe on worker path is an `AlreadyHealthy` no-op with no job created.
        let worker_noop = controller.repair_stripe_for_worker(key).await.unwrap();
        assert_eq!(
            worker_noop,
            crate::controller::repair::RepairOutcome::AlreadyHealthy
        );
        assert!(owner.db.repair_job(key).unwrap().is_none());

        drop(controller);
        owner.stop().await;
        for host in hosts {
            host.stop().await;
        }
    })
    .await
    .unwrap();
}

// Windows reports this damage as a missing file instead of an I/O error.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn piece_the_host_cannot_read_is_replaced_without_a_penalty() {
    tokio::time::timeout(Duration::from_secs(180), async {
        // 14 hosts for the upload + 1 spare for the replacement.
        let mut hosts = Vec::new();
        for entropy in 100..115 {
            hosts.push(Disk::new(entropy).launch(false).await);
        }
        let owner = Disk::new(115).launch(false).await;
        for host in &hosts {
            owner_pool(&owner, host)
                .await
                .discover(host.peer())
                .await
                .unwrap();
        }
        let controller = file_controller(&owner).await;
        let input = owner.disk.temp.path().join("unreadable.bin");
        tokio::fs::write(&input, b"UNREADABLE_PIECE_".repeat(256))
            .await
            .unwrap();
        let file = controller.upload_file(input).await.unwrap();
        let backup = owner.db.get_backup_intent(file).unwrap().unwrap();
        let rows = owner
            .db
            .placements_for_chunk(file, backup.file_version_id, 0)
            .unwrap();
        let victim_row = &rows[0].1;
        let victim = hosts
            .iter()
            .find(|h| {
                h.disk.identity.account().account_id()
                    == victim_row.host.as_ref().unwrap().account_id
            })
            .unwrap();

        // With a file where the piece's folder should be, reading fails with an I/O error, like
        // on a bad sector: the host answers every request for it with `RemoteError::Internal`.
        let path = find_hosted_file_path(&victim.disk.temp.path().join("hosted"), victim_row.id);
        let folder = path.parent().unwrap();
        std::fs::remove_dir_all(folder).unwrap();
        std::fs::write(folder, b"").unwrap();

        crate::sentinel::Sentinel::new(
            owner.db.clone(),
            owner.network.handle.clone(),
            owner.disk.config.clone(),
        )
        .with_identity_bundle(owner.disk.identity.clone())
        .with_placement_pool(controller.placement_clients())
        .with_durability_monitor(controller.durability_monitor())
        .run_risk_based_audits(crate::common::time::unix_timestamp().unwrap())
        .await;

        let stats = owner
            .db
            .get_peer(&victim.peer().to_bytes())
            .unwrap()
            .unwrap();
        assert_eq!(
            stats.score, 0,
            "an unreadable piece is not proof of cheating"
        );
        let key = crate::metadata::repair_policy::RepairKey {
            file,
            version: backup.file_version_id,
            stripe: 0,
        };
        assert!(
            owner.db.repair_job(key).unwrap().is_some(),
            "the unreadable piece must be queued for replacement"
        );
        assert_eq!(
            controller.repair_stripe(key).await.unwrap(),
            crate::controller::repair::RepairOutcome::Repaired(1)
        );

        drop(controller);
        owner.stop().await;
        for host in hosts {
            host.stop().await;
        }
    })
    .await
    .unwrap();
}

fn find_hosted_file_path(root: &std::path::Path, placement_id: PlacementId) -> std::path::PathBuf {
    let target = format!("{placement_id}.hosted");
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.file_name().and_then(|n| n.to_str()) == Some(target.as_str()) {
                    return path;
                }
            }
        }
    }
    panic!("hosted file {target} not found under {}", root.display());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sentinel_detects_on_disk_bitrot_no_flicker_hedged_download_and_heals() {
    tokio::time::timeout(Duration::from_secs(180), async {
        // 15 hosts: 14 initial + 1 clean replacement host for repair.
        let mut hosts = Vec::new();
        for entropy in 230..245 {
            hosts.push(Disk::new(entropy).launch(false).await);
        }
        let owner = Disk::new(245).launch(false).await;
        for host in &hosts {
            owner_pool(&owner, host)
                .await
                .discover(host.peer())
                .await
                .unwrap();
        }
        let controller = file_controller(&owner).await;

        let input_a = owner.disk.temp.path().join("bitrot-victim.bin");
        let bytes_a = b"BITROT_OUTER_ENVELOPE_VICTIM_".repeat(256);
        tokio::fs::write(&input_a, &bytes_a).await.unwrap();
        let file_a = controller.upload_file(input_a).await.unwrap();

        let input_b = owner.disk.temp.path().join("bitrot-sibling.bin");
        let bytes_b = b"BITROT_HEALTHY_SIBLING_FILE_".repeat(256);
        tokio::fs::write(&input_b, &bytes_b).await.unwrap();
        let file_b = controller.upload_file(input_b).await.unwrap();

        let backup_a = owner.db.get_backup_intent(file_a).unwrap().unwrap();
        let rows_a = owner
            .db
            .placements_for_chunk(file_a, backup_a.file_version_id, 0)
            .unwrap();
        let (_, victim_row) = &rows_a[0];
        let victim_host = hosts
            .iter()
            .find(|h| {
                h.disk.identity.account().account_id()
                    == victim_row.host.as_ref().unwrap().account_id
            })
            .unwrap();
        let victim_peer = victim_host.peer();

        // Corrupt 1 byte of the .hosted file on disk (triggers HostedStorageError::InvalidObject).
        let hosted_path =
            find_hosted_file_path(&victim_host.disk.temp.path().join("hosted"), victim_row.id);
        let mut raw = tokio::fs::read(&hosted_path).await.unwrap();
        let flip_idx = 512.min(raw.len() - 1);
        raw[flip_idx] ^= 0xFF;
        tokio::fs::write(&hosted_path, &raw).await.unwrap();

        let sentinel = crate::sentinel::Sentinel::new(
            owner.db.clone(),
            owner.network.handle.clone(),
            owner.disk.config.clone(),
        )
        .with_identity_bundle(owner.disk.identity.clone())
        .with_placement_pool(controller.placement_clients())
        .with_durability_monitor(controller.durability_monitor());

        let now = crate::common::time::unix_timestamp().unwrap();
        sentinel.run_risk_based_audits(now).await;

        // 1. MNT-040: on-disk InvalidObject returns RemoteError::Internal -> Sentinel takes
        // PR #22's neutral AuditErrorClass::Unreadable path: zero peer-score penalty and
        // immediate replacement repair queued.
        let victim_stats = owner
            .db
            .get_peer(&victim_peer.to_bytes())
            .unwrap()
            .expect("victim peer stats must exist");
        assert!(
            victim_stats.score >= 0,
            "local .hosted bit-rot must not penalize host score (got {})",
            victim_stats.score
        );
        assert_ne!(
            victim_stats.risk_level(),
            crate::metadata::RiskLevel::Suspect,
            "local .hosted bit-rot must not mark an honest host Suspect"
        );
        assert_eq!(
            victim_stats.merkle_audits_fail + victim_stats.full_fetch_audits_fail,
            0,
            "neutral Unreadable replacement path must not increment cryptographic failure counters"
        );
        let key_a = crate::metadata::repair_policy::RepairKey {
            file: file_a,
            version: backup_a.file_version_id,
            stripe: 0,
        };
        assert!(
            owner.db.repair_job(key_a).unwrap().is_some(),
            "bit-rot audit failure must enqueue repair job"
        );

        let (app, token) = file_api(&owner, controller.clone());
        let file_a_info = file_api_get(&app, &token, &format!("/api/v1/files/{file_a}")).await;
        assert_eq!(file_a_info["health_status"], "at_risk");
        assert_eq!(file_a_info["durability"]["state"], "degraded");

        // 2. Verify /api/v1/integrity reports degraded file and queued repair without listing
        // the unpenalized host as a problem peer.
        let integrity = file_api_get(&app, &token, "/api/v1/integrity").await;
        assert!(
            integrity["degraded_files"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["file_id"] == file_a.to_string())
        );
        assert!(
            integrity["active_repairs"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["file_id"] == file_a.to_string())
        );
        assert!(
            !integrity["problem_peers"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["peer_id"] == victim_peer.to_string()),
            "unpenalized host returning RemoteError::Internal must not be listed in problem_peers"
        );

        // 3. No-flicker check: auditing healthy sibling file_b on the same host refreshes
        // peer-level last_successful_audit, but file_a must NOT flicker back to 14/14 healthy.
        let sibling_audit = controller.audit_file(file_b).await.unwrap();
        assert_eq!(sibling_audit.placements_failed, 0);
        let file_a_after_sibling =
            file_api_get(&app, &token, &format!("/api/v1/files/{file_a}")).await;
        assert_eq!(
            file_a_after_sibling["health_status"], "at_risk",
            "file_a must remain at_risk while its stripe repair job is unresolved"
        );
        assert!(
            file_a_after_sibling["healthy_shards"].as_u64().unwrap()
                < crate::config::TOTAL_SHARDS as u64
        );

        // 4. Hedged 8/14 download still succeeds seamlessly despite the corrupt shard on victim_host.
        let restored_path = owner.disk.temp.path().join("bitrot-restored.bin");
        controller
            .download_file(file_a, restored_path.clone())
            .await
            .unwrap();
        let restored = tokio::fs::read(&restored_path).await.unwrap();
        assert_eq!(restored, bytes_a);

        // 5. Repair heals the corrupt shard onto a surviving/spare host and records persisted history.
        let outcome = controller.repair_stripe(key_a).await.unwrap();
        assert_eq!(
            outcome,
            crate::controller::repair::RepairOutcome::Repaired(1)
        );
        assert!(owner.db.repair_job(key_a).unwrap().is_none());
        let integrity_after = file_api_get(&app, &token, "/api/v1/integrity").await;
        assert!(
            integrity_after["recent_repairs"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["file_id"] == file_a.to_string() && r["published_shards"] == 1)
        );

        drop(app);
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
async fn host_that_vanishes_before_its_first_audit_goes_offline_and_is_repaired_around() {
    tokio::time::timeout(Duration::from_secs(180), async {
        let mut hosts = Vec::new();
        for entropy in 146..160 {
            hosts.push(Disk::new(entropy).launch(false).await);
        }
        let owner = Disk::new(160).launch(false).await;
        for host in &hosts {
            owner_pool(&owner, host)
                .await
                .discover(host.peer())
                .await
                .unwrap();
        }
        let controller = file_controller(&owner).await;
        let input = owner.disk.temp.path().join("vanished.bin");
        tokio::fs::write(&input, b"VANISHED_HOST_".repeat(256))
            .await
            .unwrap();
        let file = controller.upload_file(input).await.unwrap();
        let backup = owner.db.get_backup_intent(file).unwrap().unwrap();
        let key = crate::metadata::repair_policy::RepairKey {
            file,
            version: backup.file_version_id,
            stripe: 0,
        };

        // One host disappears for good before the owner's first audit cycle.
        let gone = hosts.remove(0);
        let gone_peer = gone.peer().to_bytes();
        gone.stop().await;

        let sentinel = crate::sentinel::Sentinel::new(
            owner.db.clone(),
            owner.network.handle.clone(),
            owner.disk.config.clone(),
        )
        .with_identity_bundle(owner.disk.identity.clone())
        .with_placement_pool(controller.placement_clients())
        .with_durability_monitor(controller.durability_monitor());
        let now = crate::common::time::unix_timestamp().unwrap();
        sentinel.run_risk_based_audits(now).await;
        let mut queued = std::collections::HashSet::new();
        sentinel.check_offline_bans(now, &mut queued).await;
        assert!(
            owner.db.repair_job(key).unwrap().is_none(),
            "a short outage must not trigger repairs"
        );

        let later = now + 13 * 3600;
        sentinel.check_offline_bans(later, &mut queued).await;
        let stats = owner.db.get_peer(&gone_peer).unwrap().unwrap();
        assert_eq!(stats.last_successful_audit, 0);
        assert!(stats.is_offline(later));
        assert!(
            owner.db.repair_job(key).unwrap().is_some(),
            "the vanished host's piece must be queued for replacement"
        );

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
async fn sentinel_detects_reframed_inner_payload_bitrot_and_heals() {
    tokio::time::timeout(Duration::from_secs(180), async {
        // Launch 15 hosts with host_store_encryption = false so we can rewrite a valid outer
        // BKDTHOST envelope around a 1-byte-corrupted inner sealed payload.
        let mut hosts = Vec::new();
        for entropy in 246..=255 {
            hosts.push(
                Disk::new(entropy)
                    .without_host_encryption()
                    .launch(false)
                    .await,
            );
        }
        for entropy in 10..15 {
            hosts.push(
                Disk::new(entropy)
                    .without_host_encryption()
                    .launch(false)
                    .await,
            );
        }
        let owner = Disk::new(16).launch(false).await;
        for host in &hosts {
            owner_pool(&owner, host)
                .await
                .discover(host.peer())
                .await
                .unwrap();
        }
        let controller = file_controller(&owner).await;
        let input = owner.disk.temp.path().join("inner-bitrot.bin");
        let bytes = b"INNER_PAYLOAD_MERKLE_BITROT_".repeat(256);
        tokio::fs::write(&input, &bytes).await.unwrap();
        let file = controller.upload_file(input).await.unwrap();

        let backup = owner.db.get_backup_intent(file).unwrap().unwrap();
        let rows = owner
            .db
            .placements_for_chunk(file, backup.file_version_id, 0)
            .unwrap();
        let (_, victim_row) = &rows[0];
        let victim_host = hosts
            .iter()
            .find(|h| {
                h.disk.identity.account().account_id()
                    == victim_row.host.as_ref().unwrap().account_id
            })
            .unwrap();
        let victim_peer = victim_host.peer();

        // Rewrite the unencrypted BKDTHOST file with 1 flipped byte inside the sealed ciphertext
        // and updated outer header digests/checksum so DiskCodec & SealedHostedObject::decode pass,
        // exercising receipt / Merkle root verification on Audit.
        let hosted_path =
            find_hosted_file_path(&victim_host.disk.temp.path().join("hosted"), victim_row.id);
        let mut raw = tokio::fs::read(&hosted_path).await.unwrap();
        const CHECKSUM_OFFSET: usize = 8 + 2 + 32 + 32 + 32 + 8 + 32 + 32;
        const HEADER_BYTES: usize = CHECKSUM_OFFSET + 32;
        assert_eq!(&raw[..8], b"BKDTHOST");
        assert!(raw.len() > HEADER_BYTES + 64);
        raw[HEADER_BYTES + 32] ^= 0xFF;
        let new_sealed_root: [u8; 32] = Sha256::digest(&raw[HEADER_BYTES..]).into();
        let new_audit_root = crate::storage::audit::SealedAuditTree::new(&raw[HEADER_BYTES..])
            .unwrap()
            .root();
        raw[114..146].copy_from_slice(&new_sealed_root);
        raw[146..178].copy_from_slice(&new_audit_root);
        let mut checksum = Sha256::new();
        checksum.update(&raw[..CHECKSUM_OFFSET]);
        checksum.update(&raw[HEADER_BYTES..]);
        let new_checksum: [u8; 32] = checksum.finalize().into();
        raw[CHECKSUM_OFFSET..HEADER_BYTES].copy_from_slice(&new_checksum);
        tokio::fs::write(&hosted_path, &raw).await.unwrap();

        let sentinel = crate::sentinel::Sentinel::new(
            owner.db.clone(),
            owner.network.handle.clone(),
            owner.disk.config.clone(),
        )
        .with_identity_bundle(owner.disk.identity.clone())
        .with_placement_pool(controller.placement_clients())
        .with_durability_monitor(controller.durability_monitor());

        let now = crate::common::time::unix_timestamp().unwrap();
        sentinel.run_risk_based_audits(now).await;

        let victim_stats = owner
            .db
            .get_peer(&victim_peer.to_bytes())
            .unwrap()
            .expect("victim peer stats must exist");
        // MNT-040: committed-object verify_object mismatch on the host returns RemoteError::Internal
        // -> Sentinel neutral AuditErrorClass::Unreadable path: zero penalty + immediate repair.
        assert!(
            victim_stats.score >= 0,
            "receipt verification failure on committed local object must not penalize host (got {})",
            victim_stats.score
        );
        assert_ne!(
            victim_stats.risk_level(),
            crate::metadata::RiskLevel::Suspect
        );
        assert_eq!(
            victim_stats.merkle_audits_fail + victim_stats.full_fetch_audits_fail,
            0
        );
        let key = crate::metadata::repair_policy::RepairKey {
            file,
            version: backup.file_version_id,
            stripe: 0,
        };
        assert!(owner.db.repair_job(key).unwrap().is_some());

        let outcome = controller.repair_stripe(key).await.unwrap();
        assert_eq!(
            outcome,
            crate::controller::repair::RepairOutcome::Repaired(1)
        );
        assert!(owner.db.repair_job(key).unwrap().is_none());

        drop(controller);
        owner.stop().await;
        for host in hosts {
            host.stop().await;
        }
    })
    .await
    .unwrap();
}

/// Regression for MNT-036: when remote peers drop below `8/14` (including `0/14`),
/// `repair_stripe` must check (a) a hash-verified untouched local source file and
/// (b) `OwnedShardStore` cached shards (`remote_verified ∪ cached >= 8`), exercising
/// full `prepare_repair_plan_with_local_sources` and commit, while still failing with
/// `DownloadFailed` when neither local source nor cached shards reach `8`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn zero_remote_shards_heal_from_untouched_local_source_and_owned_shard_cache() {
    tokio::time::timeout(Duration::from_secs(180), async {
        let mut old_hosts = Vec::new();
        for entropy in 18..20 {
            old_hosts.push(Disk::new(entropy).launch(false).await);
        }
        let mut owner_disk = Disk::new(17);
        {
            let mut cfg = owner_disk.config.active();
            cfg.network.allow_degraded_open_mesh = true;
            owner_disk.config = Arc::new(
                RuntimeConfig::new(cfg, &owner_disk.temp.path().join("config.toml")).unwrap(),
            );
        }
        let owner = owner_disk.launch(false).await;
        for host in &old_hosts {
            owner_pool(&owner, host)
                .await
                .discover(host.peer())
                .await
                .unwrap();
        }
        let controller = file_controller(&owner).await;

        // 1. File A: untouched local source remains on disk.
        let local_path = owner.disk.temp.path().join("mnt036-local.bin");
        let local_bytes = b"MNT036_UNTOUCHED_LOCAL_SOURCE_".repeat(256);
        tokio::fs::write(&local_path, &local_bytes).await.unwrap();
        let file_local = controller.upload_file(local_path.clone()).await.unwrap();
        let backup_local = owner.db.get_backup_intent(file_local).unwrap().unwrap();
        let key_local = crate::metadata::repair_policy::RepairKey {
            file: file_local,
            version: backup_local.file_version_id,
            stripe: 0,
        };

        // 2. File B: local source deleted, 8 verified shards retained in OwnedShardStore.
        let cache_path = owner.disk.temp.path().join("mnt036-cache.bin");
        let cache_bytes = b"MNT036_OWNED_SHARD_CACHE_DATA_".repeat(256);
        tokio::fs::write(&cache_path, &cache_bytes).await.unwrap();
        let file_cache = controller.upload_file(cache_path.clone()).await.unwrap();
        let backup_cache = owner.db.get_backup_intent(file_cache).unwrap().unwrap();
        let key_cache = crate::metadata::repair_policy::RepairKey {
            file: file_cache,
            version: backup_cache.file_version_id,
            stripe: 0,
        };
        let stripe_ctx = crate::vault::StripeContext::new(
            backup_cache.owner_account_id,
            backup_cache.file_id,
            backup_cache.file_version_id,
            0,
        );
        let (chunk_manifest, encoded_shards) = crate::vault::process_chunk(
            &cache_bytes,
            &controller.encryption_key,
            &backup_cache.nonce,
            &stripe_ctx,
        )
        .unwrap();
        let mut cached_hashes = Vec::new();
        for idx in 0..crate::config::REPAIR_THRESHOLD {
            let hash = chunk_manifest.shard_hashes[idx];
            controller
                .shard_store
                .put(&hash, &encoded_shards[idx].data)
                .await
                .unwrap();
            cached_hashes.push(hash);
        }
        tokio::fs::remove_file(&cache_path).await.unwrap();

        // 3. File C: local source deleted AND zero cached shards -> must fail DownloadFailed.
        let lost_path = owner.disk.temp.path().join("mnt036-lost.bin");
        tokio::fs::write(&lost_path, b"MNT036_UNRECOVERABLE_".repeat(128))
            .await
            .unwrap();
        let file_lost = controller.upload_file(lost_path.clone()).await.unwrap();
        let backup_lost = owner.db.get_backup_intent(file_lost).unwrap().unwrap();
        let key_lost = crate::metadata::repair_policy::RepairKey {
            file: file_lost,
            version: backup_lost.file_version_id,
            stripe: 0,
        };
        tokio::fs::remove_file(&lost_path).await.unwrap();

        // Stop ALL original hosts so remote reachability is 0/14 for all three files.
        for host in old_hosts {
            host.stop().await;
        }

        // Launch 4 fresh hosts and connect owner to them.
        let mut fresh_hosts = Vec::new();
        for entropy in 20..24 {
            fresh_hosts.push(Disk::new(entropy).launch(false).await);
        }
        for host in &fresh_hosts {
            owner_pool(&owner, host)
                .await
                .discover(host.peer())
                .await
                .unwrap();
        }

        // Case A: 0/14 remote + untouched local source heals cleanly across passes without P2P fetch.
        let before_local_repairs = controller
            .local_source_repairs
            .load(std::sync::atomic::Ordering::Relaxed);
        let before_p2p_repairs = controller
            .p2p_repairs
            .load(std::sync::atomic::Ordering::Relaxed);
        let mut healed_local = 0usize;
        for _ in 0..4 {
            match controller.repair_stripe(key_local).await.unwrap() {
                crate::controller::repair::RepairOutcome::Repaired(n) => healed_local += n,
                crate::controller::repair::RepairOutcome::AlreadyHealthy => break,
                other => panic!("unexpected local-source repair outcome: {other:?}"),
            }
        }
        assert_eq!(healed_local, crate::config::TOTAL_SHARDS);
        assert!(
            controller
                .local_source_repairs
                .load(std::sync::atomic::Ordering::Relaxed)
                > before_local_repairs
        );
        assert_eq!(
            controller
                .p2p_repairs
                .load(std::sync::atomic::Ordering::Relaxed),
            before_p2p_repairs
        );
        tokio::fs::remove_file(&local_path).await.unwrap();
        let restored_local = owner.disk.temp.path().join("mnt036-local-restored.bin");
        controller
            .download_file(file_local, restored_local.clone())
            .await
            .unwrap();
        assert_eq!(tokio::fs::read(&restored_local).await.unwrap(), local_bytes);

        // Case B: 0/14 remote + 8 OwnedShardStore cached shards heals cleanly across passes.
        let mut healed_cache = 0usize;
        for _ in 0..4 {
            match controller.repair_stripe(key_cache).await.unwrap() {
                crate::controller::repair::RepairOutcome::Repaired(n) => healed_cache += n,
                crate::controller::repair::RepairOutcome::AlreadyHealthy => break,
                other => panic!("unexpected cache repair outcome: {other:?}"),
            }
        }
        assert_eq!(healed_cache, crate::config::TOTAL_SHARDS);
        for hash in &cached_hashes {
            controller.shard_store.delete(hash).await.unwrap();
        }
        let restored_cache = owner.disk.temp.path().join("mnt036-cache-restored.bin");
        controller
            .download_file(file_cache, restored_cache.clone())
            .await
            .unwrap();
        assert_eq!(tokio::fs::read(&restored_cache).await.unwrap(), cache_bytes);

        // Case C: 0/14 remote + no local source + no cache -> DownloadFailed(0/8).
        let err = controller.repair_stripe(key_lost).await.unwrap_err();
        assert!(
            matches!(
                err,
                crate::controller::ControllerError::DownloadFailed {
                    fetched: 0,
                    needed: crate::config::REPAIR_THRESHOLD,
                    ..
                }
            ),
            "expected DownloadFailed(0/8) for unrecoverable stripe, got {err:?}"
        );

        drop(controller);
        owner.stop().await;
        for host in fresh_hosts {
            host.stop().await;
        }
    })
    .await
    .unwrap();
}

/// Regression for MNT-037: in `DegradedAlpha` mode on `< 14` hosts, if 2 hosts remain online and
/// connected while losing their shards, `repair_stripe` must hard-exclude `failed_accounts` from
/// candidate selection (never aborting in `prepare_repair_plan` with "repair destination or source
/// binding is unsafe") and heal cleanly onto the surviving healthy hosts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn degraded_alpha_repair_hard_excludes_failed_accounts_and_heals_on_surviving_hosts() {
    tokio::time::timeout(Duration::from_secs(180), async {
        // 6 hosts (< 14 -> DegradedAlpha).
        let mut hosts = Vec::new();
        for entropy in 26..32 {
            hosts.push(Disk::new(entropy).launch(false).await);
        }
        let mut owner_disk = Disk::new(25);
        {
            let mut cfg = owner_disk.config.active();
            cfg.network.allow_degraded_open_mesh = true;
            owner_disk.config = Arc::new(
                RuntimeConfig::new(cfg, &owner_disk.temp.path().join("config.toml")).unwrap(),
            );
        }
        let owner = owner_disk.launch(false).await;
        for host in &hosts {
            owner_pool(&owner, host)
                .await
                .discover(host.peer())
                .await
                .unwrap();
        }
        let controller = file_controller(&owner).await;

        let input = owner.disk.temp.path().join("mnt037-degraded.bin");
        let bytes = b"MNT037_DEGRADED_ALPHA_FAILED_ACCOUNT_EXCLUSION_".repeat(256);
        tokio::fs::write(&input, &bytes).await.unwrap();
        let file = controller.upload_file(input).await.unwrap();
        let backup = owner.db.get_backup_intent(file).unwrap().unwrap();
        assert_eq!(backup.policy, crate::metadata::BackupPolicy::DegradedAlpha);
        let key = crate::metadata::repair_policy::RepairKey {
            file,
            version: backup.file_version_id,
            stripe: 0,
        };

        // Pick 2 distinct accounts holding shards and delete their hosted objects while keeping
        // BOTH hosts online & connected (worst case for MNT-037 because they stay selectable).
        let rows = owner
            .db
            .placements_for_chunk(file, backup.file_version_id, 0)
            .unwrap();
        let mut failed_accounts = std::collections::HashSet::new();
        let mut deleted_shards = 0usize;
        for (_, row) in &rows {
            let acct = row.host.as_ref().unwrap().account_id;
            if failed_accounts.len() < 2 || failed_accounts.contains(&acct) {
                failed_accounts.insert(acct);
                let host = hosts
                    .iter()
                    .find(|h| h.disk.identity.account().account_id() == acct)
                    .unwrap();
                host.objects
                    .delete_for_owner(row.id, row.owner_account_id)
                    .await
                    .unwrap();
                deleted_shards += 1;
            }
        }
        assert_eq!(failed_accounts.len(), 2);
        assert!(deleted_shards >= 2);

        // Repair until all missing shards heal onto the 4 surviving hosts (stopping before a
        // subsequent open-alpha diversity rebalance pass); must NEVER select either of the 2
        // failed accounts or fail prepare_repair_plan.
        let mut total_repaired = 0usize;
        for _ in 0..4 {
            if total_repaired >= deleted_shards {
                break;
            }
            match controller.repair_stripe(key).await.unwrap() {
                crate::controller::repair::RepairOutcome::Repaired(n) => total_repaired += n,
                crate::controller::repair::RepairOutcome::AlreadyHealthy => break,
                other => panic!("unexpected DegradedAlpha repair outcome: {other:?}"),
            }
        }
        assert_eq!(total_repaired, deleted_shards);

        // Verify none of the replacement shards landed on the 2 failed accounts.
        let post_rows = owner
            .db
            .placements_for_chunk(file, backup.file_version_id, 0)
            .unwrap();
        let active_post: Vec<_> = post_rows
            .into_iter()
            .filter(|(j, r)| {
                j.state == crate::metadata::JournalState::Committed
                    && r.state == crate::metadata::PlacementState::Committed
            })
            .collect();
        assert_eq!(active_post.len(), crate::config::TOTAL_SHARDS);
        for (_, r) in &active_post {
            let acct = r.host.as_ref().unwrap().account_id;
            assert!(
                !failed_accounts.contains(&acct),
                "repaired stripe must not place replacement shards back onto failed accounts"
            );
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

/// Regression for MNT-041: a peer that rejects inbound `Store` with `RemoteError::Unauthorized`
/// (e.g. persisted cryptographic ban on the remote host) must be excluded for the transfer so
/// both uploads and repairs fail over cleanly onto surviving healthy peers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upload_and_repair_fail_over_past_host_returning_unauthorized() {
    tokio::time::timeout(Duration::from_secs(180), async {
        let mut hosts = Vec::new();
        for entropy in 33..37 {
            hosts.push(Disk::new(entropy).launch(false).await);
        }
        let mut owner_disk = Disk::new(32);
        {
            let mut cfg = owner_disk.config.active();
            cfg.network.allow_degraded_open_mesh = true;
            owner_disk.config = Arc::new(
                RuntimeConfig::new(cfg, &owner_disk.temp.path().join("config.toml")).unwrap(),
            );
        }
        let owner = owner_disk.launch(false).await;
        let now = crate::common::time::unix_timestamp().unwrap();

        // Host 0 cryptographically hard-bans `owner` so `Hello`/`Prove` succeed while `Store`
        // rejects with `RemoteError::Unauthorized` (matching live GCP soak MNT-041).
        let owner_peer_bytes = owner.peer().to_bytes();
        let ban_stats = crate::metadata::PeerStats {
            score: -100,
            hard_banned_until: Some(now + 86_400),
            ..Default::default()
        };
        hosts[0].db.put_peer(&owner_peer_bytes, &ban_stats).unwrap();
        let banned_account = hosts[0].disk.identity.account().account_id();

        for host in &hosts {
            owner_pool(&owner, host)
                .await
                .discover(host.peer())
                .await
                .unwrap();
        }
        let controller = file_controller(&owner).await;

        // 1. Upload must fail over past host 0 (`Unauthorized`) and commit all 14 shards on hosts 1..4.
        let input = owner.disk.temp.path().join("mnt041-failover.bin");
        let bytes = b"MNT041_UPLOAD_AND_REPAIR_UNAUTHORIZED_FAILOVER_".repeat(256);
        tokio::fs::write(&input, &bytes).await.unwrap();
        let file = controller.upload_file(input).await.unwrap();
        let backup = owner.db.get_backup_intent(file).unwrap().unwrap();
        let rows = owner
            .db
            .placements_for_chunk(file, backup.file_version_id, 0)
            .unwrap();
        let active_rows: Vec<_> = rows
            .into_iter()
            .filter(|(j, r)| {
                j.state == crate::metadata::JournalState::Committed
                    && r.state == crate::metadata::PlacementState::Committed
            })
            .collect();
        assert_eq!(active_rows.len(), crate::config::TOTAL_SHARDS);
        for (_, row) in &active_rows {
            assert_ne!(
                row.host.as_ref().unwrap().account_id,
                banned_account,
                "upload must fail over past Unauthorized host"
            );
        }

        // 2. Delete one shard on host 1 so repair must select a replacement while host 0 is still
        //    connected and returning `Unauthorized`; repair must fail over cleanly onto hosts 2..4.
        let victim_account = hosts[1].disk.identity.account().account_id();
        let victim_row = active_rows
            .iter()
            .map(|(_, r)| r)
            .find(|r| r.host.as_ref().unwrap().account_id == victim_account)
            .unwrap()
            .clone();
        hosts[1]
            .objects
            .delete_for_owner(victim_row.id, victim_row.owner_account_id)
            .await
            .unwrap();

        let key = crate::metadata::repair_policy::RepairKey {
            file,
            version: backup.file_version_id,
            stripe: 0,
        };
        let outcome = controller.repair_stripe(key).await.unwrap();
        assert_eq!(
            outcome,
            crate::controller::repair::RepairOutcome::Repaired(1)
        );
        let post_rows = owner
            .db
            .placements_for_chunk(file, backup.file_version_id, 0)
            .unwrap();
        let active_post: Vec<_> = post_rows
            .into_iter()
            .filter(|(j, r)| {
                j.state == crate::metadata::JournalState::Committed
                    && r.state == crate::metadata::PlacementState::Committed
            })
            .collect();
        assert_eq!(active_post.len(), crate::config::TOTAL_SHARDS);
        for (_, row) in &active_post {
            assert_ne!(
                row.host.as_ref().unwrap().account_id,
                banned_account,
                "repair must fail over past Unauthorized host"
            );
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
