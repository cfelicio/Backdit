use super::*;

pub(super) fn select_pending_delete_journals(
    entries: Vec<crate::metadata::JournalEntry>,
    last_attempts: &std::collections::HashMap<uuid::Uuid, u64>,
    limit: usize,
) -> Vec<crate::metadata::JournalEntry> {
    let mut pending: Vec<_> = entries
        .into_iter()
        .filter(|e| e.kind == crate::metadata::JournalKind::Delete && !e.state.is_terminal())
        .collect();
    // Process untried deletes first (attempt 0), then least-recently-attempted, so
    // 64 offline-host Applying retries rotate behind newer deletes for reachable hosts.
    pending.sort_by_key(|e| {
        (
            last_attempts.get(&e.id).copied().unwrap_or(0),
            e.updated_at,
            e.created_at,
            e.id,
        )
    });
    pending.truncate(limit);
    pending
}

impl Sentinel {
    /// Audits active Recovery Capsule segments and repairs any degraded shards (< 14 healthy).
    pub(super) async fn repair_recovery_capsule_segments(&self, now: u64) -> usize {
        let Some(bundle) = self.identity.clone() else {
            return 0;
        };
        let connected_peers = self.network.get_connected_peers().await.unwrap_or_default();
        if connected_peers.is_empty() {
            return 0;
        }
        let _guard = self.capsule_publish_lock.lock().await;
        match crate::recovery::engine::repair_degraded_capsule_segments(
            &bundle,
            self.db.as_ref(),
            &self.network,
            self.placement_pool.as_deref(),
            &connected_peers,
            now,
        )
        .await
        {
            Ok(repaired) if repaired > 0 => {
                info!(
                    repaired,
                    "Repaired degraded Recovery Capsule segment shard(s)"
                );
                repaired
            }
            Ok(_) => 0,
            Err(error) => {
                debug!(%error, "Recovery Capsule segment repair check skipped or incomplete");
                0
            }
        }
    }

    /// Republishes the local Recovery Capsule only when dirty, after segment repair, or on a 24h safety refresh.
    pub(super) async fn maybe_republish_cloud_header(&mut self, now: u64, segment_repaired: usize) {
        let dirty = self.db.is_capsule_dirty().unwrap_or(false);
        let local_state = self.db.load_local_recovery_state().ok();
        let persisted_root_ts = local_state
            .as_ref()
            .and_then(|s| s.published_root.as_ref())
            .map(|root| root.timestamp)
            .unwrap_or(0);
        let has_files = self
            .db
            .list_files()
            .map(|files| !files.is_empty())
            .unwrap_or(false);
        let has_catalog_or_root = has_files
            || local_state
                .as_ref()
                .and_then(|s| s.published_root.as_ref())
                .is_some();
        let last_publish_ts = self.last_cloud_header_publish.max(persisted_root_ts);
        let safety_secs = RECOVERY_CAPSULE_SAFETY_REFRESH_INTERVAL.as_secs();

        if !should_republish_recovery_capsule(
            dirty,
            segment_repaired,
            has_catalog_or_root,
            last_publish_ts,
            now,
            safety_secs,
        ) {
            return;
        }

        let Some(bundle) = self.identity.clone() else {
            debug!("Recovery capsule publication requires a bound account identity");
            return;
        };
        let db = self.db.clone();
        let network = self.network.clone();
        let connected_peers = network.get_connected_peers().await.unwrap_or_default();
        if connected_peers.is_empty() {
            debug!("No connected peers available for recovery capsule publication");
            return;
        }
        self.last_cloud_header_publish = now;
        let _guard = self.capsule_publish_lock.lock().await;
        let active_cfg = self.config.active();
        let allow_degraded_hosts = active_cfg.network.allows_degraded_hosts();
        match crate::recovery::engine::publish_recovery_capsule_with_config(
            &bundle,
            db.as_ref(),
            &network,
            self.placement_pool.as_deref(),
            &connected_peers,
            self.last_capsule_sequence,
            crate::recovery::segment::RecoveryPublishConfig {
                allow_degraded_hosts,
                ..crate::recovery::segment::RecoveryPublishConfig::default()
            },
        )
        .await
        {
            Ok(seq) => {
                self.last_capsule_sequence = seq;
                info!(
                    sequence = seq,
                    "Recovery capsule successfully published to peers"
                );
            }
            Err(error) => {
                warn!(%error, "Recovery capsule republish failed");
                metrics::record_incident(
                    metrics::IncidentKind::CapsuleWarning,
                    metrics::IncidentSeverity::Warning,
                    "Recovery capsule republish failed; will retry on next cycle",
                    None,
                    None,
                );
            }
        }
    }

    /// Queue repair jobs for all files that have shards on a banned peer.
    ///
    /// Uses a per-cycle dedup set to prevent queuing the same file multiple times
    /// when multiple peers are banned in the same cycle.
    ///
    /// Returns the count of files that failed to queue due to errors.
    /// Caller should only mark `offline_repairs_queued = true` if this returns 0.
    pub(super) async fn queue_repairs_for_banned_peer(
        &self,
        peer_id: &[u8],
        repairs_queued: &mut HashSet<uuid::Uuid>,
        now: u64,
    ) -> usize {
        if !self.peer_allowed_bytes(peer_id) {
            return 0;
        }

        match self.db.list_files_with_peer(peer_id) {
            Ok(affected_files) => {
                let mut queued = 0usize;
                let mut failed = 0usize;
                let mut skipped_dedup = 0usize;
                let mut touched_files = HashSet::new();
                let policy = self.config.active().repair.policy;

                for file_id in affected_files {
                    touched_files.insert(file_id);
                    if !repairs_queued.insert(file_id) {
                        skipped_dedup += 1;
                        continue;
                    }
                    if matches!(self.db.is_backup_deleting(file_id), Ok(true)) {
                        continue;
                    }
                    let backup = match self.db.get_backup_intent(file_id) {
                        Ok(Some(b)) => b,
                        Ok(None) => continue,
                        Err(err) => {
                            warn!(file_id = %file_id, error = %err, "Transient error loading backup intent for banned peer");
                            failed += 1;
                            repairs_queued.remove(&file_id);
                            continue;
                        }
                    };
                    let manifest = match self.db.get_file(&file_id) {
                        Ok(m) => m,
                        Err(crate::metadata::MetadataError::FileNotFound(_)) => continue,
                        Err(err) => {
                            warn!(file_id = %file_id, error = %err, "Transient error loading file manifest for banned peer");
                            failed += 1;
                            repairs_queued.remove(&file_id);
                            continue;
                        }
                    };
                    let Ok(stripe_count) = manifest.profile.stripe_count(manifest.size) else {
                        continue;
                    };
                    let mut file_failed = false;
                    let mut queued_any = false;
                    for stripe in 0..stripe_count {
                        let key = crate::metadata::repair_policy::RepairKey {
                            file: file_id,
                            version: backup.file_version_id,
                            stripe,
                        };
                        match self.db.request_manual_repair(key, now, &policy) {
                            Ok(_) => queued_any = true,
                            Err(
                                crate::metadata::MetadataError::InvalidState(_)
                                | crate::metadata::MetadataError::InvalidRecord(_)
                                | crate::metadata::MetadataError::FileNotFound(_),
                            ) => {
                                // Permanently non-repairable (deleting file, non-live pack, or
                                // missing manifest/intent) — do not stall offline_repairs_queued.
                            }
                            Err(err) => {
                                warn!(file_id = %file_id, stripe, error = %err, "Failed queueing repair for banned peer");
                                file_failed = true;
                            }
                        }
                    }
                    if file_failed {
                        failed += 1;
                        repairs_queued.remove(&file_id);
                    } else if queued_any {
                        queued += 1;
                        metrics::inc_repair_queue_enqueued();
                    }
                }

                if !touched_files.is_empty() {
                    self.reconcile_verified_file_health(
                        now,
                        &touched_files,
                        &HashSet::new(),
                        &HashSet::new(),
                    );
                }

                if queued > 0 || skipped_dedup > 0 || failed > 0 {
                    info!(
                        "Peer banned - queued {} repairs ({} skipped as duplicates, {} failed)",
                        queued, skipped_dedup, failed
                    );
                }

                failed
            }
            Err(e) => {
                warn!("Failed to find affected files for banned peer: {}", e);
                1
            }
        }
    }

    /// Check all peers for time-based offline bans.
    /// Trigger repairs for newly banned peers.
    pub async fn check_offline_bans(&self, now: u64, repairs_queued: &mut HashSet<uuid::Uuid>) {
        use crate::metadata::BanReason;

        // Issue #25: Only fetch peers whose offline-check interval has expired.
        let peer_ids = match self
            .db
            .take_due_offline_check_peers(now, MAX_OFFLINE_CHECKS_PER_CYCLE)
        {
            Ok(p) => p,
            Err(_) => return,
        };

        for peer_id in peer_ids {
            let stats = match self.db.get_peer(&peer_id) {
                Ok(Some(s)) => s,
                _ => {
                    // Peer record missing; ensure it doesn't keep getting scheduled.
                    let _ = self.db.set_peer_next_offline_check_due(&peer_id, u64::MAX);
                    continue;
                }
            };

            if !self.peer_allowed_bytes(&peer_id) {
                continue;
            }

            let ban_state = stats.ban_state(now);

            // Check if peer just became banned and needs repair work queued
            match ban_state {
                BanReason::OfflineFresh {
                    hours_offline,
                    is_hard,
                } => {
                    // Only queue repairs on FIRST detection (prevents flooding every cycle)
                    if !stats.offline_repairs_queued {
                        warn!(
                            "Fresh peer {:?} offline for {} hours ({}) - queuing repairs",
                            hex::encode(&peer_id),
                            hours_offline,
                            if is_hard { "HARD BAN" } else { "soft ban" }
                        );
                        let peer_label = libp2p::PeerId::from_bytes(&peer_id)
                            .map(|p| p.to_string())
                            .unwrap_or_else(|_| format!("hex:{}", hex::encode(&peer_id)));
                        metrics::record_incident(
                            metrics::IncidentKind::PeerBanned,
                            metrics::IncidentSeverity::Warning,
                            format!(
                                "Peer offline for {}h ({}); queued replacement repairs",
                                hours_offline,
                                if is_hard { "hard ban" } else { "soft ban" }
                            ),
                            None,
                            Some(peer_label),
                        );
                        let failed_count = self
                            .queue_repairs_for_banned_peer(&peer_id, repairs_queued, now)
                            .await;
                        // V6 Fix: Only mark as queued if ALL repairs were successfully queued
                        // If some failed due to queue overflow, leave flag false to retry next cycle
                        if failed_count == 0
                            && let Ok(Some(mut peer_stats)) = self.db.get_peer(&peer_id)
                        {
                            peer_stats.offline_repairs_queued = true;
                            let _ = self.db.put_peer(&peer_id, &peer_stats);
                        } else {
                            // Keep checking periodically until we successfully queue everything.
                            let _ = self.db.set_peer_next_offline_check_due(
                                &peer_id,
                                now.saturating_add(10 * 60),
                            );
                        }
                    } else {
                        // Already queued in stats, but we ended up here anyway; stop scheduling.
                        let _ = self.db.set_peer_next_offline_check_due(&peer_id, u64::MAX);
                    }
                }
                BanReason::OfflineMature {
                    hours_offline,
                    is_hard,
                } => {
                    // Only queue repairs on FIRST detection (prevents flooding every cycle)
                    if !stats.offline_repairs_queued {
                        warn!(
                            "Mature peer {:?} offline for {} hours ({}) - queuing repairs",
                            hex::encode(&peer_id),
                            hours_offline,
                            if is_hard { "HARD BAN" } else { "soft ban" }
                        );
                        let peer_label = libp2p::PeerId::from_bytes(&peer_id)
                            .map(|p| p.to_string())
                            .unwrap_or_else(|_| format!("hex:{}", hex::encode(&peer_id)));
                        metrics::record_incident(
                            metrics::IncidentKind::PeerBanned,
                            metrics::IncidentSeverity::Warning,
                            format!(
                                "Mature peer offline for {}h ({}); queued replacement repairs",
                                hours_offline,
                                if is_hard { "hard ban" } else { "soft ban" }
                            ),
                            None,
                            Some(peer_label),
                        );
                        let failed_count = self
                            .queue_repairs_for_banned_peer(&peer_id, repairs_queued, now)
                            .await;
                        // V6 Fix: Only mark as queued if ALL repairs were successfully queued
                        // If some failed due to queue overflow, leave flag false to retry next cycle
                        if failed_count == 0
                            && let Ok(Some(mut peer_stats)) = self.db.get_peer(&peer_id)
                        {
                            peer_stats.offline_repairs_queued = true;
                            let _ = self.db.put_peer(&peer_id, &peer_stats);
                        } else {
                            let _ = self.db.set_peer_next_offline_check_due(
                                &peer_id,
                                now.saturating_add(10 * 60),
                            );
                        }
                    } else {
                        let _ = self.db.set_peer_next_offline_check_due(&peer_id, u64::MAX);
                    }
                }
                BanReason::SoftBan { score } => {
                    debug!(
                        "Peer {:?} in soft ban (score: {})",
                        hex::encode(&peer_id),
                        score
                    );
                    if let Ok(files) = self.db.list_files_with_peer(&peer_id)
                        && !files.is_empty()
                    {
                        let touched: HashSet<uuid::Uuid> = files.into_iter().collect();
                        self.reconcile_verified_file_health(
                            now,
                            &touched,
                            &HashSet::new(),
                            &HashSet::new(),
                        );
                    }
                    let _ = self.db.set_peer_next_offline_check_due(&peer_id, u64::MAX);
                }
                BanReason::HardBan { until: _ } => {
                    // Already handled by GC - ensure durability cache is reconciled
                    if let Ok(files) = self.db.list_files_with_peer(&peer_id)
                        && !files.is_empty()
                    {
                        let touched: HashSet<uuid::Uuid> = files.into_iter().collect();
                        self.reconcile_verified_file_health(
                            now,
                            &touched,
                            &HashSet::new(),
                            &HashSet::new(),
                        );
                    }
                    let _ = self.db.set_peer_next_offline_check_due(&peer_id, u64::MAX);
                }
                BanReason::None => {
                    // Peer is in good standing
                    // Reschedule based on liveness thresholds.
                    let threshold_hours = if stats.is_mature() {
                        crate::metadata::MATURE_SOFT_BAN_HOURS
                    } else {
                        crate::metadata::FRESH_SOFT_BAN_HOURS
                    };
                    let next = stats.offline_baseline().map_or(u64::MAX, |baseline| {
                        baseline.saturating_add(threshold_hours.saturating_mul(3600))
                    });
                    let _ = self.db.set_peer_next_offline_check_due(&peer_id, next);
                }
            }
        }
    }

    /// Run 1% sampled health check for all files.
    /// If any sampled chunk is degraded, queue a full repair for that file.
    ///
    /// Uses the canonical `compute_file_health()` function for consistent health
    /// computation across all code paths.
    pub(super) async fn run_sampled_health_check(
        &self,
        repairs_queued: &mut HashSet<uuid::Uuid>,
        now: u64,
    ) {
        use crate::metadata::HealthStatus;

        info!("Running daily sampled health check");

        let files = match self.db.list_files() {
            Ok(f) => f,
            Err(e) => {
                warn!("Failed to list files for sampled health check: {}", e);
                return;
            }
        };

        let mut files_checked = 0usize;
        let mut degraded_found = 0usize;

        for file in files {
            if self.db.is_backup_deleting(file.id).unwrap_or(false) {
                continue;
            }
            // Use canonical health computation function
            let health = match self.db.compute_file_health(&file.id) {
                Ok(h) => h,
                Err(_) => continue,
            };

            files_checked += 1;

            // Queue repair if not fully healthy (skipping intentional small-swarm policies when
            // all 14/14 shards are intact; Open-mode alpha diversity rebalance handles spreading).
            if health.status != HealthStatus::Healthy {
                let intentional_small_swarm = usize::from(health.min_chunk_shards)
                    >= crate::config::TOTAL_SHARDS
                    && self
                        .db
                        .get_backup_intent(file.id)
                        .ok()
                        .flatten()
                        .is_some_and(|b| {
                            matches!(
                                b.policy,
                                crate::metadata::BackupPolicy::DegradedPrivate
                                    | crate::metadata::BackupPolicy::DegradedAlpha
                            )
                        });
                if intentional_small_swarm {
                    continue;
                }
                degraded_found += 1;
                info!(
                    "File {} is {:?} (min_shards={}), queuing repair",
                    file.id, health.status, health.min_chunk_shards
                );

                if repairs_queued.insert(file.id)
                    && let Ok(Some(backup)) = self.db.get_backup_intent(file.id)
                    && let Ok(stripe_count) = file.profile.stripe_count(file.size)
                {
                    let policy = self.config.active().repair.policy;
                    for stripe in 0..stripe_count {
                        let key = crate::metadata::repair_policy::RepairKey {
                            file: file.id,
                            version: backup.file_version_id,
                            stripe,
                        };
                        let _ = self.db.request_manual_repair(key, now, &policy);
                    }
                    metrics::inc_repair_queue_enqueued();
                }
            }
        }

        info!(
            "Sampled health check complete: {} files checked, {} degraded",
            files_checked, degraded_found
        );
    }

    /// Low-priority background diversity rebalance pass (Open mode only).
    ///
    /// Finds `DegradedAlpha` files that have all 14/14 shards intact but fewer than 14 distinct
    /// hosts, and queues at most a small bounded batch of stripes per cycle whenever newly
    /// connected peers could increase host diversity.
    pub(super) async fn run_open_mesh_diversity_rebalance(&self, now: u64) {
        const MAX_REBALANCE_STRIPES_PER_CYCLE: usize = 2;

        if self.config.active().network.mode != crate::config::NetworkMode::Open {
            return;
        }
        let connected_peers = self.network.get_connected_peers().await.unwrap_or_default();
        if connected_peers.len() < 2 {
            return;
        }
        let zero_storage = self.network.zero_storage_peers().await;
        let relayed_only = self.network.relayed_only_peers().await;
        let bootstrap_only = self
            .placement_pool
            .as_ref()
            .map(|p| p.bootstrap_only_peers())
            .unwrap_or_default();
        let eligible_storage_peers: HashSet<PeerId> = connected_peers
            .into_iter()
            .filter(|peer| {
                !zero_storage.contains(peer)
                    && !relayed_only.contains(peer)
                    && !bootstrap_only.contains(peer)
            })
            .collect();
        if eligible_storage_peers.len() < 2 {
            return;
        }
        let connected_count = eligible_storage_peers.len();
        let Ok(files) = self.db.list_files() else {
            return;
        };

        let policy = self.config.active().repair.policy;
        let mut queued = 0usize;
        for file in files {
            if queued >= MAX_REBALANCE_STRIPES_PER_CYCLE {
                break;
            }
            if file.storage == crate::metadata::FileStorage::PackData
                || self.db.is_backup_deleting(file.id).unwrap_or(false)
            {
                continue;
            }
            let Ok(Some(backup)) = self.db.get_backup_intent(file.id) else {
                continue;
            };
            if backup.policy != crate::metadata::BackupPolicy::DegradedAlpha {
                continue;
            }
            let Ok(stripe_count) = file.profile.stripe_count(file.size) else {
                continue;
            };
            let mut all_stripes_diverse = stripe_count > 0;
            for stripe in 0..stripe_count {
                let Ok(placements) = self.db.placements_for_chunk(
                    file.id,
                    backup.file_version_id,
                    u64::from(stripe),
                ) else {
                    all_stripes_diverse = false;
                    continue;
                };
                let committed: Vec<_> = placements
                    .into_iter()
                    .filter(|(j, p)| {
                        j.state == crate::metadata::JournalState::Committed
                            && p.state == crate::metadata::PlacementState::Committed
                    })
                    .map(|(_, p)| p)
                    .collect();
                if committed.len() < crate::config::TOTAL_SHARDS {
                    all_stripes_diverse = false;
                    continue;
                }
                let distinct_accounts: HashSet<_> = committed
                    .iter()
                    .filter_map(|p| p.host.as_ref().map(|h| h.account_id))
                    .collect();
                if distinct_accounts.len() >= crate::config::TOTAL_SHARDS {
                    continue;
                }
                let committed_peers: HashSet<PeerId> = committed
                    .iter()
                    .filter_map(|p| {
                        p.host
                            .as_ref()
                            .and_then(|h| PeerId::from_bytes(&h.device_peer_id).ok())
                    })
                    .collect();
                let has_new_storage_peer = eligible_storage_peers
                    .iter()
                    .any(|peer| !committed_peers.contains(peer));
                all_stripes_diverse = false;
                if queued >= MAX_REBALANCE_STRIPES_PER_CYCLE
                    || connected_count <= distinct_accounts.len()
                    || !has_new_storage_peer
                {
                    continue;
                }
                let key = crate::metadata::repair_policy::RepairKey {
                    file: file.id,
                    version: backup.file_version_id,
                    stripe,
                };
                // Preserve existing exponential backoff on an already-queued rebalance job
                // instead of calling `request_manual_repair` and resetting `retry_at` every 10m.
                if self.db.repair_job(key).ok().flatten().is_some() {
                    continue;
                }
                if self.db.request_manual_repair(key, now, &policy).is_ok() {
                    queued += 1;
                }
            }
            if all_stripes_diverse
                && self
                    .db
                    .upgrade_backup_policy_to_independent(file.id)
                    .unwrap_or(false)
            {
                let mut promoted = HashSet::new();
                promoted.insert(file.id);
                self.reconcile_verified_file_health(
                    now,
                    &promoted,
                    &HashSet::new(),
                    &HashSet::new(),
                );
                info!(
                    file_id = %file.id,
                    "Promoted DegradedAlpha file to IndependentHosts after reaching 14 distinct hosts on all stripes"
                );
            }
        }
        if queued > 0 {
            debug!(
                queued_stripes = queued,
                connected_peers = connected_count,
                "Queued low-priority Open-mode alpha diversity rebalance stripes"
            );
        }
    }

    /// Bounded daily Optimistic Seeding pass (Open mode only).
    ///
    /// Established nodes with healthy 14/14 stripes proactively seed at most 1 shard per stripe
    /// (preserving 13 healthy shards on established hosts) onto reachable newcomers
    /// (`availability >= 0.80`, non-zero storage, unbanned, `< 5` successful audits) to bootstrap
    /// Day-1 onboarding safely.
    pub(super) async fn run_optimistic_seeding(&self, now: u64) {
        const MAX_SEED_STRIPES_PER_DAY: usize = 2;

        if self.config.active().network.mode != crate::config::NetworkMode::Open {
            return;
        }
        let Ok(connected) = self.network.get_connected_peers().await else {
            return;
        };
        if connected.len() < crate::config::TOTAL_SHARDS {
            return;
        }
        let zero_storage = self.network.zero_storage_peers().await;
        let pool_closed = self.network.pool_closed_peers().await;

        let mut newcomers = Vec::new();
        for peer in &connected {
            if zero_storage.contains(peer) || pool_closed.contains(peer) {
                continue;
            }
            let stats = self.db.get_peer(&peer.to_bytes()).ok().flatten();
            let eligible = match stats {
                None => true, // Freshly dialable newcomer with open starter/spare quota
                Some(s) => {
                    !s.is_cryptographically_banned(now)
                        && s.successful_audits < 5
                        && s.rolling_availability() >= 0.80
                }
            };
            if eligible {
                newcomers.push(*peer);
            }
        }
        if newcomers.is_empty() {
            return;
        }

        let Ok(files) = self.db.list_files() else {
            return;
        };
        let policy = self.config.active().repair.policy;
        let mut seeded = 0usize;
        for file in files {
            if seeded >= MAX_SEED_STRIPES_PER_DAY {
                break;
            }
            if file.storage == crate::metadata::FileStorage::PackData
                || self.db.is_backup_deleting(file.id).unwrap_or(false)
            {
                continue;
            }
            let Ok(Some(backup)) = self.db.get_backup_intent(file.id) else {
                continue;
            };
            if backup.policy != crate::metadata::BackupPolicy::IndependentHosts {
                continue;
            }
            let Ok(stripe_count) = file.profile.stripe_count(file.size) else {
                continue;
            };
            for stripe in 0..stripe_count {
                if seeded >= MAX_SEED_STRIPES_PER_DAY {
                    break;
                }
                let Ok(placements) = self.db.placements_for_chunk(
                    file.id,
                    backup.file_version_id,
                    u64::from(stripe),
                ) else {
                    continue;
                };
                let committed: Vec<_> = placements
                    .into_iter()
                    .filter(|(j, p)| {
                        j.state == crate::metadata::JournalState::Committed
                            && p.state == crate::metadata::PlacementState::Committed
                    })
                    .map(|(_, p)| p)
                    .collect();
                if committed.len() < crate::config::TOTAL_SHARDS {
                    continue;
                }
                // Only seed from stripes that currently have 14/14 distinct established hosts
                // (preserving 13 healthy shards on established hosts if 1 shard migrates).
                let distinct_accounts: HashSet<_> = committed
                    .iter()
                    .filter_map(|p| p.host.as_ref().map(|h| h.account_id))
                    .collect();
                if distinct_accounts.len() < crate::config::TOTAL_SHARDS {
                    continue;
                }
                let key = crate::metadata::repair_policy::RepairKey {
                    file: file.id,
                    version: backup.file_version_id,
                    stripe,
                };
                if self.db.request_manual_repair(key, now, &policy).is_ok() {
                    seeded += 1;
                    break; // At most 1 stripe per file per day
                }
            }
        }
        if seeded > 0 {
            debug!(
                seeded_stripes = seeded,
                newcomers = newcomers.len(),
                "Queued bounded daily optimistic seeding pass for reachable newcomers"
            );
        }
    }

    /// Retries deferred `JournalKind::Delete` placements (`DeletePending`) on returning hosts
    /// and retires stale delete journals locally once past `DELETE_JOURNAL_TTL_SECS` (60 days).
    pub(super) async fn reap_pending_deletes(
        &self,
        now: u64,
        cancel: tokio_util::sync::CancellationToken,
    ) {
        use crate::metadata::{JournalState, PlacementState};
        use crate::network::protocol::PlacementClientPool;
        use futures::stream::{self, StreamExt};

        let Some(bundle) = self.identity.clone() else {
            return;
        };
        let pending = match self.db.unfinished_journals() {
            Ok(entries) => {
                let active_delete_ids: HashSet<uuid::Uuid> = entries
                    .iter()
                    .filter(|e| {
                        e.kind == crate::metadata::JournalKind::Delete && !e.state.is_terminal()
                    })
                    .map(|e| e.id)
                    .collect();
                let attempts_snapshot = {
                    let mut attempts = self
                        .last_delete_reap_attempts
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    attempts.retain(|id, _| active_delete_ids.contains(id));
                    attempts.clone()
                };
                select_pending_delete_journals(
                    entries,
                    &attempts_snapshot,
                    MAX_REAPED_DELETES_PER_CYCLE,
                )
            }
            Err(err) => {
                debug!(%err, "Failed listing unfinished delete journals");
                return;
            }
        };
        if pending.is_empty() {
            return;
        }

        let pool: Arc<PlacementClientPool> = if let Some(ref p) = self.placement_pool {
            Arc::clone(p)
        } else {
            Arc::new(PlacementClientPool::new(
                Arc::clone(&bundle),
                self.network.clone(),
                crate::workers::WorkerSet::new(cancel.clone()),
            ))
        };
        let workers = crate::workers::WorkerSet::new(cancel);
        let owner_account = bundle.account().account_id();
        let owner_recipient = bundle.account().storage_recipient_public();

        let mut completed = 0usize;
        let mut expired = 0usize;
        let mut to_retry = Vec::new();

        for entry in pending {
            if now.saturating_sub(entry.created_at) >= DELETE_JOURNAL_TTL_SECS {
                if let Err(err) = self.db.retire_delete_journal_locally(entry.id, now) {
                    debug!(journal_id = %entry.id, %err, "Failed retiring expired delete journal");
                } else {
                    expired += 1;
                }
                continue;
            }
            if entry.placements.len() == 1
                && let Ok(Some(row)) = self.db.get_placement(entry.placements[0])
                && row.state == PlacementState::Deleted
                && entry.state != JournalState::Committed
            {
                if let Err(err) = self.db.retire_delete_journal_locally(entry.id, now) {
                    warn!(journal_id = %entry.id, %err, "Failed retiring already-deleted journal locally");
                } else {
                    completed += 1;
                }
                continue;
            }
            to_retry.push(entry.id);
        }

        if !to_retry.is_empty() {
            let db = self.db.clone();
            let results: Vec<(uuid::Uuid, bool)> = stream::iter(to_retry)
                .map(|jid| {
                    let db = db.clone();
                    let pool = pool.clone();
                    let workers = workers.clone();
                    async move {
                        let ok = crate::controller::placements::operations::execute_delete_journal_with_pool(
                            &db,
                            &pool,
                            &workers,
                            owner_account,
                            owner_recipient,
                            jid,
                        )
                        .await
                        .is_ok();
                        (jid, ok)
                    }
                })
                .buffer_unordered(4)
                .collect()
                .await;
            let attempt_seq = self
                .delete_reap_attempt_seq
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                .saturating_add(1);
            let mut attempts = self
                .last_delete_reap_attempts
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for (jid, ok) in results {
                if ok {
                    attempts.remove(&jid);
                    completed += 1;
                } else {
                    attempts.insert(jid, attempt_seq);
                }
            }
        }

        if completed > 0 || expired > 0 {
            info!(
                completed_deletes = completed,
                expired_retired = expired,
                "Sentinel background delete reaper processed pending deletions"
            );
        }
    }
}
