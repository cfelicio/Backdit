use crate::common::time::SECONDS_PER_DAY;
use crate::metadata::HostedPlacementState;
use tracing::{info, warn};

use super::{
    GarbageCollector, GcError, STALE_PARTNER_INACTIVE_DAYS, STALE_PARTNER_PRESSURE_TARGET_PCT,
    STALE_PARTNER_PRESSURE_THRESHOLD_PCT,
};

/// Grace period (72 hours) between marking a surplus shard `Draining` and rate-limited forced eviction.
pub const SURPLUS_DRAIN_GRACE_SECS: u64 = 72 * 3_600;
/// Host usable disk utilization threshold that enters graceful draining mode (85%).
pub const DRAIN_ENTER_DISK_UTIL: f64 = 0.85;
/// Host usable disk utilization threshold that exits graceful draining mode (78%).
pub const DRAIN_EXIT_DISK_UTIL: f64 = 0.78;
/// Emergency usable disk utilization threshold that bypasses the 72h grace deadline (90%).
pub const DRAIN_EMERGENCY_DISK_UTIL: f64 = 0.90;
/// Rolling availability threshold below which a reciprocating partner's surplus is drained (0.70).
pub const FLAKY_PARTNER_AVAILABILITY_THRESHOLD: f64 = 0.70;
/// Minimum recorded audit probes before triggering flaky-partner surplus draining.
pub const FLAKY_PARTNER_MIN_PROBES: u8 = 5;
/// Maximum fraction of a partner's surplus bytes forcefully evicted per daily GC pass (2%).
pub const SURPLUS_DAILY_TRIM_BPS: u64 = 200;

impl GarbageCollector {
    /// Persist delete intent, remove the hosted file, and finalize metadata as `Evicted`
    /// only after durable absence is confirmed on disk. Returns `Ok(None)` when the record
    /// is missing/ineligible or disk deletion failed (leaving `DeletePending` for retry).
    async fn try_evict_hosted_placement(
        &self,
        id: crate::metadata::PlacementId,
        owner: crate::account::AccountId,
        now: u64,
    ) -> Result<Option<crate::metadata::HostedPlacementRecord>, GcError> {
        let Some(pending) = self.db.begin_hosted_delete(id, owner)? else {
            return Ok(None);
        };
        if let Err(err) = self.hosted_store.delete_for_owner(id, owner).await {
            warn!(placement = %id, error = %err, "GC delete_for_owner failed");
        }
        if let Err(err) = self.hosted_store.confirm_absent_durable(id).await {
            warn!(
                placement = %id,
                error = %err,
                "GC leaving DeletePending unfinished because object absence was not confirmed"
            );
            return Ok(None);
        }
        let evicted = self.db.finish_hosted_eviction(&pending, now)?;
        Ok(Some(evicted))
    }

    /// Unconditional cryptographic-ban eviction: immediately evicts hosted shards owned by
    /// cryptographically banned peers (`SoftBan` / `HardBan`), independent of starter-pool
    /// fullness, and marks their bilateral ledger `evicted_for_non_recip = true`.
    ///
    /// Never evicts solely for transient offline/unreachable status or `gc_exempt` trusted accounts.
    pub(crate) async fn reclaim_banned_peers_at(&self, now: u64) -> Result<usize, GcError> {
        let active_cfg = self.hosted_store.config().active();
        let economy_cfg = &active_cfg.economy;
        let records = self.db.list_hosted_placements()?;
        let mut banned_cache = std::collections::HashMap::new();
        let mut reclaimed_shards = 0usize;
        let mut evicted_owners = std::collections::HashSet::new();

        for record in records {
            if record.state != HostedPlacementState::Committed {
                continue;
            }
            let owner = record.receipt.owner_account_id;
            if economy_cfg.is_trusted_gc_exempt(&owner) {
                continue;
            }
            let is_banned = *banned_cache.entry(owner).or_insert_with(|| {
                self.db
                    .get_peer_stats_for_account(owner)
                    .ok()
                    .flatten()
                    .is_some_and(|stats| stats.is_cryptographically_banned(now))
            });
            if !is_banned {
                continue;
            }
            let id = record.receipt.placement_id;
            if self
                .try_evict_hosted_placement(id, owner, now)
                .await?
                .is_none()
            {
                continue;
            }
            reclaimed_shards += 1;
            evicted_owners.insert(owner);
        }

        for owner in &evicted_owners {
            if let Err(err) = self.db.mark_ledger_evicted_for_non_recip(*owner, now) {
                warn!(owner = %owner, error = %err, "GC failed marking banned owner ledger evicted");
            }
        }

        if reclaimed_shards > 0 {
            info!(
                reclaimed_shards,
                accounts = evicted_owners.len(),
                "Unconditionally evicted hosted shards owned by cryptographically banned peers"
            );
        }

        Ok(reclaimed_shards)
    }

    /// Two-tier starter-pool zero-reciprocity GC:
    /// - Tier 1 (Pressure-gated fast reclaim): when host starter pool exceeds `50%`
    ///   (`bootstrap_reclaim_threshold_bps`), reclaims oldest 30-day zero-reciprocity starter
    ///   shards (`bytes_stored_by_peer == 0`) down to `30%` (`bootstrap_reclaim_target_bps`).
    /// - Tier 2 (Long-horizon unconditional expiry): unconditionally expires strictly
    ///   zero-reciprocity starter shards (`bytes_stored_by_peer == 0`) after `60 days` without
    ///   progress, regardless of starter-pool fullness.
    ///
    /// Both tiers set `evicted_for_non_recip = true` on evicted accounts and strictly protect
    /// reciprocating partners (`bytes_stored_by_peer > 0`), net creditors (`balance_byte_seconds < 0`),
    /// trusted `gc_exempt` accounts, and Recovery Capsules.
    pub(crate) async fn reclaim_bootstrap_debt_at(&self, now: u64) -> Result<usize, GcError> {
        let active_cfg = self.hosted_store.config().active();
        let storage_cfg = &active_cfg.storage;
        let economy_cfg = &active_cfg.economy;
        let pool_limit = storage_cfg.bootstrap_pool_limit_bytes_for(active_cfg.network.profile);
        if pool_limit == 0 {
            return Ok(0);
        }

        let threshold_bytes =
            pool_limit.saturating_mul(storage_cfg.bootstrap_reclaim_threshold_bps as u64) / 10_000;
        let target_bytes =
            pool_limit.saturating_mul(storage_cfg.bootstrap_reclaim_target_bps as u64) / 10_000;
        let pressure_triggered = self.db.total_bootstrap_debt()? > threshold_bytes;

        let thirty_days_secs = (30 * SECONDS_PER_DAY) as i128;
        let sixty_days_secs = (60 * SECONDS_PER_DAY) as i128;

        let mut tier1_accounts = std::collections::HashSet::new();
        let mut tier2_accounts = std::collections::HashSet::new();
        for l in self.db.list_bilateral_ledgers()? {
            let mut accrued = l.clone();
            accrued.accrue(now);
            if accrued.bootstrap_debt_bytes == 0
                || accrued.bytes_stored_by_peer > 0
                || economy_cfg.is_trusted_gc_exempt(&accrued.remote_account)
            {
                continue;
            }
            let debt_basis = accrued
                .bytes_hosted_for_peer
                .max(accrued.bootstrap_debt_bytes) as i128;
            if accrued.balance_byte_seconds >= debt_basis.saturating_mul(sixty_days_secs) {
                tier2_accounts.insert(accrued.remote_account);
                tier1_accounts.insert(accrued.remote_account);
            } else if pressure_triggered
                && accrued.balance_byte_seconds >= debt_basis.saturating_mul(thirty_days_secs)
            {
                tier1_accounts.insert(accrued.remote_account);
            }
        }

        if tier1_accounts.is_empty() && tier2_accounts.is_empty() {
            return Ok(0);
        }

        let records = self.db.list_hosted_placements()?;
        let mut tier2_candidates = Vec::new();
        let mut tier1_candidates = Vec::new();
        for record in records {
            if record.state != HostedPlacementState::Committed {
                continue;
            }
            let owner = record.receipt.owner_account_id;
            if tier2_accounts.contains(&owner) {
                tier2_candidates.push((record.receipt.stored_at, record));
            } else if tier1_accounts.contains(&owner) {
                tier1_candidates.push((record.receipt.stored_at, record));
            }
        }

        let sort_oldest = |v: &mut Vec<(u64, crate::metadata::HostedPlacementRecord)>| {
            v.sort_by(|a, b| {
                a.0.cmp(&b.0)
                    .then_with(|| a.1.receipt.placement_id.cmp(&b.1.receipt.placement_id))
            });
        };
        sort_oldest(&mut tier2_candidates);
        sort_oldest(&mut tier1_candidates);

        let mut reclaimed_shards = 0usize;
        let mut reclaimed_bytes = 0u64;
        let mut reclaimed_owners = std::collections::HashSet::new();

        // Tier 2: Unconditional 60-day zero-reciprocity starter expiry
        for (stored_at, record) in tier2_candidates {
            let id = record.receipt.placement_id;
            let owner = record.receipt.owner_account_id;
            let Some(evicted) = self.try_evict_hosted_placement(id, owner, now).await? else {
                continue;
            };

            reclaimed_shards += 1;
            reclaimed_bytes = reclaimed_bytes.saturating_add(evicted.receipt.sealed_size);
            reclaimed_owners.insert(owner);
            info!(
                owner = %owner,
                placement_id = %id,
                sealed_size = evicted.receipt.sealed_size,
                age_days = now.saturating_sub(stored_at) / SECONDS_PER_DAY,
                "Unconditionally expired 60d zero-reciprocity starter placement"
            );
        }

        // Tier 1: Pressure-gated 30-day zero-reciprocity starter reclaim (50% -> 30%)
        if pressure_triggered {
            for (stored_at, record) in tier1_candidates {
                if self.db.total_bootstrap_debt()? <= target_bytes {
                    break;
                }
                let id = record.receipt.placement_id;
                let owner = record.receipt.owner_account_id;
                let Some(evicted) = self.try_evict_hosted_placement(id, owner, now).await? else {
                    continue;
                };

                reclaimed_shards += 1;
                reclaimed_bytes = reclaimed_bytes.saturating_add(evicted.receipt.sealed_size);
                reclaimed_owners.insert(owner);
                info!(
                    owner = %owner,
                    placement_id = %id,
                    sealed_size = evicted.receipt.sealed_size,
                    age_days = now.saturating_sub(stored_at) / SECONDS_PER_DAY,
                    "Reclaimed zero-reciprocity debtor placement after 30d without progress"
                );
            }
        }

        for owner in &reclaimed_owners {
            if let Err(err) = self.db.mark_ledger_evicted_for_non_recip(*owner, now) {
                warn!(owner = %owner, error = %err, "GC failed marking debtor ledger evicted");
            }
        }

        if reclaimed_shards > 0 {
            info!(
                reclaimed_shards,
                reclaimed_bytes,
                accounts = reclaimed_owners.len(),
                remaining_debt_bytes = self.db.total_bootstrap_debt().unwrap_or(0),
                target_bytes,
                "Completed two-tier zero-reciprocity starter pool reclamation"
            );
        }

        Ok(reclaimed_shards)
    }

    /// Two-Phase Graceful Surplus Draining (Disk Hysteresis `85% -> 78%` + Flaky-Partner `< 0.70`):
    /// - Phase 1 (Notice): marks oldest surplus shards strictly above `1:1 + prepaid` as `Draining`
    ///   with a `72h` grace deadline (`draining_deadline = Some(now + 72h)`).
    /// - Phase 2 (Rate-limited forced trim): forcefully evicts `Draining` surplus shards only after
    ///   the `72h` grace expires OR when usable host disk crosses `90%`, rate-limited to max `2%`
    ///   of that partner's surplus bytes per day (minimum 1 shard when trimming).
    ///
    /// Strictly protects symmetric `1:1` shards, net creditors (`balance_byte_seconds < 0`),
    /// `gc_exempt` trusted accounts, and Recovery Capsules.
    pub(crate) async fn reclaim_surplus_draining_at(&self, now: u64) -> Result<usize, GcError> {
        use std::sync::atomic::Ordering;

        let active_cfg = self.hosted_store.config().active();
        let economy_cfg = &active_cfg.economy;
        let usage = self.hosted_store.usage().await?;
        let util = if usage.usable_bytes == 0 {
            0.0
        } else {
            (usage.committed_bytes as f64) / (usage.usable_bytes as f64)
        };

        // Update disk hysteresis latch: enter at >= 85%, exit below 78%.
        if util >= DRAIN_ENTER_DISK_UTIL {
            self.draining_mode_active.store(true, Ordering::Relaxed);
        } else if util < DRAIN_EXIT_DISK_UTIL {
            self.draining_mode_active.store(false, Ordering::Relaxed);
        }
        let disk_draining_active = self.draining_mode_active.load(Ordering::Relaxed);
        let disk_emergency = util >= DRAIN_EMERGENCY_DISK_UTIL;

        let ledgers = self.db.list_bilateral_ledgers()?;
        let all_records = self.db.list_hosted_placements()?;
        let mut by_owner: std::collections::HashMap<
            crate::account::AccountId,
            Vec<crate::metadata::HostedPlacementRecord>,
        > = std::collections::HashMap::new();
        for record in all_records {
            if record.state == HostedPlacementState::Committed {
                by_owner
                    .entry(record.receipt.owner_account_id)
                    .or_default()
                    .push(record);
            }
        }

        let mut evicted_total = 0usize;

        for l in ledgers {
            let mut accrued = l.clone();
            accrued.accrue(now);

            // Strictly protect non-reciprocating starter accounts (handled by starter GC),
            // net creditors, and gc_exempt trusted accounts.
            if accrued.bytes_stored_by_peer == 0
                || accrued.balance_byte_seconds < 0
                || economy_cfg.is_trusted_gc_exempt(&accrued.remote_account)
            {
                continue;
            }

            let credit_backed_bytes: u64 = if accrued.balance_byte_seconds < 0 {
                (accrued.balance_byte_seconds.unsigned_abs()
                    / crate::metadata::bilateral::SPEND_HORIZON_SECS)
                    .min(u64::MAX as u128) as u64
            } else {
                0
            };
            let protected_bytes = accrued
                .bytes_stored_by_peer
                .saturating_add(credit_backed_bytes);
            if accrued.bytes_hosted_for_peer <= protected_bytes {
                continue;
            }

            let flaky_partner = self
                .db
                .get_peer_stats_for_account(accrued.remote_account)?
                .is_some_and(|stats| {
                    stats.audit_availability_samples >= FLAKY_PARTNER_MIN_PROBES
                        && stats.rolling_availability() < FLAKY_PARTNER_AVAILABILITY_THRESHOLD
                });

            if !disk_draining_active && !flaky_partner {
                continue;
            }

            let Some(mut owner_records) = by_owner.remove(&accrued.remote_account) else {
                continue;
            };
            // Oldest surplus shards first
            owner_records.sort_by(|a, b| {
                a.receipt
                    .stored_at
                    .cmp(&b.receipt.stored_at)
                    .then_with(|| a.receipt.placement_id.cmp(&b.receipt.placement_id))
            });

            let surplus_bytes = accrued
                .bytes_hosted_for_peer
                .saturating_sub(protected_bytes);

            // Phase 1: Mark oldest surplus shards as Draining with a 72h grace deadline.
            let mut covered_surplus = 0u64;
            let deadline = now.saturating_add(SURPLUS_DRAIN_GRACE_SECS);
            for record in &mut owner_records {
                if covered_surplus >= surplus_bytes {
                    break;
                }
                if record.draining_deadline.is_none()
                    && self
                        .db
                        .mark_hosted_placement_draining(record.receipt.placement_id, deadline)?
                {
                    record.draining_deadline = Some(deadline);
                }
                covered_surplus = covered_surplus.saturating_add(record.receipt.sealed_size);
            }

            // Phase 2: Rate-limited forced trim after 72h grace expires OR >= 90% disk emergency.
            let daily_trim_budget = surplus_bytes.saturating_mul(SURPLUS_DAILY_TRIM_BPS) / 10_000;
            let mut trimmed_bytes = 0u64;
            let mut trimmed_shards = 0usize;
            let mut remaining_hosted = accrued.bytes_hosted_for_peer;

            for record in owner_records {
                let Some(record_deadline) = record.draining_deadline else {
                    continue;
                };
                if now < record_deadline && !disk_emergency {
                    continue;
                }
                // Never evict into protected 1:1 + prepaid bytes.
                if remaining_hosted <= protected_bytes {
                    break;
                }
                // Rate-limit to max 2% of surplus bytes per day (minimum 1 shard when trimming).
                if trimmed_shards > 0
                    && trimmed_bytes.saturating_add(record.receipt.sealed_size) > daily_trim_budget
                {
                    break;
                }
                let id = record.receipt.placement_id;
                let owner = record.receipt.owner_account_id;
                let Some(evicted) = self.try_evict_hosted_placement(id, owner, now).await? else {
                    continue;
                };

                remaining_hosted = remaining_hosted.saturating_sub(evicted.receipt.sealed_size);
                trimmed_bytes = trimmed_bytes.saturating_add(evicted.receipt.sealed_size);
                trimmed_shards += 1;
                evicted_total += 1;
            }
        }

        if evicted_total > 0 {
            info!(
                evicted_total,
                disk_draining_active,
                disk_emergency,
                "Completed rate-limited forced trim of expired draining surplus shards"
            );
        }

        Ok(evicted_total)
    }

    /// Disk-pressure-only release valve: fires when either (a) committed hosted bytes exceed
    /// `90%` of current usable quota (reclaiming down to `80%` of usable quota), or (b) physical
    /// disk free space drops below an emergency floor above `DISK_FLOOR`.
    ///
    /// Strictly protects creditors (`balance_byte_seconds < 0`), trusted accounts (`gc_exempt`),
    /// Recovery Capsules, and partners active within the last `60` days.
    pub(crate) async fn reclaim_stale_partners_on_disk_pressure(
        &self,
        now: u64,
    ) -> Result<usize, GcError> {
        if let Err(err) = self
            .db
            .prune_expired_evicted_placements(now, 90 * SECONDS_PER_DAY)
        {
            warn!(error = %err, "GC failed pruning expired evicted placement tombstones");
        }
        let active_cfg = self.hosted_store.config().active();
        let economy_cfg = &active_cfg.economy;
        let usage_before = self.hosted_store.usage().await?;
        if usage_before.usable_bytes == 0 {
            return Ok(0);
        }
        let high_water = usage_before
            .usable_bytes
            .saturating_mul(STALE_PARTNER_PRESSURE_THRESHOLD_PCT)
            / 100;
        let target_water = usage_before
            .usable_bytes
            .saturating_mul(STALE_PARTNER_PRESSURE_TARGET_PCT)
            / 100;
        let emergency_margin =
            (usage_before.usable_bytes / 20).clamp(128 * 1024 * 1024, 1024 * 1024 * 1024);
        let emergency_disk_floor = crate::storage::DISK_FLOOR.saturating_add(emergency_margin);

        let over_quota = usage_before.committed_bytes > high_water;
        let low_disk = usage_before.physical_available_bytes < emergency_disk_floor;
        if !over_quota && !low_disk {
            return Ok(0);
        }
        let needed_disk_bytes =
            emergency_disk_floor.saturating_sub(usage_before.physical_available_bytes);

        let ledgers_by_account: std::collections::HashMap<
            crate::account::AccountId,
            crate::metadata::BilateralAccountLedger,
        > = self
            .db
            .list_bilateral_ledgers()?
            .into_iter()
            .map(|mut l| {
                l.accrue(now);
                (l.remote_account, l)
            })
            .collect();

        let stale_cutoff_secs = STALE_PARTNER_INACTIVE_DAYS.saturating_mul(SECONDS_PER_DAY);
        let records = self.db.list_hosted_placements()?;
        let mut by_owner: std::collections::HashMap<
            crate::account::AccountId,
            (u64, Vec<crate::metadata::HostedPlacementRecord>),
        > = std::collections::HashMap::new();

        for record in records {
            if record.state != HostedPlacementState::Committed {
                continue;
            }
            let owner = record.receipt.owner_account_id;
            if economy_cfg.is_trusted_gc_exempt(&owner) {
                continue;
            }
            if ledgers_by_account
                .get(&owner)
                .is_some_and(|l| l.balance_byte_seconds < 0)
            {
                continue;
            }
            let entry = by_owner.entry(owner).or_insert((0, Vec::new()));
            entry.0 = entry.0.max(record.receipt.stored_at);
            entry.1.push(record);
        }

        let mut candidates = Vec::new();
        for (owner, (max_stored_at, mut owner_records)) in by_owner {
            let mut last_activity = max_stored_at;
            if let Ok(Some(hint)) = self.db.get_partner_route_hint(owner)
                && let Ok(Some(peer_stats)) = self.db.get_peer(&hint.peer_id)
            {
                last_activity = last_activity
                    .max(peer_stats.last_seen)
                    .max(peer_stats.last_inbound_audit_challenge);
            }
            if let Ok(Some(stats)) = self.db.get_peer(owner.as_bytes()) {
                last_activity = last_activity.max(stats.last_inbound_audit_challenge);
            }
            if now.saturating_sub(last_activity) < stale_cutoff_secs {
                continue;
            }
            owner_records.sort_by(|a, b| {
                a.receipt
                    .stored_at
                    .cmp(&b.receipt.stored_at)
                    .then_with(|| a.receipt.placement_id.cmp(&b.receipt.placement_id))
            });
            for rec in owner_records {
                candidates.push((last_activity, rec));
            }
        }

        candidates.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.1.receipt.stored_at.cmp(&b.1.receipt.stored_at))
                .then_with(|| a.1.receipt.placement_id.cmp(&b.1.receipt.placement_id))
        });

        let mut reclaimed_shards = 0usize;
        let mut reclaimed_bytes = 0u64;
        let mut reclaimed_owners = std::collections::HashSet::new();

        let disk_ceil_bytes = needed_disk_bytes.saturating_mul(2);
        for (owner_last_activity, record) in candidates {
            let current_usage = self.hosted_store.usage().await?;
            let quota_satisfied = !over_quota || current_usage.committed_bytes <= target_water;
            let disk_satisfied = !low_disk
                || current_usage.physical_available_bytes >= emergency_disk_floor
                || reclaimed_bytes >= disk_ceil_bytes;
            if quota_satisfied && disk_satisfied {
                break;
            }
            let id = record.receipt.placement_id;
            let owner = record.receipt.owner_account_id;
            let Some(evicted) = self.try_evict_hosted_placement(id, owner, now).await? else {
                continue;
            };

            reclaimed_shards += 1;
            reclaimed_bytes = reclaimed_bytes.saturating_add(evicted.receipt.sealed_size);
            reclaimed_owners.insert(owner);
            warn!(
                owner = %owner,
                placement_id = %id,
                sealed_size = evicted.receipt.sealed_size,
                inactive_days = now.saturating_sub(owner_last_activity) / SECONDS_PER_DAY,
                "Disk-pressure valve evicted >=60d inactive partner placement"
            );
        }

        if reclaimed_shards > 0 {
            let usage_after = self.hosted_store.usage().await.ok();
            if low_disk
                && reclaimed_bytes >= disk_ceil_bytes
                && usage_after
                    .as_ref()
                    .is_some_and(|u| u.physical_available_bytes < emergency_disk_floor)
            {
                warn!(
                    reclaimed_bytes,
                    disk_ceil_bytes,
                    emergency_disk_floor,
                    "Disk-pressure GC reached 2x per-pass ceiling while physical free space remained below emergency floor"
                );
            }
            info!(
                reclaimed_shards,
                reclaimed_bytes,
                accounts = reclaimed_owners.len(),
                committed_after_bytes =
                    usage_after.as_ref().map(|u| u.committed_bytes).unwrap_or(0),
                target_water,
                "Completed disk-pressure stale-partner reclamation"
            );
        }

        Ok(reclaimed_shards)
    }
}

#[cfg(test)]
mod v013_reclaim_tests {
    use super::*;
    use crate::account::{AccountId, AccountKeys};
    use crate::config::{BackditConfig, MetadataConfig};
    use crate::identity::IdentityBundle;
    use crate::metadata::{MetadataDb, PeerStats, PlacementId, ReceiptBinding, StorageReceipt};
    use crate::runtime_config::RuntimeConfig;
    use crate::storage::HostedObjectStore;
    use std::sync::Arc;

    async fn make_host_env(
        max_capacity_gb: u64,
        now: u64,
    ) -> (
        tempfile::TempDir,
        Arc<MetadataDb>,
        Arc<HostedObjectStore>,
        IdentityBundle,
        GarbageCollector,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = BackditConfig::default();
        cfg.storage.data_dir = dir.path().join("data");
        cfg.storage.chunks_dir = dir.path().join("chunks");
        cfg.storage.max_capacity_gb = max_capacity_gb;
        let runtime = Arc::new(RuntimeConfig::new(cfg, &dir.path().join("config.toml")).unwrap());
        let db = Arc::new(MetadataDb::open_in_memory(&MetadataConfig::default()).unwrap());
        let workers = crate::workers::WorkerSet::new(tokio_util::sync::CancellationToken::new());
        let hosted_store = Arc::new(
            HostedObjectStore::open(dir.path().join("chunks"), runtime, workers)
                .await
                .unwrap(),
        );
        let mnemonic = bip39::Mnemonic::from_entropy(&[1u8; 32]).unwrap();
        let host_bundle =
            IdentityBundle::from_mnemonic(&mnemonic, now.saturating_sub(100 * SECONDS_PER_DAY))
                .unwrap();
        let gc = GarbageCollector::new(db.clone(), hosted_store.clone());
        (dir, db, hosted_store, host_bundle, gc)
    }

    fn test_account(seed: u8) -> AccountId {
        let mnemonic = bip39::Mnemonic::from_entropy(&[seed; 32]).unwrap();
        AccountKeys::from_mnemonic(&mnemonic).unwrap().account_id()
    }

    fn commit_hosted_shard(
        db: &MetadataDb,
        host: &IdentityBundle,
        owner: AccountId,
        sealed_size: u64,
        stored_at: u64,
    ) -> PlacementId {
        let id = PlacementId::random();
        let receipt = StorageReceipt::sign(
            ReceiptBinding {
                placement_id: id,
                owner_account_id: owner,
                storage_recipient_public_key: [1u8; 32],
                source_size: sealed_size.saturating_sub(72),
                sealed_size,
                sealed_root: [2u8; 32],
                sealed_audit_root: [3u8; 32],
                store_fingerprint: [4u8; 32],
            },
            stored_at,
            host.certificate(),
            host.device_keypair(),
        )
        .unwrap();
        let prepared = db.prepare_hosted_placement(receipt).unwrap();
        db.commit_hosted_placement(&prepared).unwrap();
        id
    }

    #[tokio::test]
    async fn flaky_partner_surplus_drained_below_70_pct_while_1_to_1_protected() {
        let now = 1_750_000_000u64;
        let (_dir, db, _store, host, gc) = make_host_env(100, now).await;
        let owner = test_account(11);
        let shard_sz = 8 * 1024 * 1024;

        // Host 4 shards (32 MiB) for owner, while owner stores 16 MiB (2 shards) for us -> 16 MiB surplus.
        let s1 = commit_hosted_shard(&db, &host, owner, shard_sz, now - 400);
        let s2 = commit_hosted_shard(&db, &host, owner, shard_sz, now - 300);
        let s3 = commit_hosted_shard(&db, &host, owner, shard_sz, now - 200);
        let s4 = commit_hosted_shard(&db, &host, owner, shard_sz, now - 100);
        db.update_bilateral_ledger(owner, now, |l| {
            l.bytes_stored_by_peer = 2 * shard_sz;
            l.balance_byte_seconds = 100; // non-creditor
        })
        .unwrap();

        // Record flaky peer stats: 35% availability (7/20), disk utilization is ~0% (< 85%).
        let mut stats = PeerStats::default();
        for i in 0..20 {
            stats.record_availability_sample(i < 7);
        }
        db.put_peer(owner.as_bytes(), &stats).unwrap();

        // Phase 1: marks oldest 2 surplus shards (s1, s2) as Draining; evicts 0 before 72h.
        let evicted_before = gc.reclaim_surplus_draining_at(now).await.unwrap();
        assert_eq!(evicted_before, 0);
        assert!(
            db.get_hosted_placement(s1)
                .unwrap()
                .unwrap()
                .draining_deadline
                .is_some()
        );
        assert!(
            db.get_hosted_placement(s2)
                .unwrap()
                .unwrap()
                .draining_deadline
                .is_some()
        );
        assert!(
            db.get_hosted_placement(s3)
                .unwrap()
                .unwrap()
                .draining_deadline
                .is_none()
        );
        assert!(
            db.get_hosted_placement(s4)
                .unwrap()
                .unwrap()
                .draining_deadline
                .is_none()
        );

        // Phase 2 (after 72h grace): rate-limited trim evicts 1 shard per daily pass, never touching 1:1 (s3, s4).
        let after_grace = now + SURPLUS_DRAIN_GRACE_SECS + 1;
        let evicted_day1 = gc.reclaim_surplus_draining_at(after_grace).await.unwrap();
        assert_eq!(evicted_day1, 1);
        assert_eq!(
            db.get_hosted_placement(s1).unwrap().unwrap().state,
            HostedPlacementState::Evicted
        );
        let evicted_day2 = gc
            .reclaim_surplus_draining_at(after_grace + SECONDS_PER_DAY)
            .await
            .unwrap();
        assert_eq!(evicted_day2, 1);
        assert_eq!(
            db.get_hosted_placement(s2).unwrap().unwrap().state,
            HostedPlacementState::Evicted
        );
        // Symmetric 1:1 shards remain Committed and untouched!
        let evicted_day3 = gc
            .reclaim_surplus_draining_at(after_grace + 2 * SECONDS_PER_DAY)
            .await
            .unwrap();
        assert_eq!(evicted_day3, 0);
        assert_eq!(
            db.get_hosted_placement(s3).unwrap().unwrap().state,
            HostedPlacementState::Committed
        );
        assert_eq!(
            db.get_hosted_placement(s4).unwrap().unwrap().state,
            HostedPlacementState::Committed
        );
    }

    #[tokio::test]
    async fn unconditional_banned_peer_eviction_and_two_tier_starter_gc_with_cooldown() {
        let now = 1_750_000_000u64;
        let (_dir, db, _store, host, gc) = make_host_env(10, now).await; // 8 GiB usable, 409 MiB starter pool
        let shard_sz = 8 * 1024 * 1024;

        // 1. Cryptographically banned peer is evicted unconditionally regardless of starter pool fullness.
        let cheater = test_account(22);
        let cheater_shard = commit_hosted_shard(&db, &host, cheater, shard_sz, now - 60);
        let cheater_stats = PeerStats {
            score: -25,
            ..Default::default()
        };
        db.put_peer(cheater.as_bytes(), &cheater_stats).unwrap();

        let banned_evicted = gc.reclaim_banned_peers_at(now).await.unwrap();
        assert_eq!(banned_evicted, 1);
        assert_eq!(
            db.get_hosted_placement(cheater_shard)
                .unwrap()
                .unwrap()
                .state,
            HostedPlacementState::Evicted
        );
        assert!(
            db.get_bilateral_ledger(cheater)
                .unwrap()
                .unwrap()
                .evicted_for_non_recip
        );

        // 2. Tier 2 unconditional 60-day zero-reciprocity starter expiry fires even when pool < 50%.
        let freeloader = test_account(33);
        let old_shard =
            commit_hosted_shard(&db, &host, freeloader, shard_sz, now - 65 * SECONDS_PER_DAY);
        db.update_bilateral_ledger(freeloader, now, |l| {
            l.balance_byte_seconds = (shard_sz as i128) * (61 * SECONDS_PER_DAY as i128);
        })
        .unwrap();

        let tier2_evicted = gc.reclaim_bootstrap_debt_at(now).await.unwrap();
        assert_eq!(tier2_evicted, 1);
        assert_eq!(
            db.get_hosted_placement(old_shard).unwrap().unwrap().state,
            HostedPlacementState::Evicted
        );
        let freeloader_ledger = db.get_bilateral_ledger(freeloader).unwrap().unwrap();
        assert!(freeloader_ledger.evicted_for_non_recip);

        // Post-eviction cooldown denies new starter loans until bytes_stored_by_peer > 0 clears it.
        let cfg = crate::config::BackditConfig::default().storage;
        let snap = crate::storage::StorageHeadroomSnapshot::compute(&cfg, 0, 0);
        assert!(matches!(
            snap.admit_shard_store_with_context(
                &cfg,
                None,
                &freeloader_ledger,
                shard_sz,
                crate::storage::PartnerAdmissionContext::default(),
            ),
            Err(crate::storage::HeadroomError::StarterLoanIneligible { .. })
        ));
    }

    #[tokio::test]
    async fn gc_does_not_finalize_eviction_when_object_absence_fails() {
        let now = 1_750_000_000u64;
        let (dir, db, _store, host, gc) = make_host_env(10, now).await;
        let banned_owner = test_account(44);
        let id = commit_hosted_shard(&db, &host, banned_owner, 4096, now - 10);

        let mut stats = PeerStats::default();
        stats.apply_hard_ban(now - 5);
        db.put_peer(banned_owner.as_bytes(), &stats).unwrap();

        // Place a blocking directory at object_path so delete_for_owner cannot unlink it
        // and confirm_absent_durable fails with Conflict cross-platform.
        let name = id.to_string();
        let blocker = dir
            .path()
            .join("chunks")
            .join(&name[..2])
            .join(format!("{name}.hosted"));
        std::fs::create_dir_all(&blocker).unwrap();

        let reclaimed = gc.reclaim_banned_peers_at(now).await.unwrap();
        assert_eq!(reclaimed, 0);
        assert_eq!(
            db.get_hosted_placement(id).unwrap().unwrap().state,
            HostedPlacementState::DeletePending
        );
    }

    #[tokio::test]
    async fn disk_pressure_gc_rechecks_floor_and_stops_at_2x_ceiling() {
        let now = 1_750_000_000u64;
        let (_dir, db, store, host, gc) = make_host_env(10, now).await;
        let stale = test_account(55);
        let shard_sz = 100 * 1024 * 1024u64;
        // Offered 10 GiB -> usable 8 GiB -> emergency_margin 409.6 MiB.
        // Setting physical_available 120 MiB below emergency_disk_floor gives needed_disk_bytes = 120 MiB
        // and 2x ceiling = 240 MiB, so with free space stuck low GC evicts 3 shards (300 MiB), not all 5.
        let usable = 8 * 1024 * 1024 * 1024u64;
        let emergency_margin = (usable / 20).clamp(128 * 1024 * 1024, 1024 * 1024 * 1024);
        let emergency_disk_floor = crate::storage::DISK_FLOOR + emergency_margin;
        store.test_set_offered_bytes(Some(10 * 1024 * 1024 * 1024));
        store.test_set_physical_available_bytes(Some(emergency_disk_floor - 120 * 1024 * 1024));

        for i in 0..5 {
            commit_hosted_shard(
                &db,
                &host,
                stale,
                shard_sz,
                now - (90 + i) * SECONDS_PER_DAY,
            );
        }
        db.update_bilateral_ledger(stale, now - 90 * SECONDS_PER_DAY, |l| {
            l.balance_byte_seconds = 100;
        })
        .unwrap();

        let reclaimed = gc
            .reclaim_stale_partners_on_disk_pressure(now)
            .await
            .unwrap();
        assert_eq!(reclaimed, 3);
    }
}
