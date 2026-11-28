use crate::common::time::SECONDS_PER_DAY;
use crate::metadata::HostedPlacementState;
use tracing::{info, warn};

use super::{
    GarbageCollector, GcError, STALE_PARTNER_INACTIVE_DAYS, STALE_PARTNER_PRESSURE_TARGET_PCT,
    STALE_PARTNER_PRESSURE_THRESHOLD_PCT,
};

impl GarbageCollector {
    /// Automatically reclaims oldest placements from zero-reciprocity debtors that have made
    /// no reciprocity progress for 30 days (`balance_byte_seconds >= debt_basis * 30d`),
    /// when aggregate unbacked bootstrap debt exceeds the configured threshold basis points.
    ///
    /// Strictly protects ANY account with reciprocal storage (`bytes_stored_by_peer > 0`),
    /// prepaid net credit (`balance_byte_seconds < 0`), trusted accounts (`gc_exempt = true`),
    /// Recovery Capsules, or zero unbacked debt (`bootstrap_debt_bytes == 0`).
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

        if self.db.total_bootstrap_debt()? <= threshold_bytes {
            return Ok(0);
        }

        let thirty_days_secs = (30 * SECONDS_PER_DAY) as i128;

        let eligible_accounts: std::collections::HashSet<crate::account::AccountId> = self
            .db
            .list_bilateral_ledgers()?
            .into_iter()
            .filter(|l| {
                let mut accrued = l.clone();
                accrued.accrue(now);
                let debt_basis = accrued
                    .bytes_hosted_for_peer
                    .max(accrued.bootstrap_debt_bytes) as i128;
                accrued.bootstrap_debt_bytes > 0
                    && accrued.bytes_stored_by_peer == 0
                    && !economy_cfg.is_trusted_gc_exempt(&accrued.remote_account)
                    && accrued.balance_byte_seconds >= debt_basis.saturating_mul(thirty_days_secs)
            })
            .map(|l| l.remote_account)
            .collect();

        if eligible_accounts.is_empty() {
            return Ok(0);
        }

        let records = self.db.list_hosted_placements()?;
        let mut candidates = Vec::new();
        for record in records {
            if record.state != HostedPlacementState::Committed {
                continue;
            }
            let owner = record.receipt.owner_account_id;
            if !eligible_accounts.contains(&owner) {
                continue;
            }
            candidates.push((record.receipt.stored_at, record));
        }

        candidates.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.1.receipt.placement_id.cmp(&b.1.receipt.placement_id))
        });

        let mut reclaimed_shards = 0usize;
        let mut reclaimed_bytes = 0u64;
        let mut reclaimed_owners = std::collections::HashSet::new();

        for (stored_at, record) in candidates {
            if self.db.total_bootstrap_debt()? <= target_bytes {
                break;
            }
            let id = record.receipt.placement_id;
            let owner = record.receipt.owner_account_id;
            let Some(pending) = self.db.begin_hosted_delete(id, owner)? else {
                continue;
            };
            let _ = self.hosted_store.delete_for_owner(id, owner).await;
            let _ = self.hosted_store.confirm_absent_durable(id).await;
            self.db.finish_hosted_eviction(&pending)?;

            reclaimed_shards += 1;
            reclaimed_bytes = reclaimed_bytes.saturating_add(pending.receipt.sealed_size);
            reclaimed_owners.insert(owner);
            info!(
                owner = %owner,
                placement_id = %id,
                sealed_size = pending.receipt.sealed_size,
                age_days = now.saturating_sub(stored_at) / SECONDS_PER_DAY,
                "Reclaimed zero-reciprocity debtor placement after 30d without progress"
            );
        }

        if reclaimed_shards > 0 {
            info!(
                reclaimed_shards,
                reclaimed_bytes,
                accounts = reclaimed_owners.len(),
                remaining_debt_bytes = self.db.total_bootstrap_debt().unwrap_or(0),
                target_bytes,
                "Completed automated zero-reciprocity bootstrap pool reclamation"
            );
        }

        Ok(reclaimed_shards)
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
        let _ = self
            .db
            .prune_expired_evicted_placements(now, 90 * SECONDS_PER_DAY);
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

        for (owner_last_activity, record) in candidates {
            let current_usage = self.hosted_store.usage().await?;
            let quota_satisfied = !over_quota || current_usage.committed_bytes <= target_water;
            let disk_satisfied = !low_disk
                || (reclaimed_bytes >= needed_disk_bytes
                    && current_usage.physical_available_bytes >= emergency_disk_floor)
                || reclaimed_bytes >= needed_disk_bytes;
            if quota_satisfied && disk_satisfied {
                break;
            }
            let id = record.receipt.placement_id;
            let owner = record.receipt.owner_account_id;
            let Some(pending) = self.db.begin_hosted_delete(id, owner)? else {
                continue;
            };
            let _ = self.hosted_store.delete_for_owner(id, owner).await;
            let _ = self.hosted_store.confirm_absent_durable(id).await;
            self.db.finish_hosted_eviction(&pending)?;

            reclaimed_shards += 1;
            reclaimed_bytes = reclaimed_bytes.saturating_add(pending.receipt.sealed_size);
            reclaimed_owners.insert(owner);
            warn!(
                owner = %owner,
                placement_id = %id,
                sealed_size = pending.receipt.sealed_size,
                inactive_days = now.saturating_sub(owner_last_activity) / SECONDS_PER_DAY,
                "Disk-pressure valve evicted >=60d inactive partner placement"
            );
        }

        if reclaimed_shards > 0 {
            let usage_after = self.hosted_store.usage().await.ok();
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
