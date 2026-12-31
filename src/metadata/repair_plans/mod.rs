//! Immutable replacement intent and bounded discovery, before any remote Store.
use std::collections::HashSet;

use redb::{Durability, ReadableDatabase, ReadableTable, WriteTransaction};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    envelope::{Record, deserialize, serialize},
    repair_ops::{check_claim, live_rows, physical_backup},
    repair_policy::{RepairKey, RepairPolicy},
    repair_records::{PersistedRepairJob, ProbeOutcome, RepairClaim, invalid, key_bytes},
    *,
};

mod pressure;
#[cfg(test)]
mod tests;

pub use pressure::RedundancyRepairPressure;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum ReplacementOutcome {
    Pending,
    Published,
    Abandoned,
}

/// Original snapshots and new IDs never change when a lease or route changes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RepairReplacement {
    pub original: Vec<PlacementRecord>,
    pub pending: PlacementRecord,
    pub journal: JournalEntry,
    pub outcome: ReplacementOutcome,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RepairPlan {
    pub id: Uuid,
    pub key: RepairKey,
    pub backup: BackupIntent,
    pub revision: u64,
    pub created_at: u64,
    pub updated_at: u64,
    pub replacements: Vec<RepairReplacement>,
}
impl RepairPlan {
    pub(crate) fn unfinished(&self) -> bool {
        self.replacements
            .iter()
            .any(|r| r.outcome == ReplacementOutcome::Pending)
    }
    pub(crate) fn validate(&self) -> Result<(), MetadataError> {
        self.backup.validate()?;
        if self.id.is_nil()
            || self.key.file != self.backup.file_id
            || self.key.version != self.backup.file_version_id
            || self.key.stripe >= self.backup.profile.stripe_count(self.backup.source_size)?
            || self.created_at < self.backup.created_at
            || self.updated_at < self.created_at
            || self.replacements.is_empty()
            || self.replacements.len() > crate::config::TOTAL_SHARDS
            || self
                .replacements
                .iter()
                .map(|r| r.original.len())
                .sum::<usize>()
                > MAX_JOURNAL_PLACEMENTS
        {
            return Err(invalid("invalid repair plan bounds or source"));
        }
        let mut indices = HashSet::new();
        let mut ids = HashSet::new();
        let mut journals = HashSet::new();
        let recipient = self.replacements[0].pending.storage_recipient_public_key;
        for replacement in &self.replacements {
            let row = &replacement.pending;
            let journal = &replacement.journal;
            row.validate()?;
            journal.validate()?;
            let outcome_valid = match replacement.outcome {
                ReplacementOutcome::Pending => {
                    row.state == PlacementState::Pending
                        && row.receipt.is_none()
                        && row.updated_at == self.created_at
                        && journal.state == JournalState::Prepared
                        && journal.revision == 0
                        && journal.updated_at == self.created_at
                }
                ReplacementOutcome::Published => {
                    row.state == PlacementState::Committed
                        && row.receipt.is_some()
                        && row.updated_at >= self.created_at
                        && journal.state == JournalState::Committed
                        && journal.updated_at >= self.created_at
                }
                ReplacementOutcome::Abandoned => {
                    row.state != PlacementState::Committed
                        && journal.state == JournalState::RolledBack
                        && journal.updated_at >= self.created_at
                }
            };
            if !outcome_valid
                || row.file_id != self.key.file
                || row.file_version_id != self.key.version
                || row.chunk_index != self.key.stripe as u64
                || row.shard_index >= crate::config::TOTAL_SHARDS as u16
                || row.owner_account_id != self.backup.owner_account_id
                || row.storage_recipient_public_key != recipient
                || row.host.is_none()
                || row.created_at != self.created_at
                || !indices.insert(row.shard_index)
                || !ids.insert(row.id)
                || journal.id.is_nil()
                || !journals.insert(journal.id)
                || journal.owner_account_id != row.owner_account_id
                || journal.kind != JournalKind::Repair
                || journal.placements != [row.id]
                || journal.created_at != self.created_at
            {
                return Err(invalid("invalid immutable repair replacement"));
            }
            for original in &replacement.original {
                original.validate()?;
                if original.file_id != row.file_id
                    || original.file_version_id != row.file_version_id
                    || original.chunk_index != row.chunk_index
                    || original.shard_index != row.shard_index
                    || original.owner_account_id != row.owner_account_id
                    || original.storage_recipient_public_key != recipient
                    || original.source_hash != row.source_hash
                    || original.source_size != row.source_size
                    || original.state != PlacementState::Committed
                    || original.updated_at > self.created_at
                    || !ids.insert(original.id)
                {
                    return Err(invalid("invalid original repair placement snapshot"));
                }
            }
        }
        Ok(())
    }
}
impl Record for RepairPlan {
    const KIND: u16 = 35;
    fn validate(&self) -> Result<(), MetadataError> {
        self.validate()
    }
}

/// Transactional users must validate both the index and the linked history row.
pub(super) fn active_plan(
    tx: &WriteTransaction,
    key: RepairKey,
) -> Result<Option<RepairPlan>, MetadataError> {
    let index = tx.open_table(TABLE_ACTIVE_REPAIR_PLANS)?;
    let Some(id) = index.get(key_bytes(key).as_slice())? else {
        return Ok(None);
    };
    let plans = tx.open_table(TABLE_REPAIR_PLANS)?;
    let plan: RepairPlan = deserialize(
        plans
            .get(id.value())?
            .ok_or_else(|| invalid("active repair plan is missing"))?
            .value(),
    )?;
    if id.value() != plan.id.as_bytes() || plan.key != key || !plan.unfinished() {
        return Err(invalid("active repair plan index mismatch"));
    }
    Ok(Some(plan))
}

impl MetadataDb {
    /// Commit the original source and assignments with all new journal/placement
    /// rows. A retry returns its original plan, never new uncertain Store IDs.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn prepare_repair_plan(
        &self,
        claim: &RepairClaim,
        admission: &crate::repair_runtime::RepairAdmission,
        plan: &RepairPlan,
        now: u64,
        config: &crate::config::RepairConfig,
    ) -> Result<RepairPlan, MetadataError> {
        self.prepare_repair_plan_with_local_sources(claim, admission, plan, &[], now, config)
    }

    /// Variant of [`Self::prepare_repair_plan`] that also credits shard indices verified locally
    /// via an untouched source file or `OwnedShardStore` cache (`remote_verified ∪ local_verified
    /// >= ERASURE_K`), without changing any persisted schema v5 records.
    pub(crate) fn prepare_repair_plan_with_local_sources(
        &self,
        claim: &RepairClaim,
        admission: &crate::repair_runtime::RepairAdmission,
        plan: &RepairPlan,
        local_verified_indices: &[u16],
        now: u64,
        config: &crate::config::RepairConfig,
    ) -> Result<RepairPlan, MetadataError> {
        config.validate().map_err(|e| invalid(&e.to_string()))?;
        let mut tx = self.begin_write_critical()?;
        tx.set_durability(Durability::Immediate)?;
        check_claim(self, &tx, claim, admission, now)?;
        let backup = physical_backup(&tx, claim.key)?;
        if let Some(existing) = active_plan(&tx, claim.key)? {
            if existing.backup != backup {
                return Err(invalid("active repair source changed"));
            }
            return Ok(existing);
        }
        plan.validate()?;
        if !config.enabled
            || plan.key != claim.key
            || plan.backup != backup
            || plan.revision != 0
            || plan.created_at != now
            || plan.updated_at != now
            || plan
                .replacements
                .iter()
                .any(|r| r.outcome != ReplacementOutcome::Pending)
        {
            return Err(invalid("new repair plan is paused, stale or not initial"));
        }
        let current = live_rows(&tx, claim.key, &backup)?;
        let state = super::repair_ops::load_state(&tx, claim.key, now)?;
        let job = super::repair_ops::load_job(&tx, claim.key)?;
        if now < job.updated_at
            || now < state.cooldown_until
            || now < state.retry_at
            || (!job.manual_requested
                && state
                    .automatic_due(now, &config.policy)
                    .map_err(super::repair_records::state_error)?
                    .is_none_or(|at| at > now))
        {
            return Err(invalid("repair policy no longer admits preparation"));
        }
        let recipient = current
            .first()
            .ok_or_else(|| invalid("repair has no owner-bound source placements"))?
            .storage_recipient_public_key;
        let observations = tx.open_table(TABLE_PLACEMENT_OBSERVATIONS)?;
        let mut verified = [false; crate::config::TOTAL_SHARDS];
        for row in &current {
            let observation: super::repair_records::PlacementObservation = deserialize(
                observations
                    .get(row.id.as_bytes().as_slice())?
                    .ok_or_else(|| invalid("repair preparation lacks complete observations"))?
                    .value(),
            )?;
            if observation.placement != *row
                || observation.observed_at > now
                || now - observation.observed_at >= config.policy.evidence_fresh_secs
                || observation.outcome == ProbeOutcome::Unknown
                || row.storage_recipient_public_key != recipient
            {
                return Err(invalid(
                    "repair preparation observations changed or are unknown/stale",
                ));
            }
            if matches!(
                observation.outcome,
                ProbeOutcome::VerifiedAudit | ProbeOutcome::VerifiedGet
            ) {
                verified[row.shard_index as usize] = true;
            }
        }
        for &idx in local_verified_indices {
            if let Some(slot) = verified.get_mut(idx as usize) {
                *slot = true;
            }
        }
        if verified.into_iter().filter(|v| *v).count() < crate::config::ERASURE_K {
            return Err(invalid(
                "repair preparation lacks eight verified source indices",
            ));
        }
        let target_indices: HashSet<_> = plan
            .replacements
            .iter()
            .map(|r| r.pending.shard_index)
            .collect();
        let mut reserved: HashSet<_> = current
            .iter()
            .filter(|r| !target_indices.contains(&r.shard_index))
            .filter_map(|r| r.host.as_ref().map(|h| h.account_id))
            .collect();
        let failed_accounts: HashSet<_> = current
            .iter()
            .filter(|r| target_indices.contains(&r.shard_index))
            .filter_map(|r| r.host.as_ref().map(|h| h.account_id))
            .collect();

        for replacement in &plan.replacements {
            let row = &replacement.pending;
            let old: Vec<_> = current
                .iter()
                .filter(|r| r.shard_index == row.shard_index)
                .collect();
            if old.len() != replacement.original.len()
                || old.is_empty()
                || old.iter().any(|r| !replacement.original.contains(r))
            {
                return Err(invalid(
                    "repair original snapshots changed or are incomplete",
                ));
            }
            let expected_hash = old[0].source_hash;
            let expected_size = old[0].source_size;

            let Some(host) = row.host.as_ref() else {
                return Err(invalid("repair replacement missing destination host"));
            };
            if row.source_hash != expected_hash
                || row.source_size != expected_size
                || row.storage_recipient_public_key != recipient
                || host.account_id == backup.owner_account_id
                || failed_accounts.contains(&host.account_id)
                || (backup.policy == BackupPolicy::IndependentHosts
                    && !reserved.insert(host.account_id))
            {
                return Err(invalid("repair destination or source binding is unsafe"));
            }
        }
        if backup.policy == BackupPolicy::IndependentHosts {
            let mut accounts = vec![Vec::new(); crate::config::TOTAL_SHARDS];
            for row in current
                .iter()
                .filter(|r| !target_indices.contains(&r.shard_index))
            {
                let Some(host) = row.host.as_ref() else {
                    return Err(invalid("existing placement missing host"));
                };
                accounts[row.shard_index as usize].push(host.account_id);
            }
            for replacement in &plan.replacements {
                let row = &replacement.pending;
                let Some(host) = row.host.as_ref() else {
                    return Err(invalid("replacement placement missing host"));
                };
                accounts[row.shard_index as usize].push(host.account_id);
            }
            if independent_shard_hosts(&accounts) != crate::config::TOTAL_SHARDS {
                return Err(invalid("repair plan would weaken public account diversity"));
            }
        }
        let mut plans = tx.open_table(TABLE_REPAIR_PLANS)?;
        if plans.get(plan.id.as_bytes().as_slice())?.is_some() {
            return Err(invalid("repair plan history ID already exists"));
        }
        let batch: Vec<_> = plan
            .replacements
            .iter()
            .map(|r| (&r.journal, std::slice::from_ref(&r.pending)))
            .collect();
        super::journal_ops::prepare_journals_in_transaction(&tx, &batch)?;
        plans.insert(plan.id.as_bytes().as_slice(), serialize(plan)?.as_slice())?;
        tx.open_table(TABLE_ACTIVE_REPAIR_PLANS)?.insert(
            key_bytes(plan.key).as_slice(),
            plan.id.as_bytes().as_slice(),
        )?;
        drop(plans);
        drop(observations);
        tx.commit()?;
        Ok(plan.clone())
    }

    #[cfg(test)]
    pub(crate) fn repair_plan(&self, id: Uuid) -> Result<Option<RepairPlan>, MetadataError> {
        let tx = self.db.begin_read()?;
        let plans = tx.open_table(TABLE_REPAIR_PLANS)?;
        let plan = plans
            .get(id.as_bytes().as_slice())?
            .map(|v| deserialize::<RepairPlan>(v.value()))
            .transpose()?;
        if plan.as_ref().is_some_and(|p| p.id != id) {
            return Err(invalid("repair plan history key mismatch"));
        }
        Ok(plan)
    }

    /// Lists up to `limit` most recently updated finalized (completed or abandoned) repair plans.
    pub(crate) fn list_recent_repair_plans(
        &self,
        limit: usize,
    ) -> Result<Vec<RepairPlan>, MetadataError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let tx = self.db.begin_read()?;
        let plans = tx.open_table(TABLE_REPAIR_PLANS)?;
        let mut finalized = Vec::new();
        for entry in plans.iter()? {
            let (_, value) = entry?;
            let plan: RepairPlan = deserialize(value.value())?;
            if !plan.unfinished() {
                finalized.push(plan);
            }
        }
        finalized.sort_by_key(|a| std::cmp::Reverse(a.updated_at));
        finalized.truncate(limit);
        Ok(finalized)
    }

    /// Active-only index bounds scanning even when completed history is large.
    /// Includes intentionally deleted sources for later outcome reconciliation;
    /// this query itself grants no Store, publication or Delete permission.
    #[cfg(test)]
    pub(crate) fn unfinished_repair_plans(
        &self,
        after: Option<RepairKey>,
        limit: usize,
    ) -> Result<Vec<RepairPlan>, MetadataError> {
        if limit == 0 || limit > 128 {
            return Err(invalid("repair plan discovery exceeds bounds"));
        }
        let tx = self.db.begin_read()?;
        let index = tx.open_table(TABLE_ACTIVE_REPAIR_PLANS)?;
        let plans = tx.open_table(TABLE_REPAIR_PLANS)?;
        let low = after.map(key_bytes);
        let bounds = (
            low.as_ref().map_or(std::ops::Bound::Unbounded, |k| {
                std::ops::Bound::Excluded(k.as_slice())
            }),
            std::ops::Bound::<&[u8]>::Unbounded,
        );
        let mut result = Vec::with_capacity(limit);
        for entry in index.range(bounds)?.take(limit) {
            let (key, id) = entry?;
            let plan: RepairPlan = deserialize(
                plans
                    .get(id.value())?
                    .ok_or_else(|| invalid("discovered repair plan missing"))?
                    .value(),
            )?;
            if key.value() != key_bytes(plan.key)
                || id.value() != plan.id.as_bytes()
                || !plan.unfinished()
            {
                return Err(invalid("repair plan discovery index mismatch"));
            }
            result.push(plan);
        }
        Ok(result)
    }

    /// In a single Immediate transaction:
    /// 1. Verifies the claim and admission.
    /// 2. Commits the verified replacement placement (advancing its journal to Committed).
    /// 3. Supersedes the original placement(s).
    /// 4. Updates the replacement outcome to Published.
    /// 5. If all replacements are finished, removes active plan, resets stripe repair state,
    ///    clears the job from queue, and releases the claim.
    #[cfg(test)]
    pub(crate) fn commit_repair_replacement(
        &self,
        claim: &RepairClaim,
        admission: &crate::repair_runtime::RepairAdmission,
        plan_id: Uuid,
        verified_placement: &PlacementRecord,
        now: u64,
        policy: &RepairPolicy,
    ) -> Result<RepairPlan, MetadataError> {
        self.commit_repair_replacements_batch(
            claim,
            admission,
            plan_id,
            std::slice::from_ref(verified_placement),
            now,
            policy,
        )
    }

    /// Retargets one `Pending` repair replacement to `new_host` after a pre-commit remote
    /// store rejection (`InsufficientCredit`, `QuotaExceeded`, `BootstrapOnly`).
    ///
    /// Rolls back the rejected pending placement and prepared journal, removes its
    /// `TABLE_PLACEMENT_INDEX` entry, and prepares a replacement pending row/journal
    /// anchored at `plan.created_at` so immutable plan invariants and batch commit hold.
    pub(crate) fn retarget_repair_replacement(
        &self,
        claim: &RepairClaim,
        admission: &crate::repair_runtime::RepairAdmission,
        plan_id: Uuid,
        old_placement_id: PlacementId,
        new_host: PlacementHost,
        now: u64,
    ) -> Result<RepairPlan, MetadataError> {
        let mut tx = self.begin_write_critical()?;
        tx.set_durability(Durability::Immediate)?;
        check_claim(self, &tx, claim, admission, now)?;
        let backup = physical_backup(&tx, claim.key)?;
        if new_host.account_id == backup.owner_account_id {
            return Err(invalid(
                "cannot retarget repair replacement to owner account",
            ));
        }

        let mut plans = tx.open_table(TABLE_REPAIR_PLANS)?;
        let mut plan: RepairPlan = deserialize(
            plans
                .get(plan_id.as_bytes().as_slice())?
                .ok_or_else(|| invalid("repair plan is missing"))?
                .value(),
        )?;
        if plan.id != plan_id
            || plan.key != claim.key
            || plan.backup != backup
            || !plan.unfinished()
        {
            return Err(invalid("repair plan identity mismatch or already finished"));
        }

        let rep_idx = plan
            .replacements
            .iter()
            .position(|r| {
                r.pending.id == old_placement_id && r.outcome == ReplacementOutcome::Pending
            })
            .ok_or_else(|| invalid("pending repair replacement not found for retarget"))?;

        let current = live_rows(&tx, claim.key, &backup)?;
        let target_indices: HashSet<_> = plan
            .replacements
            .iter()
            .map(|r| r.pending.shard_index)
            .collect();
        let failed_accounts: HashSet<_> = current
            .iter()
            .filter(|r| target_indices.contains(&r.shard_index))
            .filter_map(|r| r.host.as_ref().map(|h| h.account_id))
            .collect();
        if failed_accounts.contains(&new_host.account_id) {
            return Err(invalid("retarget host matches failed stripe account"));
        }
        if backup.policy == BackupPolicy::IndependentHosts {
            let mut reserved: HashSet<_> = current
                .iter()
                .filter(|r| !target_indices.contains(&r.shard_index))
                .filter_map(|r| r.host.as_ref().map(|h| h.account_id))
                .collect();
            for (idx, r) in plan.replacements.iter().enumerate() {
                if idx != rep_idx
                    && let Some(h) = &r.pending.host
                {
                    reserved.insert(h.account_id);
                }
            }
            if reserved.contains(&new_host.account_id) {
                return Err(invalid(
                    "retarget host violates independent account diversity",
                ));
            }
        }

        let old_pending = plan.replacements[rep_idx].pending.clone();
        let old_journal = plan.replacements[rep_idx].journal.clone();
        rollback_pending_placement_in_txn(&tx, &old_pending, &old_journal, now)?;

        let new_pending = PlacementRecord {
            id: PlacementId::random(),
            host: Some(new_host),
            state: PlacementState::Pending,
            receipt: None,
            created_at: plan.created_at,
            updated_at: plan.created_at,
            ..old_pending
        };
        let new_journal = JournalEntry {
            id: Uuid::new_v4(),
            owner_account_id: backup.owner_account_id,
            kind: JournalKind::Repair,
            state: JournalState::Prepared,
            revision: 0,
            created_at: plan.created_at,
            updated_at: plan.created_at,
            placements: vec![new_pending.id],
        };

        super::journal_ops::prepare_journals_in_transaction(
            &tx,
            &[(&new_journal, std::slice::from_ref(&new_pending))],
        )?;

        plan.replacements[rep_idx].pending = new_pending;
        plan.replacements[rep_idx].journal = new_journal;
        plan.revision = plan
            .revision
            .checked_add(1)
            .ok_or_else(|| invalid("repair plan revision exhausted"))?;
        plan.updated_at = now.max(plan.created_at);
        plan.validate()?;

        plans.insert(plan.id.as_bytes().as_slice(), serialize(&plan)?.as_slice())?;
        drop(plans);
        tx.commit()?;
        Ok(plan)
    }
}

fn rollback_pending_placement_in_txn(
    tx: &WriteTransaction,
    old_pending: &PlacementRecord,
    old_journal: &JournalEntry,
    now: u64,
) -> Result<(PlacementRecord, JournalEntry), MetadataError> {
    let mut rolled_placement = old_pending.clone();
    rolled_placement.state = PlacementState::OrphanCandidate;
    rolled_placement.updated_at = now.max(old_pending.updated_at);
    old_pending.validate_update(&rolled_placement)?;

    let mut rolled_journal = old_journal.clone();
    rolled_journal.state = JournalState::RolledBack;
    rolled_journal.revision = rolled_journal
        .revision
        .checked_add(1)
        .ok_or_else(|| invalid("journal revision exhausted"))?;
    rolled_journal.updated_at = now.max(old_journal.updated_at);
    rolled_journal.validate()?;

    let mut placements = tx.open_table(TABLE_PLACEMENTS)?;
    placements.insert(
        rolled_placement.id.as_bytes().as_slice(),
        serialize(&rolled_placement)?.as_slice(),
    )?;
    let mut journals = tx.open_table(TABLE_JOURNAL)?;
    journals.insert(
        rolled_journal.id.as_bytes().as_slice(),
        serialize(&rolled_journal)?.as_slice(),
    )?;
    let mut idx_table = tx.open_table(super::tables::TABLE_PLACEMENT_INDEX)?;
    idx_table.remove(super::backup_ops::placement_index_key(old_pending).as_slice())?;
    Ok((rolled_placement, rolled_journal))
}

/// Abandons all `Pending` replacements in any active `RepairPlan` for `key`:
/// moves `Pending` placements to `OrphanCandidate` (removing `TABLE_PLACEMENT_INDEX` keys),
/// rolls back their `Prepared` journals to `RolledBack`, marks them `Abandoned`,
/// persists the finalized plan in `TABLE_REPAIR_PLANS`, and removes `TABLE_ACTIVE_REPAIR_PLANS`.
pub(in crate::metadata) fn abandon_unfinished_repair_plan_in_txn(
    tx: &WriteTransaction,
    key: RepairKey,
    now: u64,
) -> Result<bool, MetadataError> {
    let Some(mut plan) = active_plan(tx, key)? else {
        return Ok(false);
    };
    let effective_now = now.max(plan.created_at).max(plan.updated_at);
    for replacement in &mut plan.replacements {
        if replacement.outcome == ReplacementOutcome::Pending {
            let (rolled_placement, rolled_journal) = rollback_pending_placement_in_txn(
                tx,
                &replacement.pending,
                &replacement.journal,
                effective_now,
            )?;
            replacement.pending = rolled_placement;
            replacement.journal = rolled_journal;
            replacement.outcome = ReplacementOutcome::Abandoned;
        }
    }
    plan.revision = plan
        .revision
        .checked_add(1)
        .ok_or_else(|| invalid("repair plan revision exhausted"))?;
    plan.updated_at = effective_now;
    plan.validate()?;

    tx.open_table(TABLE_ACTIVE_REPAIR_PLANS)?
        .remove(key_bytes(key).as_slice())?;
    tx.open_table(TABLE_REPAIR_PLANS)?
        .insert(plan.id.as_bytes().as_slice(), serialize(&plan)?.as_slice())?;
    Ok(true)
}
