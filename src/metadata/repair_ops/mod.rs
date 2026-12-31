//! Immediate transactions for complete repair observations and durable wakeups.
use redb::{Durability, ReadableDatabase, ReadableTable, WriteTransaction};
use std::collections::HashMap;
use uuid::Uuid;

use super::envelope::{deserialize, serialize};
use super::repair_policy::{RepairEvidence, RepairKey, RepairPolicy, StripeRepairState};
use super::repair_records::{
    PersistedRepairJob, PlacementObservation, ProbeOutcome, RepairClaim, due_key, invalid,
    key_bytes, parse_key, state_error,
};
use super::*;

mod helpers;
pub(in crate::metadata) use helpers::{
    check_claim, live_rows, load_job, load_state, physical_backup, sync_job,
};

pub(in crate::metadata) fn purge_repair_jobs_for_version(
    tx: &redb::WriteTransaction,
    file_id: Uuid,
    version_id: Uuid,
) -> Result<(), MetadataError> {
    let mut low = [0; 36];
    let mut high = [255; 36];
    low[..16].copy_from_slice(file_id.as_bytes());
    low[16..32].copy_from_slice(version_id.as_bytes());
    high[..16].copy_from_slice(file_id.as_bytes());
    high[16..32].copy_from_slice(version_id.as_bytes());
    let mut jobs = tx.open_table(TABLE_REPAIR_JOBS)?;
    let mut due = tx.open_table(TABLE_REPAIR_DUE)?;
    loop {
        let mut removed = Vec::with_capacity(128);
        for entry in jobs.range(low.as_slice()..=high.as_slice())?.take(128) {
            let (job_key, bytes) = entry?;
            let job: PersistedRepairJob = deserialize(bytes.value())?;
            if job_key.value() != key_bytes(job.key)
                || due
                    .get(due_key(&job).as_slice())?
                    .is_none_or(|v| !v.value().is_empty())
            {
                return Err(invalid("deleting repair job index is invalid"));
            }
            removed.push(job);
        }
        if removed.is_empty() {
            break;
        }
        for job in removed {
            jobs.remove(key_bytes(job.key).as_slice())?;
            due.remove(due_key(&job).as_slice())?;
            tx.open_table(TABLE_REPAIR_CLAIMS)?
                .remove(key_bytes(job.key).as_slice())?;
        }
    }
    Ok(())
}

impl MetadataDb {
    /// Intentional file deletion is durable before its first placement Delete.
    /// The marker survives interrupted deletion and prevents repair resurrection.
    pub(crate) fn mark_backup_deleting(
        &self,
        expected: &BackupIntent,
        now: u64,
    ) -> Result<(), MetadataError> {
        expected.validate()?;
        let mut tx = self.begin_write_critical()?;
        tx.set_durability(Durability::Immediate)?;
        let intents = tx.open_table(TABLE_BACKUP_INTENTS)?;
        let current: BackupIntent = deserialize(
            intents
                .get(expected.file_id.as_bytes().as_slice())?
                .ok_or_else(|| invalid("deleting backup intent is missing"))?
                .value(),
        )?;
        if current != *expected {
            return Err(invalid("deleting backup binding changed"));
        }
        let mut key = [0; 32];
        key[..16].copy_from_slice(expected.file_id.as_bytes());
        key[16..].copy_from_slice(expected.file_version_id.as_bytes());
        {
            let mut markers = tx.open_table(TABLE_BACKUP_DELETIONS)?;
            if let Some(old) = markers.get(key.as_slice())? {
                if old.value().len() != 8 {
                    return Err(invalid("invalid backup deletion marker"));
                }
            } else {
                markers.insert(key.as_slice(), now.to_be_bytes().as_slice())?;
            }
        }
        purge_repair_jobs_for_version(&tx, expected.file_id, expected.file_version_id)?;
        drop(intents);
        tx.commit()?;
        Ok(())
    }

    /// Returns `true` if `file_id` has an active deletion marker in `TABLE_BACKUP_DELETIONS`.
    pub fn is_backup_deleting(&self, file_id: Uuid) -> Result<bool, MetadataError> {
        let tx = self.db.begin_read()?;
        let deletions = tx.open_table(TABLE_BACKUP_DELETIONS)?;
        let mut low = [0u8; 32];
        let mut high = [255u8; 32];
        low[..16].copy_from_slice(file_id.as_bytes());
        high[..16].copy_from_slice(file_id.as_bytes());
        Ok(deletions
            .range(low.as_slice()..=high.as_slice())?
            .next()
            .transpose()?
            .is_some())
    }

    /// Lists all `file_id`s currently marked deleting in `TABLE_BACKUP_DELETIONS`.
    pub fn list_deleting_file_ids(&self) -> Result<std::collections::HashSet<Uuid>, MetadataError> {
        let tx = self.db.begin_read()?;
        let deletions = tx.open_table(TABLE_BACKUP_DELETIONS)?;
        let mut ids = std::collections::HashSet::new();
        for entry in deletions.iter()? {
            let (key, _) = entry?;
            if key.value().len() >= 16
                && let Ok(id) = Uuid::from_slice(&key.value()[..16])
            {
                ids.insert(id);
            }
        }
        Ok(ids)
    }

    pub(crate) fn repair_state(
        &self,
        key: RepairKey,
    ) -> Result<Option<StripeRepairState>, MetadataError> {
        let tx = self.db.begin_read()?;
        let table = tx.open_table(TABLE_STRIPE_REPAIR_STATE)?;
        let state = table
            .get(key_bytes(key).as_slice())?
            .map(|v| deserialize::<StripeRepairState>(v.value()))
            .transpose()?;
        if state.as_ref().is_some_and(|s| s.key != key) {
            return Err(invalid("repair state key mismatch"));
        }
        Ok(state)
    }

    pub(crate) fn repair_job(
        &self,
        key: RepairKey,
    ) -> Result<Option<PersistedRepairJob>, MetadataError> {
        let tx = self.db.begin_read()?;
        let jobs = tx.open_table(TABLE_REPAIR_JOBS)?;
        let job = jobs
            .get(key_bytes(key).as_slice())?
            .map(|v| deserialize::<PersistedRepairJob>(v.value()))
            .transpose()?;
        if job.as_ref().is_some_and(|j| j.key != key) {
            return Err(invalid("repair job key mismatch"));
        }
        Ok(job)
    }

    /// A complete stripe sweep, including failed/unknown probes, commits with
    /// its hysteresis and queue row. No wake hint can precede durable enqueue.
    pub(crate) fn record_repair_assessment(
        &self,
        key: RepairKey,
        observations: &[PlacementObservation],
        now: u64,
        policy: &RepairPolicy,
    ) -> Result<StripeRepairState, MetadataError> {
        self.record_repair_assessment_with_options(key, observations, now, policy, false)
    }

    /// Variant of [`Self::record_repair_assessment`] that preserves `failed_attempts` across
    /// `Healthy` observations while an open-alpha diversity rebalance job is retrying.
    pub(crate) fn record_repair_assessment_with_options(
        &self,
        key: RepairKey,
        observations: &[PlacementObservation],
        now: u64,
        policy: &RepairPolicy,
        preserve_backoff: bool,
    ) -> Result<StripeRepairState, MetadataError> {
        policy.validate().map_err(state_error)?;
        if observations.len() > MAX_JOURNAL_PLACEMENTS {
            return Err(invalid("repair sweep exceeds placement bounds"));
        }
        let mut tx = self.begin_write_critical()?;
        tx.set_durability(Durability::Immediate)?;
        let backup = physical_backup(&tx, key)?;
        let current = live_rows(&tx, key, &backup)?;
        let probes: HashMap<_, _> = observations.iter().map(|p| (p.placement.id, p)).collect();
        if probes.len() != observations.len() || probes.len() != current.len() {
            return Err(invalid(
                "repair assessment is incomplete or has duplicate rows",
            ));
        }
        let mut graph = vec![Vec::new(); crate::config::TOTAL_SHARDS];
        let mut unknown = false;
        let mut assessment_at = now;
        {
            let mut stored = tx.open_table(TABLE_PLACEMENT_OBSERVATIONS)?;
            for row in current {
                let probe = probes
                    .get(&row.id)
                    .ok_or_else(|| invalid("repair assessment omitted a current placement"))?;
                probe.validate()?;
                if probe.placement != row
                    || probe.observed_at > now
                    || now - probe.observed_at >= policy.evidence_fresh_secs
                {
                    return Err(invalid(
                        "repair observation is stale or its binding changed",
                    ));
                }
                if let Some(old) = stored.get(row.id.as_bytes().as_slice())? {
                    let old: PlacementObservation = deserialize(old.value())?;
                    if old.placement.id != row.id || old.observed_at > probe.observed_at {
                        return Err(invalid("repair observation key or clock mismatch"));
                    }
                    old.placement.validate_update(&row)?;
                }
                assessment_at = assessment_at.min(probe.observed_at);
                match probe.outcome {
                    ProbeOutcome::VerifiedAudit | ProbeOutcome::VerifiedGet => {
                        graph[row.shard_index as usize].push(
                            row.host
                                .as_ref()
                                .ok_or_else(|| invalid("repair placement has no host"))?
                                .account_id,
                        );
                    }
                    ProbeOutcome::Unknown => unknown = true,
                    ProbeOutcome::Unavailable | ProbeOutcome::InvalidData => {}
                }
                stored.insert(row.id.as_bytes().as_slice(), serialize(*probe)?.as_slice())?;
            }
        }
        let mut state = load_state(&tx, key, assessment_at)?;
        let evidence = (!unknown).then(|| RepairEvidence {
            verified_pieces: graph.iter().filter(|hosts| !hosts.is_empty()).count() as u8,
            independent_accounts: independent_shard_hosts(&graph) as u8,
            require_independent: backup.policy == BackupPolicy::IndependentHosts,
        });
        state
            .observe_with_preserve_backoff(evidence, assessment_at, policy, preserve_backoff)
            .map_err(state_error)?;
        tx.open_table(TABLE_STRIPE_REPAIR_STATE)?
            .insert(key_bytes(key).as_slice(), serialize(&state)?.as_slice())?;
        sync_job(&tx, &state, false, now, policy)?;
        tx.commit()?;
        Ok(state)
    }

    /// `key` must already resolve a logical pack member to its physical backup.
    /// Manual requests bypass degradation grace and clear prior automatic retry
    /// backoff so an operator clicking "Repair Now" can retry immediately, while
    /// preserving flap cooldowns (`cooldown_until`).
    pub(crate) fn request_manual_repair(
        &self,
        key: RepairKey,
        now: u64,
        policy: &RepairPolicy,
    ) -> Result<PersistedRepairJob, MetadataError> {
        policy.validate().map_err(state_error)?;
        let mut tx = self.begin_write_critical()?;
        tx.set_durability(Durability::Immediate)?;
        physical_backup(&tx, key)?;
        let mut state = load_state(&tx, key, now)?;
        if state.retry_at > now {
            state.retry_at = 0;
            state.updated_at = now;
            state.revision = state
                .revision
                .checked_add(1)
                .ok_or_else(|| invalid("repair state revision overflow"))?;
            state.validate().map_err(state_error)?;
            tx.open_table(TABLE_STRIPE_REPAIR_STATE)?
                .insert(key_bytes(key).as_slice(), serialize(&state)?.as_slice())?;
        }
        let job = sync_job(&tx, &state, true, now, policy)?
            .ok_or_else(|| invalid("manual repair was not queued"))?;
        tx.commit()?;
        Ok(job)
    }

    /// Priority first, then due time. Each priority range ends at `now`, so a
    /// future Critical row cannot obscure due lower-priority work. This reads
    /// candidates only; it is not a worker claim or execution permission.
    pub(crate) fn due_repairs(
        &self,
        now: u64,
        limit: usize,
    ) -> Result<Vec<PersistedRepairJob>, MetadataError> {
        if limit == 0 || limit > 128 {
            return Err(invalid("repair candidate query exceeds bounds"));
        }
        let tx = self.db.begin_read()?;
        let due = tx.open_table(TABLE_REPAIR_DUE)?;
        let jobs = tx.open_table(TABLE_REPAIR_JOBS)?;
        let mut result = Vec::with_capacity(limit);
        for priority in 0..4 {
            let mut low = [0; 45];
            let mut high = [255; 45];
            low[0] = priority;
            high[0] = priority;
            high[1..9].copy_from_slice(&now.to_be_bytes());
            for entry in due.range(low.as_slice()..=high.as_slice())? {
                let (index, value) = entry?;
                if !value.value().is_empty() || index.value().len() != 45 {
                    return Err(invalid("invalid repair due index"));
                }
                let key = parse_key(&index.value()[9..])?;
                let job: PersistedRepairJob = deserialize(
                    jobs.get(key_bytes(key).as_slice())?
                        .ok_or_else(|| invalid("repair due job is missing"))?
                        .value(),
                )?;
                if job.key != key || index.value() != due_key(&job) {
                    return Err(invalid("repair due index binding mismatch"));
                }
                result.push(job);
                if result.len() == limit {
                    return Ok(result);
                }
            }
        }
        Ok(result)
    }

    /// Claim acquisition requires a fresh runtime admission, not merely an
    /// expired lease. The admission retains the exclusive database open through
    /// all real producers, which makes different-run recovery an actual boundary.
    pub(crate) fn claim_repair(
        &self,
        expected: &PersistedRepairJob,
        admission: &crate::repair_runtime::RepairAdmission,
        now: u64,
        config: &crate::config::RepairConfig,
    ) -> Result<Option<RepairClaim>, MetadataError> {
        config.validate().map_err(|e| invalid(&e.to_string()))?;
        if !config.enabled {
            return Ok(None);
        }
        if !admission.owns(&self.repair_runtime, expected.key)
            || admission.maximum() > config.max_concurrent_jobs
        {
            return Err(invalid("repair claim requires its own producer admission"));
        }
        let mut tx = self.begin_write_critical()?;
        tx.set_durability(Durability::Immediate)?;
        let backup = physical_backup(&tx, expected.key)?;
        live_rows(&tx, expected.key, &backup)?;
        let mut jobs = tx.open_table(TABLE_REPAIR_JOBS)?;
        let mut due = tx.open_table(TABLE_REPAIR_DUE)?;
        let bytes = key_bytes(expected.key);
        let mut job: PersistedRepairJob = deserialize(
            jobs.get(bytes.as_slice())?
                .ok_or_else(|| invalid("repair claim job is missing"))?
                .value(),
        )?;
        if job != *expected || now < job.updated_at {
            return Err(invalid("stale repair candidate or clock"));
        }
        if due
            .get(due_key(&job).as_slice())?
            .is_none_or(|v| !v.value().is_empty())
        {
            return Err(invalid("repair claim due index is missing or invalid"));
        }
        let mut claims = tx.open_table(TABLE_REPAIR_CLAIMS)?;
        let previous = claims
            .get(bytes.as_slice())?
            .map(|v| deserialize::<RepairClaim>(v.value()))
            .transpose()?;
        if let Some(old) = &previous {
            if old.key != job.key {
                return Err(invalid("repair claim key mismatch"));
            }
            if old.run == admission.run()
                && (old.admission == admission.id()
                    || now < old.updated_at
                    || now < old.lease_until)
            {
                return Ok(None);
            }
        }
        // A reopened exclusive runtime can reclaim an old owner's lease without
        // waiting for expiry. Future history/clock rollback still defers work;
        // automatic work still needs live eligibility.
        let recovering = previous.as_ref().is_some_and(|c| c.run != admission.run());
        if !recovering && !job.manual_requested && job.due_at > now {
            return Ok(None);
        }
        let state = load_state(&tx, job.key, now)?;
        let reconciling = super::repair_plans::active_plan(&tx, job.key)?.is_some();
        // Manual intent bypasses degradation grace, never a newer flap cooldown
        // or retry floor recorded while the previous producer owned the job.
        if !reconciling && (now < state.cooldown_until || now < state.retry_at) {
            return Ok(None);
        }
        if !reconciling
            && !job.manual_requested
            && state
                .automatic_due(now, &config.policy)
                .map_err(state_error)?
                .is_none_or(|at| at > now)
        {
            return Ok(None);
        }
        let until = now
            .checked_add(config.lease_secs)
            .ok_or_else(|| invalid("repair lease clock overflow"))?;
        let claim = RepairClaim {
            key: job.key,
            run: admission.run(),
            admission: admission.id(),
            token: uuid::Uuid::new_v4(),
            revision: previous.map_or(Ok(0), |p| {
                p.revision
                    .checked_add(1)
                    .ok_or_else(|| invalid("repair claim revision exhausted"))
            })?,
            claimed_at: now,
            updated_at: now,
            lease_until: until,
        };
        due.remove(due_key(&job).as_slice())?;
        job.advance(now)?;
        job.due_at = until;
        jobs.insert(bytes.as_slice(), serialize(&job)?.as_slice())?;
        due.insert(due_key(&job).as_slice(), &[] as &[u8])?;
        claims.insert(bytes.as_slice(), serialize(&claim)?.as_slice())?;
        drop(claims);
        drop(due);
        drop(jobs);
        tx.commit()?;
        Ok(Some(claim))
    }

    #[cfg(test)]
    pub(crate) fn repair_claim(
        &self,
        key: RepairKey,
    ) -> Result<Option<RepairClaim>, MetadataError> {
        let tx = self.db.begin_read()?;
        let claims = tx.open_table(TABLE_REPAIR_CLAIMS)?;
        let claim = claims
            .get(key_bytes(key).as_slice())?
            .map(|v| deserialize::<RepairClaim>(v.value()))
            .transpose()?;
        if claim.as_ref().is_some_and(|c| c.key != key) {
            return Err(invalid("repair claim key mismatch"));
        }
        Ok(claim)
    }

    /// Renewal fences delayed callbacks without extending evidence freshness.
    #[cfg(test)]
    pub(crate) fn renew_repair_claim(
        &self,
        expected: &RepairClaim,
        admission: &crate::repair_runtime::RepairAdmission,
        now: u64,
        lease_secs: u64,
    ) -> Result<RepairClaim, MetadataError> {
        if !(30..=3600).contains(&lease_secs) {
            return Err(invalid("invalid repair lease interval"));
        }
        let mut tx = self.begin_write_critical()?;
        tx.set_durability(Durability::Immediate)?;
        let mut claim = check_claim(self, &tx, expected, admission, now)?;
        let mut jobs = tx.open_table(TABLE_REPAIR_JOBS)?;
        let mut due = tx.open_table(TABLE_REPAIR_DUE)?;
        let bytes = key_bytes(claim.key);
        let mut job: PersistedRepairJob = deserialize(
            jobs.get(bytes.as_slice())?
                .ok_or_else(|| invalid("repair renewal job is missing"))?
                .value(),
        )?;
        if job.key != claim.key
            || due
                .get(due_key(&job).as_slice())?
                .is_none_or(|v| !v.value().is_empty())
        {
            return Err(invalid("repair renewal job index mismatch"));
        }
        claim.revision = claim
            .revision
            .checked_add(1)
            .ok_or_else(|| invalid("repair claim revision exhausted"))?;
        claim.updated_at = now;
        claim.lease_until = claim.lease_until.max(
            now.checked_add(lease_secs)
                .ok_or_else(|| invalid("repair lease clock overflow"))?,
        );
        due.remove(due_key(&job).as_slice())?;
        job.advance(now)?;
        job.due_at = claim.lease_until;
        jobs.insert(bytes.as_slice(), serialize(&job)?.as_slice())?;
        due.insert(due_key(&job).as_slice(), &[] as &[u8])?;
        tx.open_table(TABLE_REPAIR_CLAIMS)?
            .insert(bytes.as_slice(), serialize(&claim)?.as_slice())?;
        drop(due);
        drop(jobs);
        tx.commit()?;
        Ok(claim)
    }

    /// A failed attempt remains retryable. Local pressure only delays scheduling;
    /// it does not increment remote-failure history or synthesize health evidence.
    pub(crate) fn retry_repair_claim(
        &self,
        expected: &RepairClaim,
        admission: &crate::repair_runtime::RepairAdmission,
        now: u64,
        remote_failure: bool,
        policy: &RepairPolicy,
    ) -> Result<PersistedRepairJob, MetadataError> {
        self.retry_repair_claim_with_credit_backoff(
            expected,
            admission,
            now,
            remote_failure,
            false,
            policy,
        )
    }

    /// Variant of `retry_repair_claim` that applies exponential credit backoff
    /// (`10m -> 30m -> 1h -> 4h -> 6h`) for non-emergency repairs hitting `InsufficientCredit`.
    pub(crate) fn retry_repair_claim_with_credit_backoff(
        &self,
        expected: &RepairClaim,
        admission: &crate::repair_runtime::RepairAdmission,
        now: u64,
        remote_failure: bool,
        insufficient_credit: bool,
        policy: &RepairPolicy,
    ) -> Result<PersistedRepairJob, MetadataError> {
        const CREDIT_BACKOFF_STEPS: [u64; 5] = [600, 1800, 3600, 14400, 21600];
        policy.validate().map_err(state_error)?;
        let mut tx = self.begin_write_critical()?;
        tx.set_durability(Durability::Immediate)?;
        check_claim(self, &tx, expected, admission, now)?;
        let mut state = load_state(&tx, expected.key, now)?;
        if remote_failure || insufficient_credit {
            state
                .attempt_finished(now, false, policy)
                .map_err(state_error)?;
        }
        let mut jobs = tx.open_table(TABLE_REPAIR_JOBS)?;
        let mut due = tx.open_table(TABLE_REPAIR_DUE)?;
        let bytes = key_bytes(expected.key);
        let mut job: PersistedRepairJob = deserialize(
            jobs.get(bytes.as_slice())?
                .ok_or_else(|| invalid("retry repair job is missing"))?
                .value(),
        )?;
        if job.key != expected.key
            || due
                .get(due_key(&job).as_slice())?
                .is_none_or(|v| !v.value().is_empty())
        {
            return Err(invalid("repair retry index mismatch"));
        }
        due.remove(due_key(&job).as_slice())?;
        job.advance(now)?;
        let is_emergency = matches!(
            job.condition,
            crate::metadata::repair_policy::RepairCondition::Urgent
                | crate::metadata::repair_policy::RepairCondition::Critical
        );
        let credit_delay = if insufficient_credit && !is_emergency {
            let idx = (state.failed_attempts.saturating_sub(1) as usize)
                .min(CREDIT_BACKOFF_STEPS.len() - 1);
            CREDIT_BACKOFF_STEPS[idx]
        } else {
            0
        };
        let min_delay = policy.retry_base_secs.max(credit_delay);
        job.due_at = state.retry_at.max(state.cooldown_until).max(
            now.checked_add(min_delay)
                .ok_or_else(|| invalid("repair retry clock overflow"))?,
        );
        jobs.insert(bytes.as_slice(), serialize(&job)?.as_slice())?;
        due.insert(due_key(&job).as_slice(), &[] as &[u8])?;
        tx.open_table(TABLE_STRIPE_REPAIR_STATE)?
            .insert(bytes.as_slice(), serialize(&state)?.as_slice())?;
        tx.open_table(TABLE_REPAIR_CLAIMS)?
            .remove(bytes.as_slice())?;
        drop(due);
        drop(jobs);
        tx.commit()?;
        Ok(job)
    }

    /// Completes a `RepairClaim` cleanly when probing verified the stripe is already at full
    /// target redundancy: releases the claim, abandons any obsolete un-published `RepairPlan`,
    /// and clears the resolved `PersistedRepairJob` + `TABLE_REPAIR_DUE` entry atomically.
    pub(crate) fn complete_healthy_repair_claim(
        &self,
        expected: &RepairClaim,
        admission: &crate::repair_runtime::RepairAdmission,
        now: u64,
        policy: &RepairPolicy,
    ) -> Result<(), MetadataError> {
        policy.validate().map_err(state_error)?;
        let mut tx = self.begin_write_critical()?;
        tx.set_durability(Durability::Immediate)?;
        check_claim(self, &tx, expected, admission, now)?;
        let state = load_state(&tx, expected.key, now)?;
        let healthy = state.condition
            == Some(crate::metadata::repair_policy::RepairCondition::Healthy)
            && state
                .evidence
                .is_some_and(|e| usize::from(e.count()) >= crate::config::TOTAL_SHARDS);
        if !healthy {
            return Err(invalid(
                "cannot clear repair claim while stripe is below target redundancy",
            ));
        }
        crate::metadata::repair_plans::abandon_unfinished_repair_plan_in_txn(
            &tx,
            expected.key,
            now,
        )?;
        tx.open_table(TABLE_REPAIR_CLAIMS)?
            .remove(key_bytes(expected.key).as_slice())?;
        clear_repair_job_and_due_in_txn(&tx, expected.key)?;
        tx.commit()?;
        Ok(())
    }

    /// Reconciles a stripe verified at full target redundancy during a manual `audit_file` sweep.
    ///
    /// Returns `Ok(false)` without mutating repair state if an active `RepairClaim` is currently
    /// running for the stripe.
    pub(crate) fn reconcile_healthy_stripe_from_audit(
        &self,
        key: RepairKey,
        observations: &[PlacementObservation],
        now: u64,
        policy: &RepairPolicy,
    ) -> Result<bool, MetadataError> {
        policy.validate().map_err(state_error)?;
        if observations.len() > MAX_JOURNAL_PLACEMENTS {
            return Err(invalid("audit reconciliation exceeds placement bounds"));
        }
        let mut tx = self.begin_write_critical()?;
        tx.set_durability(Durability::Immediate)?;
        if tx
            .open_table(TABLE_REPAIR_CLAIMS)?
            .get(key_bytes(key).as_slice())?
            .is_some()
        {
            return Ok(false);
        }
        let backup = physical_backup(&tx, key)?;
        let current = live_rows(&tx, key, &backup)?;
        let probes: HashMap<_, _> = observations.iter().map(|p| (p.placement.id, p)).collect();
        if probes.len() != observations.len() || probes.len() != current.len() {
            return Err(invalid(
                "audit observation set is incomplete for healthy reconciliation",
            ));
        }
        let mut graph = vec![Vec::new(); crate::config::TOTAL_SHARDS];
        let mut assess_at = now;
        {
            let mut stored = tx.open_table(TABLE_PLACEMENT_OBSERVATIONS)?;
            for row in current {
                let probe = probes
                    .get(&row.id)
                    .ok_or_else(|| invalid("audit omitted a current placement"))?;
                probe.validate()?;
                if probe.placement != row
                    || !matches!(
                        probe.outcome,
                        ProbeOutcome::VerifiedAudit | ProbeOutcome::VerifiedGet
                    )
                {
                    return Err(invalid("audit observation is not verified-healthy"));
                }
                let mut effective_obs = (*probe).clone();
                if let Some(old) = stored.get(row.id.as_bytes().as_slice())? {
                    let old: PlacementObservation = deserialize(old.value())?;
                    old.placement.validate_update(&row)?;
                    effective_obs.observed_at = effective_obs.observed_at.max(old.observed_at);
                }
                assess_at = assess_at.max(effective_obs.observed_at);
                graph[row.shard_index as usize].push(
                    row.host
                        .as_ref()
                        .ok_or_else(|| invalid("audited placement has no host"))?
                        .account_id,
                );
                stored.insert(
                    row.id.as_bytes().as_slice(),
                    serialize(&effective_obs)?.as_slice(),
                )?;
            }
        }
        let evidence = RepairEvidence {
            verified_pieces: graph.iter().filter(|hosts| !hosts.is_empty()).count() as u8,
            independent_accounts: independent_shard_hosts(&graph) as u8,
            require_independent: backup.policy == BackupPolicy::IndependentHosts,
        };
        if usize::from(evidence.count()) < crate::config::TOTAL_SHARDS {
            return Err(invalid("audited stripe is below target redundancy"));
        }
        let mut state = load_state(&tx, key, assess_at)?;
        assess_at = assess_at.max(state.updated_at);
        state
            .observe(Some(evidence), assess_at, policy)
            .map_err(state_error)?;
        tx.open_table(TABLE_STRIPE_REPAIR_STATE)?
            .insert(key_bytes(key).as_slice(), serialize(&state)?.as_slice())?;
        crate::metadata::repair_plans::abandon_unfinished_repair_plan_in_txn(&tx, key, assess_at)?;
        clear_repair_job_and_due_in_txn(&tx, key)?;
        tx.commit()?;
        Ok(true)
    }

    /// Lists up to `limit` persisted repair jobs paired with their current stripe repair state.
    pub(crate) fn list_repair_jobs(
        &self,
        limit: usize,
    ) -> Result<
        Vec<(
            PersistedRepairJob,
            Option<crate::metadata::repair_policy::StripeRepairState>,
        )>,
        MetadataError,
    > {
        let tx = self.db.begin_read()?;
        let jobs = tx.open_table(TABLE_REPAIR_JOBS)?;
        let states = tx.open_table(TABLE_STRIPE_REPAIR_STATE)?;
        let mut out = Vec::new();
        for entry in jobs.iter()? {
            let (raw_key, raw_job) = entry?;
            let job: PersistedRepairJob = deserialize(raw_job.value())?;
            let state = states
                .get(raw_key.value())?
                .map(|v| {
                    deserialize::<crate::metadata::repair_policy::StripeRepairState>(v.value())
                })
                .transpose()?;
            out.push((job, state));
        }
        out.sort_by_key(|(job, _)| job.due_at);
        out.truncate(limit);
        Ok(out)
    }
}

fn clear_repair_job_and_due_in_txn(
    tx: &WriteTransaction,
    key: RepairKey,
) -> Result<(), MetadataError> {
    let mut jobs = tx.open_table(TABLE_REPAIR_JOBS)?;
    let mut due = tx.open_table(TABLE_REPAIR_DUE)?;
    let bytes = key_bytes(key);
    let existing: Option<PersistedRepairJob> = jobs
        .get(bytes.as_slice())?
        .map(|v| deserialize(v.value()))
        .transpose()?;
    if let Some(existing) = existing {
        due.remove(due_key(&existing).as_slice())?;
        jobs.remove(bytes.as_slice())?;
    }
    Ok(())
}
