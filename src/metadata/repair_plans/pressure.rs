use super::*;

impl MetadataDb {
    /// Atomically commits a batch of verified repair replacements in a single redb transaction (Phase 14 Decision 3).
    pub(crate) fn commit_repair_replacements_batch(
        &self,
        claim: &RepairClaim,
        admission: &crate::repair_runtime::RepairAdmission,
        plan_id: Uuid,
        verified_placements: &[PlacementRecord],
        now: u64,
        policy: &RepairPolicy,
    ) -> Result<RepairPlan, MetadataError> {
        if verified_placements.is_empty() {
            return Err(invalid("no repair replacements to commit"));
        }
        policy
            .validate()
            .map_err(crate::metadata::repair_records::state_error)?;
        let mut tx = self.begin_write_critical()?;
        tx.set_durability(Durability::Immediate)?;
        check_claim(self, &tx, claim, admission, now)?;

        let mut plans = tx.open_table(TABLE_REPAIR_PLANS)?;
        let mut plan: RepairPlan = deserialize(
            plans
                .get(plan_id.as_bytes().as_slice())?
                .ok_or_else(|| invalid("repair plan is missing"))?
                .value(),
        )?;
        if plan.id != plan_id || plan.key != claim.key {
            return Err(invalid("repair plan identity mismatch"));
        }

        let mut records = tx.open_table(TABLE_PLACEMENTS)?;
        let mut journals = tx.open_table(TABLE_JOURNAL)?;
        let mut bilateral_table = tx.open_table(TABLE_BILATERAL_LEDGER)?;
        let peers_table = tx.open_table(TABLE_PEERS)?;
        let mut dirty_keys = Vec::new();
        let mut seen_ledger_accounts = std::collections::HashSet::new();
        let mut ledger_deltas = Vec::new();

        for verified_placement in verified_placements {
            let shard_index = verified_placement.shard_index;
            verified_placement.validate()?;
            if verified_placement.file_id != claim.key.file
                || verified_placement.file_version_id != claim.key.version
                || verified_placement.chunk_index != claim.key.stripe as u64
                || verified_placement.state != PlacementState::Committed
                || verified_placement.receipt.is_none()
                || verified_placement.updated_at != now
            {
                return Err(invalid(
                    "verified replacement placement is invalid or uncommitted",
                ));
            }

            let replacement = plan
                .replacements
                .iter_mut()
                .find(|r| r.pending.shard_index == shard_index)
                .ok_or_else(|| invalid("shard index is not in repair plan"))?;
            if replacement.outcome != ReplacementOutcome::Pending {
                return Err(invalid("replacement is not pending"));
            }
            if replacement.pending.id != verified_placement.id {
                return Err(invalid("replacement placement ID mismatch"));
            }

            records.insert(
                verified_placement.id.as_bytes().as_slice(),
                serialize(verified_placement)?.as_slice(),
            )?;
            dirty_keys.push(crate::metadata::DirtyRecoveryKey::Placement(
                verified_placement.id,
            ));

            if let Some(host) = &verified_placement.host {
                let size = verified_placement
                    .receipt
                    .as_ref()
                    .map(|r| r.sealed_size)
                    .unwrap_or(verified_placement.source_size + 72);
                let (_, delta) =
                    crate::metadata::bilateral::update_bilateral_ledger_in_table_with_delta(
                        &mut bilateral_table,
                        host.account_id,
                        now,
                        |l| {
                            l.bytes_stored_by_peer = l.bytes_stored_by_peer.saturating_add(size);
                        },
                    )?;
                ledger_deltas.push(delta);
                if seen_ledger_accounts.insert(host.account_id) {
                    dirty_keys.push(crate::metadata::DirtyRecoveryKey::BilateralLedger(
                        host.account_id,
                    ));
                }
            }

            for orig in &replacement.original {
                let mut old: PlacementRecord = deserialize(
                    records
                        .get(orig.id.as_bytes().as_slice())?
                        .ok_or_else(|| invalid("original placement is missing"))?
                        .value(),
                )?;
                if old.id != orig.id
                    || old.shard_index != shard_index
                    || old.file_id != claim.key.file
                    || old.file_version_id != claim.key.version
                {
                    return Err(invalid("original placement corrupted"));
                }
                if old.state == PlacementState::Committed {
                    old.state = PlacementState::Superseded;
                    old.updated_at = now;
                    records.insert(old.id.as_bytes().as_slice(), serialize(&old)?.as_slice())?;
                    dirty_keys.push(crate::metadata::DirtyRecoveryKey::Placement(old.id));

                    if let Some(host) = &old.host {
                        let size = old
                            .receipt
                            .as_ref()
                            .map(|r| r.sealed_size)
                            .unwrap_or(old.source_size + 72);
                        let partner_unreachable = peers_table
                            .get(host.device_peer_id.as_slice())?
                            .and_then(|v| deserialize::<PeerStats>(v.value()).ok())
                            .is_some_and(|stats| stats.is_currently_unreachable);
                        let (_, delta) = crate::metadata::bilateral::update_bilateral_ledger_in_table_with_reachability_delta(
                            &mut bilateral_table,
                            host.account_id,
                            now,
                            partner_unreachable,
                            |l| {
                                l.bytes_stored_by_peer =
                                    l.bytes_stored_by_peer.saturating_sub(size);
                            },
                        )?;
                        ledger_deltas.push(delta);
                        if seen_ledger_accounts.insert(host.account_id) {
                            dirty_keys.push(crate::metadata::DirtyRecoveryKey::BilateralLedger(
                                host.account_id,
                            ));
                        }
                    }
                }
            }

            let mut journal: JournalEntry = deserialize(
                journals
                    .get(replacement.journal.id.as_bytes().as_slice())?
                    .ok_or_else(|| invalid("replacement journal is missing"))?
                    .value(),
            )?;
            if journal.state != JournalState::Committed {
                journal.state = JournalState::Committed;
                journal.revision = journal
                    .revision
                    .checked_add(1)
                    .ok_or_else(|| invalid("journal revision overflow"))?;
                journal.updated_at = now;
                journals.insert(
                    journal.id.as_bytes().as_slice(),
                    serialize(&journal)?.as_slice(),
                )?;
            }

            replacement.journal = journal;
            replacement.outcome = ReplacementOutcome::Published;
            replacement.pending = verified_placement.clone();
        }

        plan.updated_at = now;
        plan.revision = plan
            .revision
            .checked_add(1)
            .ok_or_else(|| invalid("plan revision overflow"))?;

        if !plan.unfinished() {
            tx.open_table(TABLE_ACTIVE_REPAIR_PLANS)?
                .remove(key_bytes(plan.key).as_slice())?;
            let mut state = crate::metadata::repair_ops::load_state(&tx, plan.key, now)?;
            state.condition = None;
            state.evidence = None;
            state.confirmed_at = None;
            state.deficit_since = None;
            state.severity_since = None;
            state.confirmations = 0;
            state.counted_at = None;
            state.stable_since = None;
            state.failed_attempts = 0;
            state.updated_at = now;
            state.revision = state
                .revision
                .checked_add(1)
                .ok_or_else(|| invalid("state revision overflow"))?;
            state
                .validate()
                .map_err(crate::metadata::repair_records::state_error)?;
            tx.open_table(TABLE_STRIPE_REPAIR_STATE)?.insert(
                key_bytes(plan.key).as_slice(),
                serialize(&state)?.as_slice(),
            )?;
            let mut jobs = tx.open_table(TABLE_REPAIR_JOBS)?;
            let mut due = tx.open_table(TABLE_REPAIR_DUE)?;
            let bytes = key_bytes(plan.key);
            let existing: Option<PersistedRepairJob> = {
                jobs.get(bytes.as_slice())?
                    .map(|v| deserialize(v.value()))
                    .transpose()?
            };
            if let Some(existing) = existing {
                due.remove(crate::metadata::repair_records::due_key(&existing).as_slice())?;
                jobs.remove(bytes.as_slice())?;
            }
            tx.open_table(TABLE_REPAIR_CLAIMS)?
                .remove(key_bytes(plan.key).as_slice())?;
        }

        plans.insert(plan.id.as_bytes().as_slice(), serialize(&plan)?.as_slice())?;
        drop(plans);
        drop(records);
        drop(journals);
        drop(peers_table);
        drop(bilateral_table);
        crate::metadata::capsule_ops::record_dirty_keys_in_txn(&tx, &dirty_keys)?;
        let commit_token = self.summary_counters.begin_commit();
        tx.commit()?;
        self.summary_counters
            .finish_commit(commit_token, |counters| {
                for delta in ledger_deltas {
                    counters.apply_ledger_delta(delta);
                }
            });
        self.bump_summary_epoch();
        Ok(plan)
    }
}

/// Summary of stripe redundancy, queued/active repair shards, and recent audit coverage.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct RedundancyRepairPressure {
    pub shards_pending_repair: usize,
    pub stripes_below_target_redundancy: usize,
    pub percent_recently_audited: f64,
}

impl MetadataDb {
    /// Computes redundancy & repair pressure metrics from persisted repair plans, repair jobs,
    /// stripe repair states, file manifests, file health cache, and live verified file IDs.
    pub fn redundancy_repair_pressure_summary(
        &self,
        now: u64,
        audit_window_secs: u64,
        recently_audited_files: &HashSet<Uuid>,
    ) -> Result<RedundancyRepairPressure, MetadataError> {
        use crate::metadata::repair_policy::{RepairCondition, StripeRepairState};
        let tx = self.db.begin_read()?;
        let active_plans = tx.open_table(TABLE_ACTIVE_REPAIR_PLANS)?;
        let plans_table = tx.open_table(TABLE_REPAIR_PLANS)?;
        let jobs_table = tx.open_table(TABLE_REPAIR_JOBS)?;
        let repair_state_table = tx.open_table(TABLE_STRIPE_REPAIR_STATE)?;
        let files_table = tx.open_table(TABLE_FILES)?;
        let health_table = tx.open_table(TABLE_FILE_HEALTH)?;

        let mut planned_keys: HashSet<RepairKey> = HashSet::new();
        let mut below_target_stripes: HashSet<RepairKey> = HashSet::new();
        let mut shards_pending_repair: usize = 0;

        for entry in active_plans.iter()? {
            let (_, plan_id_val) = entry?;
            let Some(plan_row) = plans_table.get(plan_id_val.value())? else {
                continue;
            };
            let plan: RepairPlan = deserialize(plan_row.value())?;
            if plan.unfinished() {
                planned_keys.insert(plan.key);
                below_target_stripes.insert(plan.key);
                shards_pending_repair = shards_pending_repair.saturating_add(
                    plan.replacements
                        .iter()
                        .filter(|r| r.outcome == ReplacementOutcome::Pending)
                        .count(),
                );
            }
        }

        let cutoff = now.saturating_sub(audit_window_secs);
        let mut audited_stripes_by_file: std::collections::HashMap<Uuid, HashSet<u32>> =
            std::collections::HashMap::new();
        let mut stripe_states_by_key: std::collections::HashMap<RepairKey, StripeRepairState> =
            std::collections::HashMap::new();

        for entry in repair_state_table.iter()? {
            let (_, val) = entry?;
            let Ok(state) = deserialize::<StripeRepairState>(val.value()) else {
                continue;
            };
            let below_target = matches!(
                state.condition,
                Some(RepairCondition::Watch | RepairCondition::Urgent | RepairCondition::Critical)
            ) || state.evidence.is_some_and(|e| {
                e.verified_pieces < crate::config::TOTAL_SHARDS as u8
                    || (e.require_independent
                        && e.independent_accounts < crate::config::TOTAL_SHARDS as u8)
            });
            if below_target {
                below_target_stripes.insert(state.key);
            }
            if state.updated_at >= cutoff {
                audited_stripes_by_file
                    .entry(state.key.file)
                    .or_default()
                    .insert(state.key.stripe);
            }
            stripe_states_by_key.insert(state.key, state);
        }

        for entry in jobs_table.iter()? {
            let (_, val) = entry?;
            let Ok(job) = deserialize::<PersistedRepairJob>(val.value()) else {
                continue;
            };
            below_target_stripes.insert(job.key);
            if !planned_keys.contains(&job.key) {
                let deficit = stripe_states_by_key
                    .get(&job.key)
                    .and_then(|s| s.evidence)
                    .map(|e| {
                        crate::config::TOTAL_SHARDS
                            .saturating_sub(usize::from(e.verified_pieces))
                            .max(1)
                    })
                    .unwrap_or(1);
                shards_pending_repair = shards_pending_repair.saturating_add(deficit);
            }
        }

        let mut total_stripes: usize = 0;
        let mut audited_stripes: usize = 0;
        for entry in files_table.iter()? {
            let (id_key, val) = entry?;
            let Ok(file_id) = Uuid::from_slice(id_key.value()) else {
                continue;
            };
            let Ok(manifest) = deserialize::<FileManifest>(val.value()) else {
                continue;
            };
            let stripe_count = manifest
                .profile
                .stripe_count(manifest.storage.source_size(manifest.size))
                .unwrap_or(0) as usize;
            if stripe_count == 0 {
                continue;
            }
            total_stripes = total_stripes.saturating_add(stripe_count);

            let cached_recent = health_table
                .get(id_key.value())?
                .and_then(|v| deserialize::<FileHealthCache>(v.value()).ok())
                .is_some_and(|h| h.updated_at >= cutoff);
            if recently_audited_files.contains(&file_id) || cached_recent {
                audited_stripes = audited_stripes.saturating_add(stripe_count);
            } else if let Some(stripes) = audited_stripes_by_file.get(&file_id) {
                audited_stripes = audited_stripes.saturating_add(stripes.len().min(stripe_count));
            }
        }

        let percent_recently_audited = if total_stripes == 0 {
            0.0
        } else {
            ((audited_stripes as f64) * 100.0 / (total_stripes as f64)).min(100.0)
        };

        Ok(RedundancyRepairPressure {
            shards_pending_repair,
            stripes_below_target_redundancy: below_target_stripes.len(),
            percent_recently_audited,
        })
    }
}
