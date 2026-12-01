//! Transactional placement + intent updates. Never infer remote success from a crash.
use redb::{Durability, ReadableDatabase, ReadableTable};
use uuid::Uuid;

use super::envelope::{deserialize, serialize};
use super::{
    JournalEntry, JournalKind, JournalState, MetadataDb, MetadataError, PlacementId,
    PlacementRecord, PlacementState, TABLE_JOURNAL, TABLE_PLACEMENT_INDEX, TABLE_PLACEMENTS,
};

impl MetadataDb {
    /// Commit the intent and all its initial placement rows atomically before
    /// remote work. Upload/repair insert fresh IDs; delete marks existing rows
    /// delete-pending. A duplicate journal ID is a conflict, never an overwrite.
    pub fn begin_journal(
        &self,
        entry: &JournalEntry,
        placements: &[PlacementRecord],
    ) -> Result<(), MetadataError> {
        self.begin_journals(&[(entry, placements)])
    }

    /// Group independently retryable intents in one Immediate transaction. Any
    /// late conflict aborts every row/index in the group before remote publication.
    pub fn begin_journals(
        &self,
        batch: &[(&JournalEntry, &[PlacementRecord])],
    ) -> Result<(), MetadataError> {
        validate_initial_journal_batch(batch)?;
        let mut transaction = self.begin_write_critical()?;
        transaction.set_durability(Durability::Immediate)?;
        let mut dirty_keys = Vec::new();
        let ledger_deltas =
            prepare_journals_in_transaction_with_deltas(&transaction, batch, &mut dirty_keys)?;
        for (entry, placements) in batch {
            if entry.kind == JournalKind::Delete {
                dirty_keys.extend(
                    placements
                        .iter()
                        .map(|p| super::DirtyRecoveryKey::Placement(p.id)),
                );
            }
        }
        super::capsule_ops::record_dirty_keys_in_txn(&transaction, &dirty_keys)?;
        let commit_token =
            (!ledger_deltas.is_empty()).then(|| self.summary_counters.begin_commit());
        transaction.commit()?;
        if let Some(token) = commit_token {
            self.summary_counters.finish_commit(token, |counters| {
                for delta in ledger_deltas {
                    counters.apply_ledger_delta(delta);
                }
            });
            self.bump_summary_epoch();
        }
        Ok(())
    }

    /// Promote a `DegradedAlpha` backup intent to `IndependentHosts` once all stripes have been
    /// rebalanced onto 14 independent host accounts. Returns `Ok(true)` if the policy changed.
    pub fn upgrade_backup_policy_to_independent(
        &self,
        file_id: Uuid,
    ) -> Result<bool, MetadataError> {
        let mut transaction = self.begin_write_critical()?;
        transaction.set_durability(Durability::Immediate)?;
        let mut changed = false;
        {
            let mut table = transaction.open_table(super::tables::TABLE_BACKUP_INTENTS)?;
            let existing = table
                .get(file_id.as_bytes().as_slice())?
                .map(|val| deserialize::<super::BackupIntent>(val.value()))
                .transpose()?;
            if let Some(mut intent) = existing
                && intent.policy == super::BackupPolicy::DegradedAlpha
            {
                intent.policy = super::BackupPolicy::IndependentHosts;
                table.insert(
                    file_id.as_bytes().as_slice(),
                    serialize(&intent)?.as_slice(),
                )?;
                changed = true;
            }
        }
        transaction.commit()?;
        Ok(changed)
    }

    pub fn get_placement(&self, id: PlacementId) -> Result<Option<PlacementRecord>, MetadataError> {
        let transaction = self.db.begin_read()?;
        let table = transaction.open_table(TABLE_PLACEMENTS)?;
        let record = table
            .get(id.as_bytes().as_slice())?
            .map(|v| deserialize::<PlacementRecord>(v.value()))
            .transpose()?;
        if let Some(record) = &record {
            record.validate()?;
            if record.id != id {
                return Err(conflict("placement key does not match record ID"));
            }
        }
        Ok(record)
    }

    pub fn get_journal(&self, id: Uuid) -> Result<Option<JournalEntry>, MetadataError> {
        let transaction = self.db.begin_read()?;
        let table = transaction.open_table(TABLE_JOURNAL)?;
        let entry = table
            .get(id.as_bytes().as_slice())?
            .map(|v| deserialize::<JournalEntry>(v.value()))
            .transpose()?;
        if let Some(entry) = &entry {
            entry.validate()?;
            if entry.id != id {
                return Err(conflict("journal key does not match record ID"));
            }
        }
        Ok(entry)
    }

    /// Enumerate only unfinished work. Callers must explicitly resolve remote
    /// outcomes; neither opening a DB nor this query deletes hosted data.
    pub fn unfinished_journals(&self) -> Result<Vec<JournalEntry>, MetadataError> {
        let transaction = self.db.begin_read()?;
        let table = transaction.open_table(TABLE_JOURNAL)?;
        let mut entries = Vec::new();
        for row in table.iter()? {
            let (key, value) = row?;
            let entry: JournalEntry = deserialize(value.value())?;
            entry.validate()?;
            if key.value() != entry.id.as_bytes().as_slice() {
                return Err(conflict("journal key does not match record ID"));
            }
            if !entry.state.is_terminal() {
                entries.push(entry);
            }
        }
        Ok(entries)
    }

    /// Compare-and-swap the journal revision and atomically update its placement
    /// rows. A stale callback or invalid row aborts the entire transaction.
    pub fn advance_journal(
        &self,
        id: Uuid,
        expected_revision: u64,
        next_state: JournalState,
        updated_at: u64,
        updates: &[PlacementRecord],
    ) -> Result<JournalEntry, MetadataError> {
        let results = self.advance_journals_batch(
            &[(id, expected_revision, next_state, updates.to_vec())],
            updated_at,
        )?;
        results
            .into_iter()
            .next()
            .ok_or_else(|| conflict("empty batch result"))
    }

    /// Compare-and-swap multiple journal revisions and atomically update their placement
    /// rows within a single atomic write transaction (Phase 14 Decision 3).
    ///
    /// Preserves Phase 11 Constraint 2 & 3 bilateral ledger accounting and pre-mutation
    /// accrual for every updated placement row (Technical Correction 5). A stale callback
    /// or invalid row in any member aborts the entire transaction.
    pub fn advance_journals_batch(
        &self,
        batch: &[(Uuid, u64, JournalState, Vec<PlacementRecord>)],
        updated_at: u64,
    ) -> Result<Vec<JournalEntry>, MetadataError> {
        if batch.is_empty() {
            return Ok(Vec::new());
        }
        let mut transaction = self.begin_write_critical()?;
        transaction.set_durability(Durability::Immediate)?;
        let mut committed = Vec::with_capacity(batch.len());
        let mut dirty_keys = Vec::new();
        let mut seen_ledger_accounts = std::collections::HashSet::new();
        let mut ledger_deltas = Vec::new();
        let mut partner_hints: std::collections::HashMap<
            crate::account::AccountId,
            (Vec<u8>, Vec<String>),
        > = std::collections::HashMap::new();
        {
            let mut journals = transaction.open_table(TABLE_JOURNAL)?;
            let mut records = transaction.open_table(TABLE_PLACEMENTS)?;
            let mut bilateral_table =
                transaction.open_table(super::tables::TABLE_BILATERAL_LEDGER)?;

            for (id, expected_revision, next_state, updates) in batch {
                let mut entry: JournalEntry = journals
                    .get(id.as_bytes().as_slice())?
                    .map(|v| deserialize::<JournalEntry>(v.value()))
                    .transpose()?
                    .ok_or_else(|| conflict("journal is missing"))?;
                entry.validate()?;
                if entry.id != *id {
                    return Err(conflict("journal key does not match record ID"));
                }
                if entry.revision != *expected_revision
                    || !entry.state.can_transition_to(*next_state)
                    || updated_at < entry.updated_at
                    || updates.len() > entry.placements.len()
                    || updates
                        .iter()
                        .map(|p| p.id)
                        .collect::<std::collections::HashSet<_>>()
                        .len()
                        != updates.len()
                {
                    return Err(conflict("stale revision or invalid journal transition"));
                }

                for next in updates {
                    if next.owner_account_id != entry.owner_account_id
                        || !entry.placements.contains(&next.id)
                    {
                        return Err(conflict("placement is outside journal"));
                    }
                    let old = records
                        .get(next.id.as_bytes().as_slice())?
                        .map(|v| deserialize::<PlacementRecord>(v.value()))
                        .transpose()?
                        .ok_or_else(|| conflict("placement is missing"))?;
                    old.validate_update(next)?;

                    // Technical Correction 5: Preserve Phase 11 Bilateral Accounting
                    if old.state != PlacementState::Committed
                        && next.state == PlacementState::Committed
                        && let Some(host) = &next.host
                    {
                        let size = next
                            .receipt
                            .as_ref()
                            .map(|r| r.sealed_size)
                            .unwrap_or(next.source_size + 72);
                        let (_, delta) =
                            super::bilateral::update_bilateral_ledger_in_table_with_delta(
                                &mut bilateral_table,
                                host.account_id,
                                updated_at,
                                |l| {
                                    l.bytes_stored_by_peer =
                                        l.bytes_stored_by_peer.saturating_add(size);
                                    l.total_bytes_served =
                                        l.total_bytes_served.saturating_add(size);
                                },
                            )?;
                        ledger_deltas.push(delta);
                        if seen_ledger_accounts.insert(host.account_id) {
                            dirty_keys
                                .push(super::DirtyRecoveryKey::BilateralLedger(host.account_id));
                        }
                    } else if old.state == PlacementState::Committed
                        && next.state != PlacementState::Committed
                        && let Some(host) = &old.host
                    {
                        let size = old
                            .receipt
                            .as_ref()
                            .map(|r| r.sealed_size)
                            .unwrap_or(old.source_size + 72);
                        let (_, delta) =
                            super::bilateral::update_bilateral_ledger_in_table_with_delta(
                                &mut bilateral_table,
                                host.account_id,
                                updated_at,
                                |l| {
                                    l.bytes_stored_by_peer =
                                        l.bytes_stored_by_peer.saturating_sub(size);
                                },
                            )?;
                        ledger_deltas.push(delta);
                        if seen_ledger_accounts.insert(host.account_id) {
                            dirty_keys
                                .push(super::DirtyRecoveryKey::BilateralLedger(host.account_id));
                        }
                    }
                    if next.state == PlacementState::Committed
                        && let Some(host) = &next.host
                    {
                        partner_hints
                            .entry(host.account_id)
                            .and_modify(|(peer_bytes, addrs)| {
                                if peer_bytes != &host.device_peer_id {
                                    *peer_bytes = host.device_peer_id.clone();
                                    *addrs = host.addresses.clone();
                                } else if addrs.is_empty() && !host.addresses.is_empty() {
                                    *addrs = host.addresses.clone();
                                }
                            })
                            .or_insert_with(|| {
                                (host.device_peer_id.clone(), host.addresses.clone())
                            });
                    }
                    if next.state == PlacementState::Committed
                        || old.state == PlacementState::Committed
                    {
                        dirty_keys.push(super::DirtyRecoveryKey::Placement(next.id));
                    }
                    records.insert(next.id.as_bytes().as_slice(), serialize(next)?.as_slice())?;
                }

                if next_state.is_terminal() {
                    for placement_id in &entry.placements {
                        let record: PlacementRecord = deserialize(
                            records
                                .get(placement_id.as_bytes().as_slice())?
                                .ok_or_else(|| conflict("placement is missing"))?
                                .value(),
                        )?;
                        record.validate()?;
                        if matches!(*next_state, JournalState::Committed)
                            && record.state == PlacementState::Committed
                            && record.receipt.is_none()
                        {
                            return Err(conflict("committed placement requires signed receipt"));
                        }
                        let completed = match (*next_state, entry.kind) {
                            (
                                JournalState::Committed,
                                JournalKind::Upload | JournalKind::Repair,
                            ) => record.state == PlacementState::Committed,
                            (JournalState::Committed, JournalKind::Delete) => {
                                record.state == PlacementState::Deleted
                            }
                            (JournalState::RolledBack, _) => matches!(
                                record.state,
                                PlacementState::Deleted | PlacementState::OrphanCandidate
                            ),
                            _ => false,
                        };
                        if !completed {
                            return Err(conflict(
                                "journal cannot finish while placement is unresolved",
                            ));
                        }
                    }
                }

                entry.state = *next_state;
                entry.revision = entry
                    .revision
                    .checked_add(1)
                    .ok_or_else(|| conflict("journal revision exhausted"))?;
                entry.updated_at = updated_at;
                journals.insert(id.as_bytes().as_slice(), serialize(&entry)?.as_slice())?;
                committed.push(entry);
            }
        }
        super::capsule_ops::record_dirty_keys_in_txn(&transaction, &dirty_keys)?;
        let mut stored_hints = Vec::new();
        if !partner_hints.is_empty() {
            let cache_snapshot = {
                let cache = self
                    .partner_hint_seen
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                partner_hints
                    .iter()
                    .filter(|(acc, (peer_bytes, addrs))| {
                        !matches!(
                            cache.get(acc),
                            Some((cp, ca, ts))
                                if cp == peer_bytes
                                    && (addrs.is_empty() || ca == addrs)
                                    && updated_at.saturating_sub(*ts) < 3_600
                        )
                    })
                    .map(|(acc, (peer_bytes, addrs))| (*acc, peer_bytes.clone(), addrs.clone()))
                    .collect::<Vec<_>>()
            };
            if !cache_snapshot.is_empty() {
                let mut metrics_table =
                    transaction.open_table(super::tables::TABLE_STORAGE_METRICS)?;
                for (acc, peer_bytes, addrs) in cache_snapshot {
                    if let Some(stored) = super::bilateral::upsert_partner_route_hint_in_table(
                        &mut metrics_table,
                        acc,
                        &peer_bytes,
                        &addrs,
                        updated_at,
                    )? {
                        stored_hints.push((acc, stored));
                    }
                }
            }
        }
        let commit_token = self.summary_counters.begin_commit();
        transaction.commit()?;
        if !stored_hints.is_empty() {
            let mut cache = self
                .partner_hint_seen
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for (acc, hint) in stored_hints {
                cache.insert(acc, (hint.peer_id, hint.addresses, hint.updated_at));
            }
        }
        if !partner_hints.is_empty() {
            let peer_ids: Vec<Vec<u8>> = partner_hints
                .values()
                .map(|(peer_bytes, _)| peer_bytes.clone())
                .collect();
            let _ = self.ensure_peers_registered_for_audit(&peer_ids, updated_at);
        }
        self.summary_counters
            .finish_commit(commit_token, |counters| {
                for delta in ledger_deltas {
                    counters.apply_ledger_delta(delta);
                }
            });
        self.bump_summary_epoch();
        Ok(committed)
    }

    /// Retire an expired or remotely-absent `JournalKind::Delete` journal locally without
    /// re-touching bilateral ledger counters or severance (which applied on `Committed -> DeletePending`).
    pub fn retire_delete_journal_locally(
        &self,
        id: Uuid,
        updated_at: u64,
    ) -> Result<(), MetadataError> {
        let Some(mut entry) = self.get_journal(id)? else {
            return Ok(());
        };
        if entry.kind != JournalKind::Delete {
            return Err(conflict("journal is not a Delete intent"));
        }
        if entry.state.is_terminal() {
            return Ok(());
        }
        let ts = updated_at.max(entry.updated_at);
        if entry.state == JournalState::Prepared {
            entry =
                self.advance_journal(entry.id, entry.revision, JournalState::Applying, ts, &[])?;
        }
        let mut updates = Vec::with_capacity(entry.placements.len());
        for pid in &entry.placements {
            let Some(mut placement) = self.get_placement(*pid)? else {
                return Err(conflict("delete journal placement is missing"));
            };
            placement.state = PlacementState::Deleted;
            placement.updated_at = ts.max(placement.updated_at);
            updates.push(placement);
        }
        let commit_ts = updates.iter().map(|p| p.updated_at).fold(ts, u64::max);
        self.advance_journal(
            entry.id,
            entry.revision,
            JournalState::Committed,
            commit_ts,
            &updates,
        )?;
        Ok(())
    }
}

/// Prepare placement intents inside the caller's transaction so related repair
/// state can be persisted before any remote work. The caller owns durability
/// and commit; errors must abort the enclosing transaction.
pub(super) fn prepare_journals_in_transaction(
    transaction: &redb::WriteTransaction,
    batch: &[(&JournalEntry, &[PlacementRecord])],
) -> Result<(), MetadataError> {
    let mut ignored_dirty = Vec::new();
    let _ = prepare_journals_in_transaction_with_deltas(transaction, batch, &mut ignored_dirty)?;
    Ok(())
}

pub(super) fn prepare_journals_in_transaction_with_deltas(
    transaction: &redb::WriteTransaction,
    batch: &[(&JournalEntry, &[PlacementRecord])],
    dirty_keys: &mut Vec<super::DirtyRecoveryKey>,
) -> Result<Vec<super::summary_counters::LedgerDelta>, MetadataError> {
    validate_initial_journal_batch(batch)?;
    let has_delete = batch.iter().any(|(e, _)| e.kind == JournalKind::Delete);
    let mut bilateral_table = if has_delete {
        Some(transaction.open_table(super::tables::TABLE_BILATERAL_LEDGER)?)
    } else {
        None
    };
    let mut ledger_deltas = Vec::new();
    let mut seen_ledger_accounts = std::collections::HashSet::new();
    for &(entry, placements) in batch {
        entry.validate()?;
        if entry.state != JournalState::Prepared
            || entry.revision != 0
            || entry.created_at != entry.updated_at
            || placements.len() != entry.placements.len()
            || placements
                .iter()
                .map(|p| p.id)
                .collect::<std::collections::HashSet<_>>()
                .len()
                != placements.len()
        {
            return Err(conflict("invalid initial journal"));
        }
        let encoded_entry = serialize(entry)?;
        {
            let mut journals = transaction.open_table(TABLE_JOURNAL)?;
            if journals.get(entry.id.as_bytes().as_slice())?.is_some() {
                return Err(conflict("journal already exists"));
            }
            let mut records = transaction.open_table(TABLE_PLACEMENTS)?;
            for placement in placements {
                placement.validate()?;
                if placement.owner_account_id != entry.owner_account_id
                    || !entry.placements.contains(&placement.id)
                {
                    return Err(conflict("placement does not belong to journal"));
                }
                let existing = records
                    .get(placement.id.as_bytes().as_slice())?
                    .map(|v| deserialize::<PlacementRecord>(v.value()))
                    .transpose()?;
                match entry.kind {
                    JournalKind::Upload | JournalKind::Repair => {
                        if existing.is_some() || placement.state != PlacementState::Pending {
                            return Err(conflict("upload/repair requires fresh pending placement"));
                        }
                    }
                    JournalKind::Delete => {
                        let mut delete_index =
                            transaction.open_table(super::TABLE_PLACEMENT_DELETE_INDEX)?;
                        if delete_index
                            .get(placement.id.as_bytes().as_slice())?
                            .is_some()
                        {
                            return Err(conflict("placement already has a delete retry journal"));
                        }
                        delete_index.insert(
                            placement.id.as_bytes().as_slice(),
                            entry.id.as_bytes().as_slice(),
                        )?;
                        let existing =
                            existing.ok_or_else(|| conflict("delete placement is missing"))?;
                        existing.validate_update(placement)?;
                        if placement.state != PlacementState::DeletePending {
                            return Err(conflict("delete requires delete-pending placement"));
                        }
                        if existing.state == PlacementState::Committed
                            && let Some(host) = &existing.host
                            && let Some(bilateral_table) = bilateral_table.as_mut()
                        {
                            let size = existing
                                .receipt
                                .as_ref()
                                .map(|r| r.sealed_size)
                                .unwrap_or(existing.source_size + 72);
                            let committed_at = existing
                                .receipt
                                .as_ref()
                                .map(|r| r.stored_at)
                                .unwrap_or(existing.created_at);
                            let placement_age_secs = entry.updated_at.saturating_sub(committed_at);
                            let (_, delta) =
                                super::bilateral::update_bilateral_ledger_in_table_with_delta(
                                    bilateral_table,
                                    host.account_id,
                                    entry.updated_at,
                                    |l| {
                                        l.apply_owner_delete_severance(size, placement_age_secs);
                                    },
                                )?;
                            ledger_deltas.push(delta);
                            if seen_ledger_accounts.insert(host.account_id) {
                                dirty_keys.push(super::DirtyRecoveryKey::BilateralLedger(
                                    host.account_id,
                                ));
                            }
                        }
                    }
                }
                records.insert(
                    placement.id.as_bytes().as_slice(),
                    serialize(placement)?.as_slice(),
                )?;
                if matches!(entry.kind, JournalKind::Upload | JournalKind::Repair) {
                    transaction.open_table(TABLE_PLACEMENT_INDEX)?.insert(
                        super::backup_ops::placement_index_key(placement).as_slice(),
                        entry.id.as_bytes().as_slice(),
                    )?;
                }
            }
            journals.insert(entry.id.as_bytes().as_slice(), encoded_entry.as_slice())?;
        }
    }
    Ok(ledger_deltas)
}

fn validate_initial_journal_batch(
    batch: &[(&JournalEntry, &[PlacementRecord])],
) -> Result<(), MetadataError> {
    if batch.is_empty()
        || batch.len() > 64
        || batch.iter().map(|(_, rows)| rows.len()).sum::<usize>() > super::MAX_JOURNAL_PLACEMENTS
    {
        return Err(conflict("initial journal batch exceeds bounds"));
    }
    Ok(())
}

fn conflict(message: &str) -> MetadataError {
    MetadataError::JournalConflict(message.into())
}
