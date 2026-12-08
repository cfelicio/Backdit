//! File intent and placement indexes: no content-hash network routing.
use super::{
    envelope::{deserialize, serialize},
    *,
};
use redb::{Durability, ReadableDatabase, ReadableTable};
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

pub(crate) fn placement_index_key(row: &PlacementRecord) -> [u8; 74] {
    let mut key = [0; 74];
    key[..16].copy_from_slice(row.file_id.as_bytes());
    key[16..32].copy_from_slice(row.file_version_id.as_bytes());
    key[32..40].copy_from_slice(&row.chunk_index.to_be_bytes());
    key[40..42].copy_from_slice(&row.shard_index.to_be_bytes());
    key[42..].copy_from_slice(row.id.as_bytes());
    key
}
pub(crate) fn chunk_bounds(file: Uuid, version: Uuid, chunk: u64) -> ([u8; 74], [u8; 74]) {
    let mut low = [0; 74];
    let mut high = [255; 74];
    low[..16].copy_from_slice(file.as_bytes());
    low[16..32].copy_from_slice(version.as_bytes());
    low[32..40].copy_from_slice(&chunk.to_be_bytes());
    high[..40].copy_from_slice(&low[..40]);
    (low, high)
}
fn invalid(message: &str) -> MetadataError {
    MetadataError::InvalidRecord(message.into())
}

pub(crate) fn pending_backup_intent_key(file: Uuid, version: Uuid) -> [u8; 32] {
    let mut key = [0u8; 32];
    key[..16].copy_from_slice(file.as_bytes());
    key[16..32].copy_from_slice(version.as_bytes());
    key
}

fn pending_backup_intent_bounds(file: Uuid) -> ([u8; 32], [u8; 32]) {
    let mut low = [0u8; 32];
    let mut high = [255u8; 32];
    low[..16].copy_from_slice(file.as_bytes());
    high[..16].copy_from_slice(file.as_bytes());
    (low, high)
}

impl MetadataDb {
    pub fn delete_journal_for_placement(
        &self,
        id: PlacementId,
    ) -> Result<Option<Uuid>, MetadataError> {
        let transaction = self.db.begin_read()?;
        let table = transaction.open_table(TABLE_PLACEMENT_DELETE_INDEX)?;
        let journal_id = table
            .get(id.as_bytes().as_slice())?
            .map(|value| {
                Uuid::from_slice(value.value()).map_err(|_| invalid("invalid delete index journal"))
            })
            .transpose()?;
        if let Some(journal_id) = journal_id {
            let entry = self
                .get_journal(journal_id)?
                .ok_or_else(|| invalid("delete index journal is missing"))?;
            if entry.kind != JournalKind::Delete || !entry.placements.contains(&id) {
                return Err(invalid("delete index binding mismatch"));
            }
        }
        Ok(journal_id)
    }
    pub fn begin_backup(
        &self,
        intent: &BackupIntent,
        transfer: &TransferProgress,
    ) -> Result<(), MetadataError> {
        self.begin_backup_with_pack(intent, transfer, None)
    }
    pub fn begin_backup_with_pack(
        &self,
        intent: &BackupIntent,
        transfer: &TransferProgress,
        pack: Option<&crate::packs::PackRecord>,
    ) -> Result<(), MetadataError> {
        intent.validate()?;
        let hash_matches = if intent.source_hash == [0u8; 32] {
            transfer.content_hash.is_none() || transfer.content_hash == Some([0u8; 32])
        } else {
            transfer.content_hash == Some(intent.source_hash)
        };
        if transfer.direction != TransferDirection::Upload
            || transfer.status != TransferStatus::InProgress
            || transfer.file_id != Some(intent.file_id)
            || transfer.file_size != intent.source_size
            || transfer.total_chunks != intent.profile.stripe_count(intent.source_size)?
            || transfer.nonce != Some(intent.nonce)
            || !hash_matches
            || transfer.chunks_completed != 0
            || transfer.bytes_transferred != 0
        {
            return Err(invalid("transfer differs from prepared backup intent"));
        }
        let mut transaction = self.begin_write_critical()?;
        transaction.set_durability(Durability::Immediate)?;
        if let Some(pack) = pack {
            super::pack_ops::prepare_pack(&transaction, pack, intent)?;
        }
        {
            let mut intents = transaction.open_table(TABLE_BACKUP_INTENTS)?;
            let mut transfers = transaction.open_table(TABLE_TRANSFERS)?;
            let existing_file: Option<FileManifest> = {
                let files = transaction.open_table(TABLE_FILES)?;
                files
                    .get(intent.file_id.as_bytes().as_slice())?
                    .map(|v| deserialize(v.value()))
                    .transpose()?
            };
            let intent_exists = intents.get(intent.file_id.as_bytes().as_slice())?.is_some();
            if let Some(ref existing) = existing_file {
                if matches!(
                    existing.storage,
                    FileStorage::Packed { .. } | FileStorage::PackData
                ) {
                    return Err(invalid("cannot overwrite packed or pack-data files"));
                }
                let (low, high) = pending_backup_intent_bounds(intent.file_id);
                if intents
                    .range(low.as_slice()..=high.as_slice())?
                    .next()
                    .is_some()
                {
                    return Err(invalid("overwrite backup intent already in progress"));
                }
            } else if intent_exists {
                return Err(invalid("backup intent already exists"));
            }
            if transfers.get(transfer.id.as_bytes().as_slice())?.is_some() {
                return Err(invalid("backup intent or transfer already exists"));
            }
            if existing_file.is_some() {
                let pending_key = pending_backup_intent_key(intent.file_id, intent.file_version_id);
                intents.insert(pending_key.as_slice(), serialize(intent)?.as_slice())?;
            } else {
                intents.insert(
                    intent.file_id.as_bytes().as_slice(),
                    serialize(intent)?.as_slice(),
                )?;
            }
            transfers.insert(
                transfer.id.as_bytes().as_slice(),
                serialize(transfer)?.as_slice(),
            )?;
        }
        transaction.commit()?;
        Ok(())
    }
    pub fn get_backup_intent(&self, file: Uuid) -> Result<Option<BackupIntent>, MetadataError> {
        let transaction = self.db.begin_read()?;
        let table = transaction.open_table(TABLE_BACKUP_INTENTS)?;
        let intent = table
            .get(file.as_bytes().as_slice())?
            .map(|v| deserialize::<BackupIntent>(v.value()))
            .transpose()?;
        if let Some(intent) = &intent {
            intent.validate()?;
            if intent.file_id != file {
                return Err(invalid("backup intent key mismatch"));
            }
        }
        Ok(intent)
    }

    /// Return any staged in-progress overwrite `BackupIntent` for `file`, leaving the
    /// committed `V1` intent untouched at `TABLE_BACKUP_INTENTS[file_id]`.
    pub fn get_pending_backup_intent(
        &self,
        file: Uuid,
    ) -> Result<Option<BackupIntent>, MetadataError> {
        let transaction = self.db.begin_read()?;
        let table = transaction.open_table(TABLE_BACKUP_INTENTS)?;
        let (low, high) = pending_backup_intent_bounds(file);
        for entry in table.range(low.as_slice()..=high.as_slice())? {
            let (key, value) = entry?;
            if key.value().len() != 32 {
                continue;
            }
            let intent: BackupIntent = deserialize(value.value())?;
            intent.validate()?;
            if intent.file_id != file {
                return Err(invalid("pending backup intent key mismatch"));
            }
            return Ok(Some(intent));
        }
        Ok(None)
    }

    /// Remove a staged in-progress overwrite `BackupIntent` and its stripe-hash/fingerprint keys.
    pub fn clear_pending_backup_intent(
        &self,
        file: Uuid,
        version: Uuid,
        chunks: u32,
    ) -> Result<(), MetadataError> {
        let mut transaction = self.begin_write_critical()?;
        transaction.set_durability(Durability::Immediate)?;
        {
            let mut intents = transaction.open_table(TABLE_BACKUP_INTENTS)?;
            let key = pending_backup_intent_key(file, version);
            intents.remove(key.as_slice())?;
            let mut stripe_hashes = transaction.open_table(TABLE_BACKUP_STRIPE_HASHES)?;
            let fp_key = backup_fingerprint_key(file, version);
            stripe_hashes.remove(fp_key.as_slice())?;
            for chunk in 0..chunks {
                let sh_key = backup_stripe_hash_key(file, version, chunk);
                stripe_hashes.remove(sh_key.as_slice())?;
            }
        }
        transaction.commit()?;
        Ok(())
    }

    /// Enumerate all committed owner placements indexed in `TABLE_PLACEMENT_INDEX`
    /// that carry a host binding and signed receipt.
    pub fn list_committed_placements_for_audit(
        &self,
    ) -> Result<Vec<PlacementRecord>, MetadataError> {
        let transaction = self.db.begin_read()?;
        let index = transaction.open_table(TABLE_PLACEMENT_INDEX)?;
        let rows = transaction.open_table(TABLE_PLACEMENTS)?;
        let journals = transaction.open_table(TABLE_JOURNAL)?;
        let mut seen = HashSet::new();
        let mut result = Vec::new();
        for entry in index.iter()? {
            let (key, value) = entry?;
            if key.value().len() != 74 {
                continue;
            }
            let Ok(id_bytes) = <[u8; 32]>::try_from(&key.value()[42..]) else {
                continue;
            };
            let id = PlacementId::from_bytes(id_bytes);
            if !seen.insert(id) {
                continue;
            }
            let Ok(journal_id) = Uuid::from_slice(value.value()) else {
                continue;
            };
            let Some(row_val) = rows.get(id.as_bytes().as_slice())? else {
                continue;
            };
            let row: PlacementRecord = deserialize(row_val.value())?;
            let Some(journal_val) = journals.get(journal_id.as_bytes().as_slice())? else {
                continue;
            };
            let journal: JournalEntry = deserialize(journal_val.value())?;
            if journal.state == JournalState::Committed
                && row.state == PlacementState::Committed
                && row.receipt.is_some()
                && row.host.is_some()
            {
                row.validate()?;
                result.push(row);
            }
        }
        Ok(result)
    }

    /// Aggregate committed remote placements per host `device_peer_id` -> `(shards_hosted, bytes_hosted)`.
    pub fn list_remote_hosts_placement_summary(
        &self,
    ) -> Result<HashMap<Vec<u8>, (u64, u64)>, MetadataError> {
        let transaction = self.db.begin_read()?;
        let rows = transaction.open_table(TABLE_PLACEMENTS)?;
        let mut per_peer: HashMap<Vec<u8>, (u64, u64)> = HashMap::new();
        for entry in rows.iter()? {
            let (_, val) = entry?;
            let row: PlacementRecord = deserialize(val.value())?;
            if row.state != PlacementState::Committed {
                continue;
            }
            let Some(host) = row.host else {
                continue;
            };
            let bytes = row
                .receipt
                .as_ref()
                .map(|r| r.sealed_size)
                .unwrap_or(row.source_size + 72);
            let slot = per_peer.entry(host.device_peer_id).or_insert((0, 0));
            slot.0 = slot.0.saturating_add(1);
            slot.1 = slot.1.saturating_add(bytes);
        }
        Ok(per_peer)
    }

    pub fn placements_for_chunk(
        &self,
        file: Uuid,
        version: Uuid,
        chunk: u64,
    ) -> Result<Vec<(JournalEntry, PlacementRecord)>, MetadataError> {
        let transaction = self.db.begin_read()?;
        let index = transaction.open_table(TABLE_PLACEMENT_INDEX)?;
        let rows = transaction.open_table(TABLE_PLACEMENTS)?;
        let journals = transaction.open_table(TABLE_JOURNAL)?;
        let (low, high) = chunk_bounds(file, version, chunk);
        let mut result = Vec::new();
        for entry in index.range(low.as_slice()..=high.as_slice())? {
            if result.len() >= MAX_JOURNAL_PLACEMENTS {
                return Err(invalid("chunk placement index exceeds limits"));
            }
            let (key, value) = entry?;
            if key.value().len() != 74 {
                return Err(invalid("invalid placement index key"));
            }
            let id = PlacementId::from_bytes(
                key.value()[42..]
                    .try_into()
                    .map_err(|_| invalid("invalid index placement"))?,
            );
            let journal_id =
                Uuid::from_slice(value.value()).map_err(|_| invalid("invalid index journal"))?;
            let row: PlacementRecord = deserialize(
                rows.get(id.as_bytes().as_slice())?
                    .ok_or_else(|| invalid("index placement is missing"))?
                    .value(),
            )?;
            let journal: JournalEntry = deserialize(
                journals
                    .get(journal_id.as_bytes().as_slice())?
                    .ok_or_else(|| invalid("index journal is missing"))?
                    .value(),
            )?;
            row.validate()?;
            journal.validate()?;
            if key.value() != placement_index_key(&row)
                || journal.id != journal_id
                || journal.owner_account_id != row.owner_account_id
                || !journal.placements.contains(&row.id)
                || !matches!(journal.kind, JournalKind::Upload | JournalKind::Repair)
            {
                return Err(invalid("placement index binding mismatch"));
            }
            result.push((journal, row));
        }
        Ok(result)
    }

    /// Validate transformed chunk bounds before RPC.
    pub fn prepare_backup_chunk(
        &self,
        file: Uuid,
        chunk: u32,
        hashes: &[[u8; 32]],
        data_len: usize,
    ) -> Result<(), MetadataError> {
        let intent = match self.get_pending_backup_intent(file)? {
            Some(pending) => pending,
            None => self
                .get_backup_intent(file)?
                .ok_or_else(|| invalid("backup intent is missing"))?,
        };
        if chunk as u64 >= intent.profile.stripe_count(intent.source_size)? as u64
            || hashes.len() != crate::config::TOTAL_SHARDS
            || data_len == 0
            || data_len
                > crate::vault::encoded_length_bound(
                    intent.profile.stripe_length(intent.source_size, chunk)?,
                )
        {
            return Err(invalid("invalid backup chunk binding"));
        }
        Ok(())
    }

    /// Placement validation and manifest/progress publication share writer ownership.
    pub fn finish_backup(
        &self,
        manifest: &FileManifest,
        transfer: &TransferProgress,
    ) -> Result<(), MetadataError> {
        self.finish_backup_with_pack(manifest, transfer, None)
    }
    pub fn finish_backup_with_pack(
        &self,
        manifest: &FileManifest,
        transfer: &TransferProgress,
        members: Option<&[FileManifest]>,
    ) -> Result<(), MetadataError> {
        let _ = self.finish_backup_with_pack_returning_superseded(manifest, transfer, members)?;
        Ok(())
    }
    pub fn finish_backup_with_pack_returning_superseded(
        &self,
        manifest: &FileManifest,
        transfer: &TransferProgress,
        members: Option<&[FileManifest]>,
    ) -> Result<Option<BackupIntent>, MetadataError> {
        let pending_intent = self.get_pending_backup_intent(manifest.id)?;
        let is_overwrite = pending_intent.is_some();
        let mut intent = match pending_intent {
            Some(pending) => pending,
            None => self
                .get_backup_intent(manifest.id)?
                .ok_or_else(|| invalid("backup intent is missing"))?,
        };
        let hash_matches = if intent.source_hash == [0u8; 32] {
            transfer.content_hash == Some(manifest.content_hash)
        } else {
            manifest.content_hash == intent.source_hash
                && transfer.content_hash == Some(intent.source_hash)
        };
        if manifest.profile != intent.profile
            || (members.is_some() != (manifest.storage == FileStorage::PackData))
            || matches!(manifest.storage, FileStorage::Packed { .. })
            || manifest.size != intent.source_size
            || !hash_matches
            || manifest.nonce != intent.nonce
            || transfer.file_id != Some(manifest.id)
            || transfer.status != TransferStatus::Completed
            || transfer.direction != TransferDirection::Upload
            || transfer.file_size != intent.source_size
            || transfer.total_chunks != intent.profile.stripe_count(intent.source_size)?
            || transfer.bytes_transferred != intent.source_size
            || transfer.chunks_completed as u64
                != intent.profile.stripe_count(intent.source_size)? as u64
        {
            return Err(invalid("completed backup differs from original intent"));
        }
        // Reader queries see the last committed snapshot. Holding the writer
        // prevents other placement transitions before publication commits.
        let mut transaction = self.begin_write_critical()?;
        transaction.set_durability(Durability::Immediate)?;
        for chunk in 0..transfer.chunks_completed {
            let placements =
                self.placements_for_chunk(manifest.id, intent.file_version_id, chunk as u64)?;
            let mut graph = vec![Vec::new(); crate::config::TOTAL_SHARDS];
            for (journal, row) in placements {
                if row.state != PlacementState::Committed
                    || journal.state != JournalState::Committed
                {
                    continue;
                }
                let shard = row.shard_index as usize;
                if row.owner_account_id != intent.owner_account_id
                    || shard >= crate::config::TOTAL_SHARDS
                    || row.source_hash == [0u8; 32]
                    || row.receipt.is_none()
                {
                    return Err(invalid("committed placement differs from backup"));
                }
                if let Some(host) = row.host {
                    graph[shard].push(host.account_id);
                }
            }
            let complete = graph.iter().all(|hosts| !hosts.is_empty());
            if !complete
                || (intent.policy == BackupPolicy::IndependentHosts
                    && independent_shard_hosts(&graph) != crate::config::TOTAL_SHARDS)
            {
                return Err(invalid(
                    "backup lacks its required verified host placements",
                ));
            }
        }
        let (old_main, superseded_intent): (Option<FileManifest>, Option<BackupIntent>) = {
            let mut files_table = transaction.open_table(TABLE_FILES)?;
            let old = files_table
                .get(manifest.id.as_bytes().as_slice())?
                .map(|v| deserialize(v.value()))
                .transpose()?;
            files_table.insert(
                manifest.id.as_bytes().as_slice(),
                serialize(manifest)?.as_slice(),
            )?;
            let mut intents_table = transaction.open_table(TABLE_BACKUP_INTENTS)?;
            let prior_intent = if is_overwrite {
                intents_table
                    .get(intent.file_id.as_bytes().as_slice())?
                    .map(|v| deserialize::<BackupIntent>(v.value()))
                    .transpose()?
            } else {
                None
            };
            if intent.source_hash == [0u8; 32] {
                intent.source_hash = manifest.content_hash;
            }
            if is_overwrite || prior_intent.is_none() {
                intents_table.insert(
                    intent.file_id.as_bytes().as_slice(),
                    serialize(&intent)?.as_slice(),
                )?;
            }
            if is_overwrite {
                let pending_key = pending_backup_intent_key(intent.file_id, intent.file_version_id);
                intents_table.remove(pending_key.as_slice())?;
            }
            {
                let mut stripe_hashes = transaction.open_table(TABLE_BACKUP_STRIPE_HASHES)?;
                let fp_key = backup_fingerprint_key(intent.file_id, intent.file_version_id);
                stripe_hashes.remove(fp_key.as_slice())?;
                for chunk in 0..transfer.chunks_completed {
                    let sh_key =
                        backup_stripe_hash_key(intent.file_id, intent.file_version_id, chunk);
                    stripe_hashes.remove(sh_key.as_slice())?;
                }
            }
            transaction.open_table(TABLE_TRANSFERS)?.insert(
                transfer.id.as_bytes().as_slice(),
                serialize(transfer)?.as_slice(),
            )?;
            (old, prior_intent)
        };
        if let Some(members) = members {
            super::pack_ops::publish_pack(&transaction, manifest, members)?;
        }
        super::upload_ops::publish_source_completions(&transaction, manifest, transfer)?;
        let mut dirty_keys = vec![super::DirtyRecoveryKey::File(manifest.id)];
        if let Some(members) = members {
            dirty_keys.push(super::DirtyRecoveryKey::Pack(manifest.id));
            dirty_keys.extend(members.iter().map(|m| super::DirtyRecoveryKey::File(m.id)));
        }
        let mut ledger_deltas = Vec::new();
        if let Some(ref prior) = superseded_intent {
            // Purge stale V1 repair jobs without marking file_id in TABLE_BACKUP_DELETIONS
            // (V2 is live and must remain repairable).
            super::repair_ops::purge_repair_jobs_for_version(
                &transaction,
                prior.file_id,
                prior.file_version_id,
            )?;
            // Durably prepare JournalKind::Delete entries for every committed V1 placement inside
            // this same Immediate transaction so Sentinel::reap_pending_deletes guarantees
            // retirement even across a crash or Phase 2 network error.
            let mut low = [0u8; 74];
            let mut high = [u8::MAX; 74];
            low[..16].copy_from_slice(prior.file_id.as_bytes());
            low[16..32].copy_from_slice(prior.file_version_id.as_bytes());
            high[..16].copy_from_slice(prior.file_id.as_bytes());
            high[16..32].copy_from_slice(prior.file_version_id.as_bytes());
            let mut v1_placements = Vec::new();
            let mut seen_pids = HashSet::new();
            {
                let index_table = transaction.open_table(TABLE_PLACEMENT_INDEX)?;
                let placements_table = transaction.open_table(TABLE_PLACEMENTS)?;
                for item in index_table.range(low.as_slice()..=high.as_slice())? {
                    let (key, _) = item?;
                    if key.value().len() != 74 {
                        return Err(invalid("invalid placement index key"));
                    }
                    let pid = PlacementId::from_bytes(
                        key.value()[42..]
                            .try_into()
                            .map_err(|_| invalid("invalid placement id in index"))?,
                    );
                    if !seen_pids.insert(pid) {
                        continue;
                    }
                    if let Some(raw) = placements_table.get(pid.as_bytes().as_slice())? {
                        let row: PlacementRecord = deserialize(raw.value())?;
                        if row.state == PlacementState::Committed && row.receipt.is_some() {
                            v1_placements.push(row);
                        }
                    }
                }
            }
            if !v1_placements.is_empty() {
                let now_ts = crate::common::time::unix_timestamp()
                    .unwrap_or(transfer.updated_at)
                    .max(transfer.updated_at);
                let mut prepared_entries: Vec<(super::JournalEntry, [PlacementRecord; 1])> =
                    Vec::with_capacity(v1_placements.len());
                for mut row in v1_placements {
                    let ts = now_ts.max(row.updated_at);
                    row.state = PlacementState::DeletePending;
                    row.updated_at = ts;
                    dirty_keys.push(super::DirtyRecoveryKey::Placement(row.id));
                    let entry = super::JournalEntry {
                        id: Uuid::new_v4(),
                        owner_account_id: row.owner_account_id,
                        kind: super::JournalKind::Delete,
                        state: super::JournalState::Prepared,
                        revision: 0,
                        placements: vec![row.id],
                        created_at: ts,
                        updated_at: ts,
                    };
                    prepared_entries.push((entry, [row]));
                }
                let batch: Vec<(&super::JournalEntry, &[PlacementRecord])> = prepared_entries
                    .iter()
                    .map(|(e, p)| (e, p.as_slice()))
                    .collect();
                ledger_deltas = super::journal_ops::prepare_journals_in_transaction_with_deltas(
                    &transaction,
                    &batch,
                    &mut dirty_keys,
                )?;
            }
        }
        super::capsule_ops::record_dirty_keys_in_txn(&transaction, &dirty_keys)?;
        let commit_token = self.summary_counters.begin_commit();
        transaction.commit()?;
        let had_ledger_deltas = !ledger_deltas.is_empty();
        self.summary_counters
            .finish_commit(commit_token, |counters| {
                counters.apply_file_upsert(old_main.as_ref(), manifest);
                if let Some(members) = members {
                    for member in members {
                        counters.apply_file_upsert(None, member);
                    }
                }
                for delta in ledger_deltas {
                    counters.apply_ledger_delta(delta);
                }
            });
        if had_ledger_deltas {
            self.bump_summary_epoch();
        }
        Ok(superseded_intent)
    }

    pub fn set_backup_source_fingerprint(
        &self,
        file: Uuid,
        version: Uuid,
        fingerprint: &super::SourceFingerprint,
    ) -> Result<(), MetadataError> {
        let key = backup_fingerprint_key(file, version);
        let bytes = serialize(fingerprint)?;
        let write_txn = self.begin_write_critical()?;
        {
            let mut table = write_txn.open_table(TABLE_BACKUP_STRIPE_HASHES)?;
            table.insert(key.as_slice(), bytes.as_slice())?;
        }
        write_txn.commit()?;
        Ok(())
    }

    pub fn get_backup_source_fingerprint(
        &self,
        file: Uuid,
        version: Uuid,
    ) -> Result<Option<super::SourceFingerprint>, MetadataError> {
        let key = backup_fingerprint_key(file, version);
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(TABLE_BACKUP_STRIPE_HASHES)?;
        table
            .get(key.as_slice())?
            .map(|v| deserialize(v.value()))
            .transpose()
    }

    /// Atomically persist a stripe's SHA-256 digest alongside the transfer checkpoint.
    pub fn record_backup_stripe_commit(
        &self,
        file: Uuid,
        version: Uuid,
        chunk: u32,
        stripe_hash: [u8; 32],
        transfer: &TransferProgress,
    ) -> Result<(), MetadataError> {
        let sh_key = backup_stripe_hash_key(file, version, chunk);
        let transfer_bytes = serialize(transfer)?;
        let write_txn = self.begin_write_critical()?;
        {
            let mut stripe_hashes = write_txn.open_table(TABLE_BACKUP_STRIPE_HASHES)?;
            stripe_hashes.insert(sh_key.as_slice(), stripe_hash.as_slice())?;
            let mut transfers = write_txn.open_table(TABLE_TRANSFERS)?;
            transfers.insert(transfer.id.as_bytes().as_slice(), transfer_bytes.as_slice())?;
        }
        write_txn.commit()?;
        Ok(())
    }

    /// Load ordered per-stripe SHA-256 digests for `0..total_chunks`.
    pub fn list_backup_stripe_hashes(
        &self,
        file: Uuid,
        version: Uuid,
        total_chunks: u32,
    ) -> Result<Vec<[u8; 32]>, MetadataError> {
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(TABLE_BACKUP_STRIPE_HASHES)?;
        let mut hashes = Vec::with_capacity(total_chunks as usize);
        for chunk in 0..total_chunks {
            let key = backup_stripe_hash_key(file, version, chunk);
            let value = table
                .get(key.as_slice())?
                .ok_or_else(|| invalid("missing persisted stripe hash for backup completion"))?;
            let bytes: [u8; 32] = value
                .value()
                .try_into()
                .map_err(|_| invalid("invalid persisted stripe hash length"))?;
            hashes.push(bytes);
        }
        Ok(hashes)
    }
}

fn backup_fingerprint_key(file: Uuid, version: Uuid) -> [u8; 34] {
    let mut key = [0u8; 34];
    key[0..2].copy_from_slice(b"fp");
    key[2..18].copy_from_slice(file.as_bytes());
    key[18..34].copy_from_slice(version.as_bytes());
    key
}

fn backup_stripe_hash_key(file: Uuid, version: Uuid, chunk: u32) -> [u8; 38] {
    let mut key = [0u8; 38];
    key[0..2].copy_from_slice(b"sh");
    key[2..18].copy_from_slice(file.as_bytes());
    key[18..34].copy_from_slice(version.as_bytes());
    key[34..38].copy_from_slice(&chunk.to_be_bytes());
    key
}

/// Maximum matching: one host account supplies at most one failure domain.
pub fn independent_shard_hosts(graph: &[Vec<crate::account::AccountId>]) -> usize {
    fn assign(
        shard: usize,
        graph: &[Vec<crate::account::AccountId>],
        visited: &mut HashSet<crate::account::AccountId>,
        matches: &mut HashMap<crate::account::AccountId, usize>,
    ) -> bool {
        for host in &graph[shard] {
            if !visited.insert(*host) {
                continue;
            }
            let previous = matches.get(host).copied();
            if previous.is_none_or(|previous| assign(previous, graph, visited, matches)) {
                matches.insert(*host, shard);
                return true;
            }
        }
        false
    }
    let mut matches = HashMap::new();
    for shard in 0..graph.len() {
        assign(shard, graph, &mut HashSet::new(), &mut matches);
    }
    matches.len()
}

#[cfg(test)]
mod overwrite_intent_tests {
    use super::*;

    fn make_intent(file_id: Uuid, version: Uuid, nonce_byte: u8) -> BackupIntent {
        let keys = crate::account::AccountKeys::from_mnemonic(
            &bip39::Mnemonic::parse(
                "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            )
            .unwrap(),
        )
        .unwrap();
        BackupIntent {
            file_id,
            file_version_id: version,
            owner_account_id: keys.account_id(),
            source_size: 1024,
            source_hash: [nonce_byte; 32],
            nonce: [nonce_byte; 24],
            profile: StripeProfile::new(64).unwrap(),
            policy: BackupPolicy::IndependentHosts,
            created_at: 1_700_000_000,
        }
    }

    fn make_transfer(intent: &BackupIntent) -> TransferProgress {
        TransferProgress {
            id: Uuid::new_v4(),
            file_id: Some(intent.file_id),
            direction: TransferDirection::Upload,
            status: TransferStatus::InProgress,
            file_name: "doc.bin".into(),
            file_size: intent.source_size,
            total_chunks: 1,
            chunks_completed: 0,
            bytes_transferred: 0,
            started_at: 1_700_000_000,
            updated_at: 1_700_000_000,
            error: None,
            source_path: None,
            nonce: Some(intent.nonce),
            content_hash: Some(intent.source_hash),
        }
    }

    #[test]
    fn staged_overwrite_preserves_committed_v1_intent_and_rejects_packed_targets() {
        let db = MetadataDb::open_in_memory(&crate::config::MetadataConfig::default()).unwrap();
        let file_id = Uuid::new_v4();
        let v1 = Uuid::new_v4();
        let v2 = Uuid::new_v4();
        let intent_v1 = make_intent(file_id, v1, 0x11);
        let transfer_v1 = make_transfer(&intent_v1);
        db.begin_backup(&intent_v1, &transfer_v1).unwrap();
        db.put_file(&FileManifest {
            storage: FileStorage::Direct,
            profile: StripeProfile::new(64).unwrap(),
            id: file_id,
            name: "doc.bin".into(),
            size: 1024,
            content_hash: [0x11; 32],
            nonce: [0x11; 24],
            merkle_root: [0; 32],
            created_at: 1_700_000_000,
            expires_at: None,
        })
        .unwrap();

        // Beginning an overwrite must stage V2 separately and leave committed V1 untouched.
        let intent_v2 = make_intent(file_id, v2, 0x22);
        let transfer_v2 = make_transfer(&intent_v2);
        db.begin_backup(&intent_v2, &transfer_v2).unwrap();
        assert_eq!(
            db.get_backup_intent(file_id)
                .unwrap()
                .unwrap()
                .file_version_id,
            v1
        );
        assert_eq!(
            db.get_pending_backup_intent(file_id)
                .unwrap()
                .unwrap()
                .file_version_id,
            v2
        );

        // Clearing the staged V2 overwrite leaves V1 intent and manifest completely intact.
        db.clear_pending_backup_intent(file_id, v2, 1).unwrap();
        assert!(db.get_pending_backup_intent(file_id).unwrap().is_none());
        assert_eq!(
            db.get_backup_intent(file_id)
                .unwrap()
                .unwrap()
                .file_version_id,
            v1
        );
        assert!(db.get_file(&file_id).is_ok());

        // Overwriting a Packed member must be rejected.
        let packed_id = Uuid::new_v4();
        db.put_file(&FileManifest {
            storage: FileStorage::Packed {
                pack_id: Uuid::new_v4(),
                pack_version: Uuid::new_v4(),
                member_version: Uuid::new_v4(),
                pack_size: 4096,
            },
            profile: StripeProfile::new(64).unwrap(),
            id: packed_id,
            name: "small.txt".into(),
            size: 100,
            content_hash: [0x33; 32],
            nonce: [0x33; 24],
            merkle_root: [0; 32],
            created_at: 1_700_000_000,
            expires_at: None,
        })
        .unwrap();
        let bad_intent = make_intent(packed_id, Uuid::new_v4(), 0x44);
        let bad_transfer = make_transfer(&bad_intent);
        assert!(db.begin_backup(&bad_intent, &bad_transfer).is_err());
    }

    #[test]
    fn overwrite_commit_prepares_durable_v1_delete_journals_and_purges_v1_repair_jobs() {
        let db = MetadataDb::open_in_memory(&crate::config::MetadataConfig::default()).unwrap();
        let file_id = Uuid::new_v4();
        let v1 = Uuid::new_v4();
        let v2 = Uuid::new_v4();
        let now = 1_700_000_000u64;
        let host_words = crate::identity::generate_mnemonic().unwrap();
        let host = crate::identity::IdentityBundle::from_mnemonic(&host_words, now - 100).unwrap();
        let host_peer = host.device_keypair().public().to_peer_id();
        let mut intent_v1 = make_intent(file_id, v1, 0x11);
        intent_v1.policy = BackupPolicy::DegradedAlpha;
        let mut transfer_v1 = make_transfer(&intent_v1);
        db.begin_backup(&intent_v1, &transfer_v1).unwrap();

        let v1_pid = PlacementId::random();
        let make_row = |pid: PlacementId, version: Uuid, shard: u16, ts: u64| {
            let binding = crate::metadata::ReceiptBinding {
                placement_id: pid,
                owner_account_id: intent_v1.owner_account_id,
                storage_recipient_public_key: [3u8; 32],
                source_size: 128,
                sealed_size: 200,
                sealed_root: [9u8; 32],
                sealed_audit_root: [10u8; 32],
                store_fingerprint: crate::metadata::placement_store_fingerprint(
                    pid,
                    intent_v1.owner_account_id,
                    [3u8; 32],
                    128,
                    [(shard as u8).wrapping_add(1); 32],
                ),
            };
            let receipt = crate::metadata::StorageReceipt::sign(
                binding,
                ts,
                host.certificate(),
                host.device_keypair(),
            )
            .unwrap();
            let pending = PlacementRecord {
                id: pid,
                owner_account_id: intent_v1.owner_account_id,
                file_id,
                file_version_id: version,
                chunk_index: 0,
                shard_index: shard,
                source_size: 128,
                source_hash: [(shard as u8).wrapping_add(1); 32],
                storage_recipient_public_key: [3u8; 32],
                host: None,
                state: PlacementState::Pending,
                receipt: None,
                created_at: ts,
                updated_at: ts,
            };
            let mut committed = pending.clone();
            committed.host = Some(PlacementHost {
                account_id: host.account().account_id(),
                device_peer_id: host_peer.to_bytes(),
                addresses: Vec::new(),
            });
            committed.state = PlacementState::Committed;
            committed.receipt = Some(receipt);
            (pending, committed)
        };

        // Commit V1 with 14 shards (one tracked explicitly as v1_pid) and queue a V1 repair job.
        for s in 0..crate::config::TOTAL_SHARDS as u16 {
            let pid = if s == 0 {
                v1_pid
            } else {
                PlacementId::random()
            };
            let (pending, committed) = make_row(pid, v1, s, now);
            let entry = JournalEntry {
                id: Uuid::new_v4(),
                owner_account_id: intent_v1.owner_account_id,
                kind: JournalKind::Upload,
                state: JournalState::Prepared,
                revision: 0,
                placements: vec![pid],
                created_at: now,
                updated_at: now,
            };
            db.begin_journal(&entry, &[pending]).unwrap();
            let entry = db
                .advance_journal(entry.id, 0, JournalState::Applying, now, &[])
                .unwrap();
            db.advance_journal(
                entry.id,
                entry.revision,
                JournalState::Committed,
                now,
                &[committed],
            )
            .unwrap();
        }
        transfer_v1.status = TransferStatus::Completed;
        transfer_v1.chunks_completed = 1;
        transfer_v1.bytes_transferred = 1024;
        let manifest_v1 = FileManifest {
            storage: FileStorage::Direct,
            profile: StripeProfile::new(64).unwrap(),
            id: file_id,
            name: "doc.bin".into(),
            size: 1024,
            content_hash: [0x11; 32],
            nonce: [0x11; 24],
            merkle_root: [0; 32],
            created_at: now,
            expires_at: None,
        };
        db.finish_backup(&manifest_v1, &transfer_v1).unwrap();
        let repair_key = crate::metadata::repair_policy::RepairKey {
            file: file_id,
            version: v1,
            stripe: 0,
        };
        db.request_manual_repair(
            repair_key,
            now,
            &crate::metadata::repair_policy::RepairPolicy::default(),
        )
        .unwrap();
        assert!(db.repair_job(repair_key).unwrap().is_some());

        // Stage and commit V2 overwrite.
        let mut intent_v2 = make_intent(file_id, v2, 0x22);
        intent_v2.policy = BackupPolicy::DegradedAlpha;
        let mut transfer_v2 = make_transfer(&intent_v2);
        db.begin_backup(&intent_v2, &transfer_v2).unwrap();
        for s in 0..crate::config::TOTAL_SHARDS as u16 {
            let pid = PlacementId::random();
            let (pending, committed) = make_row(pid, v2, s, now + 1);
            let entry = JournalEntry {
                id: Uuid::new_v4(),
                owner_account_id: intent_v2.owner_account_id,
                kind: JournalKind::Upload,
                state: JournalState::Prepared,
                revision: 0,
                placements: vec![pid],
                created_at: now + 1,
                updated_at: now + 1,
            };
            db.begin_journal(&entry, &[pending]).unwrap();
            let entry = db
                .advance_journal(entry.id, 0, JournalState::Applying, now + 1, &[])
                .unwrap();
            db.advance_journal(
                entry.id,
                entry.revision,
                JournalState::Committed,
                now + 1,
                &[committed],
            )
            .unwrap();
        }
        transfer_v2.status = TransferStatus::Completed;
        transfer_v2.chunks_completed = 1;
        transfer_v2.bytes_transferred = 1024;
        transfer_v2.updated_at = now + 2;
        let manifest_v2 = FileManifest {
            content_hash: [0x22; 32],
            nonce: [0x22; 24],
            ..manifest_v1
        };
        let superseded = db
            .finish_backup_with_pack_returning_superseded(&manifest_v2, &transfer_v2, None)
            .unwrap()
            .expect("superseded V1 intent");
        assert_eq!(superseded.file_version_id, v1);

        // V1 placements must already be DeletePending with durable JournalKind::Delete entries,
        // V1 repair jobs must be purged, and file_id must NOT be marked deleting so V2 stays live.
        assert_eq!(
            db.get_placement(v1_pid).unwrap().unwrap().state,
            PlacementState::DeletePending
        );
        assert!(db.delete_journal_for_placement(v1_pid).unwrap().is_some());
        let unfinished_deletes: Vec<_> = db
            .unfinished_journals()
            .unwrap()
            .into_iter()
            .filter(|e| e.kind == JournalKind::Delete && !e.state.is_terminal())
            .collect();
        assert_eq!(unfinished_deletes.len(), crate::config::TOTAL_SHARDS);
        assert!(db.repair_job(repair_key).unwrap().is_none());
        assert!(!db.is_backup_deleting(file_id).unwrap());
    }
}
