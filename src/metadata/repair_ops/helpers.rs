use super::*;

pub(in crate::metadata) fn check_claim(
    db: &MetadataDb,
    tx: &WriteTransaction,
    expected: &RepairClaim,
    admission: &crate::repair_runtime::RepairAdmission,
    now: u64,
) -> Result<RepairClaim, MetadataError> {
    expected.validate()?;
    if !admission.owns(&db.repair_runtime, expected.key)
        || admission.run() != expected.run
        || admission.id() != expected.admission
    {
        return Err(invalid("repair producer does not own claim"));
    }
    physical_backup(tx, expected.key)?;
    let claims = tx.open_table(TABLE_REPAIR_CLAIMS)?;
    let current: RepairClaim = deserialize(
        claims
            .get(key_bytes(expected.key).as_slice())?
            .ok_or_else(|| invalid("repair claim is missing"))?
            .value(),
    )?;
    if current != *expected || now < current.updated_at {
        return Err(invalid("stale repair claim or clock"));
    }
    Ok(current)
}

pub(in crate::metadata) fn load_state(
    tx: &WriteTransaction,
    key: RepairKey,
    now: u64,
) -> Result<StripeRepairState, MetadataError> {
    let table = tx.open_table(TABLE_STRIPE_REPAIR_STATE)?;
    let state = table
        .get(key_bytes(key).as_slice())?
        .map(|v| deserialize::<StripeRepairState>(v.value()))
        .transpose()?
        .unwrap_or_else(|| StripeRepairState::new(key, now));
    if state.key != key || now < state.updated_at {
        return Err(invalid("repair state key or clock mismatch"));
    }
    Ok(state)
}

pub(in crate::metadata) fn load_job(
    tx: &WriteTransaction,
    key: RepairKey,
) -> Result<PersistedRepairJob, MetadataError> {
    let jobs = tx.open_table(TABLE_REPAIR_JOBS)?;
    let job: PersistedRepairJob = deserialize(
        jobs.get(key_bytes(key).as_slice())?
            .ok_or_else(|| invalid("repair job is missing"))?
            .value(),
    )?;
    if job.key != key
        || tx
            .open_table(TABLE_REPAIR_DUE)?
            .get(due_key(&job).as_slice())?
            .is_none_or(|v| !v.value().is_empty())
    {
        return Err(invalid("repair job index mismatch"));
    }
    Ok(job)
}

pub(in crate::metadata) fn sync_job(
    tx: &WriteTransaction,
    state: &StripeRepairState,
    manual: bool,
    now: u64,
    policy: &RepairPolicy,
) -> Result<Option<PersistedRepairJob>, MetadataError> {
    let mut jobs = tx.open_table(TABLE_REPAIR_JOBS)?;
    let mut due = tx.open_table(TABLE_REPAIR_DUE)?;
    let bytes = key_bytes(state.key);
    let existing = jobs
        .get(bytes.as_slice())?
        .map(|v| deserialize::<PersistedRepairJob>(v.value()))
        .transpose()?;
    if let Some(old) = &existing {
        if old.key != state.key || now < old.updated_at {
            return Err(invalid("repair job key or clock mismatch"));
        }
        if due
            .get(due_key(old).as_slice())?
            .is_none_or(|v| !v.value().is_empty())
        {
            return Err(invalid("repair job due index is missing or invalid"));
        }
    }
    let claims = tx.open_table(TABLE_REPAIR_CLAIMS)?;
    let claim = claims
        .get(bytes.as_slice())?
        .map(|v| deserialize::<RepairClaim>(v.value()))
        .transpose()?;
    if claim.is_some() || crate::metadata::repair_plans::active_plan(tx, state.key)?.is_some() {
        let mut job = existing.ok_or_else(|| invalid("repair claim has no job"))?;
        if claim.as_ref().is_some_and(|c| c.key != state.key) {
            return Err(invalid("repair claim key mismatch"));
        }
        // A complete assessment can change policy history while work is owned.
        // It cannot erase that work or reset its lease/retry due time. An active
        // plan also survives claim release: prepared IDs still need reconciliation.
        // Manual intent
        // coalesces without invalidating the independent claim token/revision.
        if manual && !job.manual_requested {
            job.advance(now)?;
            job.manual_requested = true;
            jobs.insert(bytes.as_slice(), serialize(&job)?.as_slice())?;
        }
        return Ok(Some(job));
    }
    let manual = manual || existing.as_ref().is_some_and(|j| j.manual_requested);
    let automatic = state.automatic_due(now, policy).map_err(state_error)?;
    let next_due = if manual {
        Some(
            existing
                .as_ref()
                .filter(|j| j.manual_requested)
                .map_or(now, |j| j.due_at.min(now))
                .max(state.cooldown_until)
                .max(state.retry_at),
        )
    } else {
        automatic
    };
    if let Some(old) = &existing {
        due.remove(due_key(old).as_slice())?;
    }
    let Some(next_due) = next_due else {
        jobs.remove(bytes.as_slice())?;
        return Ok(None);
    };
    let mut job = existing.unwrap_or(PersistedRepairJob {
        key: state.key,
        revision: 0,
        created_at: now,
        updated_at: now,
        manual_requested: manual,
        condition: state
            .condition
            .unwrap_or(crate::metadata::repair_policy::RepairCondition::Healthy),
        due_at: next_due,
    });
    job.advance(now)?;
    job.manual_requested = manual;
    job.condition = state
        .condition
        .unwrap_or(crate::metadata::repair_policy::RepairCondition::Healthy);
    job.due_at = next_due;
    jobs.insert(bytes.as_slice(), serialize(&job)?.as_slice())?;
    due.insert(due_key(&job).as_slice(), &[] as &[u8])?;
    Ok(Some(job))
}

pub(in crate::metadata) fn physical_backup(
    tx: &WriteTransaction,
    key: RepairKey,
) -> Result<BackupIntent, MetadataError> {
    parse_key(&key_bytes(key))?;
    let deletions = tx.open_table(TABLE_BACKUP_DELETIONS)?;
    if let Some(marker) = deletions.get(&key_bytes(key)[..32])? {
        if marker.value().len() != 8 {
            return Err(invalid("invalid backup deletion marker"));
        }
        return Err(MetadataError::InvalidState(
            "backup deletion excludes repair".into(),
        ));
    }
    let files = tx.open_table(TABLE_FILES)?;
    let intents = tx.open_table(TABLE_BACKUP_INTENTS)?;
    let manifest: FileManifest = deserialize(
        files
            .get(key.file.as_bytes().as_slice())?
            .ok_or_else(|| invalid("repair physical file is missing"))?
            .value(),
    )?;
    let backup: BackupIntent = deserialize(
        intents
            .get(key.file.as_bytes().as_slice())?
            .ok_or_else(|| invalid("repair backup intent is missing"))?
            .value(),
    )?;
    if manifest.id != key.file
        || backup.file_id != key.file
        || backup.file_version_id != key.version
        || manifest.size != backup.source_size
        || manifest.content_hash != backup.source_hash
        || manifest.profile != backup.profile
        || manifest.nonce != backup.nonce
        || key.stripe >= backup.profile.stripe_count(backup.source_size)?
    {
        return Err(invalid("repair physical source binding mismatch"));
    }
    match manifest.storage {
        FileStorage::Direct => {}
        FileStorage::PackData => {
            let packs = tx.open_table(TABLE_PACKS)?;
            let pack: crate::packs::PackRecord = deserialize(
                packs
                    .get(key.file.as_bytes().as_slice())?
                    .ok_or_else(|| invalid("repair pack is missing"))?
                    .value(),
            )?;
            if pack.id != key.file
                || pack.pack_version != key.version
                || pack.owner != backup.owner_account_id
                || pack.size != backup.source_size
                || pack.source_hash != backup.source_hash
                || pack.state != crate::packs::PackState::Committed
                || pack.live_members.is_empty()
            {
                return Err(invalid("repair pack is not live"));
            }
        }
        FileStorage::Packed { .. } => {
            return Err(invalid("repair key must identify physical pack"));
        }
    }
    Ok(backup)
}

pub(in crate::metadata) fn live_rows(
    tx: &WriteTransaction,
    key: RepairKey,
    backup: &BackupIntent,
) -> Result<Vec<PlacementRecord>, MetadataError> {
    let index = tx.open_table(TABLE_PLACEMENT_INDEX)?;
    let rows = tx.open_table(TABLE_PLACEMENTS)?;
    let journals = tx.open_table(TABLE_JOURNAL)?;
    let max_encoded = crate::vault::encoded_length_bound(
        backup
            .profile
            .stripe_length(backup.source_size, key.stripe)?,
    ) as u64;
    let mut low = [0; 74];
    let mut high = [255; 74];
    low[..16].copy_from_slice(key.file.as_bytes());
    low[16..32].copy_from_slice(key.version.as_bytes());
    low[32..40].copy_from_slice(&(key.stripe as u64).to_be_bytes());
    high[..40].copy_from_slice(&low[..40]);
    let mut current = Vec::new();
    let mut expected_shard_size: Option<u64> = None;
    let mut scanned = 0;
    for entry in index.range(low.as_slice()..=high.as_slice())? {
        scanned += 1;
        if scanned > MAX_JOURNAL_PLACEMENTS {
            return Err(invalid("repair placement index exceeds bounds"));
        }
        let (index_key, journal_id) = entry?;
        if index_key.value().len() != 74 || journal_id.value().len() != 16 {
            return Err(invalid("invalid repair placement index"));
        }
        let row: PlacementRecord = deserialize(
            rows.get(&index_key.value()[42..])?
                .ok_or_else(|| invalid("repair indexed placement missing"))?
                .value(),
        )?;
        row.validate()?;
        if row.source_size == 0
            || row
                .source_size
                .saturating_sub(1)
                .saturating_mul(crate::config::ERASURE_K as u64)
                >= max_encoded
        {
            return Err(invalid("repair encoded length exceeds recorded profile"));
        }
        let journal: JournalEntry = deserialize(
            journals
                .get(journal_id.value())?
                .ok_or_else(|| invalid("repair indexed journal missing"))?
                .value(),
        )?;
        journal.validate()?;
        if index_key.value() != crate::metadata::backup_ops::placement_index_key(&row)
            || journal_id.value() != journal.id.as_bytes()
            || journal.owner_account_id != backup.owner_account_id
            || row.owner_account_id != backup.owner_account_id
            || !journal.placements.contains(&row.id)
            || !matches!(journal.kind, JournalKind::Upload | JournalKind::Repair)
            || row.shard_index >= 14
        {
            return Err(invalid("repair indexed source binding mismatch"));
        }
        if journal.state != JournalState::Committed || row.state != PlacementState::Committed {
            continue;
        }
        if row.source_hash == [0u8; 32] {
            return Err(invalid("repair source hash missing"));
        }
        if let Some(expected) = expected_shard_size {
            if row.source_size != expected {
                return Err(invalid("repair shard length mismatch"));
            }
        } else {
            expected_shard_size = Some(row.source_size);
        }
        current.push(row);
    }
    if current.is_empty() {
        return Err(invalid("no committed repair placements found"));
    }
    Ok(current)
}
