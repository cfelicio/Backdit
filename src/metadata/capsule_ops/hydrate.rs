use super::*;
use crate::metadata::{HostedPlacementRecord, HostedPlacementState, TABLE_HOST_PLACEMENTS};

impl MetadataDb {
    /// Hydrates a restored RecoveryCapsule into local schema 10 tables inside a single atomic write transaction.
    ///
    /// If deserialization fails or process terminates mid-restore, the transaction rolls back cleanly
    /// without leaving orphan or half-populated schema 10 tables (Constraint 4).
    pub fn hydrate_recovery_capsule(
        &self,
        payload: &RecoveryCapsulePayload,
    ) -> Result<(), MetadataError> {
        self.hydrate_recovery_capsule_with_segments(payload, &[], None, None)
    }

    /// Atomically hydrates a restored catalog snapshot plus bilateral ledgers into Schema 15.
    pub fn hydrate_recovery_capsule_with_ledgers(
        &self,
        payload: &RecoveryCapsulePayload,
        explicit_ledgers: &[BilateralAccountLedger],
    ) -> Result<(), MetadataError> {
        self.hydrate_recovery_capsule_with_segments(payload, explicit_ledgers, None, None)
    }

    /// Atomically hydrates a restored catalog snapshot, historical ledgers, and optional
    /// root segment accounting + canonical capsule header digest for post-restore chain continuity.
    pub fn hydrate_recovery_capsule_with_segments(
        &self,
        payload: &RecoveryCapsulePayload,
        explicit_ledgers: &[BilateralAccountLedger],
        root_body: Option<&RecoveryRootBody>,
        restored_capsule_hash: Option<[u8; 32]>,
    ) -> Result<(), MetadataError> {
        payload
            .validate()
            .map_err(|e| MetadataError::InvalidRecord(e.to_string()))?;

        let mut txn = self.begin_write_critical()?;
        txn.set_durability(Durability::Immediate)?;

        let tombstoned: HashSet<Uuid> = payload.tombstones.iter().map(|ts| ts.file_id).collect();

        // 1. Files & Manifests
        {
            let mut manifests = txn.open_table(TABLE_FILES)?;

            for entry in &payload.files {
                let manifest = &entry.manifest;
                if tombstoned.contains(&manifest.id) {
                    continue;
                }
                manifests.insert(
                    manifest.id.as_bytes().as_slice(),
                    serialize(manifest)?.as_slice(),
                )?;
            }
        }

        // 2. Restore Pack records & Member mappings
        crate::metadata::pack_ops::restore_pack_records(&txn, &payload.packs)?;

        // 3. Placements, Journals & Placement Indexes (key-sorted batch writes avoid B-tree page splits)
        {
            let mut grouped: HashMap<(Uuid, Uuid, u64), Vec<&PlacementRecord>> = HashMap::new();
            for p in &payload.placements {
                grouped
                    .entry((p.file_id, p.file_version_id, p.chunk_index))
                    .or_default()
                    .push(p);
            }

            let mut journal_entries: Vec<([u8; 16], Vec<u8>)> = Vec::with_capacity(grouped.len());
            let mut placement_entries: Vec<([u8; 32], &PlacementRecord)> =
                Vec::with_capacity(payload.placements.len());
            let mut index_entries: Vec<([u8; 74], [u8; 16])> =
                Vec::with_capacity(payload.placements.len());

            for ((file_id, version_id, chunk_index), list) in grouped {
                let placement_ids: Vec<PlacementId> = list.iter().map(|p| p.id).collect();
                let hash = Sha256::digest(
                    format!("backdit-restore:{file_id}:{version_id}:{chunk_index}").as_bytes(),
                );
                let jid_bytes: [u8; 16] = crate::common::bytes::read_array::<16>(&hash, 0)
                    .ok_or_else(|| {
                        MetadataError::InvalidRecord("sha256 digest shorter than 16 bytes".into())
                    })?;
                let journal_id = Uuid::from_bytes(jid_bytes);
                let journal = JournalEntry {
                    id: journal_id,
                    owner_account_id: list[0].owner_account_id,
                    kind: JournalKind::Upload,
                    state: JournalState::Committed,
                    revision: 1,
                    placements: placement_ids,
                    created_at: list[0].created_at,
                    updated_at: list[0].created_at,
                };
                journal_entries.push((jid_bytes, serialize(&journal)?));

                for &placement in &list {
                    placement_entries.push((*placement.id.as_bytes(), placement));
                    index_entries.push((
                        crate::metadata::backup_ops::placement_index_key(placement),
                        jid_bytes,
                    ));
                }
            }

            journal_entries.sort_unstable_by_key(|a| a.0);
            {
                let mut journal_table = txn.open_table(TABLE_JOURNAL)?;
                for (jid, bytes) in &journal_entries {
                    journal_table.insert(jid.as_slice(), bytes.as_slice())?;
                }
            }
            drop(journal_entries);

            placement_entries.sort_unstable_by_key(|a| a.0);
            {
                let mut placements_table = txn.open_table(TABLE_PLACEMENTS)?;
                for (pid, placement) in &placement_entries {
                    placements_table.insert(pid.as_slice(), serialize(*placement)?.as_slice())?;
                }
            }
            drop(placement_entries);

            index_entries.sort_unstable_by_key(|a| a.0);
            {
                let mut index_table = txn.open_table(TABLE_PLACEMENT_INDEX)?;
                for (k, jid) in &index_entries {
                    index_table.insert(k.as_slice(), jid.as_slice())?;
                }
            }
            drop(index_entries);
        }

        // 4. Device Revocations
        {
            let mut revocations_table = txn.open_table(TABLE_DEVICE_REVOCATIONS)?;
            for rev in &payload.revocations {
                let key = crate::metadata::host_placement::revocation_key(rev)?;
                revocations_table.insert(key.as_slice(), serialize(rev)?.as_slice())?;
            }
        }

        // 5. Bilateral Ledger Reconstruction (Constraint 5) + explicit historical ledgers + root segment accounting
        {
            let mut actual_hosted: HashMap<AccountId, u64> = HashMap::new();
            {
                let host_table = txn.open_table(TABLE_HOST_PLACEMENTS)?;
                for entry in host_table.iter()? {
                    let (_, val) = entry?;
                    if let Ok(rec) = deserialize::<HostedPlacementRecord>(val.value())
                        && rec.state == HostedPlacementState::Committed
                    {
                        *actual_hosted
                            .entry(rec.receipt.owner_account_id)
                            .or_default() += rec.receipt.sealed_size;
                    }
                }
            }

            let mut bilateral_table = txn.open_table(TABLE_BILATERAL_LEDGER)?;
            let mut file_usage: HashMap<AccountId, u64> = HashMap::new();
            for p in &payload.placements {
                if p.state == PlacementState::Committed
                    && let Some(host) = &p.host
                {
                    let size = p
                        .receipt
                        .as_ref()
                        .map(|r| r.sealed_size)
                        .unwrap_or(p.source_size + 72);
                    *file_usage.entry(host.account_id).or_default() += size;
                }
            }

            let mut segment_usage: HashMap<AccountId, u64> = HashMap::new();
            let mut restored_retiring: Vec<RetiringSegmentPlacement> = Vec::new();
            let mut seen_seg_pids = HashSet::new();
            if let Some(root) = root_body {
                for seg in &root.segments {
                    for pref in &seg.placements {
                        if let Some(dir_entry) = root.host_directory.get(pref.host_idx as usize)
                            && seen_seg_pids.insert(pref.placement_id)
                        {
                            *segment_usage.entry(dir_entry.account_id).or_default() +=
                                seg.shard_sealed_size;
                            restored_retiring.push(RetiringSegmentPlacement {
                                placement_id: pref.placement_id,
                                host: PlacementHost {
                                    account_id: dir_entry.account_id,
                                    device_peer_id: dir_entry.device_peer_id.clone(),
                                    addresses: dir_entry.address_hints.clone(),
                                },
                                sealed_size: seg.shard_sealed_size,
                            });
                        }
                    }
                }
            }

            let now = crate::common::time::unix_timestamp().unwrap_or(0);
            let mut touched_accounts: HashSet<AccountId> = HashSet::new();
            touched_accounts.extend(file_usage.keys().copied());
            touched_accounts.extend(segment_usage.keys().copied());
            touched_accounts.extend(actual_hosted.keys().copied());
            for l in explicit_ledgers {
                touched_accounts.insert(l.remote_account);
            }
            let explicit_by_account: HashMap<AccountId, &BilateralAccountLedger> = explicit_ledgers
                .iter()
                .map(|l| (l.remote_account, l))
                .collect();

            for account in touched_accounts {
                let key = account.as_bytes().as_slice();
                let mut ledger = match bilateral_table.get(key)? {
                    Some(val) => deserialize::<BilateralAccountLedger>(val.value())?,
                    None => {
                        let mut hydrated = explicit_by_account
                            .get(&account)
                            .map(|l| (*l).clone())
                            .unwrap_or_else(|| BilateralAccountLedger::new(account, now));
                        hydrated.last_accrual_timestamp = now;
                        hydrated
                    }
                };
                if let Some(remote_ledger) = explicit_by_account.get(&account) {
                    ledger.total_bytes_served = ledger
                        .total_bytes_served
                        .max(remote_ledger.total_bytes_served);
                    ledger.total_bytes_received = ledger
                        .total_bytes_received
                        .max(remote_ledger.total_bytes_received);
                    if ledger.balance_byte_seconds == 0 {
                        ledger.balance_byte_seconds = remote_ledger.balance_byte_seconds;
                    }
                }
                // Only credit locally hosted shards present on this device's disk so a clean
                // restored node never accrues phantom hosting credit or bootstrap debt.
                ledger.bytes_hosted_for_peer = actual_hosted.get(&account).copied().unwrap_or(0);
                let expected_stored = file_usage
                    .get(&account)
                    .copied()
                    .unwrap_or(0)
                    .saturating_add(segment_usage.get(&account).copied().unwrap_or(0));
                if root_body.is_some() {
                    ledger.bytes_stored_by_peer = expected_stored;
                } else {
                    let remote_stored = explicit_by_account
                        .get(&account)
                        .map(|l| l.bytes_stored_by_peer)
                        .unwrap_or(0);
                    ledger.bytes_stored_by_peer = expected_stored.max(remote_stored);
                }
                ledger.recompute_bootstrap_debt();
                ledger.updated_at = ledger.updated_at.max(now);
                bilateral_table.insert(key, serialize(&ledger)?.as_slice())?;
            }

            if let Some(root) = root_body {
                let restored_state = LocalRecoveryState {
                    published_root: Some(root.clone()),
                    active_segments: Vec::new(),
                    retiring_placements: restored_retiring,
                    staged_segments: Vec::new(),
                    unconfirmed_staged_placements: Vec::new(),
                    accounted_segment_bytes_by_host: segment_usage,
                    last_published_sequence: root.sequence,
                    last_published_capsule_hash: restored_capsule_hash,
                };
                let framed = encode_local_recovery_state(&restored_state)?;
                let mut metrics_table = txn.open_table(TABLE_STORAGE_METRICS)?;
                metrics_table.insert(RECOVERY_STATE_KEY, framed.as_slice())?;
                metrics_table.insert(
                    b"recovery_capsule_last_published_seq".as_slice(),
                    root.sequence.to_be_bytes().as_slice(),
                )?;
                for dir in &root.host_directory {
                    let _ = crate::metadata::bilateral::upsert_partner_route_hint_in_table(
                        &mut metrics_table,
                        dir.account_id,
                        &dir.device_peer_id,
                        &dir.address_hints,
                        now,
                    );
                }
            }
        }

        // 6. Synthesize BackupIntents for restored active files/packs so download/repair/Sentinel work on clean machines
        {
            let mut intents_table = txn.open_table(TABLE_BACKUP_INTENTS)?;
            let mut file_placement_info: HashMap<Uuid, (AccountId, Uuid, HashSet<AccountId>)> =
                HashMap::new();
            for p in &payload.placements {
                if p.state != PlacementState::Committed {
                    continue;
                }
                let entry = file_placement_info
                    .entry(p.file_id)
                    .or_insert_with(|| (p.owner_account_id, p.file_version_id, HashSet::new()));
                if let Some(host) = &p.host {
                    entry.2.insert(host.account_id);
                }
            }
            let packs_by_id: HashMap<Uuid, &crate::packs::PackRecord> =
                payload.packs.iter().map(|p| (p.id, p)).collect();

            for entry in &payload.files {
                let m = &entry.manifest;
                if tombstoned.contains(&m.id)
                    || matches!(m.storage, FileStorage::Packed { .. })
                    || intents_table.get(m.id.as_bytes().as_slice())?.is_some()
                {
                    continue;
                }
                if let Some((owner_account_id, file_version_id, unique_hosts)) =
                    file_placement_info.get(&m.id)
                {
                    let pack = packs_by_id.get(&m.id);
                    let source_size = pack.map(|p| p.size).unwrap_or(m.size);
                    let source_hash = pack.map(|p| p.source_hash).unwrap_or(m.content_hash);
                    let policy = if unique_hosts.len() >= crate::config::TOTAL_SHARDS {
                        crate::metadata::BackupPolicy::IndependentHosts
                    } else {
                        crate::metadata::BackupPolicy::DegradedPrivate
                    };
                    let intent = crate::metadata::BackupIntent {
                        file_id: m.id,
                        file_version_id: *file_version_id,
                        owner_account_id: *owner_account_id,
                        source_size,
                        source_hash,
                        nonce: m.nonce,
                        profile: m.profile,
                        policy,
                        created_at: m.created_at,
                    };
                    if intent.validate().is_ok() {
                        intents_table
                            .insert(m.id.as_bytes().as_slice(), serialize(&intent)?.as_slice())?;
                    }
                }
            }
        }

        let commit_token = self.summary_counters.begin_commit();
        txn.commit()?;
        self.summary_counters.invalidate_commit(commit_token);
        Ok(())
    }

    /// Serializes local committed manifests, packs, placements, and revocations into a RecoveryCapsulePayload.
    pub fn export_recovery_payload(&self) -> Result<RecoveryCapsulePayload, MetadataError> {
        let txn = self.db.begin_read()?;

        let mut files = Vec::new();
        {
            let table = txn.open_table(TABLE_FILES)?;
            for row in table.iter()? {
                let (_, val) = row?;
                let manifest: FileManifest = deserialize(val.value())?;
                files.push(CapsuleFileEntry { manifest });
            }
        }

        let mut packs = Vec::new();
        {
            let table = txn.open_table(TABLE_PACKS)?;
            for row in table.iter()? {
                let (_, val) = row?;
                let pack: crate::packs::PackRecord = deserialize(val.value())?;
                packs.push(pack);
            }
        }

        let mut placements = Vec::new();
        {
            let table = txn.open_table(TABLE_PLACEMENTS)?;
            for row in table.iter()? {
                let (_, val) = row?;
                let placement: PlacementRecord = deserialize(val.value())?;
                if placement.state == PlacementState::Committed {
                    placements.push(placement);
                }
            }
        }

        let mut revocations = Vec::new();
        {
            let table = txn.open_table(TABLE_DEVICE_REVOCATIONS)?;
            for row in table.iter()? {
                let (_, val) = row?;
                let rev: crate::device::DeviceRevocation = deserialize(val.value())?;
                revocations.push(rev);
            }
        }

        Ok(RecoveryCapsulePayload::new(
            files,
            packs,
            placements,
            Vec::new(),
            revocations,
        ))
    }

    /// Exports the full catalog snapshot plus bilateral ledgers along with the consistent
    /// `rec:dirty_gen` watermark captured in the same read transaction.
    pub fn export_recovery_snapshot_with_gen(
        &self,
    ) -> Result<(u64, RecoveryCapsulePayload, Vec<BilateralAccountLedger>), MetadataError> {
        let txn = self.db.begin_read()?;
        let dirty_gen = {
            let table = txn.open_table(TABLE_STORAGE_METRICS)?;
            table
                .get(RECOVERY_DIRTY_GEN_KEY)?
                .and_then(|v| {
                    let bytes: [u8; 8] = v.value().try_into().ok()?;
                    Some(u64::from_be_bytes(bytes))
                })
                .unwrap_or(0)
        };

        let mut ledgers = Vec::new();
        {
            let table = txn.open_table(TABLE_BILATERAL_LEDGER)?;
            for row in table.iter()? {
                let (_, val) = row?;
                ledgers.push(deserialize::<BilateralAccountLedger>(val.value())?);
            }
        }
        drop(txn);

        let payload = self.export_recovery_payload()?;
        Ok((dirty_gen, payload, ledgers))
    }

    /// Collects only the metadata items touched in `rec:dirty:*` into a compact `SegmentPayload`.
    /// Returns `None` if no granular dirty keys are present.
    pub fn build_recovery_delta_with_gen(
        &self,
    ) -> Result<Option<(u64, SegmentPayload)>, MetadataError> {
        let txn = self.db.begin_read()?;
        let metrics_table = txn.open_table(TABLE_STORAGE_METRICS)?;
        let snapshot_gen = metrics_table
            .get(RECOVERY_DIRTY_GEN_KEY)?
            .and_then(|v| {
                let bytes: [u8; 8] = v.value().try_into().ok()?;
                Some(u64::from_be_bytes(bytes))
            })
            .unwrap_or(0);

        let mut dirty_keys = Vec::new();
        for entry in metrics_table.range(RECOVERY_DIRTY_PREFIX..RECOVERY_DIRTY_END)? {
            let (k, _) = entry?;
            let suffix = k
                .value()
                .strip_prefix(RECOVERY_DIRTY_PREFIX)
                .ok_or_else(|| MetadataError::InvalidRecord("bad dirty key prefix".into()))?;
            dirty_keys.push(DirtyRecoveryKey::decode_suffix(suffix)?);
        }
        if dirty_keys.is_empty() {
            return Ok(None);
        }

        let files_table = txn.open_table(TABLE_FILES)?;
        let packs_table = txn.open_table(TABLE_PACKS)?;
        let placements_table = txn.open_table(TABLE_PLACEMENTS)?;
        let revocations_table = txn.open_table(TABLE_DEVICE_REVOCATIONS)?;
        let bilateral_table = txn.open_table(TABLE_BILATERAL_LEDGER)?;

        let mut delta = SegmentPayload::empty();
        let mut host_map = HashMap::new();

        for dk in dirty_keys {
            match dk {
                DirtyRecoveryKey::File(id) => {
                    if let Some(val) = files_table.get(id.as_bytes().as_slice())? {
                        delta.files.push(deserialize(val.value())?);
                    } else {
                        delta.deleted_files.push(id);
                    }
                }
                DirtyRecoveryKey::Pack(id) => {
                    if let Some(val) = packs_table.get(id.as_bytes().as_slice())? {
                        delta.packs.push(deserialize(val.value())?);
                    } else {
                        delta.deleted_packs.push(id);
                    }
                }
                DirtyRecoveryKey::Placement(id) => {
                    if let Some(val) = placements_table.get(id.as_bytes().as_slice())? {
                        let p: PlacementRecord = deserialize(val.value())?;
                        if p.state == PlacementState::Committed {
                            let item =
                                placement_to_segment_item(&p, &mut delta.hosts, &mut host_map)
                                    .map_err(|e| MetadataError::InvalidRecord(e.to_string()))?;
                            delta.placements.push(item);
                        } else {
                            delta.deleted_placements.push(id);
                        }
                    } else {
                        delta.deleted_placements.push(id);
                    }
                }
                DirtyRecoveryKey::DeviceRevocation(raw) => {
                    if let Some(val) = revocations_table.get(raw.as_slice())? {
                        delta.revocations.push(deserialize(val.value())?);
                    }
                }
                DirtyRecoveryKey::BilateralLedger(acc) => {
                    if let Some(val) = bilateral_table.get(acc.as_bytes().as_slice())? {
                        delta.bilateral_ledgers.push(deserialize(val.value())?);
                    }
                }
            }
        }

        Ok(Some((snapshot_gen, delta)))
    }

    /// Reads the locally persisted two-tier Recovery Capsule publication state.
    pub fn load_local_recovery_state(&self) -> Result<LocalRecoveryState, MetadataError> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(TABLE_STORAGE_METRICS)?;
        read_local_recovery_state_in_table(&table)
    }
}
