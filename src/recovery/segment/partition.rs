use super::*;

/// Compresses and encrypts one immutable `SegmentPayload`.
pub fn seal_segment(
    payload: &SegmentPayload,
    kind: CapsuleSegmentKind,
    segment_id: Uuid,
    sequence: u64,
    account: &AccountKeys,
) -> Result<SealedSegment, RecoveryError> {
    if payload.format_version != ROOT_BODY_VERSION || segment_id.is_nil() {
        return Err(RecoveryError::InvalidBackup(
            "Invalid segment format version or segment_id".into(),
        ));
    }
    let plaintext = postcard_encode(payload)?;
    let plaintext_blake3 = *blake3::hash(&plaintext).as_bytes();
    let compressed = zstd::encode_all(plaintext.as_slice(), 3)
        .map_err(|e| RecoveryError::EncryptionError(e.to_string()))?;

    let mut nonce = [0u8; 24];
    getrandom::fill(&mut nonce)
        .map_err(|e| RecoveryError::EncryptionError(format!("RNG failed: {e}")))?;

    let key = derive_segment_key(account);
    let aad = segment_aad(
        account.account_id(),
        segment_id,
        kind,
        sequence,
        &plaintext_blake3,
    );
    let cipher = XChaCha20Poly1305::new_from_slice(&*key)
        .map_err(|e| RecoveryError::EncryptionError(e.to_string()))?;
    let ciphertext = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: compressed.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|e| RecoveryError::EncryptionError(e.to_string()))?;

    Ok(SealedSegment {
        segment_id,
        kind,
        sequence,
        plaintext_blake3,
        nonce,
        ciphertext,
    })
}

/// Decrypts, decompresses, verifies `plaintext_blake3`, and deserializes one `SegmentPayload`.
pub fn unseal_segment(
    segment_ref: &CapsuleSegmentRef,
    ciphertext: &[u8],
    account: &AccountKeys,
) -> Result<SegmentPayload, RecoveryError> {
    if ciphertext.len() as u64 != segment_ref.compressed_len {
        return Err(RecoveryError::InvalidBackup(
            "Reconstructed segment length mismatch".into(),
        ));
    }
    let key = derive_segment_key(account);
    let aad = segment_aad(
        account.account_id(),
        segment_ref.segment_id,
        segment_ref.kind,
        segment_ref.sequence,
        &segment_ref.plaintext_blake3,
    );
    let cipher = XChaCha20Poly1305::new_from_slice(&*key)
        .map_err(|e| RecoveryError::DecryptionError(e.to_string()))?;
    let compressed = cipher
        .decrypt(
            &XNonce::from(segment_ref.nonce),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|e| RecoveryError::DecryptionError(e.to_string()))?;

    let plaintext = zstd_decompress_bounded(&compressed, MAX_SEGMENT_UNCOMPRESSED_BYTES)?;
    if *blake3::hash(&plaintext).as_bytes() != segment_ref.plaintext_blake3 {
        return Err(RecoveryError::InvalidBackup(
            "Segment plaintext BLAKE3 verification failed".into(),
        ));
    }
    let payload: SegmentPayload = postcard_decode(&plaintext)?;
    if payload.format_version != ROOT_BODY_VERSION {
        return Err(RecoveryError::InvalidBackup(
            "Unsupported segment payload version".into(),
        ));
    }
    Ok(payload)
}

/// Helper builder that partitions catalog entities into segments targeting `target_compressed_bytes`.
struct SegmentPartitioner<'a> {
    all_hosts: &'a [CapsuleHostEntry],
    target_compressed: usize,
    segments: Vec<SegmentPayload>,
    current: SegmentPayload,
    local_hosts: HashMap<u16, u16>,
    est_raw_bytes: usize,
    raw_since_probe: usize,
}

impl<'a> SegmentPartitioner<'a> {
    fn new(all_hosts: &'a [CapsuleHostEntry], target_compressed: usize) -> Self {
        Self {
            all_hosts,
            target_compressed: target_compressed.max(16 * 1024),
            segments: Vec::new(),
            current: SegmentPayload::empty(),
            local_hosts: HashMap::new(),
            est_raw_bytes: 64,
            raw_since_probe: 0,
        }
    }

    fn is_current_empty(&self) -> bool {
        self.current.files.is_empty()
            && self.current.packs.is_empty()
            && self.current.compact_stripes.is_empty()
            && self.current.placements.is_empty()
            && self.current.revocations.is_empty()
            && self.current.bilateral_ledgers.is_empty()
    }

    fn intern_host(&mut self, global_idx: u16) -> Result<u16, RecoveryError> {
        if let Some(&local) = self.local_hosts.get(&global_idx) {
            return Ok(local);
        }
        let host = self
            .all_hosts
            .get(global_idx as usize)
            .ok_or_else(|| RecoveryError::InvalidBackup("Host index out of bounds".into()))?
            .clone();
        let next = u16::try_from(self.current.hosts.len())
            .map_err(|_| RecoveryError::InvalidBackup("Segment host table overflow".into()))?;
        self.current.hosts.push(host);
        self.local_hosts.insert(global_idx, next);
        self.add_bytes(160);
        Ok(next)
    }

    fn flush(&mut self) {
        if self.is_current_empty() {
            return;
        }
        let finished = std::mem::replace(&mut self.current, SegmentPayload::empty());
        self.segments.push(finished);
        self.local_hosts.clear();
        self.est_raw_bytes = 64;
        self.raw_since_probe = 0;
    }

    fn add_bytes(&mut self, approx_bytes: usize) {
        self.est_raw_bytes += approx_bytes;
        self.raw_since_probe += approx_bytes;
    }

    fn maybe_flush(&mut self) -> Result<(), RecoveryError> {
        if self.is_current_empty() {
            return Ok(());
        }
        let probe_floor = (self.target_compressed * 3) / 4;
        let probe_step = (self.target_compressed / 8).max(4096);
        if self.est_raw_bytes < probe_floor || self.raw_since_probe < probe_step {
            return Ok(());
        }
        self.raw_since_probe = 0;
        let encoded = postcard_encode(&self.current)?;
        let compressed = zstd::encode_all(encoded.as_slice(), 3)
            .map_err(|e| RecoveryError::EncryptionError(e.to_string()))?;
        if compressed.len() >= (self.target_compressed * 7) / 8 {
            self.flush();
        }
        Ok(())
    }

    fn finish(mut self) -> Vec<SegmentPayload> {
        self.flush();
        if self.segments.is_empty() {
            self.segments.push(SegmentPayload::empty());
        }
        self.segments
    }
}

/// Converts a `PlacementRecord` into `SegmentPlacementItem`, registering its host locally.
pub(crate) fn placement_to_segment_item(
    p: &PlacementRecord,
    hosts: &mut Vec<CapsuleHostEntry>,
    host_map: &mut HashMap<(AccountId, Vec<u8>), u16>,
) -> Result<SegmentPlacementItem, RecoveryError> {
    let host_index = if let Some(ref host) = p.host {
        let key = (host.account_id, host.device_peer_id.clone());
        if let Some(&idx) = host_map.get(&key) {
            Some(idx)
        } else {
            let next = u16::try_from(hosts.len())
                .map_err(|_| RecoveryError::InvalidBackup("Segment host table overflow".into()))?;
            hosts.push(CapsuleHostEntry {
                host: host.clone(),
                storage_recipient_public_key: p.storage_recipient_public_key,
            });
            host_map.insert(key, next);
            Some(next)
        }
    } else {
        None
    };

    Ok(SegmentPlacementItem {
        id: p.id,
        owner_account_id: p.owner_account_id,
        file_id: p.file_id,
        file_version_id: p.file_version_id,
        chunk_index: p.chunk_index,
        shard_index: p.shard_index,
        source_size: p.source_size,
        source_hash: p.source_hash,
        storage_recipient_public_key: p.storage_recipient_public_key,
        host_index,
        state: p.state,
        receipt: p.receipt.clone(),
        created_at: p.created_at,
        updated_at: p.updated_at,
    })
}

/// Partitions a full catalog snapshot into bounded immutable `Base` segments.
pub fn partition_payload_into_segments(
    payload: &RecoveryCapsulePayload,
    ledgers: &[BilateralAccountLedger],
    target_compressed_bytes: usize,
) -> Result<Vec<SegmentPayload>, RecoveryError> {
    let compact = payload.to_compact();
    let mut builder = SegmentPartitioner::new(&compact.hosts, target_compressed_bytes);

    for entry in compact.files {
        builder.add_bytes(160 + entry.manifest.name.len());
        builder.current.files.push(entry.manifest);
        builder.maybe_flush()?;
    }

    for pack in compact.packs {
        builder.add_bytes(96 + pack.member_ids.len() * 32);
        builder.current.packs.push(pack);
        builder.maybe_flush()?;
    }

    for mut stripe in compact.stripes {
        for shard in &mut stripe.shards {
            shard.host_index = builder.intern_host(shard.host_index)?;
        }
        let receipt_bytes: usize = stripe
            .shards
            .iter()
            .map(|s| if s.receipt.is_some() { 420 } else { 52 })
            .sum();
        builder.add_bytes(160 + receipt_bytes);
        builder.current.compact_stripes.push(stripe);
        builder.maybe_flush()?;
    }

    if !compact.legacy_placements.is_empty() {
        let mut legacy_host_map = HashMap::new();
        for p in compact.legacy_placements {
            let item =
                placement_to_segment_item(&p, &mut builder.current.hosts, &mut legacy_host_map)?;
            builder.add_bytes(if item.receipt.is_some() { 580 } else { 180 });
            builder.current.placements.push(item);
            builder.maybe_flush()?;
        }
    }

    for rev in compact.revocations {
        builder.add_bytes(180 + rev.peer_id.len());
        builder.current.revocations.push(rev);
        builder.maybe_flush()?;
    }

    for ledger in ledgers {
        builder.add_bytes(104);
        builder.current.bilateral_ledgers.push(ledger.clone());
        builder.maybe_flush()?;
    }

    Ok(builder.finish())
}

/// Folds ordered `Base` + `Delta` segments into a single deduplicated recovery snapshot.
pub fn merge_segments_to_payload(
    owner: AccountId,
    segments: &[SegmentPayload],
) -> Result<(RecoveryCapsulePayload, Vec<BilateralAccountLedger>), RecoveryError> {
    let mut files: BTreeMap<Uuid, FileManifest> = BTreeMap::new();
    let mut packs: BTreeMap<Uuid, PackRecord> = BTreeMap::new();
    let mut placements: HashMap<PlacementId, PlacementRecord> = HashMap::new();
    let mut revocations: BTreeMap<(AccountId, String), DeviceRevocation> = BTreeMap::new();
    let mut ledgers: BTreeMap<AccountId, BilateralAccountLedger> = BTreeMap::new();

    for seg in segments {
        for f in &seg.files {
            files.insert(f.id, f.clone());
        }
        for id in &seg.deleted_files {
            files.remove(id);
        }

        for pack in &seg.packs {
            packs.insert(pack.id, pack.clone());
        }
        for pid in &seg.deleted_packs {
            packs.remove(pid);
        }

        for cs in &seg.compact_stripes {
            for shard in &cs.shards {
                let host_entry = seg.hosts.get(shard.host_index as usize).ok_or_else(|| {
                    RecoveryError::InvalidBackup("Invalid host_index in segment".into())
                })?;
                let rec = PlacementRecord {
                    id: shard.placement_id,
                    owner_account_id: owner,
                    file_id: cs.file_id,
                    file_version_id: cs.file_version_id,
                    chunk_index: cs.chunk_index,
                    shard_index: shard.shard_index as u16,
                    source_size: cs.source_size,
                    source_hash: shard.source_hash,
                    storage_recipient_public_key: host_entry.storage_recipient_public_key,
                    host: Some(host_entry.host.clone()),
                    state: PlacementState::Committed,
                    receipt: shard.receipt.clone(),
                    created_at: cs.stored_at,
                    updated_at: cs.stored_at,
                };
                placements.insert(rec.id, rec);
            }
        }

        for item in &seg.placements {
            let host = match item.host_index {
                Some(idx) => {
                    let h = seg.hosts.get(idx as usize).ok_or_else(|| {
                        RecoveryError::InvalidBackup("Invalid segment host_index".into())
                    })?;
                    Some(h.host.clone())
                }
                None => None,
            };
            placements.insert(
                item.id,
                PlacementRecord {
                    id: item.id,
                    owner_account_id: item.owner_account_id,
                    file_id: item.file_id,
                    file_version_id: item.file_version_id,
                    chunk_index: item.chunk_index,
                    shard_index: item.shard_index,
                    source_size: item.source_size,
                    source_hash: item.source_hash,
                    storage_recipient_public_key: item.storage_recipient_public_key,
                    host,
                    state: item.state,
                    receipt: item.receipt.clone(),
                    created_at: item.created_at,
                    updated_at: item.updated_at,
                },
            );
        }
        for pid in &seg.deleted_placements {
            placements.remove(pid);
        }

        for rev in &seg.revocations {
            revocations.insert((rev.account_id, rev.peer_id.clone()), rev.clone());
        }
        for ledger in &seg.bilateral_ledgers {
            ledgers.insert(ledger.remote_account, ledger.clone());
        }
    }

    let payload = RecoveryCapsulePayload::new(
        files
            .into_values()
            .map(|manifest| CapsuleFileEntry { manifest })
            .collect(),
        packs.into_values().collect(),
        placements.into_values().collect(),
        Vec::new(),
        revocations.into_values().collect(),
    );

    Ok((payload, ledgers.into_values().collect()))
}
