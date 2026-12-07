use super::*;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryCapsulePayload {
    pub version: u32,
    pub files: Vec<CapsuleFileEntry>,
    pub packs: Vec<PackRecord>,
    pub placements: Vec<PlacementRecord>,
    pub tombstones: Vec<CapsuleTombstone>,
    pub revocations: Vec<DeviceRevocation>,
}

impl RecoveryCapsulePayload {
    /// Constructs a fresh payload with canonical version and active metadata.
    pub fn new(
        files: Vec<CapsuleFileEntry>,
        packs: Vec<PackRecord>,
        placements: Vec<PlacementRecord>,
        tombstones: Vec<CapsuleTombstone>,
        revocations: Vec<DeviceRevocation>,
    ) -> Self {
        Self {
            version: CAPSULE_VERSION,
            files,
            packs,
            placements,
            tombstones,
            revocations,
        }
    }

    /// Backwards-compatible constructor alias for tests and existing callers.
    pub fn legacy(
        files: Vec<CapsuleFileEntry>,
        packs: Vec<PackRecord>,
        placements: Vec<PlacementRecord>,
        tombstones: Vec<CapsuleTombstone>,
        revocations: Vec<DeviceRevocation>,
    ) -> Self {
        Self::new(files, packs, placements, tombstones, revocations)
    }

    /// Converts this payload into a deduplicated, compact payload suitable for 1 TiB capsule scaling.
    pub fn to_compact(&self) -> CompactRecoveryPayload {
        use std::collections::HashMap;
        let mut host_map: HashMap<(AccountId, &[u8]), u16> = HashMap::new();
        let mut hosts = Vec::new();
        let mut legacy_placements = Vec::new();

        // Group placements by (file_id, file_version_id, chunk_index) without cloning records.
        let mut stripe_map: HashMap<(Uuid, Uuid, u64), Vec<&PlacementRecord>> = HashMap::new();
        for p in &self.placements {
            if let Some(host) = &p.host {
                let key = (host.account_id, host.device_peer_id.as_slice());
                if let std::collections::hash_map::Entry::Vacant(e) = host_map.entry(key) {
                    let idx = hosts.len() as u16;
                    e.insert(idx);
                    hosts.push(CapsuleHostEntry {
                        host: host.clone(),
                        storage_recipient_public_key: p.storage_recipient_public_key,
                    });
                }
                stripe_map
                    .entry((p.file_id, p.file_version_id, p.chunk_index))
                    .or_default()
                    .push(p);
            } else {
                legacy_placements.push(p.clone());
            }
        }

        let mut stripes = Vec::with_capacity(stripe_map.len());
        for ((file_id, file_version_id, chunk_index), mut shard_placements) in stripe_map {
            shard_placements.sort_by_key(|p| p.shard_index);
            let source_size = shard_placements[0].source_size;
            let stored_at = shard_placements[0]
                .receipt
                .as_ref()
                .map(|r| r.stored_at)
                .unwrap_or(shard_placements[0].created_at);

            let origin_nonce = [0u8; 24];
            let source_hash = shard_placements[0].source_hash;
            let data_len = source_size as usize;

            let mut shards = Vec::with_capacity(shard_placements.len());
            for p in shard_placements {
                let Some(host) = p.host.as_ref() else {
                    continue;
                };
                let host_idx = host_map[&(host.account_id, host.device_peer_id.as_slice())];
                shards.push(CompactShardPlacement {
                    shard_index: p.shard_index as u8,
                    placement_id: p.id,
                    host_index: host_idx,
                    source_hash: p.source_hash,
                    receipt: p.receipt.clone(),
                });
            }
            stripes.push(CapsuleStripeEntry {
                file_id,
                file_version_id,
                chunk_index,
                source_size,
                stored_at,
                origin_nonce,
                source_hash,
                data_len,
                shards,
            });
        }

        CompactRecoveryPayload {
            version: self.version,
            files: self.files.clone(),
            packs: self.packs.clone(),
            hosts,
            stripes,
            legacy_placements,
            tombstones: self.tombstones.clone(),
            revocations: self.revocations.clone(),
        }
    }

    /// Constructs an empty valid payload.
    pub fn empty() -> Self {
        Self::new(Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new())
    }

    /// Validates internal consistency of the payload records before commit.
    pub fn validate(&self) -> Result<(), RecoveryError> {
        if self.version != CAPSULE_VERSION {
            return Err(RecoveryError::InvalidBackup(
                "Unsupported payload version".into(),
            ));
        }
        for file in &self.files {
            file.manifest
                .storage
                .validate(file.manifest.size)
                .map_err(|e| RecoveryError::InvalidBackup(e.to_string()))?;
        }
        for pack in &self.packs {
            pack.validate()
                .map_err(|e| RecoveryError::InvalidBackup(e.to_string()))?;
        }
        for placement in &self.placements {
            if placement.id.as_bytes() == &[0u8; 32] {
                return Err(RecoveryError::InvalidBackup("zero placement id".into()));
            }
            if placement.source_hash == [0u8; 32] {
                return Err(RecoveryError::InvalidBackup("zero source hash".into()));
            }
            if placement.host.is_none() {
                return Err(RecoveryError::InvalidBackup(
                    "missing placement host".into(),
                ));
            }
        }
        Ok(())
    }
}

/// Complete sealed Recovery Capsule containing authenticated header and encrypted body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryCapsule {
    pub header: RecoveryCapsuleHeader,
    pub ciphertext: Vec<u8>,
}

impl RecoveryCapsule {
    /// Seals and signs a metadata payload into a RecoveryCapsule.
    pub fn seal(
        payload: &RecoveryCapsulePayload,
        account: &AccountKeys,
        sequence: u64,
    ) -> Result<Self, RecoveryError> {
        payload.validate()?;
        let compact = payload.to_compact();
        let serialized = postcard::to_allocvec(&compact)
            .map_err(|e| RecoveryError::SerializationError(e.to_string()))?;
        if serialized.len() > MAX_CAPSULE_PLAINTEXT_BYTES {
            return Err(RecoveryError::InvalidBackup(
                "Recovery capsule payload exceeds size limit".into(),
            ));
        }

        let mut nonce = [0u8; 24];
        rand::rng().fill_bytes(&mut nonce);

        let created_at = crate::common::time::unix_timestamp()?;
        let owner_account_id = account.account_id();
        let locator = compute_capsule_locator(account);

        // Prepare temporary header to construct exact AAD
        let temp_header = RecoveryCapsuleHeader {
            magic: CAPSULE_MAGIC,
            version: CAPSULE_VERSION,
            subtype: CAPSULE_SUBTYPE_MONOLITHIC,
            owner_account_id,
            locator,
            sequence,
            created_at,
            prev_sequence: 0,
            prev_capsule_hash: [0u8; 32],
            nonce,
            ciphertext_len: 0,
            ciphertext_hash: [0u8; 32],
            signature: [0u8; 64],
        };
        let aad = temp_header.aad();

        // Encrypt payload using XChaCha20Poly1305 with derived key
        let key = derive_capsule_key(account);
        let cipher = XChaCha20Poly1305::new_from_slice(&*key)
            .map_err(|e| RecoveryError::EncryptionError(e.to_string()))?;
        let xnonce = XNonce::from(nonce);
        let ciphertext = cipher
            .encrypt(
                &xnonce,
                Payload {
                    msg: &serialized,
                    aad: &aad,
                },
            )
            .map_err(|e| RecoveryError::EncryptionError(e.to_string()))?;

        if ciphertext.len() > MAX_CAPSULE_CIPHERTEXT_BYTES {
            return Err(RecoveryError::InvalidBackup(
                "Encrypted capsule exceeds 1 MiB ceiling".into(),
            ));
        }

        // Fast-auth hash: BLAKE3 digest of ciphertext
        let ciphertext_hash = *blake3::hash(&ciphertext).as_bytes();
        let ciphertext_len = ciphertext.len() as u64;

        let mut header = RecoveryCapsuleHeader {
            magic: CAPSULE_MAGIC,
            version: CAPSULE_VERSION,
            subtype: CAPSULE_SUBTYPE_MONOLITHIC,
            owner_account_id,
            locator,
            sequence,
            created_at,
            prev_sequence: 0,
            prev_capsule_hash: [0u8; 32],
            nonce,
            ciphertext_len,
            ciphertext_hash,
            signature: [0u8; 64],
        };

        // Sign fixed-size header with Ed25519
        let msg = header.signing_message();
        let signature_vec = account.sign(&msg)?;
        header.signature.copy_from_slice(&signature_vec);

        Ok(Self { header, ciphertext })
    }

    /// Verifies header and ciphertext digest, decrypts body, and deserializes payload.
    pub fn unseal(
        header: &RecoveryCapsuleHeader,
        ciphertext: &[u8],
        account: &AccountKeys,
    ) -> Result<RecoveryCapsulePayload, RecoveryError> {
        header.verify_signature()?;
        if header.subtype != CAPSULE_SUBTYPE_MONOLITHIC {
            return Err(RecoveryError::InvalidBackup(
                "Capsule subtype mismatch (expected monolithic)".into(),
            ));
        }
        if header.owner_account_id != account.account_id() {
            return Err(RecoveryError::InvalidBackup(
                "Capsule account does not match expected account".into(),
            ));
        }
        if header.locator != compute_capsule_locator(account) {
            return Err(RecoveryError::InvalidBackup(
                "Capsule locator does not match expected account locator".into(),
            ));
        }
        if header.ciphertext_len != ciphertext.len() as u64 {
            return Err(RecoveryError::InvalidBackup(format!(
                "Ciphertext length mismatch: header specifies {}, got {}",
                header.ciphertext_len,
                ciphertext.len()
            )));
        }
        let actual_hash = *blake3::hash(ciphertext).as_bytes();
        if actual_hash != header.ciphertext_hash {
            return Err(RecoveryError::InvalidBackup(
                "Ciphertext BLAKE3 hash does not match header commitment".into(),
            ));
        }

        let key = derive_capsule_key(account);
        let cipher = XChaCha20Poly1305::new_from_slice(&*key)
            .map_err(|e| RecoveryError::DecryptionError(e.to_string()))?;
        let xnonce = XNonce::from(header.nonce);
        let aad = header.aad();

        let plaintext = cipher
            .decrypt(
                &xnonce,
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|e| RecoveryError::DecryptionError(e.to_string()))?;

        let payload = decode_capsule_plaintext(&plaintext, header.owner_account_id)?;
        payload.validate()?;
        Ok(payload)
    }

    /// Serializes the entire capsule (188-byte header + ciphertext) into a byte vector.
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(HEADER_SIZE + self.ciphertext.len());
        bytes.extend_from_slice(&self.header.encode());
        bytes.extend_from_slice(&self.ciphertext);
        bytes
    }

    /// Deserializes a RecoveryCapsule from bytes, validating header and BLAKE3 ciphertext digest.
    pub fn decode(bytes: &[u8]) -> Result<Self, RecoveryError> {
        if bytes.len() < HEADER_SIZE {
            return Err(RecoveryError::InvalidBackup(
                "Capsule shorter than header size".into(),
            ));
        }
        let header = RecoveryCapsuleHeader::decode(&bytes[..HEADER_SIZE])?;
        let ciphertext = bytes[HEADER_SIZE..].to_vec();
        if ciphertext.len() as u64 != header.ciphertext_len {
            return Err(RecoveryError::InvalidBackup(format!(
                "Ciphertext length mismatch: header specifies {}, got {}",
                header.ciphertext_len,
                ciphertext.len()
            )));
        }
        let actual_hash = *blake3::hash(&ciphertext).as_bytes();
        if actual_hash != header.ciphertext_hash {
            return Err(RecoveryError::InvalidBackup(
                "Ciphertext BLAKE3 hash does not match header commitment".into(),
            ));
        }
        Ok(Self { header, ciphertext })
    }
}

pub(super) fn decode_capsule_plaintext(
    plaintext: &[u8],
    owner_account_id: AccountId,
) -> Result<RecoveryCapsulePayload, RecoveryError> {
    if plaintext.len() > MAX_CAPSULE_PLAINTEXT_BYTES {
        return Err(RecoveryError::InvalidBackup(
            "Recovery capsule plaintext exceeds size limit".into(),
        ));
    }
    let (compact, trailing): (CompactRecoveryPayload, &[u8]) = postcard::take_from_bytes(plaintext)
        .map_err(|e| RecoveryError::SerializationError(e.to_string()))?;
    if !trailing.is_empty() {
        return Err(RecoveryError::SerializationError(
            "Trailing bytes in recovery capsule plaintext".into(),
        ));
    }
    compact.into_payload(owner_account_id)
}
