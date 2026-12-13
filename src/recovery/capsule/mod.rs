//! Recovery Capsule envelope, key derivation, fast-header authentication, and payload serialization.
//!
//! Replaces legacy raw DHT Cloud Header blobs with durable, owner-encrypted capsules
//! addressed by a deterministic locator and authenticated via sub-188-byte fast headers.

use crate::account::{AccountId, AccountKeys};
use crate::device::DeviceRevocation;
use crate::metadata::{
    FileManifest, PlacementHost, PlacementId, PlacementRecord, PlacementState, StorageReceipt,
};
use crate::packs::PackRecord;
use crate::recovery::RecoveryError;
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use hmac::{Hmac, Mac};
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use uuid::Uuid;
use zeroize::Zeroizing;

mod payload;
#[cfg(test)]
mod tests;

pub use payload::*;

/// Fixed 8-byte magic for Backdit Recovery Capsules.
pub const CAPSULE_MAGIC: [u8; 8] = *b"BKDTCAP1";

/// Canonical Recovery Capsule version.
pub const CAPSULE_VERSION: u32 = 1;

/// Domain separation for capsule fast-header signatures.
pub const CAPSULE_HEADER_DOMAIN: &[u8] = b"backdit/recovery-capsule-header/v1\0";

/// Domain separation for capsule payload encryption key derivation.
pub const CAPSULE_KEY_DOMAIN: &[u8] = b"backdit/recovery-capsule-key/v1";

/// Domain separation for deterministic DHT locator key derivation.
pub const LOCATOR_KEY_DOMAIN: &[u8] = b"backdit/recovery-capsule-locator/v1";

/// Maximum allowed ciphertext size for a Recovery Root Capsule (1 MiB).
pub const MAX_CAPSULE_CIPHERTEXT_BYTES: usize = 1024 * 1024;

/// Maximum allowed serialized plaintext size for a Recovery Capsule (32 MiB).
pub const MAX_CAPSULE_PLAINTEXT_BYTES: usize = 32 * 1024 * 1024;

/// Domain separation tag for canonical Recovery Capsule header digests (`prev_capsule_hash`
/// and offline `backdit recovery checkpoint`).
pub const CAPSULE_HASH_DOMAIN: &[u8] = b"backdit/recovery-capsule-hash/v1\0";

/// Fixed byte size of the pre-body authenticated header (261 bytes).
pub const HEADER_SIZE: usize = 8 + 4 + 1 + 32 + 32 + 8 + 8 + 8 + 32 + 24 + 8 + 32 + 64;

/// Capsule subtype discriminator for monolithic offline exports.
pub const CAPSULE_SUBTYPE_MONOLITHIC: u8 = 0;

/// Capsule subtype discriminator for live segmented `RecoveryRootCapsule`s.
pub const CAPSULE_SUBTYPE_ROOT: u8 = 1;

/// Fixed-size authenticated Recovery Capsule header.
///
/// Enables zero-copy, 261-byte authentication of owner identity, DHT locator,
/// capsule subtype, predecessor hash-chain link (`prev_sequence`, `prev_capsule_hash`),
/// and ciphertext digest before buffering up to 1 MiB of encrypted body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryCapsuleHeader {
    pub magic: [u8; 8],
    pub version: u32,
    pub subtype: u8,
    pub owner_account_id: AccountId,
    pub locator: [u8; 32],
    pub sequence: u64,
    pub created_at: u64,
    pub prev_sequence: u64,
    pub prev_capsule_hash: [u8; 32],
    pub nonce: [u8; 24],
    pub ciphertext_len: u64,
    pub ciphertext_hash: [u8; 32],
    #[serde(with = "serde_arr64")]
    pub signature: [u8; 64],
}

pub(super) mod serde_arr64 {
    use serde::{Deserializer, Serializer, de::Error};
    pub fn serialize<S>(data: &[u8; 64], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if serializer.is_human_readable() {
            serializer.serialize_str(&hex::encode(data))
        } else {
            serializer.serialize_bytes(data)
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 64], D::Error>
    where
        D: Deserializer<'de>,
    {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = [u8; 64];
            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a 64-byte signature")
            }
            fn visit_str<E: Error>(self, v: &str) -> Result<[u8; 64], E> {
                let bytes = hex::decode(v).map_err(E::custom)?;
                bytes
                    .try_into()
                    .map_err(|v: Vec<u8>| E::invalid_length(v.len(), &self))
            }
            fn visit_bytes<E: Error>(self, v: &[u8]) -> Result<[u8; 64], E> {
                v.try_into().map_err(|_| E::invalid_length(v.len(), &self))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<[u8; 64], A::Error> {
                let mut arr = [0u8; 64];
                for (i, item) in arr.iter_mut().enumerate() {
                    *item = seq
                        .next_element()?
                        .ok_or_else(|| serde::de::Error::invalid_length(i, &self))?;
                }
                Ok(arr)
            }
        }
        if deserializer.is_human_readable() {
            deserializer.deserialize_str(Visitor)
        } else {
            deserializer.deserialize_bytes(Visitor)
        }
    }
}

impl RecoveryCapsuleHeader {
    /// Generates the transcript bytes signed by the owner's master Ed25519 account key.
    pub fn signing_message(&self) -> Vec<u8> {
        let mut msg = Vec::with_capacity(
            CAPSULE_HEADER_DOMAIN.len() + 8 + 4 + 1 + 32 + 32 + 8 + 8 + 8 + 32 + 24 + 8 + 32,
        );
        msg.extend_from_slice(CAPSULE_HEADER_DOMAIN);
        msg.extend_from_slice(&self.magic);
        msg.extend_from_slice(&self.version.to_be_bytes());
        msg.push(self.subtype);
        msg.extend_from_slice(self.owner_account_id.as_bytes());
        msg.extend_from_slice(&self.locator);
        msg.extend_from_slice(&self.sequence.to_be_bytes());
        msg.extend_from_slice(&self.created_at.to_be_bytes());
        msg.extend_from_slice(&self.prev_sequence.to_be_bytes());
        msg.extend_from_slice(&self.prev_capsule_hash);
        msg.extend_from_slice(&self.nonce);
        msg.extend_from_slice(&self.ciphertext_len.to_be_bytes());
        msg.extend_from_slice(&self.ciphertext_hash);
        msg
    }

    /// Computes the canonical 32-byte domain-separated SHA-256 digest of this signed header.
    /// Shared identically by `prev_capsule_hash` chaining and offline `backdit recovery checkpoint`.
    pub fn canonical_hash(&self) -> [u8; 32] {
        use sha2::Digest;
        let encoded = self.encode();
        let mut hasher = Sha256::new();
        hasher.update(CAPSULE_HASH_DOMAIN);
        hasher.update(encoded);
        hasher.finalize().into()
    }

    /// Verifies structural hash-chain invariants and the Ed25519 signature over the header bytes.
    pub fn verify_signature(&self) -> Result<(), RecoveryError> {
        if self.magic != CAPSULE_MAGIC {
            return Err(RecoveryError::InvalidBackup("Invalid capsule magic".into()));
        }
        if self.version != CAPSULE_VERSION {
            return Err(RecoveryError::InvalidBackup(
                "Unsupported capsule version".into(),
            ));
        }
        if self.subtype != CAPSULE_SUBTYPE_MONOLITHIC && self.subtype != CAPSULE_SUBTYPE_ROOT {
            return Err(RecoveryError::InvalidBackup(
                "Unsupported capsule subtype".into(),
            ));
        }
        if self.prev_sequence == 0 {
            if self.prev_capsule_hash != [0u8; 32] {
                return Err(RecoveryError::InvalidBackup(
                    "Genesis capsule (prev_sequence == 0) must have all-zero prev_capsule_hash"
                        .into(),
                ));
            }
        } else {
            if self.prev_sequence >= self.sequence {
                return Err(RecoveryError::InvalidBackup(format!(
                    "Non-genesis capsule prev_sequence ({}) must be strictly less than sequence ({})",
                    self.prev_sequence, self.sequence
                )));
            }
            if self.prev_capsule_hash == [0u8; 32] {
                return Err(RecoveryError::InvalidBackup(
                    "Non-genesis capsule (prev_sequence > 0) must have non-zero prev_capsule_hash"
                        .into(),
                ));
            }
        }
        if self.ciphertext_len > MAX_CAPSULE_CIPHERTEXT_BYTES as u64 {
            return Err(RecoveryError::InvalidBackup(
                "Capsule ciphertext exceeds 1 MiB ceiling".into(),
            ));
        }
        let msg = self.signing_message();
        if !AccountKeys::verify(self.owner_account_id, &msg, &self.signature) {
            return Err(RecoveryError::InvalidBackup(
                "Invalid capsule header signature".into(),
            ));
        }
        Ok(())
    }

    /// Serializes the header into its exact 261-byte representation.
    pub fn encode(&self) -> [u8; HEADER_SIZE] {
        let mut buf = [0u8; HEADER_SIZE];
        buf[0..8].copy_from_slice(&self.magic);
        buf[8..12].copy_from_slice(&self.version.to_be_bytes());
        buf[12] = self.subtype;
        buf[13..45].copy_from_slice(self.owner_account_id.as_bytes());
        buf[45..77].copy_from_slice(&self.locator);
        buf[77..85].copy_from_slice(&self.sequence.to_be_bytes());
        buf[85..93].copy_from_slice(&self.created_at.to_be_bytes());
        buf[93..101].copy_from_slice(&self.prev_sequence.to_be_bytes());
        buf[101..133].copy_from_slice(&self.prev_capsule_hash);
        buf[133..157].copy_from_slice(&self.nonce);
        buf[157..165].copy_from_slice(&self.ciphertext_len.to_be_bytes());
        buf[165..197].copy_from_slice(&self.ciphertext_hash);
        buf[197..261].copy_from_slice(&self.signature);
        buf
    }

    /// Decodes and validates a 261-byte header from wire/disk bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, RecoveryError> {
        if bytes.len() != HEADER_SIZE {
            return Err(RecoveryError::InvalidBackup(format!(
                "Header length mismatch: expected {}, got {}",
                HEADER_SIZE,
                bytes.len()
            )));
        }
        let mut magic = [0u8; 8];
        magic.copy_from_slice(&bytes[0..8]);
        if magic != CAPSULE_MAGIC {
            return Err(RecoveryError::InvalidBackup("Invalid capsule magic".into()));
        }
        let version = crate::common::bytes::read_u32_be(bytes, 8)
            .ok_or_else(|| RecoveryError::InvalidBackup("Truncated capsule header".into()))?;
        if version != CAPSULE_VERSION {
            return Err(RecoveryError::InvalidBackup(
                "Unsupported capsule version".into(),
            ));
        }
        let subtype = bytes[12];
        if subtype != CAPSULE_SUBTYPE_MONOLITHIC && subtype != CAPSULE_SUBTYPE_ROOT {
            return Err(RecoveryError::InvalidBackup(
                "Unsupported capsule subtype".into(),
            ));
        }
        let Some(account_bytes) = crate::common::bytes::read_array::<32>(bytes, 13) else {
            return Err(RecoveryError::InvalidBackup(
                "Truncated capsule account".into(),
            ));
        };
        let owner_account_id =
            AccountId::from_public_key(account_bytes).map_err(RecoveryError::Identity)?;
        let Some(locator) = crate::common::bytes::read_array::<32>(bytes, 45) else {
            return Err(RecoveryError::InvalidBackup(
                "Truncated capsule locator".into(),
            ));
        };
        let sequence = crate::common::bytes::read_u64_be(bytes, 77)
            .ok_or_else(|| RecoveryError::InvalidBackup("Truncated capsule header".into()))?;
        let created_at = crate::common::bytes::read_u64_be(bytes, 85)
            .ok_or_else(|| RecoveryError::InvalidBackup("Truncated capsule header".into()))?;
        let prev_sequence = crate::common::bytes::read_u64_be(bytes, 93)
            .ok_or_else(|| RecoveryError::InvalidBackup("Truncated capsule header".into()))?;
        let Some(prev_capsule_hash) = crate::common::bytes::read_array::<32>(bytes, 101) else {
            return Err(RecoveryError::InvalidBackup(
                "Truncated capsule header".into(),
            ));
        };
        let Some(nonce) = crate::common::bytes::read_array::<24>(bytes, 133) else {
            return Err(RecoveryError::InvalidBackup(
                "Truncated capsule header".into(),
            ));
        };
        let ciphertext_len = crate::common::bytes::read_u64_be(bytes, 157)
            .ok_or_else(|| RecoveryError::InvalidBackup("Truncated capsule header".into()))?;
        if ciphertext_len < 16 {
            return Err(RecoveryError::InvalidBackup(
                "Capsule ciphertext must include AEAD authentication tag (>= 16 bytes)".into(),
            ));
        }
        if ciphertext_len > MAX_CAPSULE_CIPHERTEXT_BYTES as u64 {
            return Err(RecoveryError::InvalidBackup(
                "Capsule ciphertext exceeds 1 MiB ceiling".into(),
            ));
        }
        let mut ciphertext_hash = [0u8; 32];
        ciphertext_hash.copy_from_slice(&bytes[165..197]);
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&bytes[197..261]);

        let header = Self {
            magic,
            version,
            subtype,
            owner_account_id,
            locator,
            sequence,
            created_at,
            prev_sequence,
            prev_capsule_hash,
            nonce,
            ciphertext_len,
            ciphertext_hash,
            signature,
        };
        header.verify_signature()?;
        Ok(header)
    }

    /// Computes Authenticated Additional Data (AAD) for XChaCha20Poly1305.
    pub fn aad(&self) -> Vec<u8> {
        let mut aad =
            Vec::with_capacity(CAPSULE_HEADER_DOMAIN.len() + 8 + 4 + 1 + 32 + 32 + 8 + 8 + 8 + 32);
        aad.extend_from_slice(CAPSULE_HEADER_DOMAIN);
        aad.extend_from_slice(&self.magic);
        aad.extend_from_slice(&self.version.to_be_bytes());
        aad.push(self.subtype);
        aad.extend_from_slice(self.owner_account_id.as_bytes());
        aad.extend_from_slice(&self.locator);
        aad.extend_from_slice(&self.sequence.to_be_bytes());
        aad.extend_from_slice(&self.created_at.to_be_bytes());
        aad.extend_from_slice(&self.prev_sequence.to_be_bytes());
        aad.extend_from_slice(&self.prev_capsule_hash);
        aad
    }
}

fn hmac_sha256_key32(key: &[u8; 32], domain: &[u8]) -> [u8; 32] {
    let mut padded = Zeroizing::new([0u8; 64]);
    padded[..32].copy_from_slice(key);
    let mut mac = Hmac::<Sha256>::new(&(*padded).into());
    mac.update(domain);
    mac.finalize().into_bytes().into()
}

/// Derives the 32-byte recovery capsule encryption key from the account recovery key.
pub fn derive_capsule_key(account: &AccountKeys) -> Zeroizing<[u8; 32]> {
    let base = account.recovery_key();
    Zeroizing::new(hmac_sha256_key32(&base, CAPSULE_KEY_DOMAIN))
}

/// Derives the 32-byte deterministic DHT locator key for provider advertisements.
pub fn compute_capsule_locator(account: &AccountKeys) -> [u8; 32] {
    let base = account.locator_key();
    hmac_sha256_key32(&base, LOCATOR_KEY_DOMAIN)
}

/// Generates next monotonic sequence number using Hybrid Logical Clock (HLC) logic:
/// sequence = max(prev_sequence + 1, current_unix_timestamp_ms)
pub fn next_capsule_sequence(prev_sequence: u64) -> u64 {
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    prev_sequence
        .checked_add(1)
        .unwrap_or(prev_sequence)
        .max(now_ms)
}

/// A single file manifest entry within a Recovery Capsule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapsuleFileEntry {
    pub manifest: FileManifest,
}

/// A single backup deletion tombstone entry within a Recovery Capsule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapsuleTombstone {
    pub file_id: Uuid,
    pub file_version_id: Uuid,
    pub deleted_at: u64,
}

/// Compact host table entry deduplicated across all stripes in a recovery capsule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapsuleHostEntry {
    pub host: PlacementHost,
    pub storage_recipient_public_key: [u8; 32],
}

/// Compact shard placement entry within a stripe (Phase 14 high-density encoding).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactShardPlacement {
    pub shard_index: u8,
    pub placement_id: PlacementId,
    pub host_index: u16,
    pub source_hash: [u8; 32],
    #[serde(default)]
    pub receipt: Option<StorageReceipt>,
}

/// Grouped stripe entry deduplicating file_id, file_version_id, chunk_index, source_size, and stored_at.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapsuleStripeEntry {
    pub file_id: Uuid,
    pub file_version_id: Uuid,
    pub chunk_index: u64,
    pub source_size: u64,
    pub stored_at: u64,
    #[serde(default)]
    pub origin_nonce: [u8; 24],
    #[serde(default)]
    pub source_hash: [u8; 32],
    #[serde(default)]
    pub data_len: usize,
    pub shards: Vec<CompactShardPlacement>,
}

/// Highly compressed wire/disk representation of a recovery capsule's metadata payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactRecoveryPayload {
    pub version: u32,
    pub files: Vec<CapsuleFileEntry>,
    pub packs: Vec<PackRecord>,
    pub hosts: Vec<CapsuleHostEntry>,
    pub stripes: Vec<CapsuleStripeEntry>,
    pub legacy_placements: Vec<PlacementRecord>,
    pub tombstones: Vec<CapsuleTombstone>,
    pub revocations: Vec<DeviceRevocation>,
}

impl CompactRecoveryPayload {
    /// Reconstructs the full uncompressed `RecoveryCapsulePayload` with verified `PlacementRecord`s.
    pub fn into_payload(
        self,
        owner_account_id: AccountId,
    ) -> Result<RecoveryCapsulePayload, RecoveryError> {
        let mut placements = self.legacy_placements;

        for stripe in &self.stripes {
            for shard in &stripe.shards {
                let host_entry = self
                    .hosts
                    .get(shard.host_index as usize)
                    .ok_or_else(|| RecoveryError::InvalidBackup("Invalid host index".into()))?;
                let placement = PlacementRecord {
                    id: shard.placement_id,
                    owner_account_id,
                    file_id: stripe.file_id,
                    file_version_id: stripe.file_version_id,
                    chunk_index: stripe.chunk_index,
                    shard_index: shard.shard_index as u16,
                    source_size: stripe.source_size,
                    source_hash: shard.source_hash,
                    storage_recipient_public_key: host_entry.storage_recipient_public_key,
                    host: Some(host_entry.host.clone()),
                    state: PlacementState::Committed,
                    receipt: shard.receipt.clone(),
                    created_at: stripe.stored_at,
                    updated_at: stripe.stored_at,
                };
                placements.push(placement);
            }
        }
        Ok(RecoveryCapsulePayload {
            version: self.version,
            files: self.files,
            packs: self.packs,
            placements,
            tombstones: self.tombstones,
            revocations: self.revocations,
        })
    }
}
