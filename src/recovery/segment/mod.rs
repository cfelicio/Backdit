//! Two-tier chunked and delta Recovery Capsule structures, partitioning, AEAD sealing,
//! and merge logic (Phase D).
//!
//! Eliminates the single 16 MiB monolithic capsule bottleneck by keeping a compact
//! `<= 1 MiB` [`RecoveryRootCapsule`] pointing at immutable `2 MiB`-target metadata segments
//! stored erasure-coded (`8+6`) via normal placement `Store` objects.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;

use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use libp2p::PeerId;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::account::{AccountId, AccountKeys};
use crate::config::TOTAL_SHARDS;
use crate::device::DeviceRevocation;
use crate::metadata::{
    BilateralAccountLedger, FileManifest, PlacementId, PlacementRecord, PlacementState,
    StorageReceipt,
};
use crate::packs::PackRecord;
use crate::recovery::RecoveryError;
use crate::recovery::capsule::{
    CAPSULE_MAGIC, CAPSULE_VERSION, CapsuleFileEntry, CapsuleHostEntry, CapsuleStripeEntry,
    MAX_CAPSULE_CIPHERTEXT_BYTES, RecoveryCapsule, RecoveryCapsuleHeader, RecoveryCapsulePayload,
    derive_capsule_key,
};

mod partition;
#[cfg(test)]
mod tests;

pub use partition::*;

/// Hard ciphertext limit for every published `RecoveryRootCapsule` (1 MiB).
pub const MAX_ROOT_CAPSULE_CIPHERTEXT_BYTES: usize = MAX_CAPSULE_CIPHERTEXT_BYTES;
/// Format version for `RecoveryRootBody` and `SegmentPayload`.
pub const ROOT_BODY_VERSION: u32 = 1;
/// Magic prefix separating root bodies from raw test/legacy payloads inside `RecoveryCapsule`.
pub const ROOT_BODY_MAGIC: [u8; 8] = *b"BKDTRTB1";
/// Domain separation for per-segment XChaCha20-Poly1305 encryption key derivation.
pub const CAPSULE_SEGMENT_KEY_DOMAIN_STR: &str = "backdit/recovery-segment-key/v1";
pub const CAPSULE_SEGMENT_KEY_DOMAIN: &[u8] = CAPSULE_SEGMENT_KEY_DOMAIN_STR.as_bytes();
/// Domain separation for per-segment AEAD AAD.
pub const CAPSULE_SEGMENT_AAD_DOMAIN: &[u8] = b"backdit/recovery-segment-aad/v1\0";
/// Default compressed segment size target (`2 MiB`).
pub const DEFAULT_CAPSULE_SEGMENT_TARGET_BYTES: usize = 2 * 1024 * 1024;
/// Default number of delta segments triggering automatic base compaction.
pub const DEFAULT_CAPSULE_DELTA_COMPACTION_COUNT: usize = 16;
/// Safety bound against decompression bombs when decoding a segment or root body.
pub const MAX_SEGMENT_UNCOMPRESSED_BYTES: u64 = 64 * 1024 * 1024;

/// Uniform Recovery Root Capsule alias matching `RecoveryCapsule` header authentication.
pub type RecoveryRootCapsule = RecoveryCapsule;

/// Tunable parameters for uniform chunked + delta Recovery Capsule publishing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoveryPublishConfig {
    pub target_segment_compressed_bytes: usize,
    pub compact_delta_count: usize,
    /// When true (alpha `allow_degraded_open_mesh` or `friends_only` `allow_degraded_backups`),
    /// allow wrapping recovery segment shards round-robin across `< 14` available hosts.
    pub allow_degraded_hosts: bool,
}

impl Default for RecoveryPublishConfig {
    fn default() -> Self {
        Self {
            target_segment_compressed_bytes: DEFAULT_CAPSULE_SEGMENT_TARGET_BYTES,
            compact_delta_count: DEFAULT_CAPSULE_DELTA_COMPACTION_COUNT,
            allow_degraded_hosts: false,
        }
    }
}

/// Deduplicated host directory entry stored once inside `RecoveryRootBody`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CapsuleHostDirEntry {
    pub account_id: AccountId,
    pub device_peer_id: Vec<u8>,
    pub address_hints: Vec<String>,
}

/// Distinguishes full catalog base partitions from incremental delta segments.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CapsuleSegmentKind {
    Base,
    Delta,
}

/// Compact per-shard pointer referencing `RecoveryRootBody.host_directory` via `u32`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SegmentPlacementRef {
    pub host_idx: u32,
    pub placement_id: PlacementId,
    pub sealed_root: [u8; 32],
    /// SHA-256 of the unsealed Reed-Solomon shard bytes (verified before RS decode).
    pub source_hash: [u8; 32],
}

/// Signed metadata pointer to one immutable `8+6` erasure-coded catalog segment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapsuleSegmentRef {
    pub segment_id: Uuid,
    pub kind: CapsuleSegmentKind,
    pub sequence: u64,
    pub plaintext_blake3: [u8; 32],
    pub compressed_len: u64,
    /// Sealed shard byte size on each host for this 8+6 erasure-coded segment.
    pub shard_sealed_size: u64,
    pub nonce: [u8; 24],
    pub placements: [SegmentPlacementRef; TOTAL_SHARDS],
}

/// Decrypted body of the `RecoveryRootCapsule`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryRootBody {
    pub format_version: u32,
    pub account_id: AccountId,
    pub sequence: u64,
    pub timestamp: u64,
    pub host_directory: Vec<CapsuleHostDirEntry>,
    pub segments: Vec<CapsuleSegmentRef>,
}

impl RecoveryRootBody {
    /// Verifies structural and cryptographic consistency against the enclosing capsule header,
    /// enforcing strict 14 distinct `AccountId`s per segment.
    pub fn validate(&self, header: &RecoveryCapsuleHeader) -> Result<(), RecoveryError> {
        self.validate_with_options(header, false)
    }

    /// Verifies structural and cryptographic consistency against the enclosing capsule header.
    ///
    /// When `allow_degraded_hosts` is `false` (default production anti-Sybil mode), every segment
    /// must span 14 distinct `AccountId`s. When `allow_degraded_hosts` is `true` (matching the
    /// publisher's `< 14`-peer relaxation switch), repeated `AccountId`s from round-robin
    /// wrapping are permitted as long as every `host_idx` is valid.
    pub fn validate_with_options(
        &self,
        header: &RecoveryCapsuleHeader,
        allow_degraded_hosts: bool,
    ) -> Result<(), RecoveryError> {
        if self.format_version != ROOT_BODY_VERSION {
            return Err(RecoveryError::InvalidBackup(format!(
                "Unsupported root body version: {}",
                self.format_version
            )));
        }
        if self.account_id != header.owner_account_id {
            return Err(RecoveryError::InvalidBackup(
                "Root body account_id does not match capsule header".into(),
            ));
        }
        if self.sequence != header.sequence {
            return Err(RecoveryError::InvalidBackup(
                "Root body sequence does not match capsule header".into(),
            ));
        }
        if self.timestamp != header.created_at {
            return Err(RecoveryError::InvalidBackup(
                "Root body timestamp does not match capsule header".into(),
            ));
        }
        for entry in &self.host_directory {
            PeerId::from_bytes(&entry.device_peer_id).map_err(|_| {
                RecoveryError::InvalidBackup("Invalid peer_id in root host directory".into())
            })?;
            if entry.address_hints.len() > crate::network::MAX_PEER_ADDRESS_HINTS {
                return Err(RecoveryError::InvalidBackup(
                    "Excessive address hints in root host directory".into(),
                ));
            }
        }

        let mut seen_ids = HashSet::with_capacity(self.segments.len());
        let mut seen_delta = false;
        let mut last_seq = 0u64;
        for (idx, seg) in self.segments.iter().enumerate() {
            if seg.segment_id.is_nil() || !seen_ids.insert(seg.segment_id) {
                return Err(RecoveryError::InvalidBackup(
                    "Duplicate or nil segment_id in root body".into(),
                ));
            }
            if seg.compressed_len == 0 {
                return Err(RecoveryError::InvalidBackup(
                    "Zero-length segment reference in root body".into(),
                ));
            }
            match seg.kind {
                CapsuleSegmentKind::Base => {
                    if seen_delta {
                        return Err(RecoveryError::InvalidBackup(
                            "Base segment cannot follow Delta segment in root body".into(),
                        ));
                    }
                }
                CapsuleSegmentKind::Delta => {
                    if idx == 0 {
                        return Err(RecoveryError::InvalidBackup(
                            "Delta segment cannot appear before a Base segment".into(),
                        ));
                    }
                    if seg.sequence <= last_seq {
                        return Err(RecoveryError::InvalidBackup(
                            "Delta segment sequence must be strictly increasing".into(),
                        ));
                    }
                    seen_delta = true;
                }
            }
            last_seq = last_seq.max(seg.sequence);

            let mut distinct_accounts = HashSet::with_capacity(TOTAL_SHARDS);
            for p in &seg.placements {
                let host = self
                    .host_directory
                    .get(p.host_idx as usize)
                    .ok_or_else(|| {
                        RecoveryError::InvalidBackup("Out-of-bounds host_idx in segment ref".into())
                    })?;
                if !distinct_accounts.insert(host.account_id) && !allow_degraded_hosts {
                    return Err(RecoveryError::InvalidBackup(
                        "Segment placements do not span 14 distinct AccountIds".into(),
                    ));
                }
            }
            if distinct_accounts.is_empty() {
                return Err(RecoveryError::InvalidBackup(
                    "Segment placements reference no valid host accounts".into(),
                ));
            }
        }
        Ok(())
    }

    /// Estimates the compressed+framed sealed RecoveryRootCapsule size in bytes without re-signing.
    pub fn estimated_root_capsule_bytes(&self) -> u64 {
        let Ok(encoded_body) = postcard_encode(self) else {
            return 0;
        };
        let mut framed = Vec::with_capacity(ROOT_BODY_MAGIC.len() + encoded_body.len());
        framed.extend_from_slice(&ROOT_BODY_MAGIC);
        framed.extend_from_slice(&encoded_body);
        let compressed_len = zstd::encode_all(framed.as_slice(), 3)
            .map(|v| v.len() as u64)
            .unwrap_or(0);
        // Header (188B) + Poly1305 AEAD tag (16B) + framing overhead (8B)
        compressed_len.saturating_add(212)
    }
}

/// Compact placement entry used inside incremental `Delta` segments or legacy ungrouped rows.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SegmentPlacementItem {
    pub id: PlacementId,
    pub owner_account_id: AccountId,
    pub file_id: Uuid,
    pub file_version_id: Uuid,
    pub chunk_index: u64,
    pub shard_index: u16,
    pub source_size: u64,
    pub source_hash: [u8; 32],
    pub storage_recipient_public_key: [u8; 32],
    pub host_index: Option<u16>,
    pub state: PlacementState,
    pub receipt: Option<StorageReceipt>,
    pub created_at: u64,
    pub updated_at: u64,
}

/// Partitioned plaintext payload inside one encrypted `Base` or `Delta` segment.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SegmentPayload {
    pub format_version: u32,
    pub hosts: Vec<CapsuleHostEntry>,
    pub files: Vec<FileManifest>,
    pub deleted_files: Vec<Uuid>,
    pub packs: Vec<PackRecord>,
    pub deleted_packs: Vec<Uuid>,
    pub compact_stripes: Vec<CapsuleStripeEntry>,
    pub placements: Vec<SegmentPlacementItem>,
    pub deleted_placements: Vec<PlacementId>,
    pub revocations: Vec<DeviceRevocation>,
    pub bilateral_ledgers: Vec<BilateralAccountLedger>,
}

impl SegmentPayload {
    pub fn empty() -> Self {
        Self {
            format_version: ROOT_BODY_VERSION,
            ..Default::default()
        }
    }
}

/// Sealed ciphertext + cryptographic commitments ready for RS `8+6` encoding.
#[derive(Clone, Debug)]
pub struct SealedSegment {
    pub segment_id: Uuid,
    pub kind: CapsuleSegmentKind,
    pub sequence: u64,
    pub plaintext_blake3: [u8; 32],
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
}

/// Derives the 32-byte symmetric encryption key for metadata segments.
pub fn derive_segment_key(account: &AccountKeys) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(blake3::derive_key(
        CAPSULE_SEGMENT_KEY_DOMAIN_STR,
        account.recovery_key().as_ref(),
    ))
}

pub(super) fn segment_aad(
    account_id: AccountId,
    segment_id: Uuid,
    kind: CapsuleSegmentKind,
    sequence: u64,
    plaintext_blake3: &[u8; 32],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(CAPSULE_SEGMENT_AAD_DOMAIN.len() + 32 + 16 + 1 + 8 + 32);
    aad.extend_from_slice(CAPSULE_SEGMENT_AAD_DOMAIN);
    aad.extend_from_slice(account_id.as_bytes());
    aad.extend_from_slice(segment_id.as_bytes());
    aad.push(match kind {
        CapsuleSegmentKind::Base => 0,
        CapsuleSegmentKind::Delta => 1,
    });
    aad.extend_from_slice(&sequence.to_be_bytes());
    aad.extend_from_slice(plaintext_blake3);
    aad
}

pub(super) fn postcard_encode<T: Serialize>(value: &T) -> Result<Vec<u8>, RecoveryError> {
    let encoded =
        postcard::to_allocvec(value).map_err(|e| RecoveryError::InvalidBackup(e.to_string()))?;
    if encoded.len() as u64 > MAX_SEGMENT_UNCOMPRESSED_BYTES {
        return Err(RecoveryError::InvalidBackup(
            "Recovery segment exceeds maximum uncompressed size".into(),
        ));
    }
    Ok(encoded)
}

pub(super) fn postcard_decode<T: serde::de::DeserializeOwned>(
    bytes: &[u8],
) -> Result<T, RecoveryError> {
    if bytes.len() as u64 > MAX_SEGMENT_UNCOMPRESSED_BYTES {
        return Err(RecoveryError::InvalidBackup(
            "Recovery segment exceeds pre-decode size limit".into(),
        ));
    }
    let (value, trailing): (T, &[u8]) = postcard::take_from_bytes(bytes)
        .map_err(|e| RecoveryError::InvalidBackup(e.to_string()))?;
    if !trailing.is_empty() {
        return Err(RecoveryError::InvalidBackup(
            "Trailing bytes in recovery segment".into(),
        ));
    }
    Ok(value)
}

pub(super) fn zstd_decompress_bounded(
    compressed: &[u8],
    max_bytes: u64,
) -> Result<Vec<u8>, RecoveryError> {
    let mut decoder = zstd::stream::read::Decoder::new(compressed)
        .map_err(|e| RecoveryError::InvalidBackup(e.to_string()))?;
    let mut out = Vec::new();
    decoder
        .by_ref()
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|e| RecoveryError::InvalidBackup(e.to_string()))?;
    if out.len() as u64 > max_bytes {
        return Err(RecoveryError::InvalidBackup(
            "Decompressed recovery segment exceeds safety bound".into(),
        ));
    }
    Ok(out)
}

/// Seals and signs a compact `RecoveryRootBody` inside a uniform `<= 1 MiB` `RecoveryRootCapsule`.
pub fn seal_root_capsule(
    body: &RecoveryRootBody,
    account: &AccountKeys,
    sequence: u64,
) -> Result<RecoveryRootCapsule, RecoveryError> {
    if body.format_version != ROOT_BODY_VERSION
        || body.account_id != account.account_id()
        || body.sequence != sequence
    {
        return Err(RecoveryError::InvalidBackup(
            "Root body header mismatch before sealing".into(),
        ));
    }

    let encoded_body = postcard_encode(body)?;
    let mut framed = Vec::with_capacity(ROOT_BODY_MAGIC.len() + encoded_body.len());
    framed.extend_from_slice(&ROOT_BODY_MAGIC);
    framed.extend_from_slice(&encoded_body);
    let compressed = zstd::encode_all(framed.as_slice(), 3)
        .map_err(|e| RecoveryError::EncryptionError(e.to_string()))?;

    let mut nonce = [0u8; 24];
    getrandom::fill(&mut nonce)
        .map_err(|e| RecoveryError::EncryptionError(format!("RNG failed: {e}")))?;

    let mut header = RecoveryCapsuleHeader {
        magic: CAPSULE_MAGIC,
        version: CAPSULE_VERSION,
        subtype: crate::recovery::capsule::CAPSULE_SUBTYPE_ROOT,
        owner_account_id: account.account_id(),
        locator: crate::recovery::capsule::compute_capsule_locator(account),
        sequence,
        created_at: body.timestamp,
        nonce,
        ciphertext_len: 0,
        ciphertext_hash: [0u8; 32],
        signature: [0u8; 64],
    };
    let aad = header.aad();
    let key = derive_capsule_key(account);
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

    if ciphertext.len() > MAX_ROOT_CAPSULE_CIPHERTEXT_BYTES {
        return Err(RecoveryError::InvalidBackup(format!(
            "Encrypted RecoveryRootCapsule exceeds 1 MiB hard cap ({} bytes)",
            ciphertext.len()
        )));
    }

    header.ciphertext_len = ciphertext.len() as u64;
    header.ciphertext_hash = *blake3::hash(&ciphertext).as_bytes();
    let msg = header.signing_message();
    let sig = account.sign(&msg)?;
    if sig.len() != 64 {
        return Err(RecoveryError::InvalidBackup(
            "Invalid root capsule signature length".into(),
        ));
    }
    header.signature.copy_from_slice(&sig);

    Ok(RecoveryCapsule { header, ciphertext })
}

/// Verifies header signature, BLAKE3 commitment, AEAD tag, and decodes a `RecoveryRootBody`
/// with strict 14-distinct-AccountId anti-Sybil enforcement.
pub fn unseal_root_capsule(
    header: &RecoveryCapsuleHeader,
    ciphertext: &[u8],
    account: &AccountKeys,
) -> Result<RecoveryRootBody, RecoveryError> {
    unseal_root_capsule_with_options(header, ciphertext, account, false)
}

/// Verifies header signature, BLAKE3 commitment, AEAD tag, and decodes a `RecoveryRootBody`,
/// honoring `allow_degraded_hosts` to match the publisher's `< 14`-peer switch.
pub fn unseal_root_capsule_with_options(
    header: &RecoveryCapsuleHeader,
    ciphertext: &[u8],
    account: &AccountKeys,
    allow_degraded_hosts: bool,
) -> Result<RecoveryRootBody, RecoveryError> {
    if header.subtype != crate::recovery::capsule::CAPSULE_SUBTYPE_ROOT {
        return Err(RecoveryError::InvalidBackup(
            "Root capsule subtype mismatch (expected root)".into(),
        ));
    }
    if header.owner_account_id != account.account_id() {
        return Err(RecoveryError::InvalidBackup(
            "Root capsule account does not match expected account".into(),
        ));
    }
    if header.locator != crate::recovery::capsule::compute_capsule_locator(account) {
        return Err(RecoveryError::InvalidBackup(
            "Root capsule locator does not match expected account locator".into(),
        ));
    }
    header.verify_signature()?;
    if ciphertext.len() > MAX_ROOT_CAPSULE_CIPHERTEXT_BYTES
        || ciphertext.len() as u64 != header.ciphertext_len
    {
        return Err(RecoveryError::InvalidBackup(
            "Root capsule ciphertext size mismatch or ceiling exceeded".into(),
        ));
    }
    let actual_hash = *blake3::hash(ciphertext).as_bytes();
    if actual_hash != header.ciphertext_hash {
        return Err(RecoveryError::InvalidBackup(
            "Root capsule BLAKE3 ciphertext hash mismatch".into(),
        ));
    }

    let key = derive_capsule_key(account);
    let cipher = XChaCha20Poly1305::new_from_slice(&*key)
        .map_err(|e| RecoveryError::DecryptionError(e.to_string()))?;
    let compressed = cipher
        .decrypt(
            &XNonce::from(header.nonce),
            Payload {
                msg: ciphertext,
                aad: &header.aad(),
            },
        )
        .map_err(|e| RecoveryError::DecryptionError(e.to_string()))?;
    let framed = zstd_decompress_bounded(&compressed, MAX_SEGMENT_UNCOMPRESSED_BYTES)?;
    if !framed.starts_with(&ROOT_BODY_MAGIC) {
        return Err(RecoveryError::InvalidBackup(
            "Unsupported recovery capsule format (expected RecoveryRootBody)".into(),
        ));
    }
    let body: RecoveryRootBody = postcard_decode(&framed[ROOT_BODY_MAGIC.len()..])?;
    body.validate_with_options(header, allow_degraded_hosts)?;
    Ok(body)
}

#[cfg(test)]
mod v0111_switch_parity_tests {
    use super::*;

    fn make_test_root(account: &AccountKeys, distinct_hosts: usize) -> RecoveryRootCapsule {
        let mut host_directory = Vec::with_capacity(distinct_hosts);
        for i in 0..distinct_hosts {
            let m = bip39::Mnemonic::from_entropy(&[(i as u8).wrapping_add(10); 32]).unwrap();
            let host_keys = AccountKeys::from_mnemonic(&m).unwrap();
            let peer = libp2p::identity::Keypair::generate_ed25519()
                .public()
                .to_peer_id();
            host_directory.push(CapsuleHostDirEntry {
                account_id: host_keys.account_id(),
                device_peer_id: peer.to_bytes(),
                address_hints: vec![format!("/ip4/198.51.100.{}/tcp/9010", i + 1)],
            });
        }
        let placements: [SegmentPlacementRef; TOTAL_SHARDS] =
            std::array::from_fn(|slot| SegmentPlacementRef {
                host_idx: (slot % distinct_hosts) as u32,
                placement_id: PlacementId::random(),
                sealed_root: [slot as u8; 32],
                source_hash: [(slot + 1) as u8; 32],
            });
        let body = RecoveryRootBody {
            format_version: ROOT_BODY_VERSION,
            account_id: account.account_id(),
            sequence: 42,
            timestamp: 1_796_531_904,
            host_directory,
            segments: vec![CapsuleSegmentRef {
                segment_id: Uuid::new_v4(),
                kind: CapsuleSegmentKind::Base,
                sequence: 1,
                plaintext_blake3: [9u8; 32],
                compressed_len: 128,
                shard_sealed_size: 96,
                nonce: [3u8; 24],
                placements,
            }],
        };
        seal_root_capsule(&body, account, 42).expect("seal root capsule")
    }

    #[test]
    fn root_capsule_decode_honors_degraded_switch_and_enforces_strict_14_when_off() {
        let m = bip39::Mnemonic::from_entropy(&[77u8; 32]).unwrap();
        let account = AccountKeys::from_mnemonic(&m).unwrap();

        // Small swarm (< 14 distinct accounts): strict mode MUST reject; degraded switch MUST accept.
        let degraded = make_test_root(&account, 5);
        let strict_err = unseal_root_capsule(&degraded.header, &degraded.ciphertext, &account)
            .expect_err("strict decoder must reject < 14 distinct accounts");
        assert!(
            strict_err
                .to_string()
                .contains("Segment placements do not span 14 distinct AccountIds"),
            "unexpected error: {strict_err}"
        );
        let decoded = unseal_root_capsule_with_options(
            &degraded.header,
            &degraded.ciphertext,
            &account,
            true,
        )
        .expect("degraded switch must accept validly published < 14-host capsule");
        assert_eq!(decoded.sequence, 42);
        assert_eq!(decoded.host_directory.len(), 5);

        // Full swarm (14 distinct accounts): strict mode MUST accept.
        let full = make_test_root(&account, TOTAL_SHARDS);
        let full_decoded = unseal_root_capsule(&full.header, &full.ciphertext, &account)
            .expect("strict decoder must accept 14 distinct accounts");
        assert_eq!(full_decoded.host_directory.len(), TOTAL_SHARDS);
    }
}
