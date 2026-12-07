//! Vault module: Stateless core for encryption, compression, and sharding.
//!
//! The Vault is the cryptographic heart of Backdit, implementing a pipeline that
//! transforms raw data into fault-tolerant, encrypted shards for distributed storage.
//!
//! # Pipeline Overview
//!
//! ```text
//! Raw Data (recorded stripe, up to 64 MiB)
//!     ↓ Zstd compress (level 3)
//! Compressed
//!     ↓ XChaCha20Poly1305 encrypt (AEAD with 24-byte nonce)
//! Encrypted
//!     ↓ Pad to multiple of 8 (for Reed-Solomon)
//! Padded
//!     ↓ Reed-Solomon 8+6 erasure coding
//! [14 Shards]
//!     ↓ SHA256 hash each shard
//! [14 Hashes] → Used for integrity verification and Merkle proofs
//! ```
//!
//! # Security Properties
//!
//! - **Confidentiality**: XChaCha20Poly1305 provides authenticated encryption
//! - **Integrity**: SHA256 hashes + Merkle trees ensure data hasn't been tampered
//! - **Fault Tolerance**: Reed-Solomon 8+6 allows 42% shard loss (survive 6 of 14 peers failing)
//!
//! # Key Functions
//!
//! - [`process_chunk`]: Transform raw data → shards (upload path)
//! - [`reconstruct_chunk`]: Transform shards → raw data (download path)
//! - [`build_merkle_root`]: Create Merkle root from shard hashes
//! - [`generate_merkle_proof`]: Generate inclusion proof for audits

use crate::config::{ERASURE_K, ERASURE_M, TOTAL_SHARDS};

use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use hkdf::Hkdf;
use rayon::prelude::*;
use reed_solomon_erasure::galois_8::ReedSolomon;
use rs_merkle::{Hasher, MerkleProof, MerkleTree};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::LazyLock;
use thiserror::Error;
use tracing::{debug, trace, warn};
use uuid::Uuid;
use zeroize::Zeroizing;

/// HKDF-SHA256 salt for deriving per-file/per-pack stripe encryption subkeys from `file_root`.
pub const VAULT_STRIPE_KEY_SALT: &[u8] = b"backdit/vault-stripe-key/v1";

/// Domain-separation prefix for vault stripe XChaCha20-Poly1305 AEAD associated data.
pub const VAULT_STRIPE_AAD_DOMAIN: &[u8] = b"backdit/vault-stripe-aad/v1\0";

/// Domain-separation prefix for file-level root hashes over ordered per-stripe SHA-256 digests.
pub const STRIPE_ROOT_HASH_DOMAIN: &[u8] = b"backdit/file-stripe-root/v1\0";

/// Compute the domain-separated root hash committing to `file_size` and the ordered
/// per-stripe SHA-256 hashes of a file.
pub fn compute_stripe_root_hash(file_size: u64, stripe_hashes: &[[u8; 32]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(STRIPE_ROOT_HASH_DOMAIN);
    hasher.update(file_size.to_be_bytes());
    hasher.update((stripe_hashes.len() as u64).to_be_bytes());
    for stripe_hash in stripe_hashes {
        hasher.update(stripe_hash);
    }
    hasher.finalize().into()
}

#[cfg(test)]
mod stripe_root_tests {
    use super::*;

    #[test]
    fn stripe_root_hash_is_domain_separated_order_sensitive_and_size_bound() {
        let h0: [u8; 32] = Sha256::digest(b"stripe-0").into();
        let h1: [u8; 32] = Sha256::digest(b"stripe-1").into();
        let root_a = compute_stripe_root_hash(16, &[h0, h1]);
        let root_swapped = compute_stripe_root_hash(16, &[h1, h0]);
        let root_diff_size = compute_stripe_root_hash(17, &[h0, h1]);
        let root_empty = compute_stripe_root_hash(0, &[]);
        assert_ne!(root_a, root_swapped);
        assert_ne!(root_a, root_diff_size);
        assert_ne!(root_empty, [0u8; 32]);
        assert_eq!(root_a, compute_stripe_root_hash(16, &[h0, h1]));
    }

    #[test]
    fn source_fingerprint_detects_size_and_boundary_changes_in_o1() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("big.bin");
        let mut data = vec![0x42u8; 256 * 1024];
        std::fs::write(&path, &data).unwrap();
        let fp1 = crate::metadata::SourceFingerprint::compute(&path).unwrap();
        assert_eq!(fp1.size, 256 * 1024);

        // Mutate a byte in the last 64 KiB boundary without changing file size.
        data[256 * 1024 - 1] ^= 0xFF;
        std::fs::write(&path, &data).unwrap();
        let fp2 = crate::metadata::SourceFingerprint::compute(&path).unwrap();
        assert_ne!(fp1.boundary_hash, fp2.boundary_hash);
        assert_ne!(fp1, fp2);
    }
}

/// Cryptographic binding context for a single encrypted vault stripe.
///
/// Binds every stripe's HKDF-SHA256 subkey and AEAD associated data to the exact
/// owner account, file/pack object ID, version ID, and chunk index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StripeContext {
    pub owner_account_id: [u8; 32],
    pub object_id: [u8; 16],
    pub version_id: [u8; 16],
    pub chunk_index: u32,
}

impl StripeContext {
    pub fn new(
        owner_account_id: crate::account::AccountId,
        object_id: Uuid,
        version_id: Uuid,
        chunk_index: u32,
    ) -> Self {
        Self {
            owner_account_id: *owner_account_id.as_bytes(),
            object_id: *object_id.as_bytes(),
            version_id: *version_id.as_bytes(),
            chunk_index,
        }
    }

    /// Derives a per-object/per-version 32-byte HKDF-SHA256 subkey from the account `file_root`.
    pub fn derive_subkey(&self, file_root: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        let hk = Hkdf::<Sha256>::new(Some(VAULT_STRIPE_KEY_SALT), file_root);
        let mut info = Vec::with_capacity(32 + 16 + 16);
        info.extend_from_slice(&self.owner_account_id);
        info.extend_from_slice(&self.object_id);
        info.extend_from_slice(&self.version_id);
        let mut out = Zeroizing::new([0u8; 32]);
        hk.expand(&info, &mut *out)
            .map_err(|_| VaultError::Encryption("HKDF stripe subkey expansion failed".into()))?;
        Ok(out)
    }

    /// Computes explicit AEAD associated data binding owner, object, version, and chunk index.
    pub fn aad(&self) -> Vec<u8> {
        let mut aad = Vec::with_capacity(VAULT_STRIPE_AAD_DOMAIN.len() + 32 + 16 + 16 + 4);
        aad.extend_from_slice(VAULT_STRIPE_AAD_DOMAIN);
        aad.extend_from_slice(&self.owner_account_id);
        aad.extend_from_slice(&self.object_id);
        aad.extend_from_slice(&self.version_id);
        aad.extend_from_slice(&self.chunk_index.to_be_bytes());
        aad
    }
}

const MAX_STRIPE_BYTES: usize = 64 * 1024 * 1024;
pub(crate) fn encoded_length_bound(source_length: usize) -> usize {
    zstd::zstd_safe::compress_bound(source_length) + 16
}

// ============================================================================
// Error Types
// ============================================================================

#[derive(Error, Debug)]
#[non_exhaustive]
pub enum VaultError {
    #[error("Compression failed: {0}")]
    Compression(String),

    #[error("Decompression failed: {0}")]
    Decompression(String),

    #[error("Encryption failed: {0}")]
    Encryption(String),

    #[error("Decryption failed: {0}")]
    Decryption(String),

    #[error("Erasure coding failed: {0}")]
    ErasureCoding(String),

    #[error("Reconstruction failed: {0}")]
    Reconstruction(String),

    #[error("Hash mismatch: expected {expected}, got {actual}")]
    HashMismatch { expected: String, actual: String },

    #[error("Insufficient shards: have {have}/{total}, need {needed} for reconstruction")]
    InsufficientShards {
        needed: usize,
        have: usize,
        total: usize,
    },
}

// ============================================================================
// Caches
// ============================================================================

/// Cached Reed-Solomon encoder (8+6 configuration).
/// Matrix inversion is expensive; caching eliminates per-chunk overhead.
static RS_ENCODER: LazyLock<Result<ReedSolomon, String>> =
    LazyLock::new(|| ReedSolomon::new(ERASURE_K, ERASURE_M).map_err(|e| format!("{e:?}")));

// ============================================================================
// Nonce Derivation
// ============================================================================

/// Derive a unique nonce for a specific chunk by XORing chunk_index into the base nonce.
///
/// This ensures each chunk of a file uses a cryptographically unique nonce,
/// preventing nonce reuse attacks when encrypting multiple chunks with the same key.
///
/// # Arguments
/// * `base_nonce` - The file's 24-byte base nonce (generated once per file)
/// * `chunk_index` - Zero-indexed position of the chunk within the file
///
/// # Returns
/// A derived 24-byte nonce unique to this chunk.
pub(super) fn derive_chunk_nonce(base_nonce: &[u8; 24], chunk_index: u32) -> [u8; 24] {
    let mut chunk_nonce = *base_nonce;
    let chunk_bytes = chunk_index.to_le_bytes();
    for (i, b) in chunk_bytes.iter().enumerate() {
        chunk_nonce[i] ^= b;
    }
    chunk_nonce
}

// ============================================================================
// Data Structures
// ============================================================================

/// Manifest for an entire file, containing all chunk manifests.
///
/// This is the in-memory representation used during processing.
/// The persistent version is stored in [`crate::metadata::FileManifest`].
///
/// # Structure
///
/// ```text
/// FileManifest
/// ├── file_id: UUID
/// ├── total_chunks: N
/// ├── original_size: bytes
/// ├── encrypted_size: bytes (after compression + encryption)
/// └── chunk_manifests: [ChunkManifest × N]
///     ├── chunk_0: { shard_hashes: [hash × 14], data_len }
///     ├── chunk_1: { ... }
///     └── chunk_N: { ... }
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileManifest {
    /// Unique identifier for this file (UUID v4).
    pub file_id: Uuid,
    /// Total number of source stripes in the file.
    pub total_chunks: u32,
    /// Original file size in bytes (before compression).
    pub original_size: u64,
    /// Total size after compression + encryption (for storage accounting).
    pub encrypted_size: u64,
    /// Ordered list of chunk manifests, one per source stripe.
    pub chunk_manifests: Vec<ChunkManifest>,
}

/// Manifest for a single chunk, containing shard hashes.
///
/// Each source stripe of the original file produces one `ChunkManifest`.
/// The manifest contains SHA256 hashes of all 14 shards for integrity verification.
///
/// # Shard Distribution
///
/// ```text
/// ChunkManifest
/// └── shard_hashes: [14 × SHA256]
///     ├── [0..7]:   Data shards (contain actual file data)
///     └── [8..13]:  Parity shards (for reconstruction)
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChunkManifest {
    /// Index of this chunk within the file (0-indexed).
    pub chunk_index: u32,
    /// SHA256 hashes of each of the 14 shards.
    /// Used for integrity verification during reconstruction.
    pub shard_hashes: Vec<[u8; 32]>,
    /// Size of original compressed+encrypted data before padding.
    /// Used to remove padding during reconstruction.
    pub data_len: usize,
}

/// A single shard of erasure-coded data.
///
/// Shards are the fundamental unit of distributed storage in Backdit.
/// Each shard is sent to a different peer for fault tolerance.
///
/// # Shard Types
///
/// - **Data shards** (index 0-7): Contain actual encrypted file data
/// - **Parity shards** (index 8-13): Generated by Reed-Solomon for reconstruction
///
/// # Storage
///
/// Shards are stored in `TABLE_HOSTED_SHARDS` with their SHA256 hash as the key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Shard {
    /// Index of the parent chunk this shard belongs to.
    pub chunk_index: u32,
    /// Index of this shard within the chunk (0..14).
    /// Indices 0-7 are data shards, 8-13 are parity shards.
    pub shard_index: u8,
    /// The shard data (encrypted, compressed bytes).
    pub data: Vec<u8>,
}

// ============================================================================
// Core Processing Pipeline
// ============================================================================

/// Process a chunk through the vault pipeline:
/// Compress → Encrypt → Pad → Erasure Code → Hash
///
/// This is the core upload path that transforms raw file data into
/// encrypted, erasure-coded shards ready for distributed storage.
///
/// # Pipeline Details
///
/// 1. **Compression**: Zstd level 3 (balance of speed/ratio)
/// 2. **Encryption**: XChaCha20Poly1305 AEAD (32-byte key, 24-byte nonce)
/// 3. **Padding**: Zero-pad to multiple of 8 bytes
/// 4. **Erasure Coding**: Reed-Solomon 8+6 (8 data shards, 6 parity)
/// 5. **Hashing**: SHA256 each shard (parallel via Rayon)
///
/// # Arguments
///
/// * `data` - Raw stripe data (up to the recorded profile size, with a shorter tail)
/// * `key` - 256-bit encryption key (derived from node identity)
/// * `nonce` - 192-bit nonce (24 bytes) unique per file, XORed with chunk index
/// * `chunk_index` - Zero-indexed position of this chunk within the file
///
/// # Returns
///
/// A tuple of (ChunkManifest, Vec<Shard>) containing:
/// - **ChunkManifest**: Metadata with shard hashes and original data length
/// - **Vec<Shard>**: The 14 shards ready for distribution to peers
///
/// # Errors
///
/// * `VaultError::Compression` - Zstd compression failed
/// * `VaultError::Encryption` - AEAD encryption failed (invalid key/nonce)
/// * `VaultError::ErasureCoding` - Reed-Solomon encoding failed
#[must_use = "processed chunk and shards should not be discarded"]
pub fn process_chunk(
    data: &[u8],
    file_root: &[u8; 32],
    nonce: &[u8; 24],
    ctx: &StripeContext,
) -> Result<(ChunkManifest, Vec<Shard>), VaultError> {
    let chunk_index = ctx.chunk_index;
    if data.len() > MAX_STRIPE_BYTES {
        return Err(VaultError::Compression(
            "Stripe exceeds the supported bound".into(),
        ));
    }
    trace!(
        chunk_index = chunk_index,
        data_len = data.len(),
        "Processing chunk through vault pipeline"
    );

    // Step A: Compress with Zstd (level 3 for balance of speed/ratio)
    let compressed =
        zstd::encode_all(data, 3).map_err(|e| VaultError::Compression(e.to_string()))?;

    // Step B: Encrypt with XChaCha20Poly1305 using per-object HKDF subkey and explicit AEAD AAD
    let subkey = ctx.derive_subkey(file_root)?;
    let aad = ctx.aad();
    let cipher = XChaCha20Poly1305::new((&*subkey).into());
    let chunk_nonce = derive_chunk_nonce(nonce, chunk_index);
    let xnonce = XNonce::from(chunk_nonce);
    let encrypted = cipher
        .encrypt(
            &xnonce,
            Payload {
                msg: compressed.as_ref(),
                aad: &aad,
            },
        )
        .map_err(|e| VaultError::Encryption(e.to_string()))?;
    drop(compressed);

    // Store the actual data length before padding
    let data_len = encrypted.len();

    // Step C+D: Pad to multiple of ERASURE_K and erasure-code (8+6)
    let shard_data = rs_encode_raw(&encrypted)?;
    drop(encrypted);

    // Step E: Hash each shard and create Shard structs (parallel for multi-core utilization)
    let (shard_hashes, shards): (Vec<_>, Vec<_>) = shard_data
        .into_par_iter()
        .enumerate()
        .map(|(i, shard_bytes)| {
            let hash = hash_shard(&shard_bytes);
            let shard = Shard {
                chunk_index,
                shard_index: i as u8,
                data: shard_bytes,
            };
            (hash, shard)
        })
        .unzip();

    let manifest = ChunkManifest {
        chunk_index,
        shard_hashes,
        data_len,
    };

    debug!(
        chunk_index = chunk_index,
        original_len = data.len(),
        compressed_len = data_len,
        shards_created = TOTAL_SHARDS,
        "Vault processed chunk successfully"
    );

    Ok((manifest, shards))
}

/// Reconstruct a chunk from shards:
/// Erasure Reconstruct → Decrypt → Decompress
///
/// # Arguments
/// * `shards` - Available shards (need at least ERASURE_K = 8)
/// * `manifest` - The chunk manifest with shard hashes
/// * `key` - 256-bit encryption key
/// * `nonce` - 192-bit nonce (24 bytes)
///
/// # Returns
/// The original uncompressed data.
#[must_use = "reconstructed data should not be discarded"]
pub fn reconstruct_chunk(
    shards: &[Option<Shard>],
    manifest: &ChunkManifest,
    file_root: &[u8; 32],
    nonce: &[u8; 24],
    ctx: &StripeContext,
) -> Result<Vec<u8>, VaultError> {
    reconstruct_chunk_bounded(shards, manifest, file_root, nonce, ctx, MAX_STRIPE_BYTES)
}

/// Bound decompression by the recorded source stripe length, including the tail.
pub fn reconstruct_chunk_bounded(
    shards: &[Option<Shard>],
    manifest: &ChunkManifest,
    file_root: &[u8; 32],
    nonce: &[u8; 24],
    ctx: &StripeContext,
    maximum_original_length: usize,
) -> Result<Vec<u8>, VaultError> {
    use std::io::Read;
    if ctx.chunk_index != manifest.chunk_index
        || maximum_original_length > MAX_STRIPE_BYTES
        || shards.len() != TOTAL_SHARDS
        || manifest.shard_hashes.len() != TOTAL_SHARDS
        || manifest.data_len > encoded_length_bound(maximum_original_length)
    {
        return Err(VaultError::Reconstruction(
            "Invalid stripe metadata bounds".into(),
        ));
    }
    // Count available shards
    let available = shards.iter().filter(|s| s.is_some()).count();

    trace!(
        chunk_index = manifest.chunk_index,
        available_shards = available,
        required_shards = ERASURE_K,
        "Reconstructing chunk from shards"
    );

    if available < ERASURE_K {
        warn!(
            chunk_index = manifest.chunk_index,
            available = available,
            required = ERASURE_K,
            "Insufficient shards for reconstruction"
        );
        return Err(VaultError::InsufficientShards {
            needed: ERASURE_K,
            have: available,
            total: TOTAL_SHARDS,
        });
    }

    // Verify hashes and prepare shard data
    let shard_size = shards
        .iter()
        .find_map(|s| s.as_ref().map(|shard| shard.data.len()))
        .ok_or_else(|| VaultError::Reconstruction("No shards available".to_string()))?;
    if shard_size == 0
        || (manifest.data_len > 0 && shard_size != manifest.data_len.div_ceil(ERASURE_K))
        || (manifest.data_len == 0
            && shard_size.saturating_sub(1).saturating_mul(ERASURE_K)
                >= encoded_length_bound(maximum_original_length))
        || shards.iter().flatten().any(|s| s.data.len() != shard_size)
    {
        return Err(VaultError::Reconstruction("Invalid shard length".into()));
    }

    let mut shard_data: Vec<Option<Vec<u8>>> = Vec::with_capacity(TOTAL_SHARDS);

    for (i, maybe_shard) in shards.iter().enumerate() {
        match maybe_shard {
            Some(shard) => {
                // Verify hash
                let computed_hash = hash_shard(&shard.data);
                if computed_hash != manifest.shard_hashes[i] {
                    return Err(VaultError::HashMismatch {
                        expected: hex::encode(manifest.shard_hashes[i]),
                        actual: hex::encode(computed_hash),
                    });
                }
                shard_data.push(Some(shard.data.clone()));
            }
            None => {
                shard_data.push(None);
            }
        }
    }

    // Reconstruct missing shards and extract original unpadded bytes. When `manifest.data_len`
    // is unspecified (`0`), `pad_to_multiple(..., 8)` means the unpadded XChaCha20-Poly1305
    // ciphertext length is uniquely authenticated within `[padded_len - 7, padded_len]`.
    let mut shards_for_reconstruction: Vec<Option<Vec<u8>>> = shard_data;
    let subkey = ctx.derive_subkey(file_root)?;
    let aad = ctx.aad();
    let cipher = XChaCha20Poly1305::new((&*subkey).into());
    let chunk_nonce = derive_chunk_nonce(nonce, manifest.chunk_index);
    let xnonce = XNonce::from(chunk_nonce);
    let compressed = if manifest.data_len > 0 {
        let encrypted = rs_decode_raw(&mut shards_for_reconstruction, manifest.data_len)?;
        cipher
            .decrypt(
                &xnonce,
                Payload {
                    msg: encrypted.as_ref(),
                    aad: &aad,
                },
            )
            .map_err(|e| VaultError::Decryption(e.to_string()))?
    } else {
        let padded = rs_decode_raw(&mut shards_for_reconstruction, shard_size * ERASURE_K)?;
        let mut decrypted = None;
        let mut last_err = None;
        for pad in 0..ERASURE_K {
            if padded.len() <= pad {
                break;
            }
            match cipher.decrypt(
                &xnonce,
                Payload {
                    msg: &padded[..padded.len() - pad],
                    aad: &aad,
                },
            ) {
                Ok(plain) => {
                    decrypted = Some(plain);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        decrypted.ok_or_else(|| {
            VaultError::Decryption(
                last_err
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "Decryption failed".into()),
            )
        })?
    };

    // Decompress
    let mut original = Vec::new();
    zstd::stream::read::Decoder::new(compressed.as_slice())
        .map_err(|e| VaultError::Decompression(e.to_string()))?
        .take(maximum_original_length as u64 + 1)
        .read_to_end(&mut original)
        .map_err(|e| VaultError::Decompression(e.to_string()))?;
    if original.len() > maximum_original_length {
        return Err(VaultError::Decompression(
            "Stripe exceeds its recorded source length".into(),
        ));
    }

    Ok(original)
}

// ============================================================================
// Helper Functions
// ============================================================================

/// Erasure-codes an arbitrary non-empty byte buffer using Reed-Solomon 8+6.
pub fn rs_encode_raw(data: &[u8]) -> Result<Vec<Vec<u8>>, VaultError> {
    if data.is_empty() {
        return Err(VaultError::ErasureCoding(
            "Cannot erasure-code empty buffer".into(),
        ));
    }
    let padded = pad_to_multiple(data, ERASURE_K);
    let shard_size = padded.len() / ERASURE_K;
    let mut shard_data: Vec<Vec<u8>> = padded
        .chunks(shard_size)
        .map(|chunk| chunk.to_vec())
        .collect();
    for _ in 0..ERASURE_M {
        shard_data.push(vec![0u8; shard_size]);
    }
    RS_ENCODER
        .as_ref()
        .map_err(|e| VaultError::ErasureCoding(e.clone()))?
        .encode(&mut shard_data)
        .map_err(|e| VaultError::ErasureCoding(format!("{e:?}")))?;
    Ok(shard_data)
}

/// Reconstructs the original unpadded bytes of length `original_len` from >=8 RS shards.
pub fn rs_decode_raw(
    shards: &mut [Option<Vec<u8>>],
    original_len: usize,
) -> Result<Vec<u8>, VaultError> {
    if original_len == 0 || shards.len() != TOTAL_SHARDS {
        return Err(VaultError::Reconstruction(
            "Invalid shard vector or target length".into(),
        ));
    }
    let available = shards.iter().filter(|s| s.is_some()).count();
    if available < ERASURE_K {
        return Err(VaultError::InsufficientShards {
            needed: ERASURE_K,
            have: available,
            total: TOTAL_SHARDS,
        });
    }
    let expected_shard_size = original_len.div_ceil(ERASURE_K);
    if shards
        .iter()
        .flatten()
        .any(|s| s.len() != expected_shard_size)
    {
        return Err(VaultError::Reconstruction(
            "Invalid shard length for reconstruction".into(),
        ));
    }
    RS_ENCODER
        .as_ref()
        .map_err(|e| VaultError::Reconstruction(e.clone()))?
        .reconstruct(shards)
        .map_err(|e| VaultError::Reconstruction(format!("{e:?}")))?;

    let mut out = Vec::with_capacity(expected_shard_size * ERASURE_K);
    for shard in shards.iter().take(ERASURE_K).flatten() {
        out.extend_from_slice(shard);
    }
    out.truncate(original_len);
    Ok(out)
}

/// Pad data to be a multiple of `divisor`.
pub(super) fn pad_to_multiple(data: &[u8], divisor: usize) -> Vec<u8> {
    let remainder = data.len() % divisor;
    if remainder == 0 {
        data.to_vec()
    } else {
        let padding_needed = divisor - remainder;
        let mut padded = data.to_vec();
        padded.extend(vec![0u8; padding_needed]);
        padded
    }
}

/// Compute SHA256 hash of a shard.
pub(super) fn hash_shard(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

// ============================================================================
// Merkle Tree Functions (Phase 12 Optimization)
// ============================================================================

/// SHA256 hasher for rs_merkle.
#[derive(Clone)]
pub struct Sha256Hasher;

impl Hasher for Sha256Hasher {
    type Hash = [u8; 32];

    fn hash(data: &[u8]) -> Self::Hash {
        let mut hasher = Sha256::new();
        hasher.update(data);
        hasher.finalize().into()
    }
}

/// Build a Merkle root from shard hashes.
/// Returns the 32-byte root hash.
pub fn build_merkle_root(shard_hashes: &[[u8; 32]]) -> [u8; 32] {
    if shard_hashes.is_empty() {
        return [0u8; 32];
    }
    let tree = MerkleTree::<Sha256Hasher>::from_leaves(shard_hashes);
    tree.root().unwrap_or([0u8; 32])
}

/// Generate a Merkle proof for a specific shard index.
/// Generate a Merkle proof for a specific shard index.
/// Returns the proof hashes and the leaf index.
pub fn generate_merkle_proof(
    shard_hashes: &[[u8; 32]],
    shard_index: usize,
) -> (Vec<[u8; 32]>, Vec<usize>) {
    if shard_hashes.is_empty() || shard_index >= shard_hashes.len() {
        return (Vec::new(), Vec::new());
    }

    let tree = MerkleTree::<Sha256Hasher>::from_leaves(shard_hashes);
    let proof = tree.proof(&[shard_index]);
    let proof_hashes = proof.proof_hashes().to_vec();

    // Return proof hashes and the leaf indices for verification
    (proof_hashes, vec![shard_index])
}

/// Verify a Merkle proof against a root.
/// Returns true if the proof is valid.
pub fn verify_merkle_proof(
    root: &[u8; 32],
    leaf_hash: &[u8; 32],
    proof_hashes: &[[u8; 32]],
    leaf_index: usize,
    total_leaves: usize,
) -> bool {
    if proof_hashes.is_empty() && total_leaves == 1 {
        // Single leaf tree - root equals leaf
        return root == leaf_hash;
    }

    let proof = MerkleProof::<Sha256Hasher>::new(proof_hashes.to_vec());
    proof.verify(*root, &[leaf_index], &[*leaf_hash], total_leaves)
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests;
