use super::*;

// ============================================================================
// Data Structures
// ============================================================================

/// Manifest describing a stored file and its shards.
///
/// The `FileManifest` is the root metadata object for each file stored in Backdit.
/// It contains all information needed to reconstruct the file from the network.
///
/// # Key Fields
///
/// ## `merkle_root`
/// A 32-byte SHA256 Merkle root derived from all shard hashes using `vault::build_merkle_root()`.
/// This compact representation replaces sending all 14 shard hashes over the wire (saving 416 bytes).
///
/// **Derivation process:**
/// 1. Hash each of the 14 shards with SHA256 → `[shard_hash_0, ..., shard_hash_13]`
/// 2. Build a Merkle tree with these hashes as leaves
/// 3. The root of this tree is stored as `merkle_root`
/// 4. Shard hashes are recorded in the file's `FileManifest` and `PlacementRecord`s
///
/// ## `nonce`
/// A 24-byte random value generated once per file using `rand::rng()`.
/// Used as the nonce for XChaCha20-Poly1305 AEAD encryption.
///
/// **Security properties:**
/// - XChaCha20 uses a 192-bit nonce (24 bytes), large enough for random generation without collision risk
/// - Vault derives a distinct nonce for each stripe from this base and its index
/// - Never reuse the same (key, nonce) pair across different files
///
/// # Example
///
/// ```rust
/// use backdit::common::time::unix_timestamp;
/// use backdit::metadata::{FileManifest, FileStorage, StripeProfile};
/// use uuid::Uuid;
///
/// let manifest = FileManifest {
///     storage: FileStorage::Direct,
///     profile: StripeProfile::default(),
///     id: Uuid::new_v4(),
///     name: "document.pdf".to_string(),
///     size: 5_242_880,
///     content_hash: [0u8; 32],
///     nonce: [1u8; 24],
///     merkle_root: [2u8; 32],
///     created_at: unix_timestamp().expect("system clock after epoch"),
///     expires_at: None,
/// };
/// assert_eq!(manifest.name, "document.pdf");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileManifest {
    pub storage: FileStorage,
    /// Recorded transform layout; future defaults cannot reinterpret this backup.
    pub profile: crate::metadata::StripeProfile,
    /// Unique identifier for this file (UUID v4).
    pub id: Uuid,

    /// Original filename (UTF-8, no path components).
    pub name: String,

    /// Original file size in bytes (before compression/encryption).
    pub size: u64,

    /// SHA-256 hash of the original file content.
    /// Used to verify integrity after reconstruction.
    pub content_hash: [u8; 32],

    /// XChaCha20-Poly1305 nonce (24 bytes).
    /// Randomly generated per file using a CSPRNG.
    /// See `rand::rng().fill_bytes()`.
    pub nonce: [u8; 24],

    /// Merkle root of all shard hashes (32 bytes).
    /// Derived using `vault::build_merkle_root()` from SHA256 hashes of all 14 shards.
    /// Enables bandwidth-efficient audit proofs (log₂(14) ≈ 4 hashes per proof).
    pub merkle_root: [u8; 32],

    /// Unix timestamp when the file was stored (seconds since epoch).
    pub created_at: u64,

    /// Optional Unix timestamp for file expiration.
    /// If set, the file may be garbage-collected after this time.
    pub expires_at: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum FileStorage {
    #[default]
    Direct,
    /// Internal physical manifest; never a user-visible file.
    PackData,
    Packed {
        pack_id: Uuid,
        pack_version: Uuid,
        member_version: Uuid,
        pack_size: u64,
    },
}
impl FileStorage {
    pub fn source_size(self, logical_size: u64) -> u64 {
        match self {
            Self::Packed { pack_size, .. } => pack_size,
            _ => logical_size,
        }
    }
    pub(crate) fn validate(self, logical_size: u64) -> Result<(), MetadataError> {
        match self {
            Self::Direct => {}
            Self::PackData
                if !(crate::packs::PACK_HEADER_BYTES..=crate::packs::PACK_TARGET)
                    .contains(&logical_size) =>
            {
                return Err(MetadataError::InvalidRecord(
                    "invalid physical pack size".into(),
                ));
            }
            Self::Packed {
                pack_id,
                pack_version,
                member_version,
                pack_size,
            } if (pack_id.is_nil()
                || pack_version.is_nil()
                || member_version.is_nil()
                || !(crate::packs::PACK_HEADER_BYTES..=crate::packs::PACK_TARGET)
                    .contains(&pack_size)
                || logical_size > pack_size) =>
            {
                return Err(MetadataError::InvalidRecord(
                    "invalid packed file bounds".into(),
                ));
            }
            _ => {}
        }
        Ok(())
    }
}

/// Sync state for a file.
/// Pending upload session for chunked/resumable uploads.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingUpload {
    /// Unique upload session ID.
    pub upload_id: Uuid,

    /// Original filename.
    pub file_name: String,

    /// Expected total file size in bytes.
    pub file_size: u64,

    /// Size of each chunk (default 1MB).
    pub chunk_size: usize,

    /// Total number of chunks expected.
    pub total_chunks: u32,

    /// Bitmap of received chunks (true = received).
    pub chunks_received: Vec<bool>,

    /// Path to temp file where chunks are written.
    pub temp_file_path: String,

    /// When the upload session was created (Unix seconds).
    pub created_at: u64,

    /// When the session expires if not completed (Unix seconds).
    pub expires_at: u64,
}

// ============================================================================
// Peer Maturity & Growth Pool Parameters
// ============================================================================

/// Number of successful audits required for peer maturity (`Tenured` tier).
pub const MATURITY_THRESHOLD: u32 = 20;

/// Fraction of storage quota allocated to shared growth pool (5%).
///
/// This is a small, fixed global budget that provides a baseline upload allowance
/// to eligible peers (including mature ones), enabling network expansion without
/// requiring a peer to already be actively hosting.
pub const GROWTH_POOL_FRACTION: f64 = 0.05;

/// Growth pool multiplier applied once a peer reaches 20+ successful audits.
pub const GROWTH_POOL_MATURE_MULTIPLIER_20: f64 = 2.0;

/// Growth pool multiplier applied once a peer reaches 50+ successful audits.
pub const GROWTH_POOL_MATURE_MULTIPLIER_50: f64 = 4.0;

// ============================================================================
// File Health Cache
// ============================================================================

/// Overall health status for a file.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub enum HealthStatus {
    /// Every chunk satisfies the 14-independent-account placement policy.
    #[default]
    Healthy,
    /// At least eight independent accounts, below full durability policy.
    AtRisk,
    /// Fewer than eight independent accounts or unknown availability.
    Critical,
}

/// Cached health status for a file.
/// Updated by Sentinel during audit cycles.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileHealthCache {
    /// Number of chunks in the file.
    pub chunks: usize,
    /// Total expected shards (chunks × 14).
    pub total_shards: usize,
    /// Shards with at least 1 known peer location.
    pub healthy_shards: usize,
    /// Minimum shards in any single chunk (worst case for recovery).
    pub min_chunk_shards: u8,
    /// Overall health status.
    pub status: HealthStatus,
    /// When this was last computed (Unix seconds).
    pub updated_at: u64,
    /// Issue #44: Minimum estimated retention-based survival window in hours.
    /// Now based on unique healthy hosting peers (pessimistic peer-centric proxy).
    pub min_retention_hours: u32,

    /// Estimated average retention-based survival window in hours.
    /// Calculated as the mean retention credit of unique healthy hosting peers.
    pub avg_retention_hours: u32,

    /// Estimated best-case retention-based survival window in hours.
    /// Calculated as the max retention credit of unique healthy hosting peers.
    pub max_retention_hours: u32,

    /// Number of unique healthy peers contributing to retention estimates.
    /// Used for weighted global aggregation in the dashboard.
    pub retention_peer_count: u32,
}

impl Default for FileHealthCache {
    fn default() -> Self {
        Self {
            chunks: 1,
            total_shards: 14,
            healthy_shards: 14,
            min_chunk_shards: 14,
            status: HealthStatus::Healthy,
            updated_at: 0,
            min_retention_hours: 0,
            avg_retention_hours: 0,
            max_retention_hours: 0,
            retention_peer_count: 0,
        }
    }
}

impl FileHealthCache {
    /// No evidence is not a healthy backup. Empty files have no missing data shards.
    /// Used when no cached data exists yet.
    pub fn default_for_chunks(chunks: usize) -> Self {
        let total_shards = chunks * 14;
        Self {
            chunks,
            total_shards,
            healthy_shards: 0,
            min_chunk_shards: 0,
            status: if chunks == 0 {
                HealthStatus::Healthy
            } else {
                HealthStatus::Critical
            },
            updated_at: 0,
            min_retention_hours: 0,
            avg_retention_hours: 0,
            max_retention_hours: 0,
            retention_peer_count: 0,
        }
    }
}
