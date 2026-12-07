//! Table definitions for redb database.
//!
//! All tables use `&[u8]` for both keys and values, with explicitly versioned record envelopes or fixed-width schema-defined values.

use redb::TableDefinition;

/// Files table: Maps file UUID to FileManifest (serialized as bytes).
/// Key: UUID bytes (16 bytes)
/// Value: Versioned envelope containing FileManifest
pub const TABLE_FILES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("files");

/// Peers table: Peer reputation and stats.
/// Key: PeerId bytes
/// Value: Versioned envelope containing PeerStats
pub const TABLE_PEERS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("peers");

/// Pending uploads table: Tracks in-progress chunked uploads.
/// Key: Upload session UUID bytes (16 bytes)
/// Value: Versioned envelope containing PendingUpload
pub const TABLE_PENDING_UPLOADS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("pending_uploads");
/// Upload UUID -> bounded durable completion envelope, independent of source lifetime.
pub const TABLE_UPLOAD_COMPLETIONS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("upload_completions");

/// File health cache table: Cached health status per file.
/// Key: File UUID bytes (16 bytes)
/// Value: Versioned envelope containing FileHealthCache
/// Updated by Sentinel during audit cycles.
pub const TABLE_FILE_HEALTH: TableDefinition<&[u8], &[u8]> = TableDefinition::new("file_health");

/// Transfer tracking table: Active upload/download progress for resumable transfers.
/// Key: Transfer ID (UUID bytes, 16 bytes)
/// Value: Versioned envelope containing TransferProgress
/// Used for progress UI and resume capability after interruption.
pub const TABLE_TRANSFERS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("transfers");

/// Time-ordered audit due queue.
///
/// Key: [next_audit_ts_be (8)] + [peer_id bytes]
/// Value: empty
///
/// Allows Sentinel to fetch only peers whose audit interval has expired.
pub const TABLE_PEER_AUDIT_QUEUE: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("peer_audit_queue");

/// Peer audit schedule (lookup for removing old queue entries).
///
/// Key: [peer_id bytes]
/// Value: [next_audit_ts_be (8)]
pub const TABLE_PEER_AUDIT_SCHEDULE: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("peer_audit_schedule");

/// Time-ordered offline-check due queue.
///
/// Key: [next_offline_check_ts_be (8)] + [peer_id bytes]
/// Value: empty
pub const TABLE_PEER_OFFLINE_QUEUE: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("peer_offline_queue");

/// Peer offline-check schedule (lookup for removing old queue entries).
///
/// Key: [peer_id bytes]
/// Value: [next_offline_check_ts_be (8)]
pub const TABLE_PEER_OFFLINE_SCHEDULE: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("peer_offline_schedule");

/// Storage metrics table: persistent counters for expensive-to-compute storage stats.
///
/// Key: metric name (bytes)
/// Value: big-endian u64 (8 bytes)
///
/// Issue #26: used to avoid full filesystem walks for shard store disk usage.
pub const TABLE_STORAGE_METRICS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("storage_metrics");

/// Schema table definitions.
pub const TABLE_SCHEMA: TableDefinition<u8, u32> = TableDefinition::new("backdit_schema");
/// Owner placements, keyed by random 256-bit placement ID.
pub const TABLE_PLACEMENTS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("placements");
/// Durable, compare-and-swap operation journals keyed by UUID bytes.
pub const TABLE_JOURNAL: TableDefinition<&[u8], &[u8]> = TableDefinition::new("journal");

/// Host lifecycle and original signed receipts; keyed only by random placement ID.
pub const TABLE_HOST_PLACEMENTS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("host_placements");
/// Permanent account-signed device revocations: account bytes + device PeerId.
pub const TABLE_DEVICE_REVOCATIONS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("device_revocations");
pub const TABLE_BACKUP_INTENTS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("backup_intents");
/// In-progress per-stripe SHA-256 hashes and source fingerprints for single-pass streaming uploads.
/// Key: file_id (16B) || file_version_id (16B) || chunk_index (4B BE), or `b"fp"` || file_id || version_id.
pub const TABLE_BACKUP_STRIPE_HASHES: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("backup_stripe_hashes");
/// file/version/chunk/shard/placement -> originating upload/repair journal UUID.
pub const TABLE_PLACEMENT_INDEX: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("placement_index");
pub const TABLE_PLACEMENT_DELETE_INDEX: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("placement_delete_index");
pub const TABLE_PACKS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("packs");
/// Immutable member -> pack identity, retained as a deletion retry tombstone.
pub const TABLE_PACK_MEMBERS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("pack_members");

/// Receipt/source-bound owner observations, keyed by random placement ID.
pub(crate) const TABLE_PLACEMENT_OBSERVATIONS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("placement_observations");
/// Physical file/version/stripe -> versioned hysteresis state.
pub(crate) const TABLE_STRIPE_REPAIR_STATE: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("stripe_repair_state");
/// One durable pending job per physical stripe, shared by manual/automatic requests.
pub(crate) const TABLE_REPAIR_JOBS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("repair_jobs");
/// Priority u8 + due u64 BE + physical key -> empty value; candidates, not claims.
pub(crate) const TABLE_REPAIR_DUE: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("repair_due");
/// File/version UUID pair -> first deletion-intent timestamp u64 BE.
pub(crate) const TABLE_BACKUP_DELETIONS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("backup_deletions");
/// Physical repair key -> fenced producer/run/admission claim (record 34).
pub(crate) const TABLE_REPAIR_CLAIMS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("repair_claims");
/// Plan UUID -> immutable replacement intent with revisioned progress (record 35).
pub(crate) const TABLE_REPAIR_PLANS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("repair_plans");
/// Physical repair key -> unfinished plan UUID; bounded restart/deletion discovery.
pub(crate) const TABLE_ACTIVE_REPAIR_PLANS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("active_repair_plans");

/// Bilateral account-to-account storage-time ledger.
pub const TABLE_BILATERAL_LEDGER: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("bilateral_ledger");

/// Rolling daily and monthly bandwidth usage counters (Phase 12).
pub const TABLE_BANDWIDTH_USAGE: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("bandwidth_usage");

/// Strictly local-only source path index (`file_id` -> UTF-8 local disk path).
/// Never serialized into Recovery Capsules or segments.
pub const TABLE_LOCAL_SOURCES: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("local_sources");
