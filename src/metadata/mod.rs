//! Metadata module: Database schema and persistent state management.
//!
//! Uses `redb` for embedded, pure-Rust key-value storage with explicit
//! table definitions for type safety.
//!
//! # Architecture
//!
//! - **Tables**: Defined in `tables.rs` with typed keys/values
//! - **Types**: Core data structures (`FileManifest`, `PeerStats`, etc.)
//! - **Operations**: Split by domain (`file_ops`, `peer_ops`, `location_ops`, etc.)
//!
//! # Key Tables
//!
//! | Table | Key | Value | Purpose |
//! |-------|-----|-------|---------|
//! | `TABLE_FILES` | UUID | `FileManifest` | File metadata |
//! | `TABLE_PEERS` | PeerId bytes | `PeerStats` | Peer reputation |
//! | `TABLE_PLACEMENTS` | `PlacementId` | `PlacementRecord` | Active placement state |
//! | `TABLE_FILE_HEALTH` | UUID | `FileHealthCache` | Cached health status |

mod backup_ops;
mod bandwidth_ops;
pub mod bilateral;
mod capsule_ops;
mod db;
pub mod envelope;
mod file_ops;
mod health_ops;
mod host_placement;
mod journal_ops;
mod pack_ops;
mod peer_ops;
mod placement;
mod profile;
mod reliable_peers;
#[allow(dead_code)]
mod repair_ops;
#[allow(dead_code)]
pub(crate) mod repair_plans;
#[allow(dead_code)]
pub(crate) mod repair_policy;
pub(crate) mod repair_records;
pub(crate) mod summary_counters;
mod tables;
mod transfer_ops;
mod types;
mod upload_ops;

#[cfg(test)]
pub(crate) mod tests;

// Re-export all public items for backward compatibility
pub use backup_ops::independent_shard_hosts;
pub use bilateral::*;
pub use capsule_ops::{
    DirtyRecoveryKey, LocalRecoveryState, LocalSegmentRecord, RetiringSegmentPlacement,
};
pub use db::*;
pub use host_placement::*;
pub use pack_ops::PackDeleteAction;
pub use peer_ops::{
    DRAINING_DEADLINE_MAX_FUTURE_SECS, DRAINING_DEADLINE_PAST_SLACK_SECS,
    DRAINING_PLACEMENT_COOLDOWN_SECS, DrainingDeadlineStatus,
    MAX_DRAINING_MIGRATIONS_PER_HOST_PER_DAY, OutboundAuditOutcome, classify_draining_deadline,
    draining_migration_daily_cap,
};
pub use placement::*;
pub use profile::{DEFAULT_STRIPE_MIB, StripeProfile};
pub use reliable_peers::{
    CachedReliablePeer, MAX_CACHED_BOOTSTRAP_PEERS, MAX_STARTUP_CACHED_PEER_DIALS,
    ReliablePeerEntry,
};
pub use repair_plans::RedundancyRepairPressure;
pub use repair_policy::{RepairKey, RepairPolicy};
pub use summary_counters::{HostedOwnerAggregate, SummaryCounters};
pub use tables::*;
pub use types::*;
pub use upload_ops::*;
