//! Data types and structures for metadata module.
//!
//! Contains all structs, enums, and their impl blocks that don't require MetadataDb.

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

// ============================================================================
mod files;
mod peers;
mod reputation;
mod transfers;

pub use files::*;
pub use peers::*;
pub use reputation::*;
pub use transfers::*;

// Database Errors
// ============================================================================

#[derive(Error, Debug)]
#[non_exhaustive]
pub enum MetadataError {
    #[error("Database error: {0}")]
    DatabaseError(#[from] redb::DatabaseError),

    #[error("Table error: {0}")]
    TableError(#[from] redb::TableError),

    #[error("Storage error: {0}")]
    StorageError(#[from] redb::StorageError),

    #[error("Transaction error: {0}")]
    TransactionError(#[from] redb::TransactionError),

    #[error("Commit error: {0}")]
    CommitError(#[from] redb::CommitError),

    #[error("Set durability error: {0}")]
    SetDurabilityError(#[from] redb::SetDurabilityError),

    #[error("Serialization error: {0}")]
    SerializationError(String),

    #[error("Unsupported metadata schema: {0}")]
    UnsupportedSchema(String),

    #[error("Unsupported metadata record version: {0}")]
    UnsupportedRecordVersion(u16),

    #[error("Invalid metadata record: {0}")]
    InvalidRecord(String),

    #[error("Invalid metadata state: {0}")]
    InvalidState(String),

    #[error("Metadata database is shut down")]
    Closed,

    #[error("Metadata worker panicked")]
    WorkerPanicked,

    #[error("Host device revocation capacity exhausted")]
    RevocationCapacity,

    #[error("Upload acknowledgement retention capacity exhausted")]
    UploadCompletionCapacity,

    #[error("Journal conflict: {0}")]
    JournalConflict(String),

    #[error("File not found: {0}")]
    FileNotFound(Uuid),

    #[error("IO error: {0}")]
    IoError(#[from] std::io::Error),
}
