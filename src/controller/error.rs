//! Controller error types.

use std::path::PathBuf;
use thiserror::Error;

use crate::metadata::MetadataError;
use crate::network::NetworkError;
use crate::vault::VaultError;

/// Controller errors that can occur during file operations.
#[derive(Error, Debug)]
#[non_exhaustive]
pub enum ControllerError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Vault error: {0}")]
    Vault(#[from] VaultError),

    #[error("Network error: {0}")]
    Network(#[from] NetworkError),

    #[error("Metadata error: {0}")]
    Metadata(#[from] MetadataError),

    #[error("Time error: {0}")]
    Time(#[from] crate::common::time::TimeError),

    #[error("File not found: {path}")]
    FileNotFound { path: PathBuf },

    #[error("Insufficient peers: need {needed}, have {have}")]
    InsufficientPeers { needed: usize, have: usize },

    #[error(
        "Insufficient peers: need {needed}, have {have} ({have} eligible of {connected} connected peers: {breakdown})"
    )]
    InsufficientPeersWithBreakdown {
        needed: usize,
        have: usize,
        connected: usize,
        breakdown: String,
    },

    #[error(
        "Insufficient storage credit across available peers: need {needed} eligible hosts, have {eligible} ({credit_limited} credit-limited)"
    )]
    InsufficientCredit {
        needed: usize,
        eligible: usize,
        credit_limited: usize,
    },

    #[error("Upload failed: only {successful}/{total} shards distributed")]
    UploadFailed { successful: usize, total: usize },

    #[error("Download failed: only {fetched}/{needed} shards available for chunk {chunk_index}")]
    DownloadFailed {
        chunk_index: u32,
        fetched: usize,
        needed: usize,
    },

    #[error("Quota exceeded: {current_gb:.2} GB used of {max_gb} GB")]
    QuotaExceeded { current_gb: f64, max_gb: u64 },

    #[error("Shard too large: {size} bytes exceeds maximum")]
    ShardTooLarge { size: usize },

    #[error("Hash mismatch: {context} - computed hash does not match expected")]
    HashMismatch { context: String },

    #[error("Cannot upload: no peers connected (offline)")]
    Offline,

    #[error(
        "Friends-only mode: no trusted peers connected (configured {configured}, connected {connected})"
    )]
    FriendsOnlyNoTrustedPeers { configured: usize, connected: usize },

    #[error("File was modified during upload")]
    FileModified,

    #[error("Upload transfer is already running")]
    TransferBusy,

    #[error("Upload transfer was cancelled")]
    TransferCancelled,

    #[error("Internal error: {0}")]
    Internal(String),

    #[error("Identity error: {0}")]
    Identity(String),
}
