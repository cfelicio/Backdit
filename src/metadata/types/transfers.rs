use super::*;

// ============================================================================
// Transfer Progress (Resumable Uploads)
// ============================================================================

/// Direction of a transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransferDirection {
    /// Uploading a file to the network.
    Upload,
    /// Downloading a file from the network.
    Download,
}

/// Status of a transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransferStatus {
    /// Transfer in progress.
    InProgress,
    /// Transfer paused (can be resumed).
    Paused,
    /// Transfer completed successfully.
    Completed,
    /// Transfer failed (error message in `error` field).
    Failed,
}

/// Progress tracking for active uploads/downloads.
///
/// Stored in `TABLE_TRANSFERS` to enable:
/// - **Resumable uploads**: Resume from last successful chunk after crash/restart
/// - **Progress UI**: Real-time progress visible in the Web UI for both uploads and downloads
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferProgress {
    /// Unique transfer ID.
    pub id: Uuid,
    /// Associated file ID (may not exist yet for in-progress uploads).
    pub file_id: Option<Uuid>,
    /// Direction: upload or download.
    pub direction: TransferDirection,
    /// Current status.
    pub status: TransferStatus,
    /// Original filename.
    pub file_name: String,
    /// Total file size in bytes.
    pub file_size: u64,
    /// Total number of chunks.
    pub total_chunks: u32,
    /// Chunks successfully processed.
    pub chunks_completed: u32,
    /// Bytes transferred so far.
    pub bytes_transferred: u64,
    /// Unix timestamp when transfer started.
    pub started_at: u64,
    /// Unix timestamp of last progress update.
    pub updated_at: u64,
    /// Error message if failed.
    pub error: Option<String>,
    /// Optional source path on disk (for local-path uploads).
    pub source_path: Option<String>,
    /// Encryption nonce (for resuming uploads - needed to continue encryption).
    pub nonce: Option<[u8; 24]>,
    /// Content hash (computed during the upload stream, stored for resume/finalization).
    pub content_hash: Option<[u8; 32]>,
}

impl TransferProgress {
    /// Get progress as percentage (0.0 - 100.0).
    pub fn percent_complete(&self) -> f64 {
        if self.total_chunks == 0 {
            return 0.0;
        }
        (self.chunks_completed as f64 / self.total_chunks as f64) * 100.0
    }

    /// Estimated time remaining in seconds (based on current rate).
    pub fn eta_seconds(&self, now: u64) -> Option<u64> {
        if self.chunks_completed == 0 {
            return None;
        }
        let elapsed = now.saturating_sub(self.started_at);
        if elapsed == 0 {
            return None;
        }
        let rate = self.chunks_completed as f64 / elapsed as f64;
        if rate <= 0.0 {
            return None;
        }
        let remaining = self.total_chunks.saturating_sub(self.chunks_completed);
        Some((remaining as f64 / rate) as u64)
    }
}
