//! Network error types.

use thiserror::Error;

/// Network errors that can occur during P2P operations.
#[derive(Error, Debug, Clone)]
#[non_exhaustive]
pub enum NetworkError {
    #[error("Placement authentication failed")]
    PlacementAuthenticationFailed,

    #[error("Placement ciphertext or receipt is corrupt")]
    CorruptedPlacement,

    #[error("Placement resources temporarily unavailable")]
    ResourceUnavailable,

    #[error("Remote placement operation rejected: {0}")]
    PlacementRejected(crate::network::protocol::RemoteError),

    #[error(transparent)]
    Shutdown(#[from] crate::workers::ShutdownError),

    /// Peer is unreachable (DialFailure, Timeout, ConnectionClosed).
    /// This is NOT a malicious failure - the peer may just be offline.
    /// Sentinel should treat this as neutral (no score penalty).
    #[error("Peer unreachable: {0}")]
    PeerUnreachable(String),

    #[error("Transport error: {0}")]
    Transport(String),

    #[error("Dial error: {0}")]
    Dial(String),

    #[error("Protocol error: {0}")]
    Protocol(String),

    #[error("Shard not found: {hash}")]
    ShardNotFound { hash: String },

    #[error("Request failed: {0}")]
    RequestFailed(String),

    #[error("No providers found for shard")]
    NoProviders,

    #[error("Channel closed")]
    ChannelClosed,

    #[error("Quota exceeded on remote peer")]
    QuotaExceeded,

    #[error("Insufficient credit: {0}")]
    InsufficientCredit(String),

    #[error("Invalid POW puzzle solution from peer {peer_id}")]
    InvalidPuzzle { peer_id: String },
}
