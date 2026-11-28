//! Stable public error contract shared by HTTP and native IPC.
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    DiskFull,
    PermissionDenied,
    NetworkUnreachable,
    InsufficientPeers,
    InsufficientCredit,
    CorruptedObject,
    RecoveryMetadataUnavailable,
    AuthenticationRequired,
    VersionMismatch,
    DaemonUnavailable,
    InvalidRequest,
    NotFound,
    Conflict,
    PayloadTooLarge,
    RateLimited,
    Timeout,
    QuotaExceeded,
    InternalError,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorResponse {
    pub code: ErrorCode,
    pub message: String,
    pub details: String,
    pub retryable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

impl ErrorResponse {
    pub fn new(code: ErrorCode) -> Self {
        use ErrorCode::*;
        let (message, details, retryable) = match code {
            DiskFull => (
                "The disk is full",
                "Free space on the configured storage disk, then retry.",
                true,
            ),
            PermissionDenied => (
                "Storage permission denied",
                "Check that your account can access the configured storage directory.",
                false,
            ),
            NetworkUnreachable => (
                "The network is unreachable",
                "Check your connection and configured peers, then retry.",
                true,
            ),
            InsufficientPeers => (
                "Not enough storage peers are available",
                "Wait for more peers to connect or check your bootnodes.",
                true,
            ),
            InsufficientCredit => (
                "Insufficient storage credit",
                "Contribute storage and wait for verified credit before retrying.",
                false,
            ),
            CorruptedObject => (
                "Stored data failed validation",
                "Retry recovery from another replica. Keep the affected data for diagnosis.",
                false,
            ),
            RecoveryMetadataUnavailable => (
                "Recovery metadata is unavailable",
                "Reconnect and retry recovery when metadata replicas are reachable.",
                true,
            ),
            AuthenticationRequired => (
                "Local authentication is required",
                "Restart the application to reload the local credential. Do not share token files.",
                false,
            ),
            VersionMismatch => (
                "The stored data or protocol version is unsupported",
                "Use a compatible application version or initialize a fresh Backdit account.",
                false,
            ),
            DaemonUnavailable => (
                "The local daemon is unavailable",
                "Start or restart the daemon, then retry.",
                true,
            ),
            InvalidRequest => (
                "The request is invalid",
                "Check the supplied values and try again.",
                false,
            ),
            NotFound => (
                "The requested item was not found",
                "Refresh the view and check that the item still exists.",
                false,
            ),
            Conflict => (
                "The operation conflicts with current state",
                "Refresh the view before retrying. Setup requires an unused storage directory.",
                false,
            ),
            PayloadTooLarge => (
                "The request exceeds size limits",
                "Use chunked upload for large files.",
                false,
            ),
            RateLimited => (
                "Too many operations are pending",
                "Wait for pending operations to finish, then retry.",
                true,
            ),
            Timeout => (
                "The operation timed out",
                "Check connectivity and retry. Check transfer progress before restarting an upload.",
                true,
            ),
            QuotaExceeded => (
                "The storage quota has been exceeded",
                "Increase the quota or remove unneeded data, then retry.",
                false,
            ),
            InternalError => (
                "The operation could not be completed",
                "Check the local logs for diagnostic information.",
                false,
            ),
        };
        Self {
            code,
            message: message.into(),
            details: details.into(),
            retryable,
            context: None,
            source: None,
        }
    }

    /// Public metadata is categorical; never serialize an underlying error or path.
    pub fn with_context(mut self, context: &str) -> Self {
        self.context = Some(context.into());
        self
    }

    pub fn from_io(error: &std::io::Error) -> Self {
        use std::io::ErrorKind;
        let code = match error.kind() {
            ErrorKind::StorageFull => ErrorCode::DiskFull,
            ErrorKind::PermissionDenied => ErrorCode::PermissionDenied,
            ErrorKind::NetworkUnreachable
            | ErrorKind::HostUnreachable
            | ErrorKind::ConnectionRefused
            | ErrorKind::ConnectionAborted
            | ErrorKind::ConnectionReset
            | ErrorKind::NotConnected => ErrorCode::NetworkUnreachable,
            ErrorKind::TimedOut => ErrorCode::Timeout,
            ErrorKind::WouldBlock => ErrorCode::RateLimited,
            ErrorKind::InvalidData => ErrorCode::CorruptedObject,
            ErrorKind::NotFound => ErrorCode::NotFound,
            _ => ErrorCode::InternalError,
        };
        let mut response = Self::new(code);
        response.source = Some("io".into());
        response
    }
}

impl std::fmt::Display for ErrorResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.message, self.details)
    }
}
