//! Typed internal failures with a stable, sanitized local API envelope.
pub use super::error_contract::{ErrorCode, ErrorResponse};
use axum::{
    Json,
    body::{Body, to_bytes},
    extract::Request,
    http::StatusCode,
    middleware::Next,
    response::{IntoResponse, Response},
};
use std::error::Error;

#[derive(Debug, thiserror::Error)]
#[error("{envelope:?}")]
pub struct ApiError {
    status: StatusCode,
    envelope: ErrorResponse,
    #[source]
    cause: Option<Box<dyn Error + Send + Sync>>,
}
impl ApiError {
    pub fn new(status: StatusCode, message: impl Into<String>) -> Self {
        let mut envelope = ErrorResponse::new(code_for_status(status));
        if status.is_client_error() {
            envelope.message = message.into();
        }
        Self {
            status,
            envelope,
            cause: None,
        }
    }
    pub fn envelope(&self) -> ErrorResponse {
        self.envelope.clone()
    }
    pub fn code(status: StatusCode, code: ErrorCode) -> Self {
        Self {
            status,
            envelope: ErrorResponse::new(code),
            cause: None,
        }
    }
    pub fn from_source<E: Error + Send + Sync + 'static>(
        status: StatusCode,
        cause: E,
        context: &str,
    ) -> Self {
        let code = classify(&cause).unwrap_or_else(|| code_for_status(status));
        let status = status_for_code(code, status);
        let mut envelope = ErrorResponse::new(code).with_context(context);
        if let Some(state_msg) = find_invalid_state(&cause) {
            if state_msg.contains("deletion") {
                envelope.message = "File is marked for deletion and cannot be repaired".into();
                envelope.details =
                    "Deletion is already in progress. Refresh the view once cleanup finishes."
                        .into();
            } else {
                envelope.message = "Operation conflicts with current file state".into();
                envelope.details = "Refresh the view before retrying.".into();
            }
        }
        Self {
            status,
            envelope,
            cause: Some(Box::new(cause)),
        }
    }
    pub(crate) fn with_details(mut self, details: impl Into<String>) -> Self {
        self.envelope.details = details.into();
        self
    }
}
impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(self.envelope)).into_response()
    }
}
fn status_for_code(code: ErrorCode, fallback: StatusCode) -> StatusCode {
    use ErrorCode::*;
    match code {
        PermissionDenied => StatusCode::FORBIDDEN,
        DiskFull => StatusCode::INSUFFICIENT_STORAGE,
        InsufficientCredit | QuotaExceeded => StatusCode::PAYMENT_REQUIRED,
        NetworkUnreachable
        | InsufficientPeers
        | RecoveryMetadataUnavailable
        | DaemonUnavailable => StatusCode::SERVICE_UNAVAILABLE,
        AuthenticationRequired => StatusCode::UNAUTHORIZED,
        VersionMismatch | CorruptedObject => StatusCode::UNPROCESSABLE_ENTITY,
        NotFound => StatusCode::NOT_FOUND,
        Timeout => StatusCode::GATEWAY_TIMEOUT,
        RateLimited => StatusCode::TOO_MANY_REQUESTS,
        InvalidRequest => StatusCode::BAD_REQUEST,
        Conflict => StatusCode::CONFLICT,
        _ => fallback,
    }
}
fn code_for_status(status: StatusCode) -> ErrorCode {
    match status.as_u16() {
        400 | 415 | 422 => ErrorCode::InvalidRequest,
        401 => ErrorCode::AuthenticationRequired,
        402 => ErrorCode::InsufficientCredit,
        403 => ErrorCode::PermissionDenied,
        404 => ErrorCode::NotFound,
        405 => ErrorCode::InvalidRequest,
        408 | 504 => ErrorCode::Timeout,
        409 => ErrorCode::Conflict,
        413 => ErrorCode::PayloadTooLarge,
        416 => ErrorCode::InvalidRequest,
        429 => ErrorCode::RateLimited,
        503 => ErrorCode::DaemonUnavailable,
        507 => ErrorCode::DiskFull,
        _ => ErrorCode::InternalError,
    }
}
fn find_invalid_state<'a>(mut cause: &'a (dyn Error + 'static)) -> Option<&'a str> {
    loop {
        if let Some(crate::metadata::MetadataError::InvalidState(msg)) =
            cause.downcast_ref::<crate::metadata::MetadataError>()
        {
            return Some(msg.as_str());
        }
        cause = cause.source()?;
    }
}

fn classify(mut cause: &(dyn Error + 'static)) -> Option<ErrorCode> {
    use ErrorCode::*;
    loop {
        if let Some(error) = cause.downcast_ref::<std::io::Error>() {
            return Some(ErrorResponse::from_io(error).code);
        }
        if let Some(error) = cause.downcast_ref::<crate::controller::ControllerError>() {
            use crate::controller::ControllerError as C;
            match error {
                C::InsufficientPeers { .. }
                | C::InsufficientPeersWithBreakdown { .. }
                | C::FriendsOnlyNoTrustedPeers { .. }
                | C::UploadFailed { .. }
                | C::DownloadFailed { .. } => return Some(InsufficientPeers),
                C::InsufficientCredit { .. } => return Some(InsufficientCredit),
                C::Offline => return Some(NetworkUnreachable),
                C::QuotaExceeded { .. } => return Some(QuotaExceeded),
                C::HashMismatch { .. } => return Some(CorruptedObject),
                C::FileNotFound { .. } => return Some(NotFound),
                C::TransferBusy | C::TransferCancelled => return Some(Conflict),
                _ => {}
            }
        }
        if let Some(error) = cause.downcast_ref::<crate::network::NetworkError>() {
            use crate::network::NetworkError as N;
            return Some(match error {
                N::InsufficientCredit(_) => InsufficientCredit,
                N::ResourceUnavailable => RateLimited,
                // Remote P2P handshake failures must not be surfaced as HTTP 401 ("Local
                // authentication is required"), which is reserved for local API token failures.
                N::PlacementAuthenticationFailed => NetworkUnreachable,
                N::CorruptedPlacement => CorruptedObject,
                N::PlacementRejected(code) => match code {
                    crate::network::protocol::RemoteError::Unauthorized => PermissionDenied,
                    crate::network::protocol::RemoteError::Replay
                    | crate::network::protocol::RemoteError::Expired => NetworkUnreachable,
                    crate::network::protocol::RemoteError::NotFound => NotFound,
                    crate::network::protocol::RemoteError::Conflict => Conflict,
                    crate::network::protocol::RemoteError::QuotaExceeded
                    | crate::network::protocol::RemoteError::BootstrapOnly => QuotaExceeded,
                    crate::network::protocol::RemoteError::DiskFull => DiskFull,
                    crate::network::protocol::RemoteError::ResourceUnavailable => RateLimited,
                    crate::network::protocol::RemoteError::UnsupportedVersion => VersionMismatch,
                    crate::network::protocol::RemoteError::InvalidRequest => InvalidRequest,
                    crate::network::protocol::RemoteError::Internal => InternalError,
                    crate::network::protocol::RemoteError::StaleSequence => Conflict,
                    crate::network::protocol::RemoteError::InsufficientCredit => InsufficientCredit,
                    crate::network::protocol::RemoteError::Evicted => NotFound,
                },
                N::ChannelClosed => DaemonUnavailable,
                N::Shutdown(_) => Timeout,
                N::Protocol(_) => VersionMismatch,
                N::NoProviders => InsufficientPeers,
                N::ShardNotFound { .. } => NotFound,
                N::QuotaExceeded => QuotaExceeded,
                N::InvalidPuzzle { .. } => NetworkUnreachable,
                _ => NetworkUnreachable,
            });
        }
        if let Some(error) = cause.downcast_ref::<crate::storage::HostedStorageError>() {
            use crate::storage::HostedStorageError as H;
            match error {
                H::UnsupportedVersion(_) => return Some(VersionMismatch),
                H::InvalidObject(_) => return Some(CorruptedObject),
                H::Conflict | H::DiskProfileMismatch => return Some(Conflict),
                H::QuotaExceeded => return Some(QuotaExceeded),
                H::DiskFull => return Some(DiskFull),
                _ => {}
            }
        }
        if let Some(error) = cause.downcast_ref::<crate::identity::IdentityError>() {
            use crate::identity::IdentityError as I;
            match error {
                I::UnsupportedFormat => return Some(VersionMismatch),
                I::InsecurePermissions => return Some(PermissionDenied),
                I::InvalidMnemonic => return Some(InvalidRequest),
                I::ExpiredCertificate
                | I::RevokedDevice
                | I::InvalidCertificate
                | I::InvalidRevocation => return Some(AuthenticationRequired),
                I::InvalidBundle | I::InvalidAccountKey | I::InvalidDeviceKey => {
                    return Some(CorruptedObject);
                }
                _ => {}
            }
        }
        if let Some(error) = cause.downcast_ref::<crate::init::InitError>() {
            match error {
                crate::init::InitError::AlreadyInitialized => return Some(Conflict),
                crate::init::InitError::Validation(_)
                | crate::init::InitError::InvalidMnemonic(_) => return Some(InvalidRequest),
                _ => {}
            }
        }
        if let Some(error) = cause.downcast_ref::<crate::config::ConfigError>() {
            match error {
                crate::config::ConfigError::UnsupportedSchema { .. }
                | crate::config::ConfigError::MissingSchema => {
                    return Some(VersionMismatch);
                }
                crate::config::ConfigError::ValidationError(_) => return Some(InvalidRequest),
                crate::config::ConfigError::ParseError(_) => return Some(CorruptedObject),
                _ => {}
            }
        }
        if let Some(error) = cause.downcast_ref::<crate::metadata::MetadataError>() {
            match error {
                crate::metadata::MetadataError::FileNotFound(_) => return Some(NotFound),
                crate::metadata::MetadataError::JournalConflict(_)
                | crate::metadata::MetadataError::InvalidState(_) => return Some(Conflict),
                crate::metadata::MetadataError::Closed => return Some(DaemonUnavailable),
                crate::metadata::MetadataError::UploadCompletionCapacity => {
                    return Some(RateLimited);
                }
                crate::metadata::MetadataError::SerializationError(_)
                | crate::metadata::MetadataError::InvalidRecord(_) => {
                    return Some(CorruptedObject);
                }
                crate::metadata::MetadataError::UnsupportedSchema(_)
                | crate::metadata::MetadataError::UnsupportedRecordVersion(_) => {
                    return Some(VersionMismatch);
                }
                _ => {}
            }
        }
        if let Some(error) = cause.downcast_ref::<crate::vault::VaultError>() {
            match error {
                crate::vault::VaultError::InsufficientShards { .. } => {
                    return Some(InsufficientPeers);
                }
                crate::vault::VaultError::HashMismatch { .. }
                | crate::vault::VaultError::Decryption(_)
                | crate::vault::VaultError::Decompression(_) => return Some(CorruptedObject),
                _ => {}
            }
        }
        if let Some(error) = cause.downcast_ref::<crate::recovery::RecoveryError>() {
            match error {
                crate::recovery::RecoveryError::NoBackupFound => {
                    return Some(RecoveryMetadataUnavailable);
                }
                crate::recovery::RecoveryError::InsufficientCreditOrHosts { .. } => {
                    return Some(InsufficientCredit);
                }
                crate::recovery::RecoveryError::InvalidBackup(_)
                | crate::recovery::RecoveryError::DecryptionError(_)
                | crate::recovery::RecoveryError::SerializationError(_) => {
                    return Some(CorruptedObject);
                }
                _ => {}
            }
        }
        cause = cause.source()?;
    }
}

/// Axum extractor rejections, method mismatches and fallback responses share the
/// public envelope. Their raw bodies may contain submitted values, so discard them.
pub async fn normalize_errors(request: Request<Body>, next: Next) -> Response {
    let response = next.run(request).await;
    if !response.status().is_client_error() && !response.status().is_server_error() {
        return response;
    }
    if response.status() == StatusCode::RANGE_NOT_SATISFIABLE {
        return response;
    }
    let (mut parts, body) = response.into_parts();
    let envelope = match to_bytes(body, 64 * 1024)
        .await
        .ok()
        .and_then(|bytes| serde_json::from_slice::<ErrorResponse>(&bytes).ok())
    {
        Some(envelope) => envelope,
        None => ErrorResponse::new(code_for_status(parts.status)).with_context("request"),
    };
    parts.headers.remove(axum::http::header::CONTENT_LENGTH);
    parts.headers.insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("application/json"),
    );
    let body = serde_json::to_vec(&envelope)
        .unwrap_or_else(|_| br#"{"code":"INTERNAL_ERROR","message":"Internal error"}"#.to_vec());
    Response::from_parts(parts, Body::from(body))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nested_typed_failures_keep_causes_without_leaking_sensitive_values() {
        let cause = crate::controller::ControllerError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "C:/private/secret-token",
        ));
        let error = ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, cause, "upload");
        assert_eq!(error.envelope.code, ErrorCode::PermissionDenied);
        assert!(
            error
                .source()
                .unwrap()
                .source()
                .unwrap()
                .is::<std::io::Error>()
        );
        let public = serde_json::to_string(&error.envelope).unwrap();
        assert!(!public.contains("private"));
        assert!(!public.contains("secret-token"));
        let categories = [
            (
                crate::controller::ControllerError::Io(std::io::Error::from(
                    std::io::ErrorKind::WouldBlock,
                )),
                ErrorCode::RateLimited,
            ),
            (
                crate::controller::ControllerError::Offline,
                ErrorCode::NetworkUnreachable,
            ),
            (
                crate::controller::ControllerError::InsufficientPeers { needed: 8, have: 1 },
                ErrorCode::InsufficientPeers,
            ),
            (
                crate::controller::ControllerError::InsufficientCredit {
                    needed: 14,
                    eligible: 13,
                    credit_limited: 7,
                },
                ErrorCode::InsufficientCredit,
            ),
            (
                crate::controller::ControllerError::TransferCancelled,
                ErrorCode::Conflict,
            ),
            (
                crate::controller::ControllerError::Network(
                    crate::network::NetworkError::InsufficientCredit("secret-credit-record".into()),
                ),
                ErrorCode::InsufficientCredit,
            ),
            (
                crate::controller::ControllerError::Network(
                    crate::network::NetworkError::PlacementAuthenticationFailed,
                ),
                ErrorCode::NetworkUnreachable,
            ),
            (
                crate::controller::ControllerError::Network(
                    crate::network::NetworkError::InvalidPuzzle {
                        peer_id: "peer-x".into(),
                    },
                ),
                ErrorCode::NetworkUnreachable,
            ),
            (
                crate::controller::ControllerError::Network(
                    crate::network::NetworkError::PlacementRejected(
                        crate::network::protocol::RemoteError::Expired,
                    ),
                ),
                ErrorCode::NetworkUnreachable,
            ),
            (
                crate::controller::ControllerError::Network(
                    crate::network::NetworkError::PlacementRejected(
                        crate::network::protocol::RemoteError::Replay,
                    ),
                ),
                ErrorCode::NetworkUnreachable,
            ),
            (
                crate::controller::ControllerError::Network(
                    crate::network::NetworkError::PlacementRejected(
                        crate::network::protocol::RemoteError::Unauthorized,
                    ),
                ),
                ErrorCode::PermissionDenied,
            ),
            (
                crate::controller::ControllerError::HashMismatch {
                    context: "secret-path".into(),
                },
                ErrorCode::CorruptedObject,
            ),
        ];
        for (cause, expected) in categories {
            assert_eq!(
                ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, cause, "test")
                    .envelope
                    .code,
                expected
            );
        }
        assert_eq!(
            ApiError::from_source(
                StatusCode::INTERNAL_SERVER_ERROR,
                std::io::Error::from(std::io::ErrorKind::StorageFull),
                "write"
            )
            .envelope
            .code,
            ErrorCode::DiskFull
        );
        assert_eq!(
            ApiError::from_source(
                StatusCode::INTERNAL_SERVER_ERROR,
                crate::recovery::RecoveryError::NoBackupFound,
                "recover"
            )
            .envelope
            .code,
            ErrorCode::RecoveryMetadataUnavailable
        );
        assert_eq!(
            ApiError::from_source(
                StatusCode::INTERNAL_SERVER_ERROR,
                crate::recovery::RecoveryError::InsufficientCreditOrHosts {
                    available: 2,
                    needed: 14,
                },
                "publish"
            )
            .envelope
            .code,
            ErrorCode::InsufficientCredit
        );
        for (cause, expected) in [
            (
                crate::metadata::MetadataError::JournalConflict("stale revision".into()),
                ErrorCode::Conflict,
            ),
            (
                crate::metadata::MetadataError::InvalidState(
                    "backup deletion excludes repair".into(),
                ),
                ErrorCode::Conflict,
            ),
            (
                crate::metadata::MetadataError::Closed,
                ErrorCode::DaemonUnavailable,
            ),
        ] {
            let err = ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, cause, "metadata");
            assert_eq!(err.envelope.code, expected);
            if expected == ErrorCode::Conflict {
                assert_eq!(err.status, StatusCode::CONFLICT);
            }
        }
        let del_err = ApiError::from_source(
            StatusCode::INTERNAL_SERVER_ERROR,
            crate::controller::ControllerError::Metadata(
                crate::metadata::MetadataError::InvalidState(
                    "backup deletion excludes repair".into(),
                ),
            ),
            "file_handlers",
        );
        assert_eq!(del_err.status, StatusCode::CONFLICT);
        assert_eq!(del_err.envelope.code, ErrorCode::Conflict);
        assert!(del_err.envelope.message.contains("marked for deletion"));
        assert_eq!(
            ApiError::from_source(
                StatusCode::INTERNAL_SERVER_ERROR,
                crate::config::ConfigError::MissingSchema,
                "config"
            )
            .envelope
            .code,
            ErrorCode::VersionMismatch
        );
        assert_eq!(
            ApiError::from_source(
                StatusCode::INTERNAL_SERVER_ERROR,
                crate::identity::IdentityError::UnsupportedFormat,
                "identity"
            )
            .envelope
            .code,
            ErrorCode::VersionMismatch
        );
    }
}
