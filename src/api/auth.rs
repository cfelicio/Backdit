//! API Authentication module.
//!
//! Provides Bearer token authentication for the local API to prevent
//! localhost CSRF and DNS rebinding attacks.

use axum::{
    Json,
    body::Body,
    extract::State,
    http::{Request, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::paths;
use fs2::FileExt;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

/// API authentication token.
///
/// A 32-byte random token encoded as hex (64 characters).
/// Persists across daemon restarts in the permissioned OS config directory.
#[derive(Clone)]
pub struct ApiToken(Zeroizing<String>);

impl std::fmt::Debug for ApiToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ApiToken([REDACTED])")
    }
}

impl ApiToken {
    /// Generate a new cryptographically secure random token.
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        rand::rng().fill_bytes(&mut bytes);
        Self(Zeroizing::new(hex::encode(bytes)))
    }

    /// Get the path to the token file.
    pub fn token_path() -> Option<PathBuf> {
        paths::try_token_path().ok()
    }

    /// Load existing token or create a new one.
    ///
    /// If the token file exists, reads and returns it.
    /// Otherwise, generates a new token and saves it.
    pub fn load_or_create() -> std::io::Result<Self> {
        let path = Self::token_path().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "Could not determine config directory",
            )
        })?;

        Self::load_or_create_at(&path)
    }

    /// Serialize startup creation so concurrent clients observe the same token.
    /// Corrupt files fail closed; rotation is an explicit offline operation.
    pub fn load_or_create_at(path: &Path) -> std::io::Result<Self> {
        let parent = path
            .parent()
            .ok_or_else(|| std::io::Error::other("Token path has no parent"))?;
        std::fs::create_dir_all(parent)?;
        let lock_path = path.with_extension("lock");
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(lock_path)?;
        lock.lock_exclusive()?;
        let token = if path.exists() {
            if std::fs::metadata(path)?.len() > 128 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "Invalid API token file size",
                ));
            }
            let text = Zeroizing::new(std::fs::read_to_string(path)?);
            let value = text.trim();
            if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "Invalid API token; explicit offline rotation is required",
                ));
            }
            Self(Zeroizing::new(value.to_string()))
        } else {
            Self::generate()
        };
        // Preserve its value while applying creation-time private permissions
        // to tokens written by older installations.
        token.save_to_file(path)?;
        Ok(token)
    }

    /// Issue a fresh setup token after binding the initialization listener.
    pub(crate) fn issue_at(path: &Path) -> std::io::Result<Self> {
        let token = Self::generate();
        token.save_to_file(path)?;
        Ok(token)
    }

    /// Save token to file with restrictive permissions.
    fn save_to_file(&self, path: &Path) -> std::io::Result<()> {
        // Ensure parent directory exists
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        // Issue #13 (Extended): Use atomic write-and-rename for the API token
        // to prevent lockout due to file corruption on crash.
        crate::common::fs::atomic_write(path, self.0.as_bytes(), Some(0o600))?;

        Ok(())
    }

    /// Get token as string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Authentication middleware for Axum.
///
/// Validates the `Authorization: Bearer <token>` header.
/// Returns 401 Unauthorized if the header is missing or invalid.
///
/// Note: OPTIONS requests (CORS preflight) are exempt from auth
/// because they don't carry Authorization headers by design.
pub async fn auth_middleware(
    State(expected_token): State<ApiToken>,
    req: Request<Body>,
    next: Next,
) -> Response {
    // Skip auth for CORS preflight requests
    // Preflight requests don't include Authorization headers by design
    if req.method() == axum::http::Method::OPTIONS {
        return next.run(req).await;
    }

    // Extract Authorization header
    let auth_header = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok());

    // Helpful context for diagnosing auth issues (do NOT log token values).
    let method = req.method().clone();
    let uri = req.uri().clone();
    let origin = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");

    match auth_header {
        Some(header) if header.starts_with("Bearer ") => {
            let provided_token = &header[7..]; // Skip "Bearer "
            if bool::from(
                provided_token
                    .as_bytes()
                    .ct_eq(expected_token.as_str().as_bytes()),
            ) {
                // Token valid, proceed
                next.run(req).await
            } else {
                // Invalid token
                tracing::warn!(
                    %method,
                    %uri,
                    origin = origin,
                    "API auth rejected request: invalid token"
                );
                unauthorized_response("Invalid authentication token")
            }
        }
        Some(_) => {
            // Malformed header
            tracing::warn!(
                %method,
                %uri,
                origin = origin,
                "API auth rejected request: malformed Authorization header"
            );
            unauthorized_response("Invalid Authorization header format")
        }
        None => {
            // Missing header
            tracing::warn!(
                %method,
                %uri,
                origin = origin,
                "API auth rejected request: missing Authorization header"
            );
            unauthorized_response("Missing Authorization header")
        }
    }
}

/// Build a 401 Unauthorized JSON response.
fn unauthorized_response(_message: &str) -> Response {
    super::error::ApiError::code(
        StatusCode::UNAUTHORIZED,
        super::error::ErrorCode::AuthenticationRequired,
    )
    .into_response()
}

/// TTL for one-time local browser launch codes.
pub const LAUNCH_CODE_TTL_SECS: u64 = 60;
/// Maximum concurrent unredeemed launch codes held in memory.
pub const MAX_LAUNCH_CODES: usize = 16;

struct LaunchEntry {
    code: Zeroizing<String>,
    expires_at: Instant,
}

/// Issued one-time local browser launch code (redacted in Debug, zeroized on drop).
#[derive(Clone)]
pub struct IssuedLaunchCode {
    code: Zeroizing<String>,
    pub expires_in_secs: u64,
}

impl IssuedLaunchCode {
    pub fn as_str(&self) -> &str {
        &self.code
    }
}

impl std::fmt::Debug for IssuedLaunchCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuedLaunchCode")
            .field("code", &"[REDACTED]")
            .field("expires_in_secs", &self.expires_in_secs)
            .finish()
    }
}

/// Bounded, single-use in-memory store for browser `#code=` auth bootstrap exchanges.
#[derive(Clone, Default)]
pub struct LaunchCodeStore {
    entries: Arc<Mutex<VecDeque<LaunchEntry>>>,
}

impl std::fmt::Debug for LaunchCodeStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let len = self
            .entries
            .lock()
            .map(|guard| guard.len())
            .unwrap_or_default();
        f.debug_struct("LaunchCodeStore")
            .field("pending", &len)
            .finish()
    }
}

impl LaunchCodeStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn issue(&self) -> IssuedLaunchCode {
        self.issue_at(Instant::now())
    }

    fn issue_at(&self, now: Instant) -> IssuedLaunchCode {
        let mut bytes = [0u8; 32];
        rand::rng().fill_bytes(&mut bytes);
        let code = Zeroizing::new(hex::encode(bytes));
        let expires_at = now + Duration::from_secs(LAUNCH_CODE_TTL_SECS);

        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|entry| now < entry.expires_at);
        while guard.len() >= MAX_LAUNCH_CODES {
            guard.pop_front();
        }
        guard.push_back(LaunchEntry {
            code: code.clone(),
            expires_at,
        });

        IssuedLaunchCode {
            code,
            expires_in_secs: LAUNCH_CODE_TTL_SECS,
        }
    }

    pub fn consume(&self, candidate: &str) -> bool {
        self.consume_at(candidate, Instant::now())
    }

    fn consume_at(&self, candidate: &str, now: Instant) -> bool {
        let trimmed = candidate.trim();
        let valid_hex = trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit());
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|entry| now < entry.expires_at);
        if !valid_hex {
            return false;
        }
        let mut matched_idx = None;
        for (idx, entry) in guard.iter().enumerate() {
            if bool::from(entry.code.as_bytes().ct_eq(trimmed.as_bytes())) && matched_idx.is_none()
            {
                matched_idx = Some(idx);
            }
        }
        if let Some(idx) = matched_idx {
            guard.remove(idx);
            true
        } else {
            false
        }
    }
}

#[derive(Clone)]
pub(crate) struct LaunchExchangeContext {
    pub store: LaunchCodeStore,
    pub active_token: ApiToken,
    pub mode: &'static str,
    pub setup_consumed: Option<Arc<std::sync::atomic::AtomicBool>>,
}

impl LaunchExchangeContext {
    fn is_disabled(&self) -> bool {
        self.setup_consumed
            .as_ref()
            .is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Acquire))
    }
}

#[derive(Serialize)]
pub struct LaunchCodeResponse {
    code: String,
    expires_in_secs: u64,
}

impl std::fmt::Debug for LaunchCodeResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LaunchCodeResponse")
            .field("code", &"[REDACTED]")
            .field("expires_in_secs", &self.expires_in_secs)
            .finish()
    }
}

impl Drop for LaunchCodeResponse {
    fn drop(&mut self) {
        self.code.zeroize();
    }
}

#[derive(Deserialize)]
pub struct ExchangeLaunchCodeRequest {
    code: String,
}

impl std::fmt::Debug for ExchangeLaunchCodeRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExchangeLaunchCodeRequest")
            .field("code", &"[REDACTED]")
            .finish()
    }
}

impl Drop for ExchangeLaunchCodeRequest {
    fn drop(&mut self) {
        self.code.zeroize();
    }
}

#[derive(Serialize)]
pub struct ExchangeLaunchCodeResponse {
    token: String,
    mode: &'static str,
}

impl std::fmt::Debug for ExchangeLaunchCodeResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExchangeLaunchCodeResponse")
            .field("token", &"[REDACTED]")
            .field("mode", &self.mode)
            .finish()
    }
}

impl Drop for ExchangeLaunchCodeResponse {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}

/// `POST /api/v1/auth/launch-code` - Mint a single-use 60s local browser launch code.
pub(crate) async fn mint_launch_code_handler(
    State(ctx): State<Arc<LaunchExchangeContext>>,
) -> Response {
    if ctx.is_disabled() {
        return unauthorized_response("Setup credentials revoked");
    }
    let issued = ctx.store.issue();
    Json(LaunchCodeResponse {
        code: issued.code.as_str().to_string(),
        expires_in_secs: issued.expires_in_secs,
    })
    .into_response()
}

/// `POST /api/v1/auth/exchange` - Exchange a one-time `#code=` launch code for the active token.
pub(crate) async fn exchange_launch_code_handler(
    State(ctx): State<Arc<LaunchExchangeContext>>,
    Json(req): Json<ExchangeLaunchCodeRequest>,
) -> Response {
    if ctx.is_disabled() || !ctx.store.consume(&req.code) {
        return unauthorized_response("Invalid or expired launch code");
    }
    Json(ExchangeLaunchCodeResponse {
        token: ctx.active_token.as_str().to_string(),
        mode: ctx.mode,
    })
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_token_generation() {
        let token = ApiToken::generate();
        assert_eq!(token.as_str().len(), 64);
        assert!(token.as_str().chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn test_token_uniqueness() {
        let token1 = ApiToken::generate();
        let token2 = ApiToken::generate();
        assert_ne!(token1.as_str(), token2.as_str());
    }
    #[test]
    fn concurrent_startup_and_restart_keep_one_credential() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("api_token");
        let handles: Vec<_> = (0..6)
            .map(|_| {
                let path = path.clone();
                std::thread::spawn(move || {
                    ApiToken::load_or_create_at(&path)
                        .unwrap()
                        .as_str()
                        .to_string()
                })
            })
            .collect();
        let tokens: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert!(tokens.iter().all(|t| t == &tokens[0]));
        assert_eq!(
            ApiToken::load_or_create_at(&path).unwrap().as_str(),
            tokens[0]
        );
        std::fs::write(&path, "corrupt").unwrap();
        assert_eq!(
            ApiToken::load_or_create_at(&path).err().unwrap().kind(),
            std::io::ErrorKind::InvalidData
        );
        assert_eq!(std::fs::read_to_string(path).unwrap(), "corrupt");
    }

    #[test]
    fn launch_code_store_enforces_single_use_ttl_and_capacity() {
        let store = LaunchCodeStore::new();
        let start = Instant::now();

        let code = store.issue_at(start);
        assert_eq!(code.as_str().len(), 64);
        assert!(format!("{code:?}").contains("[REDACTED]"));
        assert!(!format!("{code:?}").contains(code.as_str()));

        // Valid within TTL, rejected on replay
        assert!(store.consume_at(code.as_str(), start + Duration::from_secs(30)));
        assert!(!store.consume_at(code.as_str(), start + Duration::from_secs(31)));

        // Expired after 60s
        let expired = store.issue_at(start);
        assert!(!store.consume_at(
            expired.as_str(),
            start + Duration::from_secs(LAUNCH_CODE_TTL_SECS)
        ));

        // Capacity bound evicts oldest past 16 active entries
        let mut issued = Vec::new();
        for _ in 0..(MAX_LAUNCH_CODES + 4) {
            issued.push(store.issue_at(start));
        }
        for dropped in &issued[..4] {
            assert!(!store.consume_at(dropped.as_str(), start + Duration::from_secs(1)));
        }
        for retained in &issued[4..] {
            assert!(store.consume_at(retained.as_str(), start + Duration::from_secs(1)));
        }
    }

    #[test]
    fn launch_code_dtos_redact_secrets_in_debug() {
        let resp = LaunchCodeResponse {
            code: "deadbeef".repeat(8),
            expires_in_secs: LAUNCH_CODE_TTL_SECS,
        };
        let req = ExchangeLaunchCodeRequest {
            code: "cafebabe".repeat(8),
        };
        let ex_resp = ExchangeLaunchCodeResponse {
            token: "01234567".repeat(8),
            mode: "daemon",
        };
        assert!(!format!("{resp:?}").contains("deadbeef"));
        assert!(!format!("{req:?}").contains("cafebabe"));
        assert!(!format!("{ex_resp:?}").contains("01234567"));
    }
}
