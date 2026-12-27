//! One-use authenticated setup, isolated from the initialized node API.
use crate::api::error::{ApiError, ErrorCode};
use crate::api::{
    ApiToken, InitRequest, IssuedLaunchCode, LaunchCodeStore, RecoverRequest,
    auth::{LaunchExchangeContext, exchange_launch_code_handler, mint_launch_code_handler},
};
use axum::{
    Json, Router,
    body::Body,
    extract::State,
    http::{Method, Request, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{any, get, post},
};
use serde::Serialize;
use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use subtle::ConstantTimeEq;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroize;

struct SetupState {
    directory: PathBuf,
    token: ApiToken,
    api_token: ApiToken,
    launch_codes: LaunchCodeStore,
    consumed: Arc<AtomicBool>,
    operation: Mutex<()>,
    done: CancellationToken,
}

impl SetupState {
    fn complete(&self) {
        self.consumed.store(true, Ordering::Release);
        let path = self.directory.join("init_token");
        if let Err(error) = std::fs::remove_file(&path)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(%error, "Setup credential is revoked but file cleanup failed");
        }
        self.done.cancel();
    }
}

impl Drop for SetupState {
    fn drop(&mut self) {
        // Do not remove a later server session's credential after cancellation.
        let path = self.directory.join("init_token");
        if std::fs::read_to_string(&path).ok().as_deref() == Some(self.token.as_str()) {
            let _ = std::fs::remove_file(path);
        }
    }
}

pub struct InitApi {
    state: Arc<SetupState>,
}
impl InitApi {
    /// Call only after binding the loopback listener and holding the daemon lock.
    pub fn new(directory: PathBuf) -> std::io::Result<Self> {
        std::fs::create_dir_all(&directory)?;
        let api_token = ApiToken::load_or_create_at(&directory.join("api_token"))?;
        let token = ApiToken::issue_at(&directory.join("init_token"))?;
        Ok(Self {
            state: Arc::new(SetupState {
                directory,
                token,
                api_token,
                launch_codes: LaunchCodeStore::new(),
                consumed: Arc::new(AtomicBool::new(false)),
                operation: Mutex::new(()),
                done: CancellationToken::new(),
            }),
        })
    }
    pub fn launch_codes(&self) -> LaunchCodeStore {
        self.state.launch_codes.clone()
    }
    pub fn issue_launch_code(&self) -> IssuedLaunchCode {
        self.state.launch_codes.issue()
    }
    pub fn shutdown_token(&self) -> CancellationToken {
        self.state.done.clone()
    }
    pub fn complete(&self) {
        self.state.complete();
    }
    pub fn router(&self) -> Router {
        let source = crate::api::server::resolve_web_ui_source(None, false);
        self.router_with_web_ui(source)
    }

    pub fn router_with_web_ui(&self, web_ui_source: crate::api::server::WebUiSource) -> Router {
        let web_ui_active = web_ui_source.is_enabled();
        let launch_ctx = Arc::new(LaunchExchangeContext {
            store: self.state.launch_codes.clone(),
            active_token: self.state.token.clone(),
            mode: "init",
            setup_consumed: Some(Arc::clone(&self.state.consumed)),
        });
        let cors = tower_http::cors::CorsLayer::new()
            .allow_origin(tower_http::cors::AllowOrigin::predicate(
                move |origin, parts| {
                    let origin_str = origin.to_str().unwrap_or_default();
                    let host_str = parts
                        .headers
                        .get(header::HOST)
                        .and_then(|h| h.to_str().ok());
                    crate::api::server::is_allowed_origin_for_request(
                        origin_str,
                        host_str,
                        web_ui_active,
                    )
                },
            ))
            .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
            .allow_headers([header::CONTENT_TYPE, header::AUTHORIZATION]);
        let api_router = Router::new()
            .route("/api/v1/config/status", get(status))
            .route(
                "/api/v1/system/disk-info",
                get(crate::api::misc_handlers::get_disk_info),
            )
            .route("/api/v1/system/check-storage", post(check_storage))
            .route("/api/v1/fs/list", get(crate::api::misc_handlers::list_fs))
            .route(
                "/api/v1/autostart",
                get(crate::api::misc_handlers::get_autostart)
                    .post(crate::api::misc_handlers::set_autostart),
            )
            .route(
                "/api/v1/auth/launch-code",
                post(mint_launch_code_handler).with_state(launch_ctx.clone()),
            )
            .route("/api/v1/init", post(initialize))
            .route("/api/v1/recover/discover", post(discover_recovery))
            .route("/api/v1/recover", post(recover))
            .route(
                "/api",
                any(|| async { ApiError::code(StatusCode::NOT_FOUND, ErrorCode::NotFound) }),
            )
            .route(
                "/api/{*path}",
                any(|| async { ApiError::code(StatusCode::NOT_FOUND, ErrorCode::NotFound) }),
            )
            .layer(axum::extract::DefaultBodyLimit::max(16 * 1024))
            .layer(middleware::from_fn_with_state(
                self.state.clone(),
                authenticate,
            ))
            .layer(middleware::from_fn(crate::api::error::normalize_errors))
            .layer(cors.clone())
            .with_state(self.state.clone());

        let exchange_router = Router::new()
            .route("/api/v1/auth/exchange", post(exchange_launch_code_handler))
            .layer(axum::extract::DefaultBodyLimit::max(1024))
            .layer(middleware::from_fn(crate::api::error::normalize_errors))
            .layer(cors)
            .with_state(launch_ctx);

        let combined = api_router.merge(exchange_router).layer(middleware::from_fn(
            crate::api::server::api_security_headers,
        ));

        crate::api::server::mount_web_ui(combined, &web_ui_source)
    }
}

async fn authenticate(
    State(state): State<Arc<SetupState>>,
    request: Request<Body>,
    next: Next,
) -> Response {
    if request.method() == Method::OPTIONS {
        return next.run(request).await;
    }
    let valid = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .is_some_and(|value| bool::from(value.as_bytes().ct_eq(state.token.as_str().as_bytes())));
    if !valid || state.consumed.load(Ordering::Acquire) {
        return ApiError::code(StatusCode::UNAUTHORIZED, ErrorCode::AuthenticationRequired)
            .into_response();
    }
    next.run(request).await
}

async fn status(State(state): State<Arc<SetupState>>) -> Json<serde_json::Value> {
    Json(
        serde_json::json!({"initialized": state.directory.join("config.toml").exists(),
        "data_dir": null, "chunks_dir": null, "quota_gb": null}),
    )
}

type SetupError = ApiError;

fn normalize_optional_dir(path: Option<String>) -> Option<PathBuf> {
    path.and_then(|s| {
        let trimmed = s.trim();
        (!trimmed.is_empty()).then(|| PathBuf::from(trimmed))
    })
}

fn setup_validation_hint(message: &str) -> Option<&'static str> {
    if message.contains("requires fresh storage") {
        Some(
            "Selected Node Data or Hosted Shards folder already contains Backdit data or shard files. Choose an empty folder.",
        )
    } else if message.contains("Hosted shards folder must not equal or contain") {
        Some(
            "Choose a Hosted Shards folder that is separate from or inside your Node Data folder (for example, <Node Data>/chunks).",
        )
    } else if message.contains("path cannot be empty") {
        Some("Select valid Node Data and Hosted Shards folders before continuing.")
    } else if message.contains("Invalid bootnode") {
        Some(
            "Each bootnode must be a valid multiaddress ending with /p2p/<PeerId> (for example /ip4/203.0.113.10/tcp/9010/p2p/12D3KooW...).",
        )
    } else if message.contains("Quota and port") {
        Some("Storage quota must be at least 1 GB and network port must be nonzero.")
    } else if message.contains("Mnemonic must be exactly 24 words") {
        Some("Enter all 24 recovery words in order.")
    } else {
        None
    }
}

fn error(error: crate::init::InitError) -> SetupError {
    use crate::init::InitError as I;
    let hint = match &error {
        I::Validation(msg) => {
            tracing::warn!(reason = %msg, "Setup validation rejected request");
            setup_validation_hint(msg)
        }
        I::Config(crate::config::ConfigError::ValidationError(msg)) => {
            tracing::warn!(reason = %msg, "Setup configuration validation rejected request");
            setup_validation_hint(msg)
        }
        I::InvalidMnemonic(_) | I::Identity(crate::identity::IdentityError::InvalidMnemonic) => {
            tracing::warn!("Setup rejected invalid recovery phrase");
            Some("Invalid recovery phrase. Verify all 24 words and their spelling.")
        }
        I::AlreadyInitialized => {
            tracing::warn!("Setup rejected because node is already initialized");
            None
        }
        other => {
            tracing::warn!(error = %other, "Setup request failed");
            None
        }
    };
    let api_error = ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, error, "setup");
    match hint {
        Some(details) => api_error.with_details(details),
        None => api_error,
    }
}

#[derive(Serialize)]
struct InitSuccessResponse {
    success: bool,
    mnemonic: Vec<String>,
    peer_id: String,
    account_id: String,
    api_token: String,
    message: &'static str,
}

impl std::fmt::Debug for InitSuccessResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InitSuccessResponse")
            .field("success", &self.success)
            .field("mnemonic", &"[REDACTED]")
            .field("peer_id", &self.peer_id)
            .field("account_id", &self.account_id)
            .field("api_token", &"[REDACTED]")
            .field("message", &self.message)
            .finish()
    }
}

impl Drop for InitSuccessResponse {
    fn drop(&mut self) {
        for word in &mut self.mnemonic {
            word.zeroize();
        }
        self.api_token.zeroize();
    }
}

#[derive(Serialize)]
struct RecoverSuccessResponse {
    success: bool,
    peer_id: String,
    account_id: String,
    api_token: String,
    message: &'static str,
}

impl std::fmt::Debug for RecoverSuccessResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoverSuccessResponse")
            .field("success", &self.success)
            .field("peer_id", &self.peer_id)
            .field("account_id", &self.account_id)
            .field("api_token", &"[REDACTED]")
            .field("message", &self.message)
            .finish()
    }
}

impl Drop for RecoverSuccessResponse {
    fn drop(&mut self) {
        self.api_token.zeroize();
    }
}

async fn check_storage(
    State(_state): State<Arc<SetupState>>,
    Json(request): Json<crate::api::CheckStorageRequest>,
) -> Result<Json<crate::api::CheckStorageResponse>, SetupError> {
    let data_dir = PathBuf::from(request.data_dir.trim());
    let chunks_dir = normalize_optional_dir(request.chunks_dir);
    let (fresh, chunks_inside_data) =
        crate::init::preflight_storage_paths(&data_dir, chunks_dir.as_deref()).map_err(error)?;
    let reason = (!fresh).then(|| {
        "Selected Node Data or Hosted Shards folder already contains Backdit data or shard files from an earlier node. Choose a new empty folder (or clear the old folder) before continuing."
            .to_string()
    });
    Ok(Json(crate::api::CheckStorageResponse {
        fresh,
        chunks_inside_data,
        reason,
    }))
}

async fn initialize(
    State(state): State<Arc<SetupState>>,
    Json(request): Json<InitRequest>,
) -> Result<Json<InitSuccessResponse>, SetupError> {
    let _operation = state.operation.lock().await;
    if state.consumed.load(Ordering::Acquire) {
        return Err(error(crate::init::InitError::AlreadyInitialized));
    }
    let result = crate::init::initialize_node_in(
        crate::init::InitParams {
            data_dir: PathBuf::from(request.data_dir.trim()),
            chunks_dir: normalize_optional_dir(request.chunks_dir),
            quota_gb: request.quota_gb,
            port: request.port,
            bootnodes: request.bootnodes,
        },
        state.directory.clone(),
    )
    .await
    .map_err(error)?;
    state.complete();
    Ok(Json(InitSuccessResponse {
        success: true,
        mnemonic: result.mnemonic.clone(),
        peer_id: result.peer_id.clone(),
        account_id: result.account_id.to_string(),
        api_token: state.api_token.as_str().to_string(),
        message: "Account initialized",
    }))
}

async fn recover(
    State(state): State<Arc<SetupState>>,
    Json(mut request): Json<RecoverRequest>,
) -> Result<Json<RecoverSuccessResponse>, SetupError> {
    let _operation = state.operation.lock().await;
    if state.consumed.load(Ordering::Acquire) {
        return Err(error(crate::init::InitError::AlreadyInitialized));
    }
    let data_dir = PathBuf::from(request.data_dir.trim());
    let chunks_dir = normalize_optional_dir(std::mem::take(&mut request.chunks_dir));
    let quota_gb = request.quota_gb;
    let port = request.port;
    let bootnodes = std::mem::take(&mut request.bootnodes);
    let mnemonic = std::mem::take(&mut request.mnemonic);
    let result = crate::init::recover_node_in(
        crate::init::RecoverParams {
            data_dir,
            chunks_dir,
            quota_gb,
            port,
            mnemonic,
            bootnodes,
        },
        state.directory.clone(),
    )
    .await
    .map_err(error)?;
    state.complete();
    Ok(Json(RecoverSuccessResponse {
        success: true,
        peer_id: result.peer_id.clone(),
        account_id: result.account_id.to_string(),
        api_token: state.api_token.as_str().to_string(),
        message: "Account recovered with a fresh device",
    }))
}

async fn discover_recovery(
    State(state): State<Arc<SetupState>>,
    Json(request): Json<crate::api::DiscoverRecoveryRequest>,
) -> Result<Json<crate::api::DiscoverRecoveryResponse>, SetupError> {
    let _operation = state.operation.lock().await;
    if state.consumed.load(Ordering::Acquire) {
        return Err(error(crate::init::InitError::AlreadyInitialized));
    }
    if request.mnemonic.len() != 24 {
        return Err(error(crate::init::InitError::Validation(
            "Mnemonic must be exactly 24 words".into(),
        )));
    }
    let requested_bootnodes = crate::config::NetworkConfig::normalize_bootnodes(&request.bootnodes)
        .map_err(|msg| error(crate::init::InitError::Validation(msg)))?;
    let phrase = zeroize::Zeroizing::new(request.mnemonic.join(" "));
    let mnemonic = crate::identity::parse_mnemonic(&phrase)
        .map_err(|e| error(crate::init::InitError::Identity(e)))?;
    let now = crate::common::time::unix_timestamp()
        .map_err(|e| error(crate::init::InitError::Validation(e.to_string())))?;
    let identity = Arc::new(
        crate::identity::IdentityBundle::from_mnemonic(&mnemonic, now)
            .map_err(|e| error(crate::init::InitError::Identity(e)))?,
    );

    let probe_root = state
        .directory
        .join(format!(".recovery-probe-{}", uuid::Uuid::new_v4()));
    let probe_cfg_path = probe_root.join("config.toml");
    let mut cfg = crate::config::BackditConfig::load()
        .unwrap_or_default()
        .normalized_for(&probe_cfg_path)
        .unwrap_or_default();
    cfg.network.port = 0;
    cfg.network.api_port = 0;
    if !requested_bootnodes.is_empty() {
        cfg.network.bootnodes = requested_bootnodes;
    }
    if cfg.network.effective_bootnodes().is_empty() {
        return Ok(Json(crate::api::DiscoverRecoveryResponse {
            found: false,
            capsule_sequence: None,
            capsule_published_unix: None,
            confirming_hosts: 0,
            equivocation_detected: false,
            reason: Some(
                "No bootnodes configured yet. Enter a bootnode multiaddress above and click Re-check, or finalize setup and connect later."
                    .into(),
            ),
        }));
    }

    cfg.storage.data_dir = probe_root.join("data");
    cfg.storage.chunks_dir = probe_root.join("chunks");
    let rc = Arc::new(
        crate::runtime_config::RuntimeConfig::new(cfg, &probe_cfg_path).map_err(|e| {
            let _ = std::fs::remove_dir_all(&probe_root);
            error(crate::init::InitError::Validation(format!(
                "Runtime config error: {e}"
            )))
        })?,
    );

    struct ProbeCleanupGuard {
        cancel: CancellationToken,
        probe_root: PathBuf,
    }
    impl Drop for ProbeCleanupGuard {
        fn drop(&mut self) {
            self.cancel.cancel();
            let _ = std::fs::remove_dir_all(&self.probe_root);
        }
    }

    let cancel = CancellationToken::new();
    let probe_guard = ProbeCleanupGuard {
        cancel: cancel.clone(),
        probe_root: probe_root.clone(),
    };
    let network = crate::network::start_network_runtime(
        identity.device_keypair().clone(),
        rc,
        None,
        cancel.clone(),
    )
    .await
    .map_err(|e| {
        error(crate::init::InitError::Validation(format!(
            "Network startup error: {e}"
        )))
    })?;

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut connected_at: Option<tokio::time::Instant> = None;
    while tokio::time::Instant::now() < deadline {
        let count = network.handle.connected_peer_count().await.unwrap_or(0);
        if count > 0 {
            let first = *connected_at.get_or_insert_with(tokio::time::Instant::now);
            // Allow Identify + initial Kademlia routing warm-up before DHT GetProviders.
            if first.elapsed() >= std::time::Duration::from_millis(1200) {
                break;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(120)).await;
    }

    let probe = tokio::time::timeout(
        std::time::Duration::from_secs(8),
        crate::recovery::discover_recovery_capsule(&identity, &network.handle, None),
    )
    .await;

    cancel.cancel();
    let _ = network.task.await;
    drop(probe_guard);

    let response = match probe {
        Ok(Ok(summary)) => crate::api::DiscoverRecoveryResponse {
            found: true,
            capsule_sequence: Some(summary.capsule_sequence),
            capsule_published_unix: Some(summary.capsule_published_unix),
            confirming_hosts: summary.confirming_hosts,
            equivocation_detected: summary.equivocation_detected,
            reason: None,
        },
        Ok(Err(err)) => crate::api::DiscoverRecoveryResponse {
            found: false,
            capsule_sequence: None,
            capsule_published_unix: None,
            confirming_hosts: 0,
            equivocation_detected: false,
            reason: Some(err.to_string()),
        },
        Err(_) => crate::api::DiscoverRecoveryResponse {
            found: false,
            capsule_sequence: None,
            capsule_published_unix: None,
            confirming_hosts: 0,
            equivocation_detected: false,
            reason: Some("Timed out searching peers for recovery capsule".into()),
        },
    };
    Ok(Json(response))
}

#[cfg(test)]
mod tests;
