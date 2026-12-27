//! API server setup, embedded Web UI serving, and router configuration.

use std::sync::Arc;

use axum::{
    Router,
    body::Body,
    extract::Request,
    http::{Method, StatusCode, Uri, header},
    middleware,
    middleware::Next,
    response::{IntoResponse, Response},
    routing::{any, get, post},
};
use rust_embed::RustEmbed;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tracing::info;

use super::auth::{
    ApiToken, LaunchCodeStore, LaunchExchangeContext, auth_middleware,
    exchange_launch_code_handler, mint_launch_code_handler,
};
use super::config_handlers::*;
use super::file_handlers::*;
use super::misc_handlers::*;
use super::peer_handlers::*;
use super::state::ApiState;
use super::transfer_handlers::*;
use crate::config::{BackditConfig, NetworkProfile};

/// Default API port.
pub const DEFAULT_API_PORT: u16 = 9011;

const WEB_UI_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";

#[derive(RustEmbed)]
#[folder = "web/dist"]
#[exclude = ".gitkeep"]
struct EmbeddedWebUi;

/// How the HTTP server serves the Web UI SPA.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WebUiSource {
    Disabled,
    Embedded,
    ExternalDir(std::path::PathBuf),
}

impl WebUiSource {
    pub fn is_enabled(&self) -> bool {
        !matches!(self, Self::Disabled)
    }
}

/// Returns the configured API port from `BACKDIT_API_PORT`, `config.network.api_port`,
/// or `DEFAULT_API_PORT` (9011).
pub fn configured_api_port_for(config: Option<&crate::config::BackditConfig>) -> u16 {
    if let Some(port) = std::env::var("BACKDIT_API_PORT")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .and_then(|s| s.parse::<u16>().ok())
    {
        return port;
    }
    if let Some(cfg) = config
        && cfg.network.api_port != 0
    {
        return cfg.network.api_port;
    }
    DEFAULT_API_PORT
}

/// Returns the configured API port from `BACKDIT_API_PORT`, or `DEFAULT_API_PORT` (9011).
pub fn configured_api_port() -> u16 {
    configured_api_port_for(None)
}

/// Returns the configured API bind IP from `BACKDIT_API_BIND`, defaulting to `127.0.0.1`.
pub fn configured_api_bind_ip() -> std::net::IpAddr {
    std::env::var("BACKDIT_API_BIND")
        .ok()
        .and_then(|s| s.parse::<std::net::IpAddr>().ok())
        .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
}

/// Returns true if `BACKDIT_PUBLIC_PROMETHEUS` is set to a truthy boolean (`1`, `true`, `yes`, `on`).
pub fn is_public_prometheus_enabled() -> bool {
    std::env::var("BACKDIT_PUBLIC_PROMETHEUS")
        .ok()
        .is_some_and(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
}

/// Returns true if `BACKDIT_DISABLE_WEB_UI` is set to a truthy boolean (`1`, `true`, `yes`, `on`).
pub fn is_web_ui_disabled_by_env() -> bool {
    std::env::var("BACKDIT_DISABLE_WEB_UI")
        .ok()
        .is_some_and(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
}

/// Resolves optional external Web UI bundle path from `BackditConfig::web_ui_dir` or `BACKDIT_WEB_UI_DIR`.
pub(crate) fn configured_web_ui_dir(config: Option<&BackditConfig>) -> Option<std::path::PathBuf> {
    config.and_then(|c| c.web_ui_dir.clone()).or_else(|| {
        std::env::var("BACKDIT_WEB_UI_DIR")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(std::path::PathBuf::from)
    })
}

fn env_node_profile() -> Option<NetworkProfile> {
    let raw = std::env::var("BACKDIT_NODE_PROFILE").ok()?;
    match raw.trim().to_ascii_lowercase().as_str() {
        "desktop" => Some(NetworkProfile::Desktop),
        "bootstrap" => Some(NetworkProfile::Bootstrap),
        "seed" => Some(NetworkProfile::Seed),
        _ => None,
    }
}

/// Resolve the active Web UI mode for the daemon or setup listener.
pub fn resolve_web_ui_source(config: Option<&BackditConfig>, cli_no_web_ui: bool) -> WebUiSource {
    let profile = config
        .map(|c| c.network.profile)
        .or_else(env_node_profile)
        .unwrap_or(NetworkProfile::Desktop);
    if cli_no_web_ui || is_web_ui_disabled_by_env() || profile == NetworkProfile::Bootstrap {
        return WebUiSource::Disabled;
    }
    if let Some(dir) = configured_web_ui_dir(config) {
        let index_path = dir.join("index.html");
        if dir.is_dir() && index_path.is_file() {
            return WebUiSource::ExternalDir(dir);
        }
        tracing::warn!(
            web_ui_dir = %dir.display(),
            "Configured web_ui_dir does not exist or is missing index.html; falling back to embedded Web UI"
        );
    }
    WebUiSource::Embedded
}

/// Returns true for local Vite dev origins in debug builds.
pub fn is_allowed_origin(origin: &str) -> bool {
    cfg!(debug_assertions) && matches!(origin, "http://localhost:1420" | "http://127.0.0.1:1420")
}

/// Allows strict same-origin (`Host`) requests when the daemon serves the Web UI,
/// plus local Vite dev origins in debug builds.
pub(crate) fn is_allowed_origin_for_request(
    origin: &str,
    host_header: Option<&str>,
    web_ui_enabled: bool,
) -> bool {
    if is_allowed_origin(origin) {
        return true;
    }
    if !web_ui_enabled || origin.is_empty() {
        return false;
    }
    let Some(authority) = origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"))
    else {
        return false;
    };
    host_header.is_some_and(|host| !authority.is_empty() && authority == host)
}

async fn api_not_found_handler() -> super::error::ApiError {
    super::error::ApiError::code(
        axum::http::StatusCode::NOT_FOUND,
        super::error::ErrorCode::NotFound,
    )
}

async fn web_ui_security_headers(req: Request<Body>, next: Next) -> axum::response::Response {
    let mut response = next.run(req).await;
    apply_web_ui_security_headers(response.headers_mut());
    response
}

fn apply_common_security_headers(headers: &mut axum::http::HeaderMap) {
    headers
        .entry(header::X_CONTENT_TYPE_OPTIONS)
        .or_insert_with(|| header::HeaderValue::from_static("nosniff"));
    headers
        .entry(header::HeaderName::from_static("referrer-policy"))
        .or_insert_with(|| header::HeaderValue::from_static("no-referrer"));
}

pub(crate) async fn api_security_headers(request: Request<Body>, next: Next) -> Response {
    let is_api_path = request.uri().path().starts_with("/api/");
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    apply_common_security_headers(headers);
    if is_api_path {
        headers
            .entry(header::CACHE_CONTROL)
            .or_insert_with(|| header::HeaderValue::from_static("no-store"));
    }
    response
}

async fn external_web_ui_cache_headers(request: Request<Body>, next: Next) -> Response {
    let path = request.uri().path().to_string();
    let mut response = next.run(request).await;
    let cache_control = if path.starts_with("/assets/") {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };
    response
        .headers_mut()
        .entry(header::CACHE_CONTROL)
        .or_insert_with(|| header::HeaderValue::from_static(cache_control));
    response
}

async fn public_prometheus_concurrency_limit(
    sem: Arc<tokio::sync::Semaphore>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let Ok(_permit) = sem.try_acquire() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "Prometheus metrics scrape concurrency limit reached",
        )
            .into_response();
    };
    next.run(request).await
}

fn apply_web_ui_security_headers(headers: &mut axum::http::HeaderMap) {
    apply_common_security_headers(headers);
    headers.insert(
        header::X_FRAME_OPTIONS,
        header::HeaderValue::from_static("DENY"),
    );
    headers.insert(
        header::HeaderName::from_static("content-security-policy"),
        header::HeaderValue::from_static(WEB_UI_CSP),
    );
}

async fn serve_embedded_web_ui(uri: Uri) -> Response {
    let raw_path = uri.path().trim_start_matches('/');
    let requested = if raw_path.is_empty() {
        "index.html"
    } else {
        raw_path
    };

    if requested == ".gitkeep" || requested.split('/').any(|seg| seg == "..") {
        return StatusCode::NOT_FOUND.into_response();
    }

    let (asset_path, file) = match EmbeddedWebUi::get(requested) {
        Some(file) => (requested, file),
        None => {
            if let Some(index) = EmbeddedWebUi::get("index.html") {
                ("index.html", index)
            } else {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Web UI bundle not built (missing web/dist/index.html).",
                )
                    .into_response();
            }
        }
    };

    let mime = mime_guess::from_path(asset_path).first_or_octet_stream();
    let cache_control = if asset_path == "index.html" {
        "no-cache"
    } else if asset_path.starts_with("assets/") {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };

    let mut response = Response::new(Body::from(file.data.into_owned()));
    *response.status_mut() = StatusCode::OK;
    let headers = response.headers_mut();
    if let Ok(ct) = header::HeaderValue::from_str(mime.as_ref()) {
        headers.insert(header::CONTENT_TYPE, ct);
    }
    headers.insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static(cache_control),
    );
    apply_web_ui_security_headers(headers);
    response
}

pub(crate) fn mount_web_ui(api_router: Router, source: &WebUiSource) -> Router {
    match source {
        WebUiSource::Disabled => api_router,
        WebUiSource::Embedded => {
            info!("Serving embedded Web UI from daemon");
            let web_ui_router = Router::new()
                .fallback(get(serve_embedded_web_ui))
                .layer(middleware::from_fn(web_ui_security_headers));
            api_router.merge(web_ui_router)
        }
        WebUiSource::ExternalDir(dir) => {
            let index_path = dir.join("index.html");
            if !dir.is_dir() || !index_path.is_file() {
                tracing::warn!(
                    web_ui_dir = %dir.display(),
                    "Configured web_ui_dir does not exist or is missing index.html; Web UI disabled"
                );
                return api_router;
            }
            info!(web_ui_dir = %dir.display(), "Serving external Web UI directory from daemon");
            let static_service = tower_http::services::ServeDir::new(dir)
                .append_index_html_on_directories(true)
                .fallback(tower_http::services::ServeFile::new(index_path));
            let web_ui_router = Router::new()
                .fallback_service(static_service)
                .layer(middleware::from_fn(external_web_ui_cache_headers))
                .layer(middleware::from_fn(web_ui_security_headers));
            api_router.merge(web_ui_router)
        }
    }
}

/// Create the API router with all endpoints and default Web UI resolution.
pub fn create_router(state: Arc<ApiState>, token: ApiToken) -> Router {
    let source = resolve_web_ui_source(Some(&state.config.active()), false);
    create_router_with_source(state, token, source)
}

/// Build the API router with an explicit optional external Web UI directory (or `None` to disable Web UI).
pub fn create_router_with_web_ui(
    state: Arc<ApiState>,
    token: ApiToken,
    web_ui_dir: Option<std::path::PathBuf>,
) -> Router {
    let source = match web_ui_dir {
        Some(dir) if dir.is_dir() && dir.join("index.html").is_file() => {
            WebUiSource::ExternalDir(dir)
        }
        Some(dir) => {
            tracing::warn!(
                web_ui_dir = %dir.display(),
                "Configured web_ui_dir does not exist or is missing index.html; Web UI disabled"
            );
            WebUiSource::Disabled
        }
        None => WebUiSource::Disabled,
    };
    create_router_with_source(state, token, source)
}

/// Build the API router with an explicit `WebUiSource`.
pub fn create_router_with_source(
    state: Arc<ApiState>,
    token: ApiToken,
    web_ui_source: WebUiSource,
) -> Router {
    create_router_with_options(state, token, web_ui_source, is_public_prometheus_enabled())
}

/// Build the API router with explicit `WebUiSource` and Prometheus auth setting.
pub(crate) fn create_router_with_options(
    state: Arc<ApiState>,
    token: ApiToken,
    web_ui_source: WebUiSource,
    public_prometheus: bool,
) -> Router {
    create_router_with_launch_codes(
        state,
        token,
        LaunchCodeStore::new(),
        web_ui_source,
        public_prometheus,
    )
}

/// Build the API router with explicit `LaunchCodeStore`, `WebUiSource`, and Prometheus auth setting.
pub(crate) fn create_router_with_launch_codes(
    state: Arc<ApiState>,
    token: ApiToken,
    launch_codes: LaunchCodeStore,
    web_ui_source: WebUiSource,
    public_prometheus: bool,
) -> Router {
    let launch_ctx = Arc::new(LaunchExchangeContext {
        store: launch_codes,
        active_token: token.clone(),
        mode: "daemon",
        setup_consumed: None,
    });
    let web_ui_active = web_ui_source.is_enabled();
    let allowed_origins = AllowOrigin::predicate(move |origin, parts| {
        let origin_str = origin.to_str().unwrap_or("");
        let host_str = parts
            .headers
            .get(header::HOST)
            .and_then(|h| h.to_str().ok());
        let allowed = is_allowed_origin_for_request(origin_str, host_str, web_ui_active);

        if !allowed && !origin_str.is_empty() {
            tracing::warn!(origin = origin_str, "CORS: Rejected origin on main API");
        } else if allowed {
            tracing::debug!(origin = origin_str, "CORS: Allowed origin on main API");
        }
        allowed
    });
    let cors = CorsLayer::new()
        .allow_origin(allowed_origins)
        .allow_methods([Method::GET, Method::POST, Method::DELETE, Method::OPTIONS])
        .allow_headers([header::CONTENT_TYPE, header::AUTHORIZATION, header::RANGE]);

    let concurrency = super::concurrency::RouteClassConcurrency::default();

    let api_router = Router::new()
        .route("/api/v1/status", get(get_status))
        .route("/api/v1/metrics", get(get_metrics))
        .route("/api/v1/integrity", get(get_integrity))
        .route(
            "/api/v1/integrity/clear-events",
            post(clear_integrity_events),
        )
        .route("/api/v1/files", get(list_files))
        .route("/api/v1/files/{id}", get(get_file))
        .route("/api/v1/files/{id}", axum::routing::delete(delete_file))
        .route("/api/v1/files/{id}/download", get(download_file))
        .route("/api/v1/files/{id}/download-local", post(download_local))
        .route("/api/v1/files/{id}/repair", post(repair_file_handler))
        .route("/api/v1/files/{id}/audit", post(audit_file_handler))
        .route("/api/v1/files/upload-local", post(upload_local))
        .route(
            "/api/v1/recovery/checkpoint",
            get(recovery_checkpoint_handler),
        )
        .route("/api/v1/recovery/publish", post(publish_recovery_handler))
        .route("/api/v1/recovery/discover", post(discover_recovery_handler))
        .route("/api/v1/config/quota", post(update_quota))
        .route("/api/v1/config/status", get(get_config_status))
        .route("/api/v1/system/disk-info", get(get_disk_info))
        .route("/api/v1/fs/list", get(list_fs))
        .route("/api/v1/autostart", get(get_autostart).post(set_autostart))
        .route("/api/v1/gc/metrics", get(get_gc_metrics))
        .route("/api/v1/config", get(get_config))
        .route("/api/v1/config", post(update_config))
        // Transfer progress endpoint for progress UI
        .route("/api/v1/transfers", get(list_transfers))
        .route("/api/v1/transfers/{id}/resume", post(resume_transfer))
        .route(
            "/api/v1/transfers/{id}",
            axum::routing::delete(delete_transfer),
        )
        // Peer/hosting introspection
        .route("/api/v1/peers/hosting", get(list_hosted_peers))
        .route("/api/v1/peers/hosting/{peer_id}/ban", post(ban_peer))
        .route("/api/v1/peers/hosting-my-data", get(list_my_data_hosts))
        .route("/api/v1/ledgers", get(list_bilateral_ledgers_handler))
        // Auth launch-code minting (Bearer-authenticated)
        .route(
            "/api/v1/auth/launch-code",
            post(mint_launch_code_handler).with_state(launch_ctx.clone()),
        )
        // Graceful shutdown endpoint (authenticated)
        .route("/api/v1/shutdown", post(shutdown_daemon))
        // Fail closed on unknown `/api/*` paths so static SPA fallback never serves index.html under `/api`
        .route("/api", any(api_not_found_handler))
        .route("/api/{*path}", any(api_not_found_handler));

    // Protected Prometheus route shares api_router middleware so Auth/CORS apply uniformly.
    let api_router = if public_prometheus {
        api_router
    } else {
        api_router.route("/metrics/prometheus", get(prometheus_metrics_handler))
    };

    let api_router = api_router
        // Auth middleware - validates Bearer token on all API requests
        .layer(middleware::from_fn_with_state(
            token.clone(),
            auth_middleware,
        ))
        // Tight JSON payload cap across authenticated /api/v1/* endpoints (no raw upload routes).
        .layer(axum::extract::DefaultBodyLimit::max(2 * 1024 * 1024))
        // Global concurrency limit to prevent DoS
        .layer(middleware::from_fn(move |req, next| {
            super::concurrency::route_concurrency_middleware(concurrency.clone(), req, next)
        }))
        // CORS should be outermost so it can add headers even on auth failures (401)
        .layer(middleware::from_fn(super::error::normalize_errors))
        .layer(cors.clone())
        .with_state(state.clone());

    let exchange_router = Router::new()
        .route("/api/v1/auth/exchange", post(exchange_launch_code_handler))
        .layer(axum::extract::DefaultBodyLimit::max(1024))
        .layer(middleware::from_fn(super::error::normalize_errors))
        .layer(cors.clone())
        .with_state(launch_ctx);

    let mut combined = api_router
        .route("/healthz", get(healthz_handler))
        .merge(exchange_router);
    if public_prometheus {
        let prom_sem = Arc::new(tokio::sync::Semaphore::new(4));
        let prom_router = Router::new()
            .route("/metrics/prometheus", get(prometheus_metrics_handler))
            .layer(middleware::from_fn(move |req, next| {
                public_prometheus_concurrency_limit(prom_sem.clone(), req, next)
            }));
        combined = combined.merge(prom_router);
    }
    let combined = combined
        .layer(middleware::from_fn(api_security_headers))
        .with_state(state);

    if !web_ui_active {
        let disabled_fallback = Router::new()
            .fallback(any(api_not_found_handler))
            .layer(middleware::from_fn_with_state(token, auth_middleware))
            .layer(middleware::from_fn(super::error::normalize_errors))
            .layer(cors);
        return combined.fallback_service(disabled_fallback);
    }

    mount_web_ui(combined, &web_ui_source)
}

/// Start the API server on the specified port.
pub async fn start_api_server(
    state: Arc<ApiState>,
    token: ApiToken,
    port: u16,
    shutdown: tokio_util::sync::CancellationToken,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    start_api_server_with_options(state, token, port, false, shutdown).await
}

/// Start the API server with explicit Web UI disable option (`--no-web-ui`).
pub async fn start_api_server_with_options(
    state: Arc<ApiState>,
    token: ApiToken,
    port: u16,
    no_web_ui: bool,
    shutdown: tokio_util::sync::CancellationToken,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    start_api_server_with_launch_codes(
        state,
        token,
        LaunchCodeStore::new(),
        port,
        no_web_ui,
        shutdown,
        None,
    )
    .await
}

/// Start the API server with shared `LaunchCodeStore` and optional bind readiness signal.
pub async fn start_api_server_with_launch_codes(
    state: Arc<ApiState>,
    token: ApiToken,
    launch_codes: LaunchCodeStore,
    port: u16,
    no_web_ui: bool,
    shutdown: tokio_util::sync::CancellationToken,
    ready_tx: Option<tokio::sync::oneshot::Sender<()>>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let source = resolve_web_ui_source(Some(&state.config.active()), no_web_ui);
    let app = create_router_with_launch_codes(
        state,
        token,
        launch_codes,
        source,
        is_public_prometheus_enabled(),
    );
    // Default: localhost-only (defense-in-depth).
    // Docker: set `BACKDIT_API_BIND=0.0.0.0` to expose through port mapping.
    let bind_ip = configured_api_bind_ip();

    let addr = std::net::SocketAddr::from((bind_ip, port));

    info!("API server listening on http://{}", addr);

    let listener = tokio::net::TcpListener::bind(addr).await?;
    if let Some(tx) = ready_tx {
        let _ = tx.send(());
    }
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            shutdown.cancelled().await;
            tracing::info!("API server graceful shutdown requested");
        })
        .await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        WebUiSource, is_allowed_origin, is_allowed_origin_for_request, resolve_web_ui_source,
    };
    use crate::config::{BackditConfig, NetworkProfile};

    #[test]
    fn cors_matches_runtime_and_build_profile() {
        for origin in ["https://evil.example", "http://evil.example:9011"] {
            assert!(!is_allowed_origin(origin));
        }
        for origin in ["http://localhost:1420", "http://127.0.0.1:1420"] {
            assert_eq!(is_allowed_origin(origin), cfg!(debug_assertions));
        }
        assert!(is_allowed_origin_for_request(
            "http://127.0.0.1:9011",
            Some("127.0.0.1:9011"),
            true
        ));
        assert!(!is_allowed_origin_for_request(
            "http://evil.example:9011",
            Some("127.0.0.1:9011"),
            true
        ));
        assert!(!is_allowed_origin_for_request(
            "http://127.0.0.1:9011",
            Some("127.0.0.1:9011"),
            false
        ));
    }

    #[test]
    fn web_ui_source_disables_for_bootstrap_and_cli_flag() {
        let desktop_cfg = BackditConfig::default();
        assert_eq!(
            resolve_web_ui_source(Some(&desktop_cfg), true),
            WebUiSource::Disabled
        );

        let mut bootstrap_cfg = BackditConfig::default();
        bootstrap_cfg.network.profile = NetworkProfile::Bootstrap;
        assert_eq!(
            resolve_web_ui_source(Some(&bootstrap_cfg), false),
            WebUiSource::Disabled
        );
    }
}
