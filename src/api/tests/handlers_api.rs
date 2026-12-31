use super::uploads_downloads::{make_test_api_with_controller, url_encode_path};

#[tokio::test]
async fn test_web_ui_static_serving_and_api_fail_closed() {
    use axum::{
        body::{Body, to_bytes},
        http::{Method, Request, StatusCode, header},
    };
    use std::sync::Arc;
    use tower::ServiceExt;

    let temp = tempfile::tempdir().unwrap();
    let web_dir = temp.path().join("web_ui");
    std::fs::create_dir_all(web_dir.join("assets")).unwrap();
    std::fs::write(
        web_dir.join("index.html"),
        "<!doctype html><html><body>Backdit Web UI</body></html>",
    )
    .unwrap();
    std::fs::write(web_dir.join("assets/app.js"), "console.log('backdit');").unwrap();

    let cfg_dir = temp.path().join("cfg");
    std::fs::create_dir_all(&cfg_dir).unwrap();
    let config = crate::config::BackditConfig {
        web_ui_dir: Some(web_dir.clone()),
        ..Default::default()
    };
    let db = Arc::new(
        crate::metadata::MetadataDb::open(&temp.path().join("metadata.redb"), &config.metadata)
            .unwrap(),
    );
    let runtime = Arc::new(
        crate::runtime_config::RuntimeConfig::new(config, &cfg_dir.join("config.toml")).unwrap(),
    );
    let workers = crate::workers::WorkerSet::new(tokio_util::sync::CancellationToken::new());
    let token = crate::api::ApiToken::load_or_create_at(&cfg_dir.join("api_token")).unwrap();
    let state = Arc::new(crate::api::ApiState {
        db,
        hosted_store: None,
        workers: workers.clone(),
        controller: Arc::default(),
        network: Arc::default(),
        config: runtime,
        bandwidth_tracker: None,
        peer_id: Some("12D3KooWWebUiTest".to_string()),
        start_time: std::time::Instant::now(),
        shutdown_token: None,
        summary_cache: Arc::default(),
    });

    let app =
        crate::api::create_router_with_web_ui(state.clone(), token.clone(), Some(web_dir.clone()));

    // 1. Unauthenticated static root serves index.html with security headers
    let root_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(root_resp.status(), StatusCode::OK);
    assert_eq!(
        root_resp
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .unwrap(),
        "nosniff"
    );
    assert_eq!(
        root_resp.headers().get(header::X_FRAME_OPTIONS).unwrap(),
        "DENY"
    );
    assert_eq!(
        root_resp.headers().get("referrer-policy").unwrap(),
        "no-referrer"
    );
    let root_body = String::from_utf8(
        to_bytes(root_resp.into_body(), 16 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(root_body.contains("Backdit Web UI"));

    // 2. SPA client route falls back to index.html cleanly
    let spa_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(spa_resp.status(), StatusCode::OK);
    let spa_body = String::from_utf8(
        to_bytes(spa_resp.into_body(), 16 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(spa_body.contains("Backdit Web UI"));

    // 3. Static asset serves JS
    let asset_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/assets/app.js")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(asset_resp.status(), StatusCode::OK);

    // 4. Fail-closed `/api/*`: unauthenticated real & unknown `/api/*` MUST return 401 JSON (never index.html)
    for path in [
        "/api/v1/metrics",
        "/api/v1/does-not-exist",
        "/api/unknown",
        "/api",
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(path)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "path {path}");
        let body = String::from_utf8(
            to_bytes(resp.into_body(), 16 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(!body.contains("Backdit Web UI"), "path {path} leaked HTML");
        let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(parsed["code"], "authentication_required");
    }

    // 5. Authenticated unknown `/api/*` MUST return 404 JSON (never index.html)
    for path in ["/api/v1/does-not-exist", "/api/unknown", "/api"] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(path)
                    .header(header::AUTHORIZATION, format!("Bearer {}", token.as_str()))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "authed path {path}");
        let body = String::from_utf8(
            to_bytes(resp.into_body(), 16 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(
            !body.contains("Backdit Web UI"),
            "authed path {path} leaked HTML"
        );
        let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(parsed["code"], "not_found");
    }

    // 6. CORS allows exact same-origin in Web UI mode, rejects cross-origin
    let same_origin_opt = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::OPTIONS)
                .uri("/api/v1/metrics")
                .header(header::HOST, "localhost:9011")
                .header(header::ORIGIN, "http://localhost:9011")
                .header(header::ACCESS_CONTROL_REQUEST_METHOD, "GET")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        same_origin_opt
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .map(|v| v.to_str().unwrap()),
        Some("http://localhost:9011")
    );

    let cross_origin_opt = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::OPTIONS)
                .uri("/api/v1/metrics")
                .header(header::HOST, "localhost:9011")
                .header(header::ORIGIN, "http://evil.example:9011")
                .header(header::ACCESS_CONTROL_REQUEST_METHOD, "GET")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(
        cross_origin_opt
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .is_none()
    );

    // 7. Authenticated GET /api/v1/metrics succeeds cleanly and enable_ipv6/enable_upnp update via /api/v1/config
    crate::api::misc_handlers::sample_telemetry_gauge(&state).await;
    let metrics_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/metrics")
                .header(header::AUTHORIZATION, format!("Bearer {}", token.as_str()))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(metrics_resp.status(), StatusCode::OK);
    let metrics_bytes = to_bytes(metrics_resp.into_body(), 64 * 1024).await.unwrap();
    let metrics_json: serde_json::Value = serde_json::from_slice(&metrics_bytes).unwrap();
    assert!(metrics_json["series_1h"].is_array());
    assert!(metrics_json["series_24h"].is_array());
    assert!(metrics_json["recovery"].is_object());
    assert!(metrics_json["audits_and_repairs"].is_object());
    assert!(metrics_json["shards_pending_repair"].is_number());
    assert!(metrics_json["stripes_below_target_redundancy"].is_number());
    assert!(metrics_json["percent_recently_audited"].is_number());

    // 8. When Web UI is disabled (None), GET / never serves HTML (401 unauth, 404 authed)
    let api_only = crate::api::create_router_with_web_ui(state, token.clone(), None);
    let no_ui_unauth = api_only
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_ui_unauth.status(), StatusCode::UNAUTHORIZED);
    let no_ui_authed = api_only
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/")
                .header(header::AUTHORIZATION, format!("Bearer {}", token.as_str()))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_ui_authed.status(), StatusCode::NOT_FOUND);

    workers
        .shutdown(std::time::Duration::from_secs(5))
        .await
        .unwrap();
}

#[tokio::test]
async fn test_fs_list_autostart_and_embedded_web_ui_security_headers() {
    use axum::{
        body::{Body, to_bytes},
        http::{Method, Request, StatusCode, header},
    };
    use std::sync::Arc;
    use tower::ServiceExt;

    let temp = tempfile::tempdir().unwrap();
    let sample_dir = temp.path().join("browse");
    let sub_dir = sample_dir.join("alpha-dir");
    std::fs::create_dir_all(&sub_dir).unwrap();
    std::fs::write(sample_dir.join("beta.txt"), b"hello-backdit").unwrap();

    let cfg_dir = temp.path().join("cfg");
    std::fs::create_dir_all(&cfg_dir).unwrap();
    let config = crate::config::BackditConfig::default();
    let db = Arc::new(
        crate::metadata::MetadataDb::open(&temp.path().join("metadata.redb"), &config.metadata)
            .unwrap(),
    );
    let runtime = Arc::new(
        crate::runtime_config::RuntimeConfig::new(config, &cfg_dir.join("config.toml")).unwrap(),
    );
    let workers = crate::workers::WorkerSet::new(tokio_util::sync::CancellationToken::new());
    let token = crate::api::ApiToken::load_or_create_at(&cfg_dir.join("api_token")).unwrap();
    let state = Arc::new(crate::api::ApiState {
        db,
        hosted_store: None,
        workers: workers.clone(),
        controller: Arc::default(),
        network: Arc::default(),
        config: runtime,
        bandwidth_tracker: None,
        peer_id: Some("12D3KooWEmbeddedUiTest".to_string()),
        start_time: std::time::Instant::now(),
        shutdown_token: None,
        summary_cache: Arc::default(),
    });

    let app = crate::api::create_router_with_source(
        state,
        token.clone(),
        crate::api::server::WebUiSource::Embedded,
    );

    // 1. Embedded SPA serves built index.html with strict CSP + security headers
    let root_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(root_resp.status(), StatusCode::OK);
    let csp = root_resp
        .headers()
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(csp.contains("script-src 'self'"));
    assert_eq!(
        root_resp
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .unwrap(),
        "nosniff"
    );
    assert_eq!(
        root_resp.headers().get(header::X_FRAME_OPTIONS).unwrap(),
        "DENY"
    );
    assert_eq!(
        root_resp.headers().get("referrer-policy").unwrap(),
        "no-referrer"
    );

    // 2. Unauthenticated /api/v1/fs/list and /api/v1/autostart reject with 401
    for path in ["/api/v1/fs/list", "/api/v1/autostart"] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(path)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "path {path}");
        assert_eq!(
            resp.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
            "nosniff"
        );
        assert_eq!(
            resp.headers().get("referrer-policy").unwrap(),
            "no-referrer"
        );
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
    }
    // Authenticated POST exceeding 2 MiB JSON limit is rejected with 413 Payload Too Large.
    let oversized_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/autostart")
                .header(header::AUTHORIZATION, format!("Bearer {}", token.as_str()))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(vec![b' '; 2 * 1024 * 1024 + 64]))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(oversized_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let post_unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/autostart")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"enabled":true}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(post_unauth.status(), StatusCode::UNAUTHORIZED);

    // 3. Authenticated /api/v1/fs/list enumerates roots when path omitted
    let roots_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/fs/list")
                .header(header::AUTHORIZATION, format!("Bearer {}", token.as_str()))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(roots_resp.status(), StatusCode::OK);
    let roots_body: crate::api::FsListResponse =
        serde_json::from_slice(&to_bytes(roots_resp.into_body(), 64 * 1024).await.unwrap())
            .unwrap();
    assert!(!roots_body.entries.is_empty());

    // 4. Directories only when include_files=false
    let dir_only_uri = format!(
        "/api/v1/fs/list?path={}&include_files=false",
        url_encode_path(&sample_dir)
    );
    let dirs_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(&dir_only_uri)
                .header(header::AUTHORIZATION, format!("Bearer {}", token.as_str()))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dirs_resp.status(), StatusCode::OK);
    let dirs_body: crate::api::FsListResponse =
        serde_json::from_slice(&to_bytes(dirs_resp.into_body(), 64 * 1024).await.unwrap()).unwrap();
    assert_eq!(dirs_body.entries.len(), 1);
    assert_eq!(dirs_body.entries[0].name, "alpha-dir");
    assert!(dirs_body.entries[0].is_dir);
    assert_eq!(dirs_body.entries[0].size_bytes, None);

    // 5. Directories + files with byte sizes when include_files=true
    let with_files_uri = format!(
        "/api/v1/fs/list?path={}&include_files=true",
        url_encode_path(&sample_dir)
    );
    let files_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(&with_files_uri)
                .header(header::AUTHORIZATION, format!("Bearer {}", token.as_str()))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(files_resp.status(), StatusCode::OK);
    let files_body: crate::api::FsListResponse =
        serde_json::from_slice(&to_bytes(files_resp.into_body(), 64 * 1024).await.unwrap())
            .unwrap();
    assert_eq!(files_body.entries.len(), 2);
    assert!(files_body.entries[0].is_dir);
    assert_eq!(files_body.entries[1].name, "beta.txt");
    assert!(!files_body.entries[1].is_dir);
    assert_eq!(files_body.entries[1].size_bytes, Some(13));

    // 6. Authenticated /api/v1/autostart returns valid JSON status
    let auto_resp = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/autostart")
                .header(header::AUTHORIZATION, format!("Bearer {}", token.as_str()))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(auto_resp.status(), StatusCode::OK);
    let auto_body: crate::api::AutostartStatusResponse =
        serde_json::from_slice(&to_bytes(auto_resp.into_body(), 16 * 1024).await.unwrap()).unwrap();
    assert_eq!(auto_body.supported, crate::autostart::is_supported());

    workers
        .shutdown(std::time::Duration::from_secs(5))
        .await
        .unwrap();
}

#[tokio::test]
async fn healthz_and_prometheus_metrics_auth_and_format() {
    use axum::{
        body::Body,
        http::{Method, Request, StatusCode, header},
    };
    use tower::ServiceExt;

    // 1. Private Prometheus (default)
    let (_temp, _state, token, app_private, workers1) = make_test_api_with_controller(false).await;
    let bearer = format!("Bearer {}", token.as_str());

    // /healthz works unauthenticated and leaks no secrets
    let hz = app_private
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(hz.status(), StatusCode::OK);
    let hz_text = String::from_utf8(
        axum::body::to_bytes(hz.into_body(), 16 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(!hz_text.contains(token.as_str()));
    let hz_json: serde_json::Value = serde_json::from_str(&hz_text).unwrap();
    assert_eq!(hz_json["status"], "ok");
    assert_eq!(hz_json["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(hz_json["profile"], "desktop");

    // /api/* stays fail-closed (401 without Bearer)
    let api_unauth = app_private
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/status")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(api_unauth.status(), StatusCode::UNAUTHORIZED);

    // /metrics/prometheus rejects unauthenticated by default
    let prom_unauth = app_private
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/metrics/prometheus")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(prom_unauth.status(), StatusCode::UNAUTHORIZED);

    // /metrics/prometheus succeeds with Bearer token and exports Prometheus metrics
    let prom_auth = app_private
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/metrics/prometheus")
                .header(header::AUTHORIZATION, &bearer)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(prom_auth.status(), StatusCode::OK);
    assert_eq!(
        prom_auth.headers().get(header::CONTENT_TYPE).unwrap(),
        "text/plain; version=0.0.4; charset=utf-8"
    );
    let prom_text = String::from_utf8(
        axum::body::to_bytes(prom_auth.into_body(), 64 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    for expected_metric in [
        "backdit_connected_peers",
        "backdit_soft_watermark_total",
        "backdit_upload_bps",
        "backdit_bilateral_balance_gib_hours",
        "backdit_storage_offered_bytes",
        "backdit_storage_used_bytes",
        "backdit_shards_pending_repair",
        "backdit_stripes_below_target_redundancy",
        "backdit_percent_recently_audited",
        "backdit_repairs_from_local_source_total",
        "backdit_repairs_from_p2p_total",
        "backdit_outbound_audits_failed_total",
        "backdit_outbound_audits_unreachable_total",
    ] {
        assert!(
            prom_text.contains(expected_metric),
            "missing prometheus metric {expected_metric}"
        );
    }
    workers1
        .shutdown(std::time::Duration::from_secs(5))
        .await
        .unwrap();

    // 2. Public Prometheus opt-in (BACKDIT_PUBLIC_PROMETHEUS=true) allows unauthenticated scrape
    let (_temp2, _state2, _token2, app_public, workers2) =
        make_test_api_with_controller(true).await;
    let prom_pub = app_public
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/metrics/prometheus")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(prom_pub.status(), StatusCode::OK);
    workers2
        .shutdown(std::time::Duration::from_secs(5))
        .await
        .unwrap();
}

#[tokio::test]
async fn daemon_launch_code_mint_and_exchange_is_single_use() {
    use axum::{
        body::{Body, to_bytes},
        http::{Method, Request, StatusCode, header},
    };
    use tower::ServiceExt;

    let (_temp, _state, token, app, workers) = make_test_api_with_controller(false).await;
    let bearer = format!("Bearer {}", token.as_str());

    let unauth_mint = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/launch-code")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth_mint.status(), StatusCode::UNAUTHORIZED);

    let mint_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/launch-code")
                .header(header::AUTHORIZATION, &bearer)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mint_resp.status(), StatusCode::OK);
    let mint_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(mint_resp.into_body(), 4 * 1024).await.unwrap()).unwrap();
    let code = mint_json["code"].as_str().unwrap();

    let ex_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/exchange")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::json!({ "code": code }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ex_resp.status(), StatusCode::OK);
    let ex_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(ex_resp.into_body(), 4 * 1024).await.unwrap()).unwrap();
    assert_eq!(ex_json["token"].as_str().unwrap(), token.as_str());
    assert_eq!(ex_json["mode"].as_str().unwrap(), "daemon");

    let replay_resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/exchange")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::json!({ "code": code }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay_resp.status(), StatusCode::UNAUTHORIZED);

    workers
        .shutdown(std::time::Duration::from_secs(5))
        .await
        .unwrap();
}

#[tokio::test]
async fn test_integrity_endpoint_auth_and_clear_events() {
    use axum::{
        body::{Body, to_bytes},
        http::{Method, Request, StatusCode, header},
    };
    use std::sync::Arc;
    use tower::ServiceExt;

    let temp = tempfile::tempdir().unwrap();
    let cfg_dir = temp.path().join("cfg");
    std::fs::create_dir_all(&cfg_dir).unwrap();
    let config = crate::config::BackditConfig::default();
    let db = Arc::new(
        crate::metadata::MetadataDb::open(&temp.path().join("metadata.redb"), &config.metadata)
            .unwrap(),
    );
    let runtime = Arc::new(
        crate::runtime_config::RuntimeConfig::new(config, &cfg_dir.join("config.toml")).unwrap(),
    );
    // Two hosts hold 1 MiB for us. We store nothing for the first and it has held our data for
    // 40 of the 60 days before it deletes it; the second stores as much with us as we do with it.
    let now = crate::common::time::unix_timestamp().unwrap();
    let mib = 1024 * 1024u64;
    let account = |seed: u8| {
        let words = bip39::Mnemonic::from_entropy(&[seed; 32]).unwrap();
        crate::account::AccountKeys::from_mnemonic(&words)
            .unwrap()
            .account_id()
    };
    for (seed, hosted) in [(1u8, 0), (2u8, mib)] {
        db.update_bilateral_ledger(account(seed), now, |l| {
            l.bytes_stored_by_peer = mib;
            l.bytes_hosted_for_peer = hosted;
            l.balance_byte_seconds = -(mib as i128) * 40 * 86_400;
        })
        .unwrap();
    }
    let workers = crate::workers::WorkerSet::new(tokio_util::sync::CancellationToken::new());
    let token = crate::api::ApiToken::load_or_create_at(&cfg_dir.join("api_token")).unwrap();
    let state = Arc::new(crate::api::ApiState {
        db,
        hosted_store: None,
        workers: workers.clone(),
        controller: Arc::default(),
        network: Arc::default(),
        config: runtime,
        bandwidth_tracker: None,
        peer_id: Some("12D3KooWIntegrityApiTest".to_string()),
        start_time: std::time::Instant::now(),
        shutdown_token: None,
        summary_cache: Arc::default(),
    });

    let app = crate::api::create_router_with_web_ui(state, token.clone(), None);
    let bearer = format!("Bearer {}", token.as_str());

    // 1. Unauthenticated request must fail closed with 401.
    let unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/integrity")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // 2. Record a sanitized incident and verify GET /api/v1/integrity surfaces it.
    crate::metrics::clear_incidents();
    crate::metrics::record_incident(
        crate::metrics::IncidentKind::AuditFailed,
        crate::metrics::IncidentSeverity::Warning,
        "Integrity API smoke event",
        Some("file-123".to_string()),
        Some("12D3KooWPeerTest".to_string()),
    );

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/integrity")
                .header(header::AUTHORIZATION, &bearer)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let json: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), 64 * 1024).await.unwrap()).unwrap();
    assert!(json["degraded_files"].is_array());
    assert!(json["active_repairs"].is_array());
    assert!(json["recent_repairs"].is_array());
    assert!(json["problem_peers"].is_array());
    let expiring = json["expiring_hosts"].as_array().unwrap();
    assert_eq!(expiring.len(), 1);
    assert_eq!(expiring[0]["account_id"], account(1).to_string());
    assert_eq!(expiring[0]["bytes_stored"], mib);
    assert_eq!(expiring[0]["days_left"], 20);
    let events = json["recent_events"].as_array().unwrap();
    assert!(
        events
            .iter()
            .any(|e| e["summary"] == "Integrity API smoke event" && e["kind"] == "audit_failed")
    );

    // 3. POST /api/v1/integrity/clear-events empties the in-memory event ring buffer.
    let clear_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/integrity/clear-events")
                .header(header::AUTHORIZATION, &bearer)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(clear_resp.status(), StatusCode::OK);

    let after_clear = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/integrity")
                .header(header::AUTHORIZATION, &bearer)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(after_clear.status(), StatusCode::OK);
    let after_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(after_clear.into_body(), 64 * 1024).await.unwrap())
            .unwrap();
    assert!(after_json["recent_events"].as_array().unwrap().is_empty());

    workers
        .shutdown(std::time::Duration::from_secs(5))
        .await
        .unwrap();
}

#[tokio::test]
async fn test_integrity_unprobed_manual_repair_reports_queued_condition() {
    use axum::{
        body::{Body, to_bytes},
        http::{Method, Request, StatusCode, header},
    };
    use std::sync::Arc;
    use tower::ServiceExt;

    let temp = tempfile::tempdir().unwrap();
    let cfg_dir = temp.path().join("cfg");
    std::fs::create_dir_all(&cfg_dir).unwrap();
    let config = crate::config::BackditConfig::default();
    let db = Arc::new(
        crate::metadata::MetadataDb::open(&temp.path().join("metadata.redb"), &config.metadata)
            .unwrap(),
    );
    let runtime = Arc::new(
        crate::runtime_config::RuntimeConfig::new(config.clone(), &cfg_dir.join("config.toml"))
            .unwrap(),
    );
    let now = crate::common::time::unix_timestamp().unwrap();
    let words = bip39::Mnemonic::from_entropy(&[44u8; 32]).unwrap();
    let owner = crate::identity::IdentityBundle::from_mnemonic(&words, now).unwrap();
    let file_id = uuid::Uuid::new_v4();
    let version_id = uuid::Uuid::new_v4();
    let backup = crate::metadata::BackupIntent {
        file_id,
        file_version_id: version_id,
        owner_account_id: owner.account().account_id(),
        source_size: 4096,
        source_hash: [5u8; 32],
        nonce: [6u8; 24],
        profile: crate::metadata::StripeProfile::default(),
        policy: crate::metadata::BackupPolicy::DegradedAlpha,
        created_at: now,
    };
    let transfer = crate::metadata::TransferProgress {
        id: uuid::Uuid::new_v4(),
        file_id: Some(file_id),
        direction: crate::metadata::TransferDirection::Upload,
        status: crate::metadata::TransferStatus::InProgress,
        file_name: "queued.bin".into(),
        file_size: backup.source_size,
        total_chunks: 1,
        chunks_completed: 0,
        bytes_transferred: 0,
        started_at: now,
        updated_at: now,
        error: None,
        source_path: None,
        nonce: Some(backup.nonce),
        content_hash: Some(backup.source_hash),
    };
    db.begin_backup(&backup, &transfer).unwrap();
    db.put_file(&crate::metadata::FileManifest {
        storage: crate::metadata::FileStorage::Direct,
        profile: backup.profile,
        id: file_id,
        name: "queued.bin".into(),
        size: backup.source_size,
        content_hash: backup.source_hash,
        nonce: backup.nonce,
        merkle_root: [0u8; 32],
        created_at: now,
        expires_at: None,
    })
    .unwrap();
    let key = crate::metadata::repair_policy::RepairKey {
        file: file_id,
        version: version_id,
        stripe: 0,
    };
    // Queue a manual/ban-triggered repair on a stripe with no prior StripeRepairState observation.
    db.request_manual_repair(key, now, &config.repair.policy)
        .unwrap();

    let workers = crate::workers::WorkerSet::new(tokio_util::sync::CancellationToken::new());
    let token = crate::api::ApiToken::load_or_create_at(&cfg_dir.join("api_token")).unwrap();
    let state = Arc::new(crate::api::ApiState {
        db,
        hosted_store: None,
        workers: workers.clone(),
        controller: Arc::default(),
        network: Arc::default(),
        config: runtime,
        bandwidth_tracker: None,
        peer_id: Some("12D3KooWQueuedRepairTest".to_string()),
        start_time: std::time::Instant::now(),
        shutdown_token: None,
        summary_cache: Arc::default(),
    });
    let app = crate::api::create_router_with_web_ui(state, token.clone(), None);
    let bearer = format!("Bearer {}", token.as_str());

    let resp = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/integrity")
                .header(header::AUTHORIZATION, &bearer)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let json: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), 64 * 1024).await.unwrap()).unwrap();
    let active_repairs = json["active_repairs"].as_array().unwrap();
    assert_eq!(active_repairs.len(), 1);
    assert_eq!(active_repairs[0]["file_id"], file_id.to_string());
    assert_eq!(
        active_repairs[0]["condition"], "queued",
        "unprobed manual/ban-triggered repair must serialize as 'queued', never 'healthy'"
    );

    workers
        .shutdown(std::time::Duration::from_secs(5))
        .await
        .unwrap();
}
