use super::*;
use tower::ServiceExt;
fn request(path: &str, token: Option<&str>, body: &serde_json::Value) -> Request<Body> {
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(token) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    builder.body(Body::from(body.to_string())).unwrap()
}
#[tokio::test]
async fn unauthorized_init_recovery_cannot_write_and_success_consumes_setup_token() {
    let temp = tempfile::tempdir().unwrap();
    let directory = temp.path().join("config");
    let api = InitApi::new(directory.clone()).unwrap();
    let router = api.router();
    let initial_main = std::fs::read_to_string(directory.join("api_token")).unwrap();
    let token = std::fs::read_to_string(directory.join("init_token")).unwrap();
    let body =
        serde_json::json!({"data_dir": temp.path().join("data"), "quota_gb": 10, "port": 9010});
    for endpoint in ["/api/v1/init", "/api/v1/recover"] {
        for credential in [None, Some("wrong"), Some(initial_main.as_str())] {
            assert_eq!(
                router
                    .clone()
                    .oneshot(request(endpoint, credential, &body))
                    .await
                    .unwrap()
                    .status(),
                StatusCode::UNAUTHORIZED
            );
        }
    }
    assert!(!directory.join("config.toml").exists());
    assert!(!directory.join("identity.bundle").exists());
    assert!(!temp.path().join("data").exists());
    let mut invalid = body.clone();
    invalid["quota_gb"] = 0.into();
    assert_eq!(
        router
            .clone()
            .oneshot(request("/api/v1/init", Some(&token), &invalid))
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert!(!api.shutdown_token().is_cancelled());
    let response = router
        .clone()
        .oneshot(request("/api/v1/init", Some(&token), &body))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 16 * 1024)
        .await
        .unwrap();
    let initialized: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(initialized["mnemonic"].as_array().unwrap().len(), 24);
    assert_eq!(initialized["api_token"].as_str().unwrap(), initial_main);
    assert!(!directory.join("init_token").exists());
    assert!(api.shutdown_token().is_cancelled());
    assert_eq!(
        router
            .oneshot(request("/api/v1/init", Some(&token), &body))
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        ApiToken::load_or_create_at(&directory.join("api_token"))
            .unwrap()
            .as_str(),
        initial_main
    );
}

#[tokio::test]
async fn setup_launch_code_mint_and_single_use_exchange_works() {
    let temp = tempfile::tempdir().unwrap();
    let directory = temp.path().join("config");
    let api = InitApi::new(directory.clone()).unwrap();
    let router = api.router();
    let init_token = std::fs::read_to_string(directory.join("init_token")).unwrap();

    // Mint requires init_token Bearer auth
    assert_eq!(
        router
            .clone()
            .oneshot(request(
                "/api/v1/auth/launch-code",
                None,
                &serde_json::json!({})
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    let mint_resp = router
        .clone()
        .oneshot(request(
            "/api/v1/auth/launch-code",
            Some(&init_token),
            &serde_json::json!({}),
        ))
        .await
        .unwrap();
    assert_eq!(mint_resp.status(), StatusCode::OK);
    let mint_bytes = axum::body::to_bytes(mint_resp.into_body(), 4 * 1024)
        .await
        .unwrap();
    let minted: serde_json::Value = serde_json::from_slice(&mint_bytes).unwrap();
    let code = minted["code"].as_str().unwrap();
    assert_eq!(code.len(), 64);

    // Exchange returns init_token once, then rejects replay
    let ex_resp = router
        .clone()
        .oneshot(request(
            "/api/v1/auth/exchange",
            None,
            &serde_json::json!({ "code": code }),
        ))
        .await
        .unwrap();
    assert_eq!(ex_resp.status(), StatusCode::OK);
    let ex_bytes = axum::body::to_bytes(ex_resp.into_body(), 4 * 1024)
        .await
        .unwrap();
    let ex_json: serde_json::Value = serde_json::from_slice(&ex_bytes).unwrap();
    assert_eq!(ex_json["token"].as_str().unwrap(), init_token);
    assert_eq!(ex_json["mode"].as_str().unwrap(), "init");

    let replay_resp = router
        .oneshot(request(
            "/api/v1/auth/exchange",
            None,
            &serde_json::json!({ "code": code }),
        ))
        .await
        .unwrap();
    assert_eq!(replay_resp.status(), StatusCode::UNAUTHORIZED);
}
#[tokio::test]
async fn setup_rejections_are_structured_and_do_not_echo_submitted_secrets() {
    let temp = tempfile::tempdir().unwrap();
    let api = InitApi::new(temp.path().join("config")).unwrap();
    let token = std::fs::read_to_string(temp.path().join("config/init_token")).unwrap();
    let cases = [
        (
            Method::POST,
            "/api/v1/init",
            None,
            "{}".to_string(),
            StatusCode::UNAUTHORIZED,
            ErrorCode::AuthenticationRequired,
        ),
        (
            Method::POST,
            "/api/v1/init",
            Some("application/json"),
            "{secret-phrase".into(),
            StatusCode::BAD_REQUEST,
            ErrorCode::InvalidRequest,
        ),
        (
            Method::POST,
            "/api/v1/init",
            Some("application/json"),
            "x".repeat(20 * 1024),
            StatusCode::PAYLOAD_TOO_LARGE,
            ErrorCode::PayloadTooLarge,
        ),
        (
            Method::POST,
            "/api/v1/init",
            Some("text/plain"),
            "secret-phrase".into(),
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ErrorCode::InvalidRequest,
        ),
        (
            Method::GET,
            "/api/v1/missing",
            Some("application/json"),
            String::new(),
            StatusCode::NOT_FOUND,
            ErrorCode::NotFound,
        ),
        (
            Method::DELETE,
            "/api/v1/init",
            Some("application/json"),
            String::new(),
            StatusCode::METHOD_NOT_ALLOWED,
            ErrorCode::InvalidRequest,
        ),
    ];
    for (method, path, content_type, body, expected_status, code) in cases {
        let mut request = Request::builder().method(method).uri(path);
        if let Some(content_type) = content_type {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
            request = request.header(header::CONTENT_TYPE, content_type);
        }
        let response = api
            .router()
            .oneshot(request.body(Body::from(body)).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), expected_status);
        assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
        let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        let envelope: crate::api::error::ErrorResponse = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(envelope.code, code);
        assert!(!envelope.details.is_empty());
        assert!(
            !String::from_utf8(bytes.to_vec())
                .unwrap()
                .contains("secret-phrase")
        );
    }
    assert!(!temp.path().join("config/config.toml").exists());
    assert!(!api.shutdown_token().is_cancelled());
}
#[tokio::test]
async fn real_listener_handoff_and_main_api_restart_preserve_session() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    async fn exchange(
        address: std::net::SocketAddr,
        method: &str,
        path: &str,
        token: &str,
        body: &str,
    ) -> String {
        let mut connection = tokio::net::TcpStream::connect(address).await.unwrap();
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        connection.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            connection.read_to_end(&mut response),
        )
        .await
        .unwrap()
        .unwrap();
        String::from_utf8(response).unwrap()
    }
    let temp = tempfile::tempdir().unwrap();
    let directory = temp.path().join("config");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let setup = InitApi::new(directory.clone()).unwrap();
    let token = std::fs::read_to_string(directory.join("init_token")).unwrap();
    let main_token = std::fs::read_to_string(directory.join("api_token")).unwrap();
    let done = setup.shutdown_token();
    let app = setup.router();
    let initial_server = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async move { done.cancelled().await })
            .await
            .unwrap();
    });
    let body = serde_json::json!({"data_dir": temp.path().join("data"), "quota_gb":10,"port":9010})
        .to_string();
    assert!(
        exchange(address, "POST", "/api/v1/init", &token, &body)
            .await
            .starts_with("HTTP/1.1 200")
    );
    tokio::time::timeout(std::time::Duration::from_secs(5), initial_server)
        .await
        .unwrap()
        .unwrap();
    assert!(!directory.join("init_token").exists());
    let config = crate::config::BackditConfig::load_from(&directory.join("config.toml")).unwrap();
    let bundle = crate::identity::IdentityBundle::load(&directory.join("identity.bundle")).unwrap();
    crate::init::validate_storage_account(&config, &bundle).unwrap();
    let db = Arc::new(
        crate::metadata::MetadataDb::open(
            &temp.path().join("data/metadata.redb"),
            &config.metadata,
        )
        .unwrap(),
    );
    for _ in 0..2 {
        let listener = tokio::net::TcpListener::bind(address).await.unwrap();
        let stop = CancellationToken::new();
        let state = Arc::new(crate::api::ApiState {
            workers: crate::workers::WorkerSet::new(stop.clone()),
            db: db.clone(),
            hosted_store: None,
            controller: Arc::new(tokio::sync::RwLock::new(None)),
            network: Arc::new(tokio::sync::RwLock::new(None)),
            config: Arc::new(
                crate::runtime_config::RuntimeConfig::new(
                    config.clone(),
                    &directory.join("config.toml"),
                )
                .unwrap(),
            ),
            bandwidth_tracker: None,
            peer_id: Some(bundle.device_keypair().public().to_peer_id().to_string()),
            start_time: std::time::Instant::now(),
            shutdown_token: None,
            summary_cache: Arc::default(),
        });
        let credential = ApiToken::load_or_create_at(&directory.join("api_token")).unwrap();
        assert_eq!(credential.as_str(), main_token);
        let app = crate::api::create_router(state, credential);
        let stopped = stop.clone();
        let server = tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async move { stopped.cancelled().await })
                .await
                .unwrap();
        });
        let response = exchange(address, "GET", "/api/v1/config/status", &main_token, "").await;
        assert!(response.starts_with("HTTP/1.1 200"));
        assert!(response.contains("\"initialized\":true"));
        assert!(
            exchange(address, "GET", "/api/v1/config/status", &token, "")
                .await
                .starts_with("HTTP/1.1 401")
        );
        stop.cancel();
        tokio::time::timeout(std::time::Duration::from_secs(5), server)
            .await
            .unwrap()
            .unwrap();
    }
}

#[tokio::test]
async fn init_server_exposes_defaults_and_actionable_validation_without_path_leaks() {
    let temp = tempfile::tempdir().unwrap();
    let directory = temp.path().join("config");
    let api = InitApi::new(directory.clone()).unwrap();
    let router = api.router();
    let token = std::fs::read_to_string(directory.join("init_token")).unwrap();

    // 1. disk-info includes non-empty default directories alongside disk space
    let disk_req = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/system/disk-info")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let disk_resp = router.clone().oneshot(disk_req).await.unwrap();
    assert_eq!(disk_resp.status(), StatusCode::OK);
    let disk_bytes = axum::body::to_bytes(disk_resp.into_body(), 16 * 1024)
        .await
        .unwrap();
    let disk_json: serde_json::Value = serde_json::from_slice(&disk_bytes).unwrap();
    assert!(
        disk_json["default_data_dir"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );

    // 2. Non-empty pre-existing storage directory returns actionable details without leaking path
    let used_data = temp.path().join("existing-secret-folder-name");
    let chunks = used_data.join("chunks");
    std::fs::create_dir_all(&chunks).unwrap();
    std::fs::write(chunks.join("leftover.shard"), b"x").unwrap();
    let stale_body = serde_json::json!({
        "data_dir": used_data,
        "quota_gb": 10,
        "port": 9010
    });
    let stale_resp = router
        .clone()
        .oneshot(request("/api/v1/init", Some(&token), &stale_body))
        .await
        .unwrap();
    assert_eq!(stale_resp.status(), StatusCode::BAD_REQUEST);
    let stale_bytes = axum::body::to_bytes(stale_resp.into_body(), 16 * 1024)
        .await
        .unwrap();
    let stale_text = String::from_utf8(stale_bytes.to_vec()).unwrap();
    assert!(!stale_text.contains("existing-secret-folder-name"));
    let stale_env: crate::api::error::ErrorResponse = serde_json::from_slice(&stale_bytes).unwrap();
    assert_eq!(stale_env.code, ErrorCode::InvalidRequest);
    assert!(stale_env.details.contains("empty folder"));

    // 3. check-storage flags non-empty storage before init/recover and clears on fresh dir.
    let dirty_check = router
        .clone()
        .oneshot(request(
            "/api/v1/system/check-storage",
            Some(&token),
            &serde_json::json!({ "data_dir": used_data }),
        ))
        .await
        .unwrap();
    assert_eq!(dirty_check.status(), StatusCode::OK);
    let dirty_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(dirty_check.into_body(), 8 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(dirty_json["fresh"], false);
    assert!(
        !dirty_json
            .to_string()
            .contains("existing-secret-folder-name")
    );

    // 4. Invalid bootnode is rejected cleanly with 400.
    let bad_boot_body = serde_json::json!({
        "data_dir": temp.path().join("fresh-bad-boot"),
        "quota_gb": 10,
        "port": 9010,
        "bootnodes": ["/ip4/127.0.0.1/tcp/9010"]
    });
    let bad_boot = router
        .clone()
        .oneshot(request("/api/v1/init", Some(&token), &bad_boot_body))
        .await
        .unwrap();
    assert_eq!(bad_boot.status(), StatusCode::BAD_REQUEST);

    // 5. Valid initialization request with explicit bootnodes persists them to config.toml.
    let fresh_data = temp.path().join("fresh-data");
    let sample_peer = libp2p::identity::Keypair::generate_ed25519()
        .public()
        .to_peer_id();
    let sample_bootnode = format!("/ip4/127.0.0.1/tcp/9010/p2p/{sample_peer}");
    let ok_body = serde_json::json!({
        "data_dir": fresh_data,
        "chunks_dir": "",
        "quota_gb": 10,
        "port": 9010,
        "bootnodes": [sample_bootnode]
    });
    let ok_resp = router
        .oneshot(request("/api/v1/init", Some(&token), &ok_body))
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);
    let cfg = crate::config::BackditConfig::load_from(&directory.join("config.toml")).unwrap();
    assert_eq!(cfg.network.port, 9010);
    assert_eq!(cfg.network.bootnodes, vec![sample_bootnode]);
}

#[tokio::test]
async fn init_api_sets_security_and_no_store_headers_on_setup_and_auth_routes() {
    let temp = tempfile::tempdir().unwrap();
    let directory = temp.path().join("config");
    let api = InitApi::new(directory.clone()).unwrap();
    let router = api.router();
    let token = std::fs::read_to_string(directory.join("init_token")).unwrap();

    let assert_api_headers = |resp: &Response| {
        assert_eq!(
            resp.headers()
                .get(header::X_CONTENT_TYPE_OPTIONS)
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        assert_eq!(
            resp.headers()
                .get("referrer-policy")
                .and_then(|v| v.to_str().ok()),
            Some("no-referrer")
        );
        assert_eq!(
            resp.headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
    };

    // Authenticated GET /api/v1/config/status
    let status_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/config/status")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(status_resp.status(), StatusCode::OK);
    assert_api_headers(&status_resp);

    // Unauthenticated POST /api/v1/auth/exchange (with issued launch code)
    let issued = api.issue_launch_code();
    let exchange_resp = router
        .clone()
        .oneshot(request(
            "/api/v1/auth/exchange",
            None,
            &serde_json::json!({ "code": issued.as_str() }),
        ))
        .await
        .unwrap();
    assert_eq!(exchange_resp.status(), StatusCode::OK);
    assert_api_headers(&exchange_resp);

    // POST /api/v1/init (returns 24-word mnemonic + api_token)
    let init_resp = router
        .oneshot(request(
            "/api/v1/init",
            Some(&token),
            &serde_json::json!({
                "data_dir": temp.path().join("data"),
                "quota_gb": 10,
                "port": 9010
            }),
        ))
        .await
        .unwrap();
    assert_eq!(init_resp.status(), StatusCode::OK);
    assert_api_headers(&init_resp);
}
