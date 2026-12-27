pub(super) fn url_encode_path(path: &std::path::Path) -> String {
    let mut out = String::new();
    for b in path.to_string_lossy().as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char);
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

pub(super) async fn make_test_api_with_controller(
    public_prometheus: bool,
) -> (
    tempfile::TempDir,
    std::sync::Arc<crate::api::ApiState>,
    crate::api::ApiToken,
    axum::Router,
    crate::workers::WorkerSet,
) {
    use crate::{
        config::BackditConfig,
        controller::Controller,
        metadata::MetadataDb,
        network::NetworkHandle,
        runtime_config::RuntimeConfig,
        storage::{HostedObjectStore, OwnedShardStore},
        workers::WorkerSet,
    };
    use std::sync::Arc;

    let temp = tempfile::tempdir().unwrap();
    let cfg_dir = temp.path().join("cfg");
    std::fs::create_dir_all(&cfg_dir).unwrap();
    let mut config = BackditConfig::default();
    config.storage.data_dir = temp.path().join("data");
    config.storage.chunks_dir = temp.path().join("data/chunks");
    let db =
        Arc::new(MetadataDb::open(&temp.path().join("metadata.redb"), &config.metadata).unwrap());
    let runtime = Arc::new(RuntimeConfig::new(config, &cfg_dir.join("config.toml")).unwrap());
    let workers = WorkerSet::new(tokio_util::sync::CancellationToken::new());
    let owned = Arc::new(
        OwnedShardStore::open(temp.path().join("owned"), workers.clone())
            .await
            .unwrap(),
    );
    let hosted = Arc::new(
        HostedObjectStore::open(temp.path().join("hosted"), runtime.clone(), workers.clone())
            .await
            .unwrap(),
    );
    let (commands, _incoming) = tokio::sync::mpsc::channel(4);
    let controller = Controller::new(
        NetworkHandle { cmd_tx: commands },
        db.clone(),
        owned,
        runtime.clone(),
        Arc::new(
            crate::identity::IdentityBundle::from_mnemonic(
                &crate::identity::generate_mnemonic().unwrap(),
                crate::common::time::unix_timestamp().unwrap(),
            )
            .unwrap(),
        ),
        workers.clone(),
    );
    let token = crate::api::ApiToken::load_or_create_at(&cfg_dir.join("api_token")).unwrap();
    let state = Arc::new(crate::api::ApiState {
        db,
        hosted_store: Some(hosted),
        workers: workers.clone(),
        controller: Arc::new(tokio::sync::RwLock::new(Some(controller))),
        network: Arc::new(tokio::sync::RwLock::new(None)),
        config: runtime,
        bandwidth_tracker: None,
        peer_id: Some("12D3KooWApiTest".to_string()),
        start_time: std::time::Instant::now(),
        shutdown_token: None,
        summary_cache: Arc::default(),
    });
    let app = crate::api::server::create_router_with_options(
        state.clone(),
        token.clone(),
        crate::api::WebUiSource::Disabled,
        public_prometheus,
    );
    (temp, state, token, app, workers)
}

#[tokio::test]
async fn local_path_upload_validation_and_download_local_traversal_and_dispatch() {
    use axum::{
        body::Body,
        http::{Method, Request, StatusCode, header},
    };
    use tower::ServiceExt;

    let (temp, state, token, app, workers) = make_test_api_with_controller(false).await;
    let bearer = format!("Bearer {}", token.as_str());

    // 1. Reject empty path and missing path for upload-local
    let empty_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/files/upload-local")
                .header(header::AUTHORIZATION, &bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"path":"   "}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(empty_resp.status(), StatusCode::BAD_REQUEST);

    let missing_path = temp.path().join("does-not-exist.bin");
    let missing_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/files/upload-local")
                .header(header::AUTHORIZATION, &bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "path": missing_path.to_string_lossy() }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing_resp.status(), StatusCode::NOT_FOUND);

    // 2. Reject empty directory
    let empty_dir = temp.path().join("empty_dir");
    std::fs::create_dir_all(&empty_dir).unwrap();
    let empty_dir_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/files/upload-local")
                .header(header::AUTHORIZATION, &bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "path": empty_dir.to_string_lossy() }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(empty_dir_resp.status(), StatusCode::BAD_REQUEST);

    // 3. Valid single local file & valid directory queue background jobs (202 Accepted)
    let src_dir = temp.path().join("local_src");
    std::fs::create_dir_all(&src_dir).unwrap();
    let src_file = src_dir.join("movie.mkv");
    std::fs::write(&src_file, b"hello local backup").unwrap();

    let ok_file_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/files/upload-local")
                .header(header::AUTHORIZATION, &bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "path": src_file.to_string_lossy() }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_file_resp.status(), StatusCode::ACCEPTED);
    let ok_file_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(ok_file_resp.into_body(), 16 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(ok_file_json["accepted"], true);
    assert_eq!(ok_file_json["kind"], "file");
    assert_eq!(ok_file_json["queued_files"], 1);

    // 4. Local-path download validation: insert a manifest, then test traversal & overwrite & dispatch
    let file_id = uuid::Uuid::new_v4();
    let manifest = crate::metadata::FileManifest {
        storage: crate::metadata::FileStorage::Direct,
        profile: crate::metadata::StripeProfile::default(),
        id: file_id,
        name: "backup.tar".to_string(),
        size: 128,
        content_hash: [0x11; 32],
        nonce: [0x22; 24],
        merkle_root: [0x33; 32],
        created_at: 1_700_000_000,
        expires_at: None,
    };
    state.db.put_file(&manifest).unwrap();

    let restore_dir = temp.path().join("restore_out");
    std::fs::create_dir_all(&restore_dir).unwrap();

    // Reject traversal in filename and dest_dir
    for (dest, fname) in [
        (restore_dir.to_string_lossy().into_owned(), "../evil.tar"),
        (restore_dir.to_string_lossy().into_owned(), "sub/evil.tar"),
        (format!("{}/../escape", restore_dir.display()), "safe.tar"),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/files/{file_id}/download-local"))
                    .header(header::AUTHORIZATION, &bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({ "dest_dir": dest, "filename": fname }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    // Refuse accidental overwrite unless overwrite=true
    std::fs::write(restore_dir.join("backup.tar"), b"existing").unwrap();
    let conflict_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/files/{file_id}/download-local"))
                .header(header::AUTHORIZATION, &bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "dest_dir": restore_dir.to_string_lossy() }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(conflict_resp.status(), StatusCode::CONFLICT);

    // Reject restoring directly into Backdit config, data, or chunk storage directories
    let owned_dir = temp.path().join("data").join("owned");
    std::fs::create_dir_all(&owned_dir).unwrap();
    let chunks_dir = temp.path().join("data").join("chunks");
    std::fs::create_dir_all(&chunks_dir).unwrap();
    for protected_dir in [
        temp.path().join("data"),
        owned_dir,
        chunks_dir,
        temp.path().join("cfg"),
    ] {
        let protected_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/files/{file_id}/download-local"))
                    .header(header::AUTHORIZATION, &bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "dest_dir": protected_dir.to_string_lossy(),
                            "filename": "metadata.redb",
                            "overwrite": true
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            protected_resp.status(),
            StatusCode::FORBIDDEN,
            "expected FORBIDDEN for protected dir {}",
            protected_dir.display()
        );
    }

    // Valid dispatch to fresh filename returns 202 Accepted
    let dispatch_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/files/{file_id}/download-local"))
                .header(header::AUTHORIZATION, &bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "dest_dir": restore_dir.to_string_lossy(),
                        "filename": "restored.tar"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dispatch_resp.status(), StatusCode::ACCEPTED);
    let dispatch_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(dispatch_resp.into_body(), 16 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(dispatch_json["accepted"], true);
    assert_eq!(dispatch_json["file_id"], file_id.to_string());

    // Deleting backups must fail fast with 404 Not Found (matching GET /download parity)
    let deleting_file_id = uuid::Uuid::new_v4();
    let deleting_manifest = crate::metadata::FileManifest {
        storage: crate::metadata::FileStorage::Direct,
        profile: crate::metadata::StripeProfile::default(),
        id: deleting_file_id,
        name: "deleting.tar".to_string(),
        size: 128,
        content_hash: [0x44; 32],
        nonce: [0x55; 24],
        merkle_root: [0x66; 32],
        created_at: 1_700_000_000,
        expires_at: None,
    };
    let del_intent = crate::metadata::BackupIntent {
        file_id: deleting_file_id,
        file_version_id: uuid::Uuid::new_v4(),
        owner_account_id: crate::account::AccountKeys::from_mnemonic(
            &bip39::Mnemonic::from_entropy(&[0x77; 16]).unwrap(),
        )
        .unwrap()
        .account_id(),
        source_size: 128,
        source_hash: [0x44; 32],
        nonce: [0x55; 24],
        profile: crate::metadata::StripeProfile::default(),
        policy: crate::metadata::BackupPolicy::IndependentHosts,
        created_at: 1_700_000_000,
    };
    let del_progress = crate::metadata::TransferProgress {
        id: uuid::Uuid::new_v4(),
        file_id: Some(deleting_file_id),
        file_name: "deleting.tar".to_string(),
        file_size: 128,
        total_chunks: 1,
        chunks_completed: 0,
        bytes_transferred: 0,
        direction: crate::metadata::TransferDirection::Upload,
        status: crate::metadata::TransferStatus::InProgress,
        error: None,
        source_path: None,
        nonce: Some(del_intent.nonce),
        content_hash: Some(del_intent.source_hash),
        started_at: 1_700_000_000,
        updated_at: 1_700_000_000,
    };
    state.db.begin_backup(&del_intent, &del_progress).unwrap();
    state.db.put_file(&deleting_manifest).unwrap();
    state
        .db
        .mark_backup_deleting(&del_intent, 1_700_000_001)
        .unwrap();
    let deleting_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/files/{deleting_file_id}/download-local"))
                .header(header::AUTHORIZATION, &bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "dest_dir": restore_dir.to_string_lossy(),
                        "filename": "deleting-restored.tar"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(deleting_resp.status(), StatusCode::NOT_FOUND);

    workers
        .shutdown(std::time::Duration::from_secs(5))
        .await
        .unwrap();
}

#[tokio::test]
async fn http_byte_range_download_200_206_and_416() {
    use axum::http::{StatusCode, header};

    let temp = tempfile::tempdir().unwrap();
    let workers = crate::workers::WorkerSet::new(tokio_util::sync::CancellationToken::new());
    let payload = b"abcdefghijklmnopqrstuvwxyz";

    // 1. 200 OK (no Range)
    let p_full = temp.path().join("full.bin");
    std::fs::write(&p_full, payload).unwrap();
    let f_full = tokio::fs::File::open(&p_full).await.unwrap();
    let resp_full = crate::api::file_handlers::build_download_response(
        f_full,
        p_full,
        "alpha.txt",
        None,
        workers.clone(),
    )
    .await
    .unwrap();
    assert_eq!(resp_full.status(), StatusCode::OK);
    assert_eq!(
        resp_full.headers().get(header::ACCEPT_RANGES).unwrap(),
        "bytes"
    );
    assert_eq!(
        resp_full.headers().get(header::CONTENT_LENGTH).unwrap(),
        "26"
    );
    let bytes_full = axum::body::to_bytes(resp_full.into_body(), 1024)
        .await
        .unwrap();
    assert_eq!(bytes_full.as_ref(), payload);

    // 2. 206 Partial Content (closed range bytes=4-9)
    let p_part = temp.path().join("part.bin");
    std::fs::write(&p_part, payload).unwrap();
    let f_part = tokio::fs::File::open(&p_part).await.unwrap();
    let resp_part = crate::api::file_handlers::build_download_response(
        f_part,
        p_part,
        "alpha.txt",
        Some("bytes=4-9"),
        workers.clone(),
    )
    .await
    .unwrap();
    assert_eq!(resp_part.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        resp_part.headers().get(header::CONTENT_RANGE).unwrap(),
        "bytes 4-9/26"
    );
    assert_eq!(
        resp_part.headers().get(header::CONTENT_LENGTH).unwrap(),
        "6"
    );
    let bytes_part = axum::body::to_bytes(resp_part.into_body(), 1024)
        .await
        .unwrap();
    assert_eq!(bytes_part.as_ref(), b"efghij");

    // 3. 206 Partial Content (suffix range bytes=-5)
    let p_suf = temp.path().join("suf.bin");
    std::fs::write(&p_suf, payload).unwrap();
    let f_suf = tokio::fs::File::open(&p_suf).await.unwrap();
    let resp_suf = crate::api::file_handlers::build_download_response(
        f_suf,
        p_suf,
        "alpha.txt",
        Some("bytes=-5"),
        workers.clone(),
    )
    .await
    .unwrap();
    assert_eq!(resp_suf.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        resp_suf.headers().get(header::CONTENT_RANGE).unwrap(),
        "bytes 21-25/26"
    );
    let bytes_suf = axum::body::to_bytes(resp_suf.into_body(), 1024)
        .await
        .unwrap();
    assert_eq!(bytes_suf.as_ref(), b"vwxyz");

    // 4. 416 Range Not Satisfiable (out-of-bounds)
    let p_oob = temp.path().join("oob.bin");
    std::fs::write(&p_oob, payload).unwrap();
    let f_oob = tokio::fs::File::open(&p_oob).await.unwrap();
    let resp_oob = crate::api::file_handlers::build_download_response(
        f_oob,
        p_oob,
        "alpha.txt",
        Some("bytes=100-200"),
        workers.clone(),
    )
    .await
    .unwrap();
    assert_eq!(resp_oob.status(), StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(
        resp_oob.headers().get(header::CONTENT_RANGE).unwrap(),
        "bytes */26"
    );

    // 5. normalize_errors must preserve 416 empty body and Content-Range (no internal_error JSON).
    {
        use axum::{Router, middleware, routing::get};
        use tower::ServiceExt;
        let app = Router::new()
            .route(
                "/r416",
                get(|| async {
                    axum::http::Response::builder()
                        .status(StatusCode::RANGE_NOT_SATISFIABLE)
                        .header(header::ACCEPT_RANGES, "bytes")
                        .header(header::CONTENT_RANGE, "bytes */26")
                        .body(axum::body::Body::empty())
                        .unwrap()
                }),
            )
            .layer(middleware::from_fn(crate::api::error::normalize_errors));
        let resp = app
            .oneshot(
                axum::http::Request::builder()
                    .uri("/r416")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::RANGE_NOT_SATISFIABLE);
        assert_eq!(
            resp.headers().get(header::CONTENT_RANGE).unwrap(),
            "bytes */26"
        );
        let body = axum::body::to_bytes(resp.into_body(), 1024).await.unwrap();
        assert!(body.is_empty(), "416 body must stay empty, got {body:?}");
    }

    // 6. Strict Range parsing rejects '+' sign and accepts case-insensitive 'BYTES='.
    assert!(crate::api::file_handlers::parse_byte_range("bytes=+0-+5", 26).is_err());
    assert!(crate::api::file_handlers::parse_byte_range("bytes=-+5", 26).is_err());
    assert_eq!(
        crate::api::file_handlers::parse_byte_range("BYTES=0-4", 26),
        Ok((0, 4))
    );

    // 7. Content-Disposition strips control chars, escapes quotes/backslashes, and emits RFC 5987 for UTF-8.
    let p_utf8 = temp.path().join("utf8.bin");
    std::fs::write(&p_utf8, payload).unwrap();
    let f_utf8 = tokio::fs::File::open(&p_utf8).await.unwrap();
    let resp_utf8 = crate::api::file_handlers::build_download_response(
        f_utf8,
        p_utf8,
        "a\\b\"c\n-café.txt",
        None,
        workers.clone(),
    )
    .await
    .unwrap();
    let cd = resp_utf8
        .headers()
        .get(header::CONTENT_DISPOSITION)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(cd.contains("filename=\"a_b_c-caf_.txt\""), "got {cd}");
    assert!(cd.contains("filename*=UTF-8''"), "got {cd}");

    workers
        .shutdown(std::time::Duration::from_secs(5))
        .await
        .unwrap();
}

#[tokio::test]
async fn upload_local_rejects_protected_backdit_roots_with_403() {
    use axum::http::StatusCode;
    use tower::ServiceExt;

    let (temp, state, token, app, workers) = make_test_api_with_controller(false).await;
    let cfg_dir = temp.path().join("cfg");
    let data_dir = state.config.active().storage.data_dir.clone();
    let chunks_dir = state.config.active().storage.chunks_dir.clone();
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::create_dir_all(&chunks_dir).unwrap();
    let secret_cfg = cfg_dir.join("api_token");
    let secret_data = data_dir.join("metadata.redb");
    let secret_chunk = chunks_dir.join("shard.hosted");
    std::fs::write(&secret_cfg, b"secret-token").unwrap();
    std::fs::write(&secret_data, b"db-bytes").unwrap();
    std::fs::write(&secret_chunk, b"chunk-bytes").unwrap();

    for forbidden_path in [
        &cfg_dir,
        &secret_cfg,
        &data_dir,
        &secret_data,
        &chunks_dir,
        &secret_chunk,
    ] {
        let req = axum::http::Request::builder()
            .method("POST")
            .uri("/api/v1/files/upload-local")
            .header("authorization", format!("Bearer {}", token.as_str()))
            .header("content-type", "application/json")
            .body(axum::body::Body::from(
                serde_json::json!({ "path": forbidden_path }).to_string(),
            ))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "expected 403 for protected path {}",
            forbidden_path.display()
        );
    }

    workers
        .shutdown(std::time::Duration::from_secs(5))
        .await
        .unwrap();
}

#[test]
fn quota_validation_allows_above_1000_gb_within_available_disk() {
    assert!(crate::api::config_handlers::validate_quota_gb(2500, Some(4000)).is_ok());
    assert!(crate::api::config_handlers::validate_quota_gb(1, Some(10)).is_ok());
    assert!(crate::api::config_handlers::validate_quota_gb(0, Some(4000)).is_err());
    assert!(crate::api::config_handlers::validate_quota_gb(2500, Some(1000)).is_err());
    assert!(
        crate::api::config_handlers::validate_quota_gb(
            crate::api::config_handlers::MAX_QUOTA_GB_CEILING + 1,
            Some(crate::api::config_handlers::MAX_QUOTA_GB_CEILING + 100)
        )
        .is_err()
    );
}

#[tokio::test]
async fn private_download_staging_dir_cleans_up_on_early_drop() {
    let workers = crate::workers::WorkerSet::new(tokio_util::sync::CancellationToken::new());
    let staging_dir =
        std::env::temp_dir().join(format!("backdit_dl_test_{}", uuid::Uuid::new_v4()));
    crate::common::fs::create_private_dir(&staging_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&staging_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700);
    }
    let temp_path = staging_dir.join("payload.bin");
    std::fs::write(&temp_path, b"secret-plaintext").unwrap();

    {
        let _guard = crate::api::file_handlers::TempFileCleanupGuard {
            path: temp_path.clone(),
            staging_dir: Some(staging_dir.clone()),
            workers: workers.clone(),
        };
    }

    workers
        .shutdown(std::time::Duration::from_secs(5))
        .await
        .unwrap();
    assert!(!temp_path.exists());
    assert!(!staging_dir.exists());
}
