//! Unit tests for API module.

use crate::api::{FileHealthDetails, FileInfo, StatusResponse};

#[test]
fn test_status_response_serialization() {
    let status = StatusResponse {
        version: "0.1.0".to_string(),
        peer_id: Some("12D3KooW...".to_string()),
        connected_peers: 5,
        storage_used_bytes: 1024 * 1024,
        storage_quota_bytes: 10 * 1024 * 1024 * 1024,
        shard_storage_used_bytes: 512 * 1024,
        owned_cache_used_bytes: 2 * 1024 * 1024,
        storage_reserve_bytes: 2 * 1024 * 1024 * 1024,
        storage_usable_bytes: 8 * 1024 * 1024 * 1024,
        storage_available_bytes: 8 * 1024 * 1024 * 1024 - 512 * 1024,
        storage_disk_available_bytes: 100 * 1024 * 1024 * 1024,
        hosted_objects_count: 4,
        files_count: 10,
        uptime_seconds: 3600,
        nat_status: "public".to_string(),
        nat_reachability: None,
        listening_addresses: None,
        ipv4_listening: true,
        ipv6_listening: true,
        external_addresses: vec!["/ip4/203.0.113.10/tcp/9010".to_string()],
        relay_reservations: 0,
        sticky_partners_connected: Some(12),
        sticky_partners_total: Some(16),
        connections_in: Some(8),
        connections_out: Some(10),
        connections_total: Some(18),
        soft_watermark_in: Some(72),
        soft_watermark_out: Some(72),
        soft_watermark_total: Some(144),
        dht_mode: "full".to_string(), // Issue #6
        // Issue #14: Survival window fields
        survival_window_hours: Some(48),
        avg_survival_window_hours: Some(72),
        max_survival_window_hours: Some(168),
        weakest_file_id: Some("test-file-id".to_string()),
        weakest_chunk_shards: Some(14),
        // Issue #44: Enhanced survival tracking
        survival_state: Some("healthy".to_string()),
        durability: Default::default(),

        hosted_shards: None,
        hosted_bytes: None,
        verified_hosted_shards: None,
        verified_hosted_bytes: None,
        estimated_upload_capacity_bytes: None,
        estimated_immediate_upload_bytes: None,
        estimated_immediate_upload_hosts: None,
        bilateral_balance_gib_hours: None,
        storage_runway_days: None,
        bootstrap_debt_bytes: None,
        daily_transfer_bytes: None,
        monthly_transfer_bytes: None,
        is_metered_mode: None,
        is_in_maintenance_window: None,
        latest_bootnode_version: None,
        audit_challenges_passed: None,
        runtime_metrics: None,
        self_integrity_hash: None,
        self_integrity_checked_at: None,
        self_integrity_change_detected_at: None,
        build_provenance_json: None,
        reachability_diagnostic: None,
        build_provenance_sha256: None,
    };

    let json = serde_json::to_string(&status).unwrap();
    assert!(json.contains("0.1.0"));
    assert!(json.contains("connected_peers"));
    assert!(json.contains("\"ipv4_listening\":true"));
    assert!(json.contains("\"ipv6_listening\":true"));
    assert!(json.contains("external_addresses"));
    assert!(json.contains("\"relay_reservations\":0"));
}

#[test]
fn reachability_diagnostic_distinguishes_probing_ipv4_ipv6_only_and_cgnat() {
    use crate::api::classify_reachability_diagnostic;

    // 1. Startup probing must NOT false-alarm as CGNAT.
    let probing = classify_reachability_diagnostic("unknown", &[]);
    assert_eq!(probing.kind, "probing");
    assert_eq!(probing.label, "Probing / Detecting");

    // 2. Circuit and private/loopback addresses must NOT count as direct public ingress.
    let circuit_only = classify_reachability_diagnostic(
        "private",
        &[
            "/ip4/192.168.1.50/tcp/9010".to_string(),
            "/ip4/35.210.142.184/udp/9010/quic-v1/p2p/12D3KooWRKPgi6mUeZwLsQvo5Yj78BNzwtGLu7ahcVs172wPpaKA/p2p-circuit".to_string(),
        ],
    );
    assert_eq!(circuit_only.kind, "relayed_cgnat");
    assert!(circuit_only.detail.contains("0 MiB"));

    // 3. IPv4-only public ingress.
    let v4 =
        classify_reachability_diagnostic("public", &["/ip4/203.0.113.10/tcp/9010".to_string()]);
    assert_eq!(v4.kind, "direct_ipv4");

    // 4. IPv6-only public ingress (IPv4 behind CGNAT).
    let v6 = classify_reachability_diagnostic(
        "public",
        &["/ip6/2001:db8:abcd::10/udp/9010/quic-v1".to_string()],
    );
    assert_eq!(v6.kind, "direct_ipv6_only");
    assert!(v6.detail.contains("IPv6"));

    // 5. Dual-stack IPv4 + IPv6 public ingress.
    let dual = classify_reachability_diagnostic(
        "public",
        &[
            "/ip4/203.0.113.10/tcp/9010".to_string(),
            "/ip6/2001:db8:abcd::10/udp/9010/quic-v1".to_string(),
        ],
    );
    assert_eq!(dual.kind, "direct_dual_stack");
}

#[test]
fn test_file_info_serialization() {
    let file = FileInfo {
        id: "550e8400-e29b-41d4-a716-446655440000".to_string(),
        name: "test.txt".to_string(),
        size_bytes: 1024,
        chunks_count: 1,
        healthy_shards: 14,
        total_shards: 14,
        health_status: "healthy".to_string(),
        durability: crate::controller::durability::DurabilityFacts::unknown(
            1024,
            crate::metadata::StripeProfile::default(),
            None,
        ),
        created_at: None,
        health_details: Some(FileHealthDetails {
            missing_locations: Some(0),
            shards_on_banned_peers: Some(0),
            reason: "All 14 shards have verified locations".to_string(),
        }),
    };

    let json = serde_json::to_string(&file).unwrap();
    assert!(json.contains("test.txt"));
    assert!(json.contains("health_details"));
}

#[tokio::test]
async fn status_separates_owned_and_hosted_usage_and_propagates_inventory_failure() {
    use crate::{
        account::AccountId,
        config::BackditConfig,
        controller::Controller,
        metadata::{MetadataDb, PlacementId},
        network::NetworkHandle,
        runtime_config::RuntimeConfig,
        storage::{HostedObjectStore, OwnedShardStore, SealedHostedObject},
        workers::WorkerSet,
    };
    use axum::{extract::State, response::IntoResponse};
    use sha2::{Digest, Sha256};
    use std::{sync::Arc, time::Duration};
    let temp = tempfile::tempdir().unwrap();
    let mut config = BackditConfig::default();
    config.storage.max_capacity_gb = 27;
    let db =
        Arc::new(MetadataDb::open(&temp.path().join("metadata.redb"), &config.metadata).unwrap());
    let runtime = Arc::new(RuntimeConfig::new(config, &temp.path().join("config.toml")).unwrap());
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
    let local = libp2p::identity::Keypair::generate_ed25519();
    let account =
        AccountId::from_public_key(local.public().try_into_ed25519().unwrap().to_bytes()).unwrap();
    let data = vec![7; 1025];
    let hash: [u8; 32] = Sha256::digest(&data).into();
    owned.put(&hash, &data).await.unwrap();
    let sealed = SealedHostedObject::fixture_for_storage_tests(PlacementId::random(), account);
    hosted.put(sealed.clone()).await.unwrap();
    let (commands, _incoming) = tokio::sync::mpsc::channel(4);
    let controller = Controller::new(
        NetworkHandle { cmd_tx: commands },
        db.clone(),
        owned.clone(),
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
    let state = Arc::new(crate::api::ApiState {
        db: db.clone(),
        hosted_store: Some(hosted.clone()),
        workers: workers.clone(),
        controller: Arc::new(tokio::sync::RwLock::new(Some(controller))),
        network: Arc::new(tokio::sync::RwLock::new(None)),
        config: runtime.clone(),
        bandwidth_tracker: None,
        peer_id: None,
        start_time: std::time::Instant::now(),
        shutdown_token: None,
        summary_cache: Arc::default(),
    });
    for quota in [27, 1] {
        runtime
            .update(|config| {
                config.storage.max_capacity_gb = quota;
                Ok(())
            })
            .unwrap();
        let status = crate::api::misc_handlers::get_status(State(state.clone()))
            .await
            .unwrap()
            .0;
        let physical = hosted.usage().await.unwrap();
        assert_eq!(status.storage_used_bytes, 0);
        assert_eq!(status.owned_cache_used_bytes, data.len() as u64);
        let name = sealed.placement_id().to_string();
        let actual_size = std::fs::metadata(
            hosted
                .root()
                .join(&name[..2])
                .join(format!("{name}.hosted")),
        )
        .unwrap()
        .len();
        assert_eq!(status.shard_storage_used_bytes, actual_size);
        assert_eq!(actual_size, sealed.framed_size() + 82);
        assert_eq!(status.hosted_objects_count, 1);
        assert_eq!(status.storage_quota_bytes, physical.offered_bytes);
        assert_eq!(
            status.storage_usable_bytes + status.storage_reserve_bytes,
            status.storage_quota_bytes
        );
        assert_eq!(
            status.storage_available_bytes + status.shard_storage_used_bytes,
            status.storage_usable_bytes
        );
        assert!(status.storage_disk_available_bytes > 0);
        assert!(status.estimated_upload_capacity_bytes.is_none());
        assert!(status.verified_hosted_bytes.is_none());
        assert_eq!(
            hosted.get_sealed(sealed.placement_id()).await.unwrap(),
            Some(sealed.clone())
        );
    }
    // A broken inventory must be an actionable failure, never a healthy zero.
    std::fs::write(owned.root().join("unexpected-entry"), b"foreign file").unwrap();
    let response = match crate::api::misc_handlers::get_status(State(state)).await {
        Ok(_) => panic!("broken inventory reported as healthy"),
        Err(error) => error.into_response(),
    };
    assert_eq!(
        response.status(),
        axum::http::StatusCode::UNPROCESSABLE_ENTITY
    );
    let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap();
    let error: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(error["code"], "corrupted_object");
    assert!(!String::from_utf8_lossy(&bytes).contains("unexpected-entry"));
    workers.drain(Duration::from_secs(10)).await.unwrap();
    db.shutdown().unwrap();
}

#[tokio::test]
async fn degraded_private_policy_requires_explicit_opt_in_and_restart_without_partial_save() {
    use axum::{Json, extract::State, response::IntoResponse};
    use std::sync::Arc;
    let temp = tempfile::tempdir().unwrap();
    let config = crate::config::BackditConfig::default();
    let db = Arc::new(
        crate::metadata::MetadataDb::open(&temp.path().join("metadata.redb"), &config.metadata)
            .unwrap(),
    );
    let runtime = Arc::new(
        crate::runtime_config::RuntimeConfig::new(config, &temp.path().join("config.toml"))
            .unwrap(),
    );
    let workers = crate::workers::WorkerSet::new(tokio_util::sync::CancellationToken::new());
    let state = Arc::new(crate::api::ApiState {
        db,
        hosted_store: None,
        workers: workers.clone(),
        controller: Arc::default(),
        network: Arc::default(),
        config: runtime.clone(),
        bandwidth_tracker: None,
        peer_id: None,
        start_time: std::time::Instant::now(),
        shutdown_token: None,
        summary_cache: Arc::default(),
    });
    let invalid =
        serde_json::from_value(serde_json::json!({"allow_degraded_backups": true})).unwrap();
    let error = crate::api::config_handlers::update_config(State(state.clone()), Json(invalid))
        .await
        .unwrap_err();
    assert_eq!(
        error.into_response().status(),
        axum::http::StatusCode::BAD_REQUEST
    );
    assert_eq!(runtime.status().revision, 0);
    assert!(!runtime.persisted().network.allow_degraded_backups);
    let valid = serde_json::from_value(
        serde_json::json!({"network_mode": "friends_only", "allow_degraded_backups": true}),
    )
    .unwrap();
    let result = crate::api::config_handlers::update_config(State(state.clone()), Json(valid))
        .await
        .unwrap()
        .0;
    assert_eq!(result["restart_required"], true);
    assert_eq!(result["active"]["network"]["allow_degraded_backups"], false);
    let values = crate::api::config_handlers::get_config(State(state.clone()))
        .await
        .unwrap()
        .0;
    assert_eq!(values["network"]["allow_degraded_backups"], true);
    assert_eq!(values["active"]["network"]["mode"], "open");
    assert_eq!(runtime.status().pending_fields, ["network"]);
    let loaded = crate::config::BackditConfig::load_from(runtime.path()).unwrap();
    let restarted = crate::runtime_config::RuntimeConfig::new(loaded, runtime.path()).unwrap();
    assert!(restarted.active().network.allow_degraded_backups);
    assert!(!restarted.status().restart_required);
    let invalid = serde_json::from_value(serde_json::json!({"network_mode": "open"})).unwrap();
    assert!(
        crate::api::config_handlers::update_config(State(state.clone()), Json(invalid))
            .await
            .is_err()
    );
    assert_eq!(runtime.status().revision, 1);
    let disabled = serde_json::from_value(
        serde_json::json!({"network_mode": "open", "allow_degraded_backups": false}),
    )
    .unwrap();
    let result = crate::api::config_handlers::update_config(State(state), Json(disabled))
        .await
        .unwrap()
        .0;
    assert_eq!(result["restart_required"], false);
    workers
        .shutdown(std::time::Duration::from_secs(5))
        .await
        .unwrap();
}

#[tokio::test]
async fn bandwidth_metered_mode_and_bootstrap_bps_config_apis() {
    use axum::{Json, extract::State, response::IntoResponse};
    use std::sync::Arc;

    let temp = tempfile::tempdir().unwrap();
    let cfg_dir = temp.path().join("cfg");
    let data_dir = temp.path().join("data");
    std::fs::create_dir_all(&cfg_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();
    let mut config = crate::config::BackditConfig::default();
    config.storage.data_dir = data_dir.clone();
    config.storage.chunks_dir = data_dir.join("chunks");
    let db = Arc::new(
        crate::metadata::MetadataDb::open(&data_dir.join("metadata.redb"), &config.metadata)
            .unwrap(),
    );
    let runtime = Arc::new(
        crate::runtime_config::RuntimeConfig::new(config, &cfg_dir.join("config.toml")).unwrap(),
    );
    let workers = crate::workers::WorkerSet::new(tokio_util::sync::CancellationToken::new());
    let state = Arc::new(crate::api::ApiState {
        db: db.clone(),
        hosted_store: None,
        workers: workers.clone(),
        controller: Arc::default(),
        network: Arc::default(),
        config: runtime.clone(),
        bandwidth_tracker: None,
        peer_id: None,
        start_time: std::time::Instant::now(),
        shutdown_token: None,
        summary_cache: Arc::default(),
    });

    // Live bandwidth & metered mode updates require no restart.
    let bw_update = serde_json::from_value(serde_json::json!({
        "metered_mode": true,
        "max_upload_mbps": 25,
        "max_daily_transfer_gib": 100,
        "background_schedule": {
            "window_start_hour": 22,
            "window_end_hour": 6,
            "off_window_throttle_basis_points": 2500
        }
    }))
    .unwrap();
    let res = crate::api::config_handlers::update_config(State(state.clone()), Json(bw_update))
        .await
        .unwrap()
        .0;
    assert_eq!(res["restart_required"], false);
    assert_eq!(res["active"]["bandwidth"]["metered_mode"], true);
    assert_eq!(res["active"]["bandwidth"]["max_upload_mbps"], 25);
    assert_eq!(
        res["active"]["bandwidth"]["background_schedule"]["window_start_hour"],
        22
    );

    // Explicit null clears optional caps while omitting max_daily_transfer_gib preserves 100.
    let clear_limit = serde_json::from_value(serde_json::json!({
        "max_upload_mbps": null,
        "background_schedule": null
    }))
    .unwrap();
    let res = crate::api::config_handlers::update_config(State(state.clone()), Json(clear_limit))
        .await
        .unwrap()
        .0;
    assert!(res["active"]["bandwidth"]["max_upload_mbps"].is_null());
    assert!(res["active"]["bandwidth"]["background_schedule"].is_null());
    assert_eq!(res["active"]["bandwidth"]["max_daily_transfer_gib"], 100);

    // Invalid bootstrap_pool_basis_points > 5000 fails validation cleanly.
    let invalid_bps =
        serde_json::from_value(serde_json::json!({ "bootstrap_pool_basis_points": 6000 })).unwrap();
    assert_eq!(
        crate::api::config_handlers::update_config(State(state.clone()), Json(invalid_bps))
            .await
            .unwrap_err()
            .into_response()
            .status(),
        axum::http::StatusCode::BAD_REQUEST
    );

    // Valid bootstrap_pool_basis_points saves and marks restart_required.
    let valid_bps =
        serde_json::from_value(serde_json::json!({ "bootstrap_pool_basis_points": 1000 })).unwrap();
    let res = crate::api::config_handlers::update_config(State(state.clone()), Json(valid_bps))
        .await
        .unwrap()
        .0;
    assert_eq!(res["restart_required"], true);
    let loaded = crate::api::config_handlers::get_config(State(state.clone()))
        .await
        .unwrap()
        .0;
    assert_eq!(loaded["storage"]["bootstrap_pool_basis_points"], 1000);
    assert_eq!(
        loaded["active"]["storage"]["bootstrap_pool_basis_points"],
        500
    );

    workers
        .shutdown(std::time::Duration::from_secs(5))
        .await
        .unwrap();
}

mod handlers_api;
mod local_client_roundtrip;
mod uploads_downloads;
