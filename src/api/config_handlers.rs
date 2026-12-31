//! Configuration settings: saved values and active runtime values are explicit.

use super::error::ApiError;
use super::state::ApiState;
use super::types::*;
use crate::config::{BackditConfig, ConfigError};
use axum::{extract::State, http::StatusCode, response::Json};
use std::sync::Arc;

pub(crate) const MAX_QUOTA_GB_CEILING: u64 = 1_000_000;

pub(crate) fn validate_quota_gb(quota_gb: u64, available_gb: Option<u64>) -> Result<(), ApiError> {
    if !(1..=MAX_QUOTA_GB_CEILING).contains(&quota_gb) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            format!("Quota must be between 1 and {MAX_QUOTA_GB_CEILING} GB"),
        ));
    }
    if let Some(avail) = available_gb
        && avail > 0
        && quota_gb > avail
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            format!("Quota ({quota_gb} GB) exceeds available disk space ({avail} GB)"),
        ));
    }
    Ok(())
}

fn available_disk_gb_for_path(path: &std::path::Path) -> Option<u64> {
    let mut probe = Some(path);
    while let Some(candidate) = probe {
        if candidate.exists() {
            return crate::common::fs::available_space(candidate)
                .ok()
                .map(|bytes| bytes / (1024 * 1024 * 1024));
        }
        probe = candidate.parent();
    }
    None
}

pub async fn update_quota(
    State(state): State<Arc<ApiState>>,
    Json(payload): Json<QuotaRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let locked = crate::config::env_locked_fields();
    if locked
        .iter()
        .any(|f| f == "max_capacity_gb" || f == "offered_storage_gb")
    {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "Storage quota is managed by environment variables (e.g. BACKDIT_OFFERED_STORAGE_GB)",
        ));
    }
    let chunks_dir = state.config.active().storage.chunks_dir.clone();
    let available_gb = state
        .workers
        .spawn_blocking(move || available_disk_gb_for_path(&chunks_dir))
        .await
        .ok()
        .flatten();
    validate_quota_gb(payload.quota_gb, available_gb)?;
    let update = state
        .config
        .update_async(&state.workers, move |config| {
            config.storage.max_capacity_gb = payload.quota_gb;
            config.storage.offered_storage_gb =
                if config.network.profile == crate::config::NetworkProfile::Bootstrap {
                    Some(payload.quota_gb)
                } else {
                    None
                };
            Ok(())
        })
        .await
        .map_err(|error| {
            ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, error, "config_quota")
        })?;
    Ok(Json(serde_json::json!({
        "success": true,
        "message": "Storage quota applied",
        "quota_gb": update.active.storage.effective_offered_storage_gb(update.active.network.profile),
        "restart_required": update.status.restart_required,
        "pending_fields": update.status.pending_fields,
        "revision": update.status.revision
    })))
}

pub async fn get_config_status(State(state): State<Arc<ApiState>>) -> Json<ConfigStatusResponse> {
    let config = state.config.active();
    Json(ConfigStatusResponse {
        initialized: true,
        data_dir: Some(config.storage.data_dir.to_string_lossy().into_owned()),
        chunks_dir: Some(config.storage.chunks_dir.to_string_lossy().into_owned()),
        quota_gb: Some(config.storage.max_capacity_gb),
    })
}

fn response(config: &BackditConfig) -> FullConfigResponse {
    let config_dir = crate::paths::try_config_dir()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let logs_dir = crate::paths::try_logs_dir()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    FullConfigResponse {
        network: NetworkConfigResponse {
            mode: config.network.mode,
            allow_degraded_backups: config.network.allow_degraded_backups,
            allow_degraded_open_mesh: config.network.allow_degraded_open_mesh,
            port: config.network.port,
            api_port: config.network.api_port,
            enable_ipv6: config.network.enable_ipv6,
            enable_upnp: config.network.effective_enable_upnp(),
            bootnodes: config.network.bootnodes.clone(),
            friends: config.network.friends.clone(),
            banned_peers: config.network.banned_peers.clone(),
            pow_difficulty: config.network.pow_difficulty,
            build_hash_policy: config.network.build_hash_policy,
            trusted_build_hashes: config.network.trusted_build_hashes.clone(),
            attestation_quorum: config.network.attestation_quorum,
            attestation_window_secs: config.network.attestation_window_secs,
        },
        storage: StorageConfigResponse {
            data_dir: config.storage.data_dir.to_string_lossy().into_owned(),
            chunks_dir: config.storage.chunks_dir.to_string_lossy().into_owned(),
            max_capacity_gb: config.storage.max_capacity_gb,
            reserve_basis_points: config.storage.reserve_basis_points,
            bootstrap_pool_basis_points: config.storage.bootstrap_pool_basis_points,
            max_bootstrap_debt_bytes: config.storage.max_bootstrap_debt_bytes,
        },
        bandwidth: config.bandwidth.clone(),
        economy: config.economy.clone(),
        log_level: config.log_level.clone(),
        config_dir,
        logs_dir,
        portable_mode: crate::paths::is_portable_mode(),
        is_container: crate::autostart::is_container_env(),
        env_locked_fields: crate::config::env_locked_fields(),
    }
}

/// Settings edit persisted values, while active describes what current workers use.
pub async fn get_config(
    State(state): State<Arc<ApiState>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let snapshot = state.config.snapshot();
    let mut saved = serde_json::to_value(response(&snapshot.persisted))
        .map_err(|e| ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "get_config"))?;
    saved["active"] = serde_json::to_value(response(&snapshot.active))
        .map_err(|e| ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "get_config"))?;
    saved["restart_required"] = serde_json::json!(snapshot.status.restart_required);
    saved["pending_fields"] = serde_json::json!(snapshot.status.pending_fields);
    saved["revision"] = serde_json::json!(snapshot.status.revision);
    Ok(Json(saved))
}

pub async fn update_config(
    State(state): State<Arc<ApiState>>,
    Json(payload): Json<UpdateConfigRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let changes: Vec<_> = [
        (payload.port.is_some(), "port"),
        (payload.api_port.is_some(), "api_port"),
        (payload.enable_ipv6.is_some(), "enable_ipv6"),
        (payload.enable_upnp.is_some(), "enable_upnp"),
        (payload.bootnodes.is_some(), "bootnodes"),
        (payload.friends.is_some(), "friends"),
        (payload.banned_peers.is_some(), "banned_peers"),
        (payload.build_hash_policy.is_some(), "build_hash_policy"),
        (
            payload.trusted_build_hashes.is_some(),
            "trusted_build_hashes",
        ),
        (payload.attestation_quorum.is_some(), "attestation_quorum"),
        (
            payload.attestation_window_secs.is_some(),
            "attestation_window_secs",
        ),
        (payload.network_mode.is_some(), "network_mode"),
        (
            payload.allow_degraded_backups.is_some(),
            "allow_degraded_backups",
        ),
        (
            payload.allow_degraded_open_mesh.is_some(),
            "allow_degraded_open_mesh",
        ),
        (
            payload.bootstrap_pool_basis_points.is_some(),
            "bootstrap_pool_basis_points",
        ),
        (payload.log_level.is_some(), "log_level"),
        (payload.metered_mode.is_some(), "metered_mode"),
        (payload.max_upload_mbps.is_some(), "max_upload_mbps"),
        (payload.max_download_mbps.is_some(), "max_download_mbps"),
        (
            payload.max_daily_transfer_gib.is_some(),
            "max_daily_transfer_gib",
        ),
        (
            payload.max_monthly_transfer_gib.is_some(),
            "max_monthly_transfer_gib",
        ),
        (
            payload.repair_bandwidth_bytes_per_sec.is_some(),
            "repair_bandwidth_bytes_per_sec",
        ),
        (
            payload.audit_bandwidth_bytes_per_sec.is_some(),
            "audit_bandwidth_bytes_per_sec",
        ),
        (payload.background_schedule.is_some(), "background_schedule"),
        (payload.trusted_accounts.is_some(), "trusted_accounts"),
    ]
    .into_iter()
    .filter_map(|(supplied, label)| supplied.then_some(label))
    .collect();
    let locked = crate::config::env_locked_fields();
    let conflicted: Vec<&str> = changes
        .iter()
        .copied()
        .filter(|field| locked.iter().any(|l| l == field))
        .collect();
    if !conflicted.is_empty() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            format!(
                "Configuration field(s) managed by environment variables: {}",
                conflicted.join(", ")
            ),
        ));
    }
    let update = state
        .config
        .update_async(&state.workers, move |config| {
            macro_rules! set {
                ($value:expr, $target:expr, $label:literal) => {
                    if let Some(value) = $value {
                        $target = value;
                    }
                };
            }
            set!(payload.port, config.network.port, "port");
            set!(payload.api_port, config.network.api_port, "api_port");
            set!(
                payload.enable_ipv6,
                config.network.enable_ipv6,
                "enable_ipv6"
            );
            if let Some(upnp) = payload.enable_upnp {
                config.network.enable_upnp = Some(upnp);
            }
            if let Some(bootnodes) = payload.bootnodes {
                config.network.bootnodes =
                    crate::config::NetworkConfig::normalize_bootnodes(bootnodes)
                        .map_err(ConfigError::ValidationError)?;
            }
            set!(payload.friends, config.network.friends, "friends");
            set!(
                payload.banned_peers,
                config.network.banned_peers,
                "banned_peers"
            );
            set!(
                payload.build_hash_policy,
                config.network.build_hash_policy,
                "build_hash_policy"
            );
            set!(
                payload.attestation_quorum,
                config.network.attestation_quorum,
                "attestation_quorum"
            );
            set!(
                payload.attestation_window_secs,
                config.network.attestation_window_secs,
                "attestation_window_secs"
            );
            set!(payload.network_mode, config.network.mode, "network_mode");
            set!(
                payload.allow_degraded_backups,
                config.network.allow_degraded_backups,
                "allow_degraded_backups"
            );
            set!(
                payload.allow_degraded_open_mesh,
                config.network.allow_degraded_open_mesh,
                "allow_degraded_open_mesh"
            );
            set!(
                payload.bootstrap_pool_basis_points,
                config.storage.bootstrap_pool_basis_points,
                "bootstrap_pool_basis_points"
            );
            set!(
                payload.metered_mode,
                config.bandwidth.metered_mode,
                "metered_mode"
            );
            set!(
                payload.max_upload_mbps,
                config.bandwidth.max_upload_mbps,
                "max_upload_mbps"
            );
            set!(
                payload.max_download_mbps,
                config.bandwidth.max_download_mbps,
                "max_download_mbps"
            );
            set!(
                payload.max_daily_transfer_gib,
                config.bandwidth.max_daily_transfer_gib,
                "max_daily_transfer_gib"
            );
            set!(
                payload.max_monthly_transfer_gib,
                config.bandwidth.max_monthly_transfer_gib,
                "max_monthly_transfer_gib"
            );
            set!(
                payload.repair_bandwidth_bytes_per_sec,
                config.bandwidth.repair_bandwidth_bytes_per_sec,
                "repair_bandwidth_bytes_per_sec"
            );
            set!(
                payload.audit_bandwidth_bytes_per_sec,
                config.bandwidth.audit_bandwidth_bytes_per_sec,
                "audit_bandwidth_bytes_per_sec"
            );
            set!(
                payload.background_schedule,
                config.bandwidth.background_schedule,
                "background_schedule"
            );
            if let Some(hashes) = payload.trusted_build_hashes {
                config.network.trusted_build_hashes = hashes
                    .into_iter()
                    .map(|hash| hash.trim().to_ascii_lowercase())
                    .collect();
            }
            if let Some(trusted_accounts) = payload.trusted_accounts {
                config.economy.trusted_accounts = trusted_accounts;
            }
            if let Some(level) = payload.log_level {
                let level = level.trim().to_ascii_lowercase();
                config.log_level = if level.is_empty() { None } else { Some(level) };
            }
            // Resolve peer identifiers here rather than silently ignoring invalid entries.
            for peer in config
                .network
                .friends
                .iter()
                .chain(&config.network.banned_peers)
            {
                peer.trim().parse::<libp2p::PeerId>().map_err(|_| {
                    ConfigError::ValidationError(
                        "friends and banned_peers must contain valid peer IDs".into(),
                    )
                })?;
            }
            Ok(())
        })
        .await
        .map_err(|error| {
            ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, error, "config_update")
        })?;
    Ok(Json(
        serde_json::json!({ "success": true, "message": if update.status.restart_required { "Configuration saved; restart required to apply pending settings" } else { "Configuration applied" },
        "changes": changes, "restart_required": update.status.restart_required, "pending_fields": update.status.pending_fields, "revision": update.status.revision,
        "active": response(&update.active) }),
    ))
}
