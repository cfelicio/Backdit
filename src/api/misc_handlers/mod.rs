//! Miscellaneous API handlers (status, disk info, sync, GC).

use std::sync::Arc;

use crate::api::error::{ApiError, ErrorCode};
use axum::{extract::State, http::StatusCode, response::Json};

use crate::common::units::bytes_to_gb;
use crate::gc::GcMetrics;
use crate::metrics;

use crate::api::state::{ApiState, StatusDbSnapshot};
use crate::api::types::*;

mod integrity;
mod metrics_handlers;
mod system;

pub use integrity::{clear_integrity_events, get_integrity};
pub use metrics_handlers::{get_metrics, sample_telemetry_gauge};
pub use system::{
    get_autostart, healthz_handler, list_fs, prometheus_metrics_handler, set_autostart,
};

pub(super) fn build_status_db_snapshot(
    db: &crate::metadata::MetadataDb,
    controller: Option<&crate::controller::Controller>,
) -> Result<StatusDbSnapshot, crate::metadata::MetadataError> {
    let counters = db.summary_counters_snapshot()?;
    let files_count = counters.files_count as usize;
    let storage_used_bytes = counters.storage_used_bytes;

    let total_debt = counters.total_bootstrap_debt_bytes;
    let now = crate::common::time::unix_timestamp().unwrap_or(0);
    let total_gib_hours = db.total_gib_hours_summary(now).unwrap_or(0.0);
    let bilateral_balance_gib_hours = Some(total_gib_hours);
    let bootstrap_debt_bytes = Some(total_debt);
    let audit_challenges_passed = Some(counters.inbound_audits_passed);

    let total_stored_by_peer = counters.total_stored_by_peer_bytes;
    let storage_runway_days = if total_stored_by_peer == 0 {
        None
    } else if total_gib_hours <= 0.0 {
        Some(0.0)
    } else {
        let gib_days = total_gib_hours / 24.0;
        let stored_gib = (total_stored_by_peer as f64) / (1024.0 * 1024.0 * 1024.0);
        Some(gib_days / stored_gib)
    };

    let (
        durable_files,
        degraded_files,
        unavailable_files,
        unknown_files,
        weakest_file_id,
        weakest_chunk_shards,
    ) = controller
        .map(|c| {
            c.durability_summary_from_cache(files_count, counters.zero_chunk_files_count as usize)
        })
        .unwrap_or((0, 0, 0, files_count, None, None));
    let durability = DurabilitySummary {
        total_files: files_count,
        durable_files,
        degraded_files,
        unavailable_files,
        unknown_files,
    };
    let survival_state = if files_count == 0 {
        None
    } else {
        Some(
            if durability.unavailable_files > 0 {
                "critical"
            } else if durability.unknown_files > 0 {
                "unknown"
            } else if durability.degraded_files > 0 {
                "degraded"
            } else {
                "healthy"
            }
            .to_string(),
        )
    };

    Ok(StatusDbSnapshot {
        files_count,
        storage_used_bytes,
        bilateral_balance_gib_hours,
        storage_runway_days,
        audit_challenges_passed,
        bootstrap_debt_bytes,
        weakest_file_id,
        weakest_chunk_shards,
        survival_state,
        durability,
    })
}

fn compute_immediate_upload_estimate(
    state: &ApiState,
    connected_peers: &[libp2p::PeerId],
    zero_storage_peers: &std::collections::HashSet<libp2p::PeerId>,
    pool_closed_peers: &std::collections::HashSet<libp2p::PeerId>,
    excluded_credit_peers: &std::collections::HashSet<libp2p::PeerId>,
) -> (Option<u64>, Option<usize>) {
    let active_cfg = state.config.active();
    compute_immediate_upload_estimate_with(
        &active_cfg,
        &state.db,
        connected_peers,
        zero_storage_peers,
        pool_closed_peers,
        excluded_credit_peers,
    )
}

fn compute_immediate_upload_estimate_with(
    active_cfg: &crate::config::BackditConfig,
    db: &crate::metadata::MetadataDb,
    connected_peers: &[libp2p::PeerId],
    zero_storage_peers: &std::collections::HashSet<libp2p::PeerId>,
    pool_closed_peers: &std::collections::HashSet<libp2p::PeerId>,
    excluded_credit_peers: &std::collections::HashSet<libp2p::PeerId>,
) -> (Option<u64>, Option<usize>) {
    let max_trial = active_cfg.storage.max_bootstrap_debt_bytes;
    let connected_set: std::collections::HashSet<libp2p::PeerId> =
        connected_peers.iter().copied().collect();
    let mut banned_peers: std::collections::HashSet<libp2p::PeerId> = active_cfg
        .network
        .banned_peers
        .iter()
        .filter_map(|s| s.parse().ok())
        .collect();
    let friends: std::collections::HashSet<libp2p::PeerId> = active_cfg
        .network
        .friends
        .iter()
        .filter_map(|s| s.parse().ok())
        .collect();
    let now = crate::common::time::unix_timestamp().unwrap_or(0);
    let ledgers = match db.list_bilateral_ledgers() {
        Ok(l) => l,
        Err(_) => return (None, None),
    };

    let mut per_host_shard_caps: Vec<u64> = Vec::new();
    let mut covered_peers: std::collections::HashSet<libp2p::PeerId> =
        std::collections::HashSet::new();

    for mut ledger in ledgers {
        ledger.accrue(now);
        let Some(peer) = db
            .get_partner_route_hint(ledger.remote_account)
            .ok()
            .flatten()
            .and_then(|h| libp2p::PeerId::from_bytes(&h.peer_id).ok())
        else {
            continue;
        };
        if !connected_set.contains(&peer) {
            continue;
        }
        if let Ok(Some(stats)) = db.get_peer(&peer.to_bytes())
            && matches!(
                stats.ban_state(now),
                crate::metadata::BanReason::SoftBan { .. }
                    | crate::metadata::BanReason::HardBan { .. }
            )
        {
            banned_peers.insert(peer);
        }
        covered_peers.insert(peer);
        if banned_peers.contains(&peer)
            || zero_storage_peers.contains(&peer)
            || excluded_credit_peers.contains(&peer)
            || (active_cfg.network.mode == crate::config::NetworkMode::FriendsOnly
                && !friends.contains(&peer))
        {
            continue;
        }

        let pool_open = !pool_closed_peers.contains(&peer);
        let credit_backed: u64 = if ledger.balance_byte_seconds > 0 {
            (ledger.balance_byte_seconds as u128 / crate::metadata::bilateral::SPEND_HORIZON_SECS)
                .min(u64::MAX as u128) as u64
        } else {
            0
        };
        let backed_by_us = ledger.bytes_hosted_for_peer.saturating_add(credit_backed);
        let trial_floor = if pool_open { max_trial } else { 0 };
        let cap = backed_by_us
            .max(trial_floor)
            .saturating_sub(ledger.bytes_stored_by_peer);
        if cap > 0 {
            per_host_shard_caps.push(cap);
        }
    }

    for &peer in connected_peers {
        if covered_peers.contains(&peer)
            || banned_peers.contains(&peer)
            || zero_storage_peers.contains(&peer)
            || pool_closed_peers.contains(&peer)
            || excluded_credit_peers.contains(&peer)
            || (active_cfg.network.mode == crate::config::NetworkMode::FriendsOnly
                && !friends.contains(&peer))
        {
            continue;
        }
        if max_trial > 0 {
            per_host_shard_caps.push(max_trial);
        }
    }

    let eligible_hosts = per_host_shard_caps.len();
    let total_shards_required = crate::config::TOTAL_SHARDS;
    let degraded_allowed = (active_cfg.network.mode == crate::config::NetworkMode::FriendsOnly
        && active_cfg.network.allow_degraded_backups)
        || (active_cfg.network.mode == crate::config::NetworkMode::Open
            && active_cfg.network.allow_degraded_open_mesh);
    if eligible_hosts < total_shards_required && (!degraded_allowed || eligible_hosts == 0) {
        return (Some(0), Some(eligible_hosts));
    }

    per_host_shard_caps.sort_unstable_by(|a, b| b.cmp(a));
    let mut suffix_sum: u128 = per_host_shard_caps.iter().map(|&v| v as u128).sum();
    let mut max_total_shards: u128 = 0;
    if eligible_hosts < total_shards_required && degraded_allowed {
        // On degraded/open-alpha meshes with fewer than 14 hosts, multiple shards of a stripe
        // wrap across the available hosts, so total shard capacity is the sum of host capacities.
        max_total_shards = suffix_sum;
    } else {
        for (k, &cap) in per_host_shard_caps
            .iter()
            .enumerate()
            .take(total_shards_required)
        {
            let denom = (total_shards_required - k) as u128;
            let bound = suffix_sum / denom;
            if (cap as u128) <= bound {
                max_total_shards = if k == 0 {
                    suffix_sum
                } else {
                    (total_shards_required as u128) * bound
                };
                break;
            }
            suffix_sum = suffix_sum.saturating_sub(cap as u128);
        }
    }

    let estimated_data_bytes = (max_total_shards.saturating_mul(crate::config::ERASURE_K as u128)
        / crate::config::TOTAL_SHARDS as u128)
        .min(u64::MAX as u128) as u64;
    (Some(estimated_data_bytes), Some(eligible_hosts))
}

/// GET /api/v1/status - Node status and metrics
pub async fn get_status(
    State(state): State<Arc<ApiState>>,
) -> Result<Json<StatusResponse>, ApiError> {
    let db_epoch = state.db.summary_epoch();
    let db_snapshot = if let Some(cached) = state.summary_cache.get_status(db_epoch) {
        cached
    } else {
        let epoch_token = state.summary_cache.current_epoch_token(db_epoch);
        let db = state.db.clone();
        let controller = state.controller.read().await.clone();
        let snapshot = state
            .workers
            .spawn_blocking(move || build_status_db_snapshot(&db, controller.as_ref()))
            .await
            .map_err(|e| {
                ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "status_worker")
            })?
            .map_err(|e| {
                ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "status_files")
            })?;
        state
            .summary_cache
            .put_status(epoch_token, &state.db, snapshot.clone());
        Arc::new(snapshot)
    };
    let storage_used = db_snapshot.storage_used_bytes;
    let hosted = state
        .hosted_store
        .as_ref()
        .ok_or_else(|| {
            ApiError::code(
                StatusCode::SERVICE_UNAVAILABLE,
                ErrorCode::DaemonUnavailable,
            )
        })?
        .usage()
        .await
        .map_err(|e| ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "hosted_usage"))?;
    let owned_cache_used = match *state.controller.read().await {
        Some(ref ctrl) => ctrl.get_owned_cache_usage().await.map_err(|e| {
            ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "owned_usage")
        })?,
        _ => 0,
    };

    // Calculate uptime
    let uptime_seconds = state.start_time.elapsed().as_secs();

    // Get connected peer telemetry & advertise flags for immediate upload estimate.
    let (connected_peer_list, zero_storage_peers, mut pool_closed_peers) =
        match *state.network.read().await {
            Some(ref network) => (
                network.get_connected_peers().await.unwrap_or_default(),
                network.zero_storage_peers().await,
                network.pool_closed_peers().await,
            ),
            _ => (
                Vec::new(),
                std::collections::HashSet::new(),
                std::collections::HashSet::new(),
            ),
        };
    let mut excluded_credit_peers = std::collections::HashSet::new();
    if let Some(ref ctrl) = *state.controller.read().await {
        let clients = ctrl.placement_clients();
        pool_closed_peers.extend(clients.pool_closed_peers());
        excluded_credit_peers.extend(clients.insufficient_credit_peers());
        excluded_credit_peers.extend(clients.quota_exceeded_peers());
        excluded_credit_peers.extend(clients.bootstrap_only_peers());
    }
    let connected_peers = connected_peer_list.len() as u32;
    let state_est = state.clone();
    let (estimated_immediate_upload_bytes, estimated_immediate_upload_hosts) = state
        .workers
        .spawn_blocking(move || {
            compute_immediate_upload_estimate(
                &state_est,
                &connected_peer_list,
                &zero_storage_peers,
                &pool_closed_peers,
                &excluded_credit_peers,
            )
        })
        .await
        .unwrap_or((None, None));

    // Get structured NAT, dual-stack listener, external address, and relay telemetry.
    let reachability = match *state.network.read().await {
        Some(ref network) => network.get_reachability().await.unwrap_or_else(|_| {
            crate::network::NetworkReachability {
                nat_status: "unknown".to_string(),
                ..Default::default()
            }
        }),
        _ => crate::network::NetworkReachability {
            nat_status: "unknown".to_string(),
            ..Default::default()
        },
    };
    let sticky_partners_connected = Some(reachability.sticky_partners_connected);
    let sticky_partners_total = Some(reachability.sticky_partners_total);
    let connections_in = Some(reachability.connections_in);
    let connections_out = Some(reachability.connections_out);
    let connections_total = Some(reachability.connections_total);
    let soft_watermark_in = Some(reachability.soft_watermark_in);
    let soft_watermark_out = Some(reachability.soft_watermark_out);
    let soft_watermark_total = Some(reachability.soft_watermark_total);
    let nat_status = reachability.nat_status;

    // Issue #4: Listening addresses + a better NAT hint for UI.
    let listening_addresses: Vec<String> = match *state.network.read().await {
        Some(ref network) => network
            .listening_addresses()
            .await
            .map(|addrs| addrs.into_iter().map(|a| a.to_string()).collect())
            .unwrap_or_default(),
        _ => Vec::new(),
    };

    let has_relay_addr = reachability.relay_reservations > 0
        || listening_addresses
            .iter()
            .any(|a| a.contains("/p2p-circuit"));

    let nat_reachability = Some(match nat_status.as_str() {
        "public" => "public".to_string(),
        "private" if has_relay_addr => "relay_only".to_string(),
        "private" => "private".to_string(),
        _ => "unknown".to_string(),
    });

    // Issue #6: Get DHT mode for Dashboard
    let dht_mode = match *state.network.read().await {
        Some(ref network) => network
            .get_dht_mode()
            .await
            .unwrap_or_else(|_| "unknown".to_string()),
        _ => "unknown".to_string(),
    };

    // Stored physical objects are not yet evidence of verified storage-time
    // credit. The bilateral economy/audit phases publish those independently.
    let hosted_shards = hosted.object_count;
    let hosted_bytes = hosted.committed_bytes;
    let verified_hosted_shards = None;
    let verified_hosted_bytes = None;
    let estimated_upload_capacity_bytes = None;
    let now = crate::common::time::unix_timestamp().unwrap_or(0);
    let bilateral_balance_gib_hours = db_snapshot.bilateral_balance_gib_hours;
    let bootstrap_debt_bytes = db_snapshot.bootstrap_debt_bytes;
    let audit_challenges_passed = db_snapshot.audit_challenges_passed;
    let storage_runway_days = db_snapshot.storage_runway_days;

    let (daily_transfer_bytes, monthly_transfer_bytes) =
        if let Some(tracker) = &state.bandwidth_tracker {
            (Some(tracker.daily_bytes()), Some(tracker.monthly_bytes()))
        } else {
            (None, None)
        };
    let bw_cfg = state.config.active().bandwidth;
    let is_metered_mode = Some(bw_cfg.metered_mode);
    let is_in_maintenance_window = Some(
        bw_cfg
            .background_schedule
            .as_ref()
            .map(|s| {
                s.is_in_maintenance_window(
                    crate::bandwidth::scheduler::ResourceScheduler::current_utc_hour(now),
                )
            })
            .unwrap_or(true),
    );

    // Issue #4: Runtime metrics snapshot (in-memory).
    let snap = metrics::snapshot();
    let runtime_metrics = Some(RuntimeMetricsResponse {
        dial_success_total: snap.dial_success_total,
        dial_failure_total: snap.dial_failure_total,
        relay_connection_total: snap.relay_connection_total,
        rate_limited_rejects_total: snap.rate_limited_rejects_total,
        repair_queue_depth: snap.repair_queue_depth,
        repair_queue_overflow_rejects_total: snap.repair_queue_overflow_rejects_total,
        repairs_in_progress: snap.repairs_in_progress,
        repairs_started_total: snap.repairs_started_total,
        repairs_completed_total: snap.repairs_completed_total,
        repairs_failed_total: snap.repairs_failed_total,
        last_repair_started_ts: snap.last_repair_started_ts,
        last_repair_completed_ts: snap.last_repair_completed_ts,
    });

    let self_integrity = crate::security::current_self_integrity_status();
    let build_provenance_json = crate::network::pow::current_provenance_hex()
        .and_then(crate::network::pow::decode_provenance_hex);
    let build_provenance_sha256 =
        crate::network::pow::current_provenance_sha256().map(|value| value.to_string());

    // Storage-time retention estimates remain unavailable until tokenless accounting is enabled.
    let survival_window_hours = None;
    let avg_survival_window_hours = None;
    let max_survival_window_hours = None;
    let weakest_file_id = db_snapshot.weakest_file_id.clone();
    let weakest_chunk_shards = db_snapshot.weakest_chunk_shards;
    let durability = db_snapshot.durability.clone();
    let survival_state = db_snapshot.survival_state.clone();

    let reachability_diagnostic = Some(crate::api::classify_reachability_diagnostic(
        nat_reachability.as_deref().unwrap_or(&nat_status),
        &reachability.external_addresses,
    ));

    Ok(Json(StatusResponse {
        version: env!("CARGO_PKG_VERSION").to_string(),
        peer_id: state.peer_id.clone(),
        connected_peers,
        storage_used_bytes: storage_used,
        storage_quota_bytes: hosted.offered_bytes,
        shard_storage_used_bytes: hosted.committed_bytes,
        owned_cache_used_bytes: owned_cache_used,
        storage_reserve_bytes: hosted.reserve_bytes,
        storage_usable_bytes: hosted.usable_bytes,
        storage_available_bytes: hosted.available_bytes,
        storage_disk_available_bytes: hosted.physical_available_bytes,
        hosted_objects_count: hosted.object_count,
        files_count: db_snapshot.files_count,
        uptime_seconds,
        nat_status,
        nat_reachability,
        listening_addresses: Some(listening_addresses),
        ipv4_listening: reachability.ipv4_listening,
        ipv6_listening: reachability.ipv6_listening,
        external_addresses: reachability.external_addresses,
        relay_reservations: reachability.relay_reservations,
        sticky_partners_connected,
        sticky_partners_total,
        connections_in,
        connections_out,
        connections_total,
        soft_watermark_in,
        soft_watermark_out,
        soft_watermark_total,
        dht_mode,
        survival_window_hours,
        avg_survival_window_hours,
        max_survival_window_hours,
        weakest_file_id,
        weakest_chunk_shards,
        survival_state,
        durability,

        hosted_shards: Some(hosted_shards),
        hosted_bytes: Some(hosted_bytes),
        verified_hosted_shards,
        verified_hosted_bytes,
        estimated_upload_capacity_bytes,
        estimated_immediate_upload_bytes,
        estimated_immediate_upload_hosts,
        bilateral_balance_gib_hours,
        storage_runway_days,
        audit_challenges_passed,
        bootstrap_debt_bytes,
        daily_transfer_bytes,
        monthly_transfer_bytes,
        is_metered_mode,
        is_in_maintenance_window,
        latest_bootnode_version: reachability.latest_bootnode_version,
        runtime_metrics,
        self_integrity_hash: self_integrity.hash,
        self_integrity_checked_at: self_integrity.checked_at,
        self_integrity_change_detected_at: self_integrity.last_change_detected_at,
        build_provenance_json,
        reachability_diagnostic,
        build_provenance_sha256,
    }))
}

fn existing_ancestor(path: &std::path::Path) -> Option<std::path::PathBuf> {
    let mut current = Some(path);
    while let Some(candidate) = current {
        if candidate.exists() {
            return Some(candidate.to_path_buf());
        }
        current = candidate.parent();
    }
    None
}

fn default_setup_paths() -> Option<std::path::PathBuf> {
    let data = crate::paths::try_data_dir().ok()?;
    let cfg = crate::paths::try_config_dir().ok();
    if cfg.as_deref() == Some(data.as_path()) && !crate::autostart::is_container_env() {
        Some(data.join("data"))
    } else {
        Some(data)
    }
}

/// GET /api/v1/system/disk-info - Get available disk space
pub async fn get_disk_info() -> Json<DiskInfoResponse> {
    let default_data_dir = default_setup_paths();
    let config_dir = crate::paths::try_config_dir()
        .ok()
        .map(|p| p.to_string_lossy().to_string());
    let logs_dir = crate::paths::try_logs_dir()
        .ok()
        .map(|p| p.to_string_lossy().to_string());
    let portable_mode = crate::paths::is_portable_mode();
    let is_container = crate::autostart::is_container_env();
    let default_data_has_existing_state = default_data_dir
        .as_deref()
        .is_some_and(|dir| crate::init::has_existing_backdit_state(dir, None));

    let env_bootnodes = std::env::var("BACKDIT_BOOTSTRAP_PEERS")
        .or_else(|_| std::env::var("BACKDIT_BOOTNODES"))
        .ok()
        .map(|raw| {
            raw.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let default_bootnodes: Vec<String> = if !env_bootnodes.is_empty() {
        env_bootnodes
    } else {
        crate::config::NetworkConfig::default().effective_bootnodes()
    };
    let has_default_bootnodes = !default_bootnodes.is_empty();

    // Prefer the target data drive when querying disk capacity, falling back to home/root.
    let query_path = default_data_dir
        .as_deref()
        .and_then(existing_ancestor)
        .or_else(dirs::home_dir)
        .unwrap_or_else(|| {
            #[cfg(target_os = "windows")]
            {
                std::path::PathBuf::from("C:\\")
            }
            #[cfg(not(target_os = "windows"))]
            {
                std::path::PathBuf::from("/")
            }
        });

    let default_data_str = default_data_dir.map(|p| p.to_string_lossy().to_string());

    match (
        crate::common::fs::available_space(&query_path),
        crate::common::fs::total_space(&query_path),
    ) {
        (Ok(available), Ok(total)) => Json(DiskInfoResponse {
            available_gb: Some(bytes_to_gb(available)),
            total_gb: Some(bytes_to_gb(total)),
            default_data_dir: default_data_str,
            config_dir,
            logs_dir,
            portable_mode,
            is_container,
            default_bootnodes,
            has_default_bootnodes,
            default_data_has_existing_state,
            error: None,
        }),
        (Err(e), _) | (_, Err(e)) => Json(DiskInfoResponse {
            available_gb: None,
            total_gb: None,
            default_data_dir: default_data_str,
            config_dir,
            logs_dir,
            portable_mode,
            is_container,
            default_bootnodes,
            has_default_bootnodes,
            default_data_has_existing_state,
            error: Some(ErrorResponse::from_io(&e).with_context("disk_query")),
        }),
    }
}

/// GET /api/v1/gc/metrics - Get garbage collector metrics
pub async fn get_gc_metrics() -> Json<GcMetrics> {
    Json(GcMetrics::snapshot())
}

/// POST /api/v1/shutdown - Trigger graceful daemon shutdown (P1-6)
///
/// Authenticated endpoint that requests a clean daemon shutdown.
/// The daemon will:
/// 1. Stop accepting new requests
/// 2. Finish in-flight requests (with timeout)
/// 3. Sync pending writes to disk
/// 4. Exit cleanly
///
/// Returns immediately with acknowledgment; actual shutdown happens async.
pub async fn shutdown_daemon(State(state): State<Arc<ApiState>>) -> Json<ShutdownResponse> {
    if let Some(ref token) = state.shutdown_token {
        tracing::info!("🛑 Graceful shutdown requested via API");
        let dirty = state.db.is_capsule_dirty().unwrap_or(false);
        let controller = state.controller.read().await.clone();
        let token = token.clone();
        if dirty && let Some(ctrl) = controller {
            tokio::spawn(async move {
                let _ = tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    ctrl.publish_recovery_capsule(),
                )
                .await;
                token.cancel();
            });
        } else {
            token.cancel();
        }
        Json(ShutdownResponse {
            success: true,
            message: "Shutdown initiated. Daemon will exit after finishing in-flight requests."
                .to_string(),
        })
    } else {
        tracing::warn!("Shutdown requested but no shutdown token configured");
        Json(ShutdownResponse {
            success: false,
            message: "Shutdown token not configured".to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::compute_immediate_upload_estimate_with;
    use std::collections::HashSet;

    #[test]
    fn immediate_upload_estimate_returns_zero_when_pool_closed_leaves_under_14_hosts() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = crate::config::BackditConfig::default();
        cfg.network.allow_degraded_open_mesh = false;
        let db =
            crate::metadata::MetadataDb::open(&dir.path().join("est.redb"), &cfg.metadata).unwrap();

        let peers: Vec<libp2p::PeerId> = (0..14)
            .map(|_| {
                libp2p::identity::Keypair::generate_ed25519()
                    .public()
                    .to_peer_id()
            })
            .collect();
        let empty = HashSet::new();
        let (cap_open, hosts_open) =
            compute_immediate_upload_estimate_with(&cfg, &db, &peers, &empty, &empty, &empty);
        assert!(cap_open.unwrap_or(0) > 0);
        assert_eq!(hosts_open, Some(14));

        // Closing 2 peers without bilateral credit drops eligible hosts to 12 (< 14) -> 0 B.
        let closed: HashSet<_> = peers.iter().take(2).copied().collect();
        let (cap_closed, hosts_closed) =
            compute_immediate_upload_estimate_with(&cfg, &db, &peers, &empty, &closed, &empty);
        assert_eq!(cap_closed, Some(0));
        assert_eq!(hosts_closed, Some(12));

        // Hard-excluding 1 peer via InsufficientCredit cache drops eligible hosts to 13 (< 14) -> 0 B
        // even when it has a positive bilateral ledger.
        let now = crate::common::time::unix_timestamp().unwrap_or(1_750_000_000);
        let words = crate::identity::generate_mnemonic().unwrap();
        let acct = crate::identity::IdentityBundle::from_mnemonic(&words, now)
            .unwrap()
            .account()
            .account_id();
        db.update_bilateral_ledger(acct, now, |l| {
            l.bytes_hosted_for_peer = 100 * 1024 * 1024;
        })
        .unwrap();
        db.record_partner_route_hint(acct, &peers[0].to_bytes(), &[], now)
            .unwrap();
        let credit_excluded: HashSet<_> = std::iter::once(peers[0]).collect();
        let (cap_excl, hosts_excl) = compute_immediate_upload_estimate_with(
            &cfg,
            &db,
            &peers,
            &empty,
            &empty,
            &credit_excluded,
        );
        assert_eq!(cap_excl, Some(0));
        assert_eq!(hosts_excl, Some(13));

        // Disconnected ledger peers are excluded from immediate capacity.
        let (cap_offline, hosts_offline) =
            compute_immediate_upload_estimate_with(&cfg, &db, &peers[1..], &empty, &empty, &empty);
        assert_eq!(cap_offline, Some(0));
        assert_eq!(hosts_offline, Some(13));
    }

    #[test]
    fn immediate_upload_estimate_supports_degraded_open_mesh_under_14_hosts() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = crate::config::BackditConfig::default();
        cfg.network.allow_degraded_open_mesh = true;
        let db =
            crate::metadata::MetadataDb::open(&dir.path().join("degraded.redb"), &cfg.metadata)
                .unwrap();

        let peers: Vec<libp2p::PeerId> = (0..7)
            .map(|_| {
                libp2p::identity::Keypair::generate_ed25519()
                    .public()
                    .to_peer_id()
            })
            .collect();
        let empty = HashSet::new();
        let (cap, hosts) =
            compute_immediate_upload_estimate_with(&cfg, &db, &peers, &empty, &empty, &empty);
        let expected = ((7u128 * cfg.storage.max_bootstrap_debt_bytes as u128)
            * crate::config::ERASURE_K as u128
            / crate::config::TOTAL_SHARDS as u128) as u64;
        assert_eq!(hosts, Some(7));
        assert_eq!(cap, Some(expected));
        assert!(expected > 0);
    }

    #[test]
    fn immediate_upload_estimate_matches_floor_formula_without_additive_overestimate() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = crate::config::BackditConfig::default();
        cfg.network.allow_degraded_open_mesh = true;
        cfg.storage.max_bootstrap_debt_bytes = 64 * 1024 * 1024;
        let db = crate::metadata::MetadataDb::open(&dir.path().join("floor.redb"), &cfg.metadata)
            .unwrap();
        let now = crate::common::time::unix_timestamp().unwrap_or(1_750_000_000);
        let mib = 1024 * 1024u64;
        let empty = HashSet::new();

        let make_peer = |seed: u8| {
            let peer = libp2p::identity::Keypair::generate_ed25519()
                .public()
                .to_peer_id();
            let mnemonic = bip39::Mnemonic::from_entropy(&[seed; 32]).unwrap();
            let acct = crate::identity::IdentityBundle::from_mnemonic(&mnemonic, now)
                .unwrap()
                .account()
                .account_id();
            db.record_partner_route_hint(acct, &peer.to_bytes(), &[], now)
                .unwrap();
            (peer, acct)
        };

        // 1. Already uploaded 40 MiB to a newcomer (hosted=0, stored_by_peer=40 MiB):
        // remaining headroom is max(0, 64) - 40 = 24 MiB (NOT 64 MiB).
        let (p1, a1) = make_peer(71);
        db.update_bilateral_ledger(a1, now, |l| {
            l.bytes_stored_by_peer = 40 * mib;
        })
        .unwrap();
        let (cap1, hosts1) =
            compute_immediate_upload_estimate_with(&cfg, &db, &[p1], &empty, &empty, &empty);
        let expected1 = ((24 * mib) as u128 * crate::config::ERASURE_K as u128
            / crate::config::TOTAL_SHARDS as u128) as u64;
        assert_eq!(hosts1, Some(1));
        assert_eq!(cap1, Some(expected1));

        // 2. Established partner (hosted=200 MiB, stored_by_peer=50 MiB):
        // Floor cap = max(200, 64) - 50 = 150 MiB (NOT additive 214 MiB).
        let (p2, a2) = make_peer(72);
        db.update_bilateral_ledger(a2, now, |l| {
            l.bytes_hosted_for_peer = 200 * mib;
            l.bytes_stored_by_peer = 50 * mib;
        })
        .unwrap();
        let (cap2, hosts2) =
            compute_immediate_upload_estimate_with(&cfg, &db, &[p2], &empty, &empty, &empty);
        let expected2 = ((150 * mib) as u128 * crate::config::ERASURE_K as u128
            / crate::config::TOTAL_SHARDS as u128) as u64;
        assert_eq!(hosts2, Some(1));
        assert_eq!(cap2, Some(expected2));
    }
}
