use super::*;

/// Records one 1-minute in-memory telemetry sample (zero redb writes).
pub async fn sample_telemetry_gauge(state: &ApiState) {
    let now = crate::common::time::unix_timestamp().unwrap_or(0);
    let db = state.db.clone();
    let counters = match state
        .workers
        .spawn_blocking(move || db.summary_counters_snapshot())
        .await
    {
        Ok(Ok(c)) => c,
        _ => return,
    };
    let hosted_bytes = match &state.hosted_store {
        Some(store) => store.usage().await.map(|u| u.committed_bytes).unwrap_or(0),
        None => 0,
    };
    let (connected_peers, sticky_partners_connected) = match &*state.network.read().await {
        Some(network) => {
            let peers = network.connected_peer_count().await.unwrap_or(0) as u32;
            let sticky = network
                .get_reachability()
                .await
                .map(|r| r.sticky_partners_connected)
                .unwrap_or(0);
            (peers, sticky)
        }
        None => (0, 0),
    };
    let db_b = state.db.clone();
    let balance = state
        .workers
        .spawn_blocking(move || db_b.total_gib_hours_summary(now).unwrap_or(0.0))
        .await
        .unwrap_or(0.0);

    metrics::record_sample(metrics::TelemetryGaugeSample {
        timestamp: now,
        hosted_bytes,
        stored_bytes: counters.storage_used_bytes,
        bilateral_balance_gib_hours: balance,
        connected_peers,
        sticky_partners_connected,
    });
}

/// GET /api/v1/metrics - Full telemetry snapshot and `1H`/`24H` ring-buffer series
pub async fn get_metrics(
    State(state): State<Arc<ApiState>>,
) -> Result<Json<MetricsResponse>, ApiError> {
    use crate::recovery::segment::CapsuleSegmentKind;

    let now = crate::common::time::unix_timestamp().unwrap_or(0);
    let recently_audited_files = {
        let ctrl_guard = state.controller.read().await;
        ctrl_guard
            .as_ref()
            .map(|c| c.recently_audited_file_ids(now, crate::sentinel::HEALTH_CHECK_INTERVAL_SECS))
            .unwrap_or_default()
    };
    let db_read = state.db.clone();
    let (counters, bilateral_balance_gib_hours, recovery, pressure) = state
        .workers
        .spawn_blocking(move || -> Result<_, crate::metadata::MetadataError> {
            let counters = db_read.summary_counters_snapshot()?;
            let balance = db_read.total_gib_hours_summary(now).unwrap_or(0.0);
            let pressure = db_read
                .redundancy_repair_pressure_summary(
                    now,
                    crate::sentinel::HEALTH_CHECK_INTERVAL_SECS,
                    &recently_audited_files,
                )
                .unwrap_or_default();
            let local_state = db_read.load_local_recovery_state().unwrap_or_default();
            let (root_bytes, base_segments, delta_segments, last_published_unix) =
                if let Some(root) = local_state.published_root.as_ref() {
                    let base = root
                        .segments
                        .iter()
                        .filter(|s| matches!(s.kind, CapsuleSegmentKind::Base))
                        .count();
                    let delta = root
                        .segments
                        .iter()
                        .filter(|s| matches!(s.kind, CapsuleSegmentKind::Delta))
                        .count();
                    (
                        root.estimated_root_capsule_bytes(),
                        base,
                        delta,
                        Some(root.timestamp),
                    )
                } else {
                    (0, 0, 0, None)
                };
            let recovery = RecoveryTelemetryResponse {
                root_bytes,
                base_segments,
                delta_segments,
                last_published_sequence: local_state.last_published_sequence,
                last_published_unix,
            };
            Ok((counters, balance, recovery, pressure))
        })
        .await
        .map_err(|e| ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "metrics_worker"))?
        .map_err(|e| ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "metrics_db"))?;

    let hosted_bytes = match &state.hosted_store {
        Some(store) => store.usage().await.map(|u| u.committed_bytes).unwrap_or(0),
        None => 0,
    };

    let (connected_peers, reachability, listening_addresses) = match &*state.network.read().await {
        Some(network) => {
            let peers = network.connected_peer_count().await.unwrap_or(0) as u32;
            let reach = network.get_reachability().await.unwrap_or_default();
            let addrs: Vec<String> = network
                .listening_addresses()
                .await
                .map(|a| a.into_iter().map(|m| m.to_string()).collect())
                .unwrap_or_default();
            (peers, reach, addrs)
        }
        None => (
            0,
            crate::network::NetworkReachability {
                nat_status: "unknown".to_string(),
                ..Default::default()
            },
            Vec::new(),
        ),
    };

    let has_relay_addr = reachability.relay_reservations > 0
        || listening_addresses
            .iter()
            .any(|a| a.contains("/p2p-circuit"));
    let nat_status = if reachability.nat_status.is_empty() {
        "unknown".to_string()
    } else {
        reachability.nat_status.clone()
    };
    let nat_reachability = match nat_status.as_str() {
        "public" => "public",
        "private" if has_relay_addr => "relay_only",
        "private" => "private",
        _ => "unknown",
    }
    .to_string();

    let snap = metrics::snapshot();
    let (series_1h, series_24h, (upload_bps, download_bps)) = metrics::history_snapshot(now);
    let active_cfg = state.config.active();
    let bootstrap_pool_limit_bytes = active_cfg
        .storage
        .bootstrap_pool_limit_bytes_for(active_cfg.network.profile);
    let bilateral_net_rate_gib_hours_per_hour =
        (counters.bilateral_net_rate_bytes as f64) / (1024.0 * 1024.0 * 1024.0);

    Ok(Json(MetricsResponse {
        timestamp: now,
        uptime_seconds: state.start_time.elapsed().as_secs(),
        upload_bps,
        download_bps,
        owner_upload_bytes_total: snap.owner_upload_bytes_total,
        owner_download_bytes_total: snap.owner_download_bytes_total,
        peer_upload_bytes_total: snap.peer_upload_bytes_total,
        peer_download_bytes_total: snap.peer_download_bytes_total,
        bilateral_balance_gib_hours,
        bilateral_net_rate_gib_hours_per_hour,
        bootstrap_pool_debt_bytes: counters.total_bootstrap_debt_bytes,
        bootstrap_pool_limit_bytes,
        hosted_bytes,
        stored_bytes: counters.storage_used_bytes,
        connected_peers,
        sticky_partners_connected: reachability.sticky_partners_connected,
        sticky_partners_total: reachability.sticky_partners_total,
        connections_in: reachability.connections_in,
        connections_out: reachability.connections_out,
        connections_total: reachability.connections_total,
        soft_watermark_in: reachability.soft_watermark_in,
        soft_watermark_out: reachability.soft_watermark_out,
        soft_watermark_total: reachability.soft_watermark_total,
        nat_status,
        nat_reachability,
        ipv4_listening: reachability.ipv4_listening,
        ipv6_listening: reachability.ipv6_listening,
        relay_reservations: reachability.relay_reservations,
        recovery,
        audits_and_repairs: AuditRepairTelemetryResponse {
            inbound_audits_passed: counters.inbound_audits_passed,
            outbound_audits_passed: snap.outbound_audits_passed_total,
            outbound_audits_failed: snap.outbound_audits_failed_total,
            repaired_shards_total: snap.repaired_shards_total,
            repairs_in_progress: snap.repairs_in_progress,
            repairs_completed_total: snap.repairs_completed_total,
            repairs_failed_total: snap.repairs_failed_total,
        },
        shards_pending_repair: pressure.shards_pending_repair,
        stripes_below_target_redundancy: pressure.stripes_below_target_redundancy,
        percent_recently_audited: pressure.percent_recently_audited,
        series_1h,
        series_24h,
    }))
}
