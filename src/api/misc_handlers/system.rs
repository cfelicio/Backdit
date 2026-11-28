use super::*;

const MAX_FS_LIST_ENTRIES: usize = 5_000;

fn format_fs_path(path: &std::path::Path) -> String {
    let raw = path.to_string_lossy();
    #[cfg(windows)]
    {
        if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
            return format!(r"\\{unc}");
        }
        if let Some(stripped) = raw.strip_prefix(r"\\?\") {
            return stripped.to_string();
        }
    }
    raw.into_owned()
}

fn list_fs_roots() -> FsListResponse {
    #[cfg(windows)]
    {
        let mut entries = Vec::new();
        for letter in b'A'..=b'Z' {
            let root = format!("{}:\\", letter as char);
            if std::path::Path::new(&root).exists() {
                entries.push(FsEntry {
                    name: root.clone(),
                    path: root,
                    is_dir: true,
                    size_bytes: None,
                });
            }
        }
        FsListResponse {
            current_path: None,
            parent_path: None,
            entries,
        }
    }
    #[cfg(not(windows))]
    {
        list_fs_directory(std::path::Path::new("/"), false).unwrap_or(FsListResponse {
            current_path: Some("/".to_string()),
            parent_path: None,
            entries: Vec::new(),
        })
    }
}

fn list_fs_directory(
    dir: &std::path::Path,
    include_files: bool,
) -> Result<FsListResponse, ApiError> {
    let canonical = std::fs::canonicalize(dir)
        .map_err(|e| ApiError::from_source(StatusCode::BAD_REQUEST, e, "fs_list"))?;
    if !canonical.is_dir() {
        return Err(
            ApiError::code(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest)
                .with_details("Requested path is not a directory."),
        );
    }

    let read_dir = std::fs::read_dir(&canonical)
        .map_err(|e| ApiError::from_source(StatusCode::FORBIDDEN, e, "fs_list"))?;

    let mut entries = Vec::new();
    for entry_res in read_dir {
        let Ok(entry) = entry_res else {
            continue;
        };
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let is_dir = meta.is_dir();
        if !is_dir && (!include_files || !meta.is_file()) {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.is_empty() {
            continue;
        }
        entries.push(FsEntry {
            name,
            path: format_fs_path(&entry.path()),
            is_dir,
            size_bytes: if is_dir { None } else { Some(meta.len()) },
        });
        if entries.len() >= MAX_FS_LIST_ENTRIES {
            break;
        }
    }

    entries.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            .then_with(|| a.name.cmp(&b.name))
    });

    let parent_path = canonical.parent().map(format_fs_path);
    Ok(FsListResponse {
        current_path: Some(format_fs_path(&canonical)),
        parent_path,
        entries,
    })
}

/// GET /api/v1/fs/list - Read-only local directory and file browser.
pub async fn list_fs(
    axum::extract::Query(query): axum::extract::Query<FsListQuery>,
) -> Result<Json<FsListResponse>, ApiError> {
    let include_files = query.include_files.unwrap_or(false);
    let requested = query
        .path
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let response = tokio::task::spawn_blocking(move || match requested {
        None => {
            #[cfg(windows)]
            {
                Ok(list_fs_roots())
            }
            #[cfg(not(windows))]
            {
                let _ = list_fs_roots;
                list_fs_directory(std::path::Path::new("/"), include_files)
            }
        }
        Some(path) => list_fs_directory(std::path::Path::new(&path), include_files),
    })
    .await
    .map_err(|e| ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "fs_list_worker"))??;

    Ok(Json(response))
}

/// GET /api/v1/autostart - Query OS login autostart capability and current state.
pub async fn get_autostart() -> Result<Json<AutostartStatusResponse>, ApiError> {
    let status = tokio::task::spawn_blocking(crate::autostart::status)
        .await
        .map_err(|e| ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "autostart"))?
        .map_err(|_| ApiError::code(StatusCode::INTERNAL_SERVER_ERROR, ErrorCode::InternalError))?;
    Ok(Json(AutostartStatusResponse {
        supported: status.supported,
        enabled: status.enabled,
        executable_path: status.executable_path,
        temporary_location_warning: status.temporary_location_warning,
    }))
}

/// POST /api/v1/autostart - Enable or disable OS login autostart.
pub async fn set_autostart(
    Json(req): Json<AutostartUpdateRequest>,
) -> Result<Json<AutostartStatusResponse>, ApiError> {
    if !crate::autostart::is_supported() {
        return Err(
            ApiError::code(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest)
                .with_details("OS autostart is not supported in this runtime environment."),
        );
    }
    let enabled = req.enabled;
    let status = tokio::task::spawn_blocking(move || crate::autostart::set_enabled(enabled))
        .await
        .map_err(|e| ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "autostart"))?
        .map_err(|_| ApiError::code(StatusCode::INTERNAL_SERVER_ERROR, ErrorCode::InternalError))?;
    Ok(Json(AutostartStatusResponse {
        supported: status.supported,
        enabled: status.enabled,
        executable_path: status.executable_path,
        temporary_location_warning: status.temporary_location_warning,
    }))
}

/// GET /healthz - Lightweight unauthenticated liveness/health probe (zero secrets or PII).
pub async fn healthz_handler(
    State(state): State<Arc<ApiState>>,
) -> (StatusCode, Json<serde_json::Value>) {
    let profile = match state.config.active().network.profile {
        crate::config::NetworkProfile::Desktop => "desktop",
        crate::config::NetworkProfile::Bootstrap => "bootstrap",
        crate::config::NetworkProfile::Seed => "seed",
    };
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "status": "ok",
            "version": env!("CARGO_PKG_VERSION"),
            "profile": profile,
        })),
    )
}

/// GET /metrics/prometheus - Prometheus text exposition (`text/plain; version=0.0.4; charset=utf-8`).
pub async fn prometheus_metrics_handler(
    State(state): State<Arc<ApiState>>,
) -> Result<axum::response::Response, ApiError> {
    use axum::body::Body;
    use axum::http::header;
    use std::fmt::Write as _;

    let now = crate::common::time::unix_timestamp().unwrap_or(0);
    let recently_audited_files = {
        let ctrl_guard = state.controller.read().await;
        ctrl_guard
            .as_ref()
            .map(|c| c.recently_audited_file_ids(now, crate::sentinel::HEALTH_CHECK_INTERVAL_SECS))
            .unwrap_or_default()
    };

    let db_read = state.db.clone();
    let (counters, bilateral_balance_gib_hours, pressure) = state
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
            Ok((counters, balance, pressure))
        })
        .await
        .map_err(|e| ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "prom_worker"))?
        .map_err(|e| ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "prom_db"))?;

    let (offered_bytes, hosted_used_bytes) = match &state.hosted_store {
        Some(store) => store
            .usage()
            .await
            .map(|u| (u.offered_bytes, u.committed_bytes))
            .unwrap_or((0, 0)),
        None => (
            crate::common::units::gb_to_bytes(state.config.active().storage.max_capacity_gb),
            0,
        ),
    };

    let (connected_peers, reachability) = match &*state.network.read().await {
        Some(network) => (
            network.connected_peer_count().await.unwrap_or(0) as u32,
            network.get_reachability().await.unwrap_or_default(),
        ),
        None => (0, crate::network::NetworkReachability::default()),
    };

    let snap = metrics::snapshot();
    let (_s1h, _s24h, (upload_bps, download_bps)) = metrics::history_snapshot(now);
    let uptime_seconds = state.start_time.elapsed().as_secs();

    let mut out = String::with_capacity(4096);
    let _ = writeln!(out, "# HELP backdit_up Daemon health indicator (1 = up).");
    let _ = writeln!(out, "# TYPE backdit_up gauge");
    let _ = writeln!(out, "backdit_up 1");

    let _ = writeln!(
        out,
        "# HELP backdit_uptime_seconds Seconds since the Backdit API started."
    );
    let _ = writeln!(out, "# TYPE backdit_uptime_seconds gauge");
    let _ = writeln!(out, "backdit_uptime_seconds {uptime_seconds}");

    let _ = writeln!(
        out,
        "# HELP backdit_connected_peers Currently connected libp2p peers."
    );
    let _ = writeln!(out, "# TYPE backdit_connected_peers gauge");
    let _ = writeln!(out, "backdit_connected_peers {connected_peers}");

    let _ = writeln!(
        out,
        "# HELP backdit_sticky_partners_connected Connected sticky cohort partners."
    );
    let _ = writeln!(out, "# TYPE backdit_sticky_partners_connected gauge");
    let _ = writeln!(
        out,
        "backdit_sticky_partners_connected {}",
        reachability.sticky_partners_connected
    );

    let _ = writeln!(
        out,
        "# HELP backdit_sticky_partners_total Total known sticky cohort partners."
    );
    let _ = writeln!(out, "# TYPE backdit_sticky_partners_total gauge");
    let _ = writeln!(
        out,
        "backdit_sticky_partners_total {}",
        reachability.sticky_partners_total
    );

    let _ = writeln!(
        out,
        "# HELP backdit_connections_in Current inbound peer connections."
    );
    let _ = writeln!(out, "# TYPE backdit_connections_in gauge");
    let _ = writeln!(
        out,
        "backdit_connections_in {}",
        reachability.connections_in
    );

    let _ = writeln!(
        out,
        "# HELP backdit_connections_out Current outbound peer connections."
    );
    let _ = writeln!(out, "# TYPE backdit_connections_out gauge");
    let _ = writeln!(
        out,
        "backdit_connections_out {}",
        reachability.connections_out
    );

    let _ = writeln!(
        out,
        "# HELP backdit_connections_total Current total peer connections."
    );
    let _ = writeln!(out, "# TYPE backdit_connections_total gauge");
    let _ = writeln!(
        out,
        "backdit_connections_total {}",
        reachability.connections_total
    );

    let _ = writeln!(
        out,
        "# HELP backdit_soft_watermark_in Inbound connection soft watermark."
    );
    let _ = writeln!(out, "# TYPE backdit_soft_watermark_in gauge");
    let _ = writeln!(
        out,
        "backdit_soft_watermark_in {}",
        reachability.soft_watermark_in
    );

    let _ = writeln!(
        out,
        "# HELP backdit_soft_watermark_out Outbound connection soft watermark."
    );
    let _ = writeln!(out, "# TYPE backdit_soft_watermark_out gauge");
    let _ = writeln!(
        out,
        "backdit_soft_watermark_out {}",
        reachability.soft_watermark_out
    );

    let _ = writeln!(
        out,
        "# HELP backdit_soft_watermark_total Total connection soft watermark."
    );
    let _ = writeln!(out, "# TYPE backdit_soft_watermark_total gauge");
    let _ = writeln!(
        out,
        "backdit_soft_watermark_total {}",
        reachability.soft_watermark_total
    );

    let _ = writeln!(
        out,
        "# HELP backdit_upload_bps Instantaneous upload rate in bytes per second."
    );
    let _ = writeln!(out, "# TYPE backdit_upload_bps gauge");
    let _ = writeln!(out, "backdit_upload_bps {upload_bps}");

    let _ = writeln!(
        out,
        "# HELP backdit_download_bps Instantaneous download rate in bytes per second."
    );
    let _ = writeln!(out, "# TYPE backdit_download_bps gauge");
    let _ = writeln!(out, "backdit_download_bps {download_bps}");

    let _ = writeln!(
        out,
        "# HELP backdit_owner_upload_bytes_total Total owner upload bytes transferred."
    );
    let _ = writeln!(out, "# TYPE backdit_owner_upload_bytes_total counter");
    let _ = writeln!(
        out,
        "backdit_owner_upload_bytes_total {}",
        snap.owner_upload_bytes_total
    );

    let _ = writeln!(
        out,
        "# HELP backdit_owner_download_bytes_total Total owner download bytes transferred."
    );
    let _ = writeln!(out, "# TYPE backdit_owner_download_bytes_total counter");
    let _ = writeln!(
        out,
        "backdit_owner_download_bytes_total {}",
        snap.owner_download_bytes_total
    );

    let _ = writeln!(
        out,
        "# HELP backdit_peer_upload_bytes_total Total peer hosting/repair upload bytes transferred."
    );
    let _ = writeln!(out, "# TYPE backdit_peer_upload_bytes_total counter");
    let _ = writeln!(
        out,
        "backdit_peer_upload_bytes_total {}",
        snap.peer_upload_bytes_total
    );

    let _ = writeln!(
        out,
        "# HELP backdit_peer_download_bytes_total Total peer hosting/repair download bytes transferred."
    );
    let _ = writeln!(out, "# TYPE backdit_peer_download_bytes_total counter");
    let _ = writeln!(
        out,
        "backdit_peer_download_bytes_total {}",
        snap.peer_download_bytes_total
    );

    let _ = writeln!(
        out,
        "# HELP backdit_bilateral_balance_gib_hours Net bilateral storage credit balance in GiB-hours."
    );
    let _ = writeln!(out, "# TYPE backdit_bilateral_balance_gib_hours gauge");
    let _ = writeln!(
        out,
        "backdit_bilateral_balance_gib_hours {bilateral_balance_gib_hours}"
    );

    let _ = writeln!(
        out,
        "# HELP backdit_storage_offered_bytes Configured hosted storage quota in bytes."
    );
    let _ = writeln!(out, "# TYPE backdit_storage_offered_bytes gauge");
    let _ = writeln!(out, "backdit_storage_offered_bytes {offered_bytes}");

    let _ = writeln!(
        out,
        "# HELP backdit_storage_used_bytes Logical size of backed-up files in bytes."
    );
    let _ = writeln!(out, "# TYPE backdit_storage_used_bytes gauge");
    let _ = writeln!(
        out,
        "backdit_storage_used_bytes {}",
        counters.storage_used_bytes
    );

    let _ = writeln!(
        out,
        "# HELP backdit_hosted_storage_used_bytes Physical bytes stored for remote peers."
    );
    let _ = writeln!(out, "# TYPE backdit_hosted_storage_used_bytes gauge");
    let _ = writeln!(out, "backdit_hosted_storage_used_bytes {hosted_used_bytes}");

    let _ = writeln!(
        out,
        "# HELP backdit_shards_pending_repair Shards currently queued or planning for repair."
    );
    let _ = writeln!(out, "# TYPE backdit_shards_pending_repair gauge");
    let _ = writeln!(
        out,
        "backdit_shards_pending_repair {}",
        pressure.shards_pending_repair
    );

    let _ = writeln!(
        out,
        "# HELP backdit_stripes_below_target_redundancy Stripes currently below 14/14 target redundancy."
    );
    let _ = writeln!(out, "# TYPE backdit_stripes_below_target_redundancy gauge");
    let _ = writeln!(
        out,
        "backdit_stripes_below_target_redundancy {}",
        pressure.stripes_below_target_redundancy
    );

    let _ = writeln!(
        out,
        "# HELP backdit_percent_recently_audited Percentage of total stripes audited in the last 24h."
    );
    let _ = writeln!(out, "# TYPE backdit_percent_recently_audited gauge");
    let _ = writeln!(
        out,
        "backdit_percent_recently_audited {}",
        pressure.percent_recently_audited
    );

    let _ = writeln!(
        out,
        "# HELP backdit_repairs_from_local_source_total Stripes repaired directly from local source without WAN download."
    );
    let _ = writeln!(
        out,
        "# TYPE backdit_repairs_from_local_source_total counter"
    );
    let _ = writeln!(
        out,
        "backdit_repairs_from_local_source_total {}",
        snap.repairs_from_local_source_total
    );

    let _ = writeln!(
        out,
        "# HELP backdit_repairs_from_p2p_total Stripes repaired via 8-of-14 P2P shard reconstruction."
    );
    let _ = writeln!(out, "# TYPE backdit_repairs_from_p2p_total counter");
    let _ = writeln!(
        out,
        "backdit_repairs_from_p2p_total {}",
        snap.repairs_from_p2p_total
    );

    let _ = writeln!(
        out,
        "# HELP backdit_repaired_shards_total Total shards regenerated by repair."
    );
    let _ = writeln!(out, "# TYPE backdit_repaired_shards_total counter");
    let _ = writeln!(
        out,
        "backdit_repaired_shards_total {}",
        snap.repaired_shards_total
    );

    let _ = writeln!(
        out,
        "# HELP backdit_inbound_audits_passed_total Total inbound Merkle audit challenges passed."
    );
    let _ = writeln!(out, "# TYPE backdit_inbound_audits_passed_total counter");
    let _ = writeln!(
        out,
        "backdit_inbound_audits_passed_total {}",
        counters.inbound_audits_passed
    );

    let _ = writeln!(
        out,
        "# HELP backdit_outbound_audits_passed_total Total outbound Merkle audits passed."
    );
    let _ = writeln!(out, "# TYPE backdit_outbound_audits_passed_total counter");
    let _ = writeln!(
        out,
        "backdit_outbound_audits_passed_total {}",
        snap.outbound_audits_passed_total
    );

    let _ = writeln!(
        out,
        "# HELP backdit_outbound_audits_failed_total Total outbound Merkle audits failed."
    );
    let _ = writeln!(out, "# TYPE backdit_outbound_audits_failed_total counter");
    let _ = writeln!(
        out,
        "backdit_outbound_audits_failed_total {}",
        snap.outbound_audits_failed_total
    );

    let _ = writeln!(
        out,
        "# HELP backdit_outbound_audits_unreachable_total Total outbound Merkle audits skipped or aborted due to peer unreachability."
    );
    let _ = writeln!(
        out,
        "# TYPE backdit_outbound_audits_unreachable_total counter"
    );
    let _ = writeln!(
        out,
        "backdit_outbound_audits_unreachable_total {}",
        snap.outbound_audits_unreachable_total
    );

    axum::http::Response::builder()
        .status(StatusCode::OK)
        .header(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )
        .body(Body::from(out))
        .map_err(|e| ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "prom_response"))
}
