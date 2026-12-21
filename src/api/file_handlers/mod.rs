//! File-related API handlers.

use std::sync::Arc;

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::Json,
};
use tracing::{error, info};
use uuid::Uuid;

use crate::api::error::ApiError;
use crate::api::state::ApiState;
use crate::api::types::*;

mod local_io;

pub use local_io::{download_local, upload_local};

pub(super) fn file_projection(
    manifest: crate::metadata::FileManifest,
    controller: Option<&crate::controller::Controller>,
) -> FileInfo {
    file_projection_cached(manifest, controller, None)
}

fn file_projection_cached(
    manifest: crate::metadata::FileManifest,
    controller: Option<&crate::controller::Controller>,
    pack_cache: Option<
        &mut std::collections::HashMap<
            (Uuid, Uuid),
            (usize, usize, Option<crate::metadata::BackupPolicy>),
        >,
    >,
) -> FileInfo {
    let facts = controller
        .map(|c| c.file_durability_passive_cached(&manifest, pack_cache))
        .unwrap_or_else(|| {
            crate::controller::durability::DurabilityFacts::unknown(
                manifest.size,
                manifest.profile,
                None,
            )
        });
    let health_status = match facts.state {
        crate::controller::durability::DurabilityState::Unknown => "unknown",
        crate::controller::durability::DurabilityState::Durable => "healthy",
        crate::controller::durability::DurabilityState::Degraded => "at_risk",
        crate::controller::durability::DurabilityState::Unavailable => "critical",
    }
    .to_string();
    FileInfo {
        id: manifest.id.to_string(),
        name: manifest.name,
        size_bytes: manifest.size,
        chunks_count: facts.total_chunks as usize,
        healthy_shards: facts.reachable_shards.unwrap_or(0),
        total_shards: facts.total_shards as usize,
        health_status,
        created_at: Some(manifest.created_at.to_string()),
        health_details: Some(FileHealthDetails {
            missing_locations: None,
            shards_on_banned_peers: None,
            reason: facts.reason.clone(),
        }),
        durability: facts,
    }
}

/// GET /api/v1/files - List files; list/detail/status share the live projection.
pub async fn list_files(
    State(state): State<Arc<ApiState>>,
    Query(params): Query<ListFilesQuery>,
) -> Result<Json<FilesResponse>, ApiError> {
    let page = params.page.unwrap_or(1).max(1);
    let limit = params.limit.unwrap_or(50).clamp(1, 100);
    let db = state.db.clone();
    let controller = state.controller.read().await.clone();
    let (files, total) = state
        .workers
        .spawn_blocking(move || {
            let (raw_files, total) =
                db.list_files_paginated(page, limit, params.search.as_deref())?;
            let mut pack_cache = std::collections::HashMap::new();
            let projected = raw_files
                .into_iter()
                .map(|f| file_projection_cached(f, controller.as_ref(), Some(&mut pack_cache)))
                .collect::<Vec<_>>();
            Ok::<_, crate::metadata::MetadataError>((projected, total))
        })
        .await
        .map_err(|e| {
            ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "file_list_worker")
        })?
        .map_err(|e| ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "file_list"))?;
    Ok(Json(FilesResponse {
        files,
        total,
        page,
        limit,
        total_pages: if total == 0 { 1 } else { total.div_ceil(limit) },
    }))
}

/// GET /api/v1/files/:id - Return fresh observation or explicit unknown while refreshing.
pub async fn get_file(
    State(state): State<Arc<ApiState>>,
    Path(file_id): Path<String>,
) -> Result<Json<FileInfo>, ApiError> {
    let uuid = file_id
        .parse::<Uuid>()
        .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "Invalid file ID format"))?;
    let db = state.db.clone();
    let (manifest, is_deleting) = state
        .workers
        .spawn_blocking(move || {
            let m = db.get_file(&uuid)?;
            let deleting = db.is_backup_deleting(uuid).unwrap_or(false);
            Ok::<_, crate::metadata::MetadataError>((m, deleting))
        })
        .await
        .map_err(|e| {
            ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "file_detail_worker")
        })?
        .map_err(|e| ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "file_detail"))?;
    if manifest.storage == crate::metadata::FileStorage::PackData || is_deleting {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "File not found"));
    }
    let controller = state.controller.read().await.clone();
    Ok(Json(file_projection(manifest, controller.as_ref())))
}

/// DELETE /api/v1/files/:id - Delete a file and purge its remote shards
pub async fn delete_file(
    State(state): State<Arc<ApiState>>,
    Path(file_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let uuid = file_id.parse::<Uuid>().map_err(|_| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "Invalid file ID format".to_string(),
        )
    })?;

    // Keep file metadata available for retry until all authenticated deletions finish.
    let controller = state
        .controller
        .read()
        .await
        .clone()
        .ok_or_else(|| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "Daemon unavailable"))?;
    controller
        .delete_file_from_network(uuid)
        .await
        .map_err(|e| {
            tracing::warn!(file_id = %file_id, error = ?e, "delete_file_from_network failed");
            ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "file_handlers")
        })?;

    controller.invalidate_file_durability(uuid);

    // Cleanup local data
    let _ = state.db.delete_file_health(&uuid);

    // Delete the file manifest (pack member deletion already removes the member manifest)
    match state.db.delete_file(&uuid) {
        Ok(()) | Err(crate::metadata::MetadataError::FileNotFound(_)) => {}
        Err(e) => {
            tracing::warn!(file_id = %file_id, error = ?e, "delete_file metadata removal failed");
            return Err(ApiError::from_source(
                StatusCode::NOT_FOUND,
                e,
                "file_handlers",
            ));
        }
    }
    controller.mark_capsule_dirty();
    state.invalidate_summary_cache();

    info!(
        "Deleted file {} after authenticated network cleanup",
        file_id
    );
    Ok(Json(serde_json::json!({
        "status": "deleted",
        "file_id": file_id,
    })))
}

/// POST /api/v1/files/:id/repair - Trigger on-demand repair for a degraded file
pub async fn repair_file_handler(
    State(state): State<Arc<ApiState>>,
    Path(file_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let uuid = file_id.parse::<Uuid>().map_err(|_| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "Invalid file ID format".to_string(),
        )
    })?;

    let controller = state
        .controller
        .read()
        .await
        .clone()
        .ok_or_else(|| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "Daemon unavailable"))?;

    let mut last_err = None;
    let mut repair_result = None;
    for attempt in 0..4 {
        match controller.repair_file(uuid).await {
            Ok(res) => {
                repair_result = Some(res);
                break;
            }
            Err(e) => {
                last_err = Some(e);
                if attempt < 3 {
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                }
            }
        }
    }

    let result = match repair_result {
        Some(r) => r,
        None => {
            if let Some(e) = last_err {
                tracing::warn!("repair_file failed for {}: {:?}", uuid, e);
                return Err(ApiError::from_source(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    e,
                    "file_handlers",
                ));
            }
            return Err(ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "repair_file failed without error details",
            ));
        }
    };

    Ok(Json(serde_json::json!({
        "status": "repaired",
        "file_id": result.file_id,
        "chunks_repaired": result.chunks_repaired,
        "shards_regenerated": result.shards_regenerated,
        "new_peer_assignments": result.new_peer_assignments,
    })))
}

/// POST /api/v1/files/:id/audit - Trigger on-demand Merkle block audits for all committed placements
pub async fn audit_file_handler(
    State(state): State<Arc<ApiState>>,
    Path(file_id): Path<String>,
) -> Result<Json<crate::controller::AuditFileResult>, ApiError> {
    let uuid = file_id.parse::<Uuid>().map_err(|_| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "Invalid file ID format".to_string(),
        )
    })?;

    let controller = state
        .controller
        .read()
        .await
        .clone()
        .ok_or_else(|| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "Daemon unavailable"))?;

    let result = controller.audit_file(uuid).await.map_err(|e| {
        tracing::warn!("audit_file failed for {}: {:?}", uuid, e);
        ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "file_handlers")
    })?;
    state.invalidate_summary_cache();

    Ok(Json(result))
}

/// GET /api/v1/recovery/checkpoint - Compute offline anti-rollback Recovery Capsule checkpoint
pub async fn recovery_checkpoint_handler(
    State(state): State<Arc<ApiState>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let controller = state
        .controller
        .read()
        .await
        .clone()
        .ok_or_else(|| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "Daemon unavailable"))?;
    let account_id = controller.identity.account().account_id();
    let db = state.db.clone();
    let recovery_state = state
        .workers
        .spawn_blocking(move || db.load_local_recovery_state())
        .await
        .map_err(|e| ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "recovery"))?
        .map_err(|e| ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "recovery"))?;

    let Some(capsule_hash) = recovery_state
        .last_published_capsule_hash
        .filter(|_| recovery_state.last_published_sequence > 0)
    else {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "No Recovery Capsule has been published yet (sequence is 0). Back up at least one file or wait for capsule publication.",
        ));
    };

    let checkpoint = crate::recovery::RecoveryCheckpoint::from_parts(
        account_id,
        recovery_state.last_published_sequence,
        capsule_hash,
    )
    .map_err(|e| ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "recovery"))?;
    let created_at = recovery_state
        .published_root
        .as_ref()
        .map_or(0, |r| r.timestamp);

    Ok(Json(serde_json::json!({
        "checkpoint": checkpoint.encode(),
        "account_id_prefix": hex::encode(checkpoint.account_id_prefix),
        "sequence": checkpoint.sequence,
        "capsule_hash": hex::encode(checkpoint.capsule_hash),
        "created_at": created_at,
    })))
}

/// POST /api/v1/recovery/publish - Trigger on-demand recovery capsule publishing
pub async fn publish_recovery_handler(
    State(state): State<Arc<ApiState>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let controller = state
        .controller
        .read()
        .await
        .clone()
        .ok_or_else(|| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "Daemon unavailable"))?;

    let seq = controller
        .publish_recovery_capsule()
        .await
        .map_err(|e| ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "recovery"))?;

    Ok(Json(serde_json::json!({
        "status": "published",
        "sequence": seq,
    })))
}

/// POST /api/v1/recovery/discover - Probe DHT providers for latest Recovery Capsule sanity metadata
pub async fn discover_recovery_handler(
    State(state): State<Arc<ApiState>>,
) -> Result<Json<crate::api::DiscoverRecoveryResponse>, ApiError> {
    let controller = state
        .controller
        .read()
        .await
        .clone()
        .ok_or_else(|| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "Daemon unavailable"))?;

    match controller.discover_recovery_capsule().await {
        Ok(summary) => Ok(Json(crate::api::DiscoverRecoveryResponse {
            found: true,
            capsule_sequence: Some(summary.capsule_sequence),
            capsule_published_unix: Some(summary.capsule_published_unix),
            confirming_hosts: summary.confirming_hosts,
            equivocation_detected: summary.equivocation_detected,
            reason: None,
        })),
        Err(err) => Ok(Json(crate::api::DiscoverRecoveryResponse {
            found: false,
            capsule_sequence: None,
            capsule_published_unix: None,
            confirming_hosts: 0,
            equivocation_detected: false,
            reason: Some(err.to_string()),
        })),
    }
}

/// GET /api/v1/files/:id/download - Download a file with streaming HTTP Range support.
pub async fn download_file(
    State(state): State<Arc<ApiState>>,
    Path(file_id): Path<String>,
    headers: axum::http::HeaderMap,
) -> Result<axum::response::Response, ApiError> {
    let started = std::time::Instant::now();
    info!(file_id = %file_id, "Download request received");

    // Parse file ID
    let uuid = file_id.parse::<Uuid>().map_err(|_| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "Invalid file ID format".to_string(),
        )
    })?;

    // Get file manifest for the filename and reject internal/deleting records before staging.
    let manifest = state
        .db
        .get_file(&uuid)
        .map_err(|e| ApiError::from_source(StatusCode::NOT_FOUND, e, "file_handlers"))?;
    if manifest.storage == crate::metadata::FileStorage::PackData
        || state.db.is_backup_deleting(uuid).unwrap_or(false)
    {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "File not found"));
    }
    let download_name = manifest.name;

    info!(file_id = %uuid, file_name = %download_name, "Preparing download");

    // Download via controller into an owner-only per-request staging directory.
    // Construct TempFileCleanupGuard BEFORE download_file so any early error cleans up.
    let request_nonce = Uuid::new_v4();
    let staging_dir = std::env::temp_dir().join(format!("backdit_dl_{}", request_nonce));
    crate::common::fs::create_private_dir(&staging_dir).map_err(|e| {
        error!("Failed to create private download staging directory: {}", e);
        ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "file_handlers")
    })?;
    let temp_path = staging_dir.join(format!("{}.bin", uuid));
    let cleanup_guard = TempFileCleanupGuard {
        path: temp_path.clone(),
        staging_dir: Some(staging_dir),
        workers: state.workers.clone(),
    };

    let controller = state.controller.read().await.clone();
    if let Some(ctrl) = controller {
        ctrl.download_file(uuid, temp_path.clone())
            .await
            .map_err(|e| {
                error!("Download failed for file '{}': {}", download_name, e);
                ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "file_handlers")
            })?;
    } else {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "Controller not available".to_string(),
        ));
    }

    info!(file_id = %uuid, elapsed_ms = started.elapsed().as_millis(), "File fetched; streaming response");

    let file = tokio::fs::File::open(&temp_path).await.map_err(|e| {
        error!("Failed to open downloaded file: {}", e);
        ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "file_handlers")
    })?;
    let range_header = headers
        .get(axum::http::header::RANGE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    build_download_response_with_guard(file, cleanup_guard, &download_name, range_header.as_deref())
        .await
}

async fn cleanup_temp_file_with_retries(
    path: std::path::PathBuf,
    staging_dir: Option<std::path::PathBuf>,
) {
    use std::time::Duration;

    // Windows note: deleting an open file frequently fails with PermissionDenied.
    // We retry a few times with small backoff to let the file handle close.
    let mut delay = Duration::from_millis(50);
    for _ in 0..10 {
        match tokio::fs::remove_file(&path).await {
            Ok(()) => break,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(_) => {
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(Duration::from_secs(2));
            }
        }
    }
    if let Some(dir) = staging_dir {
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }
}

pub(crate) struct TempFileCleanupGuard {
    pub(crate) path: std::path::PathBuf,
    pub(crate) staging_dir: Option<std::path::PathBuf>,
    pub(crate) workers: crate::workers::WorkerSet,
}

impl Drop for TempFileCleanupGuard {
    fn drop(&mut self) {
        let path = self.path.clone();
        let staging_dir = self.staging_dir.clone();
        self.workers.spawn(async move {
            cleanup_temp_file_with_retries(path, staging_dir).await;
        });
    }
}

/// Parse an HTTP `Range: bytes=...` header (single byte range per RFC 9110).
pub(crate) fn parse_byte_range(header: &str, total_len: u64) -> Result<(u64, u64), ()> {
    let trimmed = header.trim();
    let prefix = trimmed.get(..6).ok_or(())?;
    if !prefix.eq_ignore_ascii_case("bytes=") {
        return Err(());
    }
    let spec = trimmed[6..].trim();
    if spec.is_empty() || spec.contains(',') || total_len == 0 {
        return Err(());
    }
    let (start_str, end_str) = spec.split_once('-').ok_or(())?;
    let start_str = start_str.trim();
    let end_str = end_str.trim();
    let parse_strict_u64 = |s: &str| -> Result<u64, ()> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(());
        }
        s.parse().map_err(|_| ())
    };

    if start_str.is_empty() {
        let suffix_len = parse_strict_u64(end_str)?;
        if suffix_len == 0 {
            return Err(());
        }
        let start = total_len.saturating_sub(suffix_len);
        return Ok((start, total_len - 1));
    }

    let start = parse_strict_u64(start_str)?;
    if start >= total_len {
        return Err(());
    }
    let end = if end_str.is_empty() {
        total_len - 1
    } else {
        let requested_end = parse_strict_u64(end_str)?;
        if requested_end < start {
            return Err(());
        }
        requested_end.min(total_len - 1)
    };
    Ok((start, end))
}

fn format_content_disposition(download_name: &str) -> String {
    let fallback: String = download_name
        .chars()
        .filter(|c| !c.is_control())
        .map(|c| match c {
            '"' | '\\' => '_',
            c if c.is_ascii() => c,
            _ => '_',
        })
        .collect();
    let fallback = if fallback.is_empty() {
        "download".to_string()
    } else {
        fallback
    };
    if download_name
        .chars()
        .all(|c| c.is_ascii() && !c.is_control())
    {
        return format!("attachment; filename=\"{fallback}\"");
    }
    let mut encoded = String::new();
    for b in download_name.bytes() {
        // RFC 5987 attr-char subset
        if b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#' | b'$' | b'&' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
            )
        {
            encoded.push(b as char);
        } else if !b.is_ascii_control() {
            encoded.push('%');
            encoded.push_str(&format!("{b:02X}"));
        }
    }
    format!("attachment; filename=\"{fallback}\"; filename*=UTF-8''{encoded}")
}

#[cfg(test)]
pub(crate) async fn build_download_response(
    file: tokio::fs::File,
    temp_path: std::path::PathBuf,
    download_name: &str,
    range_header: Option<&str>,
    workers: crate::workers::WorkerSet,
) -> Result<axum::response::Response, ApiError> {
    let cleanup_guard = TempFileCleanupGuard {
        path: temp_path,
        staging_dir: None,
        workers,
    };
    build_download_response_with_guard(file, cleanup_guard, download_name, range_header).await
}

async fn build_download_response_with_guard(
    mut file: tokio::fs::File,
    cleanup_guard: TempFileCleanupGuard,
    download_name: &str,
    range_header: Option<&str>,
) -> Result<axum::response::Response, ApiError> {
    use axum::body::Body;
    use axum::http::header;
    use futures::StreamExt;
    use tokio::io::{AsyncReadExt, AsyncSeekExt};
    use tokio_util::io::ReaderStream;

    let total_len = file
        .metadata()
        .await
        .map_err(|e| ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "file_handlers"))?
        .len();

    let content_disposition = format_content_disposition(download_name);

    if let Some(raw_range) = range_header {
        let Ok((start, end)) = parse_byte_range(raw_range, total_len) else {
            drop(file);
            drop(cleanup_guard);
            return axum::http::Response::builder()
                .status(StatusCode::RANGE_NOT_SATISFIABLE)
                .header(header::ACCEPT_RANGES, "bytes")
                .header(header::CONTENT_RANGE, format!("bytes */{total_len}"))
                .body(Body::empty())
                .map_err(|e| {
                    ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "file_handlers")
                });
        };

        let range_len = end - start + 1;
        file.seek(std::io::SeekFrom::Start(start))
            .await
            .map_err(|e| {
                ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "file_handlers")
            })?;
        let limited = file.take(range_len);
        let inner_stream = ReaderStream::new(limited);
        let stream = futures::stream::unfold(
            (inner_stream, cleanup_guard),
            |(mut inner, guard)| async move {
                match inner.next().await {
                    Some(item) => Some((item, (inner, guard))),
                    None => {
                        drop(inner);
                        drop(guard);
                        None
                    }
                }
            },
        );
        return axum::http::Response::builder()
            .status(StatusCode::PARTIAL_CONTENT)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .header(header::CONTENT_DISPOSITION, content_disposition)
            .header(header::ACCEPT_RANGES, "bytes")
            .header(
                header::CONTENT_RANGE,
                format!("bytes {start}-{end}/{total_len}"),
            )
            .header(header::CONTENT_LENGTH, range_len.to_string())
            .body(Body::from_stream(stream))
            .map_err(|e| {
                ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "file_handlers")
            });
    }

    let inner_stream = ReaderStream::new(file);
    let stream = futures::stream::unfold(
        (inner_stream, cleanup_guard),
        |(mut inner, guard)| async move {
            match inner.next().await {
                Some(item) => Some((item, (inner, guard))),
                None => {
                    drop(inner);
                    drop(guard);
                    None
                }
            }
        },
    );
    axum::http::Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CONTENT_DISPOSITION, content_disposition)
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::CONTENT_LENGTH, total_len.to_string())
        .body(Body::from_stream(stream))
        .map_err(|e| ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "file_handlers"))
}
