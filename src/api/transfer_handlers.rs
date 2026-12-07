//! Transfer progress API handler.

use std::sync::Arc;

use axum::{extract::Path, extract::State, http::StatusCode, response::Json};

use uuid::Uuid;

use crate::metadata::{TransferDirection as TDir, TransferStatus as TStatus};

use super::error::ApiError;
use super::state::ApiState;
use super::types::*;

/// Resume the existing source-bound placement intent, without allocating new IDs.
pub async fn resume_transfer(
    State(state): State<Arc<ApiState>>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let id = Uuid::parse_str(&id)
        .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "Invalid transfer id"))?;
    let transfer = state
        .db
        .get_transfer(&id)
        .map_err(|e| {
            ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "resume_transfer")
        })?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "Transfer not found"))?;
    if transfer.direction != TDir::Upload
        || !matches!(transfer.status, TStatus::Paused | TStatus::InProgress)
    {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "Transfer cannot be resumed",
        ));
    }
    let controller = super::owner_uploads::controller(&state).await?;
    let file = super::owner_uploads::resume(&state, controller.clone(), transfer).await?;
    let files = controller.pack_result_files(file).await.map_err(|e| {
        ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "resume_result")
    })?;
    Ok(Json(
        serde_json::json!({"success":true,"file_id":files.first(),"file_ids":files,"message":"Backup completed"}),
    ))
}

/// List active transfers for progress UI.
///
/// GET /api/v1/transfers
///
/// Returns all active (in-progress and recent completed/failed) transfers
/// for display in the GUI progress panel.
pub async fn list_transfers(
    State(state): State<Arc<ApiState>>,
) -> Result<Json<Vec<TransferInfo>>, ApiError> {
    let transfers = state.db.list_all_transfers().map_err(|e| {
        ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "transfer_handlers")
    })?;

    let now = crate::common::time::unix_timestamp().map_err(|e| {
        ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "transfer_handlers")
    })?;

    let controller = state.controller.read().await.clone();

    // Filter transfers for the UI:
    // - InProgress/Paused: always
    // - Failed: always (until explicitly dismissed by the user)
    // - Completed: recent only (avoid clutter)
    let recent_cutoff = now.saturating_sub(300);
    let transfer_infos: Vec<TransferInfo> = transfers
        .into_iter()
        .filter(|t| {
            t.status == TStatus::InProgress
                || t.status == TStatus::Paused
                || t.status == TStatus::Failed
                || (t.status == TStatus::Completed && t.updated_at >= recent_cutoff)
        })
        .map(|mut t| {
            if t.status == TStatus::InProgress
                && t.direction == TDir::Upload
                && let Some(live_bytes) =
                    controller.as_ref().and_then(|c| c.live_upload_bytes(&t.id))
            {
                t.bytes_transferred = t.bytes_transferred.max(live_bytes).min(t.file_size);
            }
            let file_name = t.file_name.clone();
            let error = t.error.clone();
            TransferInfo {
                id: t.id.to_string(),
                file_id: t.file_id.map(|id| id.to_string()),
                direction: match t.direction {
                    TDir::Upload => "upload".to_string(),
                    TDir::Download => "download".to_string(),
                },
                status: match t.status {
                    TStatus::InProgress => "in_progress".to_string(),
                    TStatus::Paused => "paused".to_string(),
                    TStatus::Completed => "completed".to_string(),
                    TStatus::Failed => "failed".to_string(),
                },
                file_name,
                file_size: t.file_size,
                bytes_transferred: t.bytes_transferred,
                percent_complete: t.percent_complete(),
                chunks_completed: t.chunks_completed,
                total_chunks: t.total_chunks,
                eta_seconds: t.eta_seconds(now),
                started_at: t.started_at,
                error,
                has_retained_source: t.source_path.is_some(),
            }
        })
        .collect();

    Ok(Json(transfer_infos))
}

/// Delete (dismiss) a completed/failed transfer or cancel an active/paused transfer.
///
/// DELETE /api/v1/transfers/{id}
///
/// Completed and failed transfers are removed from the transfer log. Paused or
/// in-progress uploads trigger authenticated remote shard cleanup for any partial
/// backup data before removing the transfer entry.
pub async fn delete_transfer(
    State(state): State<Arc<ApiState>>,
    Path(id): Path<String>,
) -> Result<Json<SimpleResponse>, ApiError> {
    let transfer_id = Uuid::parse_str(&id)
        .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "Invalid transfer id"))?;

    let transfer = state
        .db
        .get_transfer(&transfer_id)
        .map_err(|e| {
            ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "transfer_handlers")
        })?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "Transfer not found"))?;

    if matches!(transfer.status, TStatus::InProgress | TStatus::Paused) {
        let controller = super::owner_uploads::controller(&state).await?;
        controller.cancel_transfer(transfer_id).await.map_err(|e| {
            ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "cancel_transfer")
        })?;
        state.invalidate_summary_cache();
        return Ok(Json(SimpleResponse {
            success: true,
            message: "Transfer cancelled".into(),
        }));
    }

    state.db.delete_transfer(&transfer_id).map_err(|e| {
        ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "transfer_handlers")
    })?;

    Ok(Json(SimpleResponse {
        success: true,
        message: "Transfer dismissed".into(),
    }))
}
