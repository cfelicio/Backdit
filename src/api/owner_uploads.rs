//! Owner-source handoff outlives the HTTP waiter; shutdown still joins the producer.
use super::{error::ApiError, state::ApiState};
use crate::controller::{Controller, ControllerError};
use axum::http::StatusCode;
use std::sync::Arc;
use uuid::Uuid;

pub(super) async fn controller(state: &ApiState) -> Result<Controller, ApiError> {
    state.controller.read().await.clone().ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "Controller not initialized",
        )
    })
}
pub(super) async fn resume(
    state: &Arc<ApiState>,
    controller: Controller,
    transfer: crate::metadata::TransferProgress,
) -> Result<Uuid, ApiError> {
    let path = transfer
        .source_path
        .as_ref()
        .ok_or_else(|| ApiError::new(StatusCode::CONFLICT, "Upload has no source"))?;
    let mut source = controller
        .upload_sources
        .acquire(std::path::Path::new(path))
        .await
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::WouldBlock {
                ApiError::new(StatusCode::CONFLICT, "Upload is already running")
            } else {
                staging_error(error)
            }
        })?;
    let task = state.workers.spawn(async move {
        let result = controller.resume_upload(transfer.id).await;
        if let Some(source) = source.as_mut()
            && let Err(error) = source.settle().await
        {
            tracing::warn!(%error, "Owner source retained after uncertain cleanup");
        }
        result
    });
    finish(task).await
}
async fn finish(
    task: tokio::task::JoinHandle<Result<Uuid, ControllerError>>,
) -> Result<Uuid, ApiError> {
    task.await
        .map_err(|e| ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "upload_worker"))?
        .map_err(|e| ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "owner_upload"))
}
pub(super) fn staging_error(error: std::io::Error) -> ApiError {
    if error.kind() == std::io::ErrorKind::WouldBlock {
        ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "Owner staging is full; resume existing uploads",
        )
    } else {
        ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, error, "owner_staging")
    }
}
