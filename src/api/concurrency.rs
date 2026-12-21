//! Route-class API concurrency isolation (Phase 12).
//!
//! Master Plan reference: §34.
//!
//! Distinguishes cheap control/status routes from expensive data/transfer routes.
//! Prevents GUI polling from starving active transfers, and prevents active transfers
//! from starving health/status operations.

use axum::{
    body::Body,
    extract::Request,
    http::StatusCode,
    middleware::Next,
    response::{IntoResponse, Response},
};
use std::sync::Arc;
use tokio::sync::Semaphore;

/// Route-class permit manager ensuring GUI polling and health/status checks
/// are never starved by high-volume file transfers (Master Plan §34).
#[derive(Clone)]
pub struct RouteClassConcurrency {
    /// Control and status routes (/status, /health, /config, /system/*).
    pub control_permits: Arc<Semaphore>,
    /// Data transfer routes (/files/upload-local, /files/*/download*, /transfers/*).
    pub transfer_permits: Arc<Semaphore>,
    /// General API routes (/files, /peers, etc.).
    pub general_permits: Arc<Semaphore>,
}

impl Default for RouteClassConcurrency {
    fn default() -> Self {
        Self::new(32, 8, 16)
    }
}

impl RouteClassConcurrency {
    pub fn new(control: usize, transfer: usize, general: usize) -> Self {
        Self {
            control_permits: Arc::new(Semaphore::new(control)),
            transfer_permits: Arc::new(Semaphore::new(transfer)),
            general_permits: Arc::new(Semaphore::new(general)),
        }
    }

    /// Selects the appropriate semaphore based on route path.
    pub fn classify_path(&self, path: &str) -> Arc<Semaphore> {
        if path.starts_with("/api/v1/status")
            || path.starts_with("/api/v1/config")
            || path.starts_with("/api/v1/system")
            || path.starts_with("/api/v1/gc/metrics")
            || path.starts_with("/api/v1/shutdown")
        {
            self.control_permits.clone()
        } else if path.starts_with("/api/v1/files/upload")
            || path.ends_with("/download")
            || path.ends_with("/download-local")
            || path.starts_with("/api/v1/transfers")
        {
            self.transfer_permits.clone()
        } else {
            self.general_permits.clone()
        }
    }
}

/// Middleware that acquires a permit from the route's dedicated class pool before dispatch.
pub async fn route_concurrency_middleware(
    concurrency: RouteClassConcurrency,
    req: Request<Body>,
    next: Next,
) -> Response {
    let path = req.uri().path().to_string();
    let semaphore = concurrency.classify_path(&path);

    let Ok(Ok(_permit)) =
        tokio::time::timeout(std::time::Duration::from_secs(5), semaphore.acquire()).await
    else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "Server concurrency limit saturated",
        )
            .into_response();
    };

    next.run(req).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_route_classification() {
        let concurrency = RouteClassConcurrency::new(32, 8, 16);

        // Control routes
        assert_eq!(
            concurrency
                .classify_path("/api/v1/status")
                .available_permits(),
            32
        );
        assert_eq!(
            concurrency
                .classify_path("/api/v1/config/status")
                .available_permits(),
            32
        );

        // Transfer routes
        assert_eq!(
            concurrency
                .classify_path("/api/v1/files/upload-local")
                .available_permits(),
            8
        );
        assert_eq!(
            concurrency
                .classify_path("/api/v1/files/123/download")
                .available_permits(),
            8
        );

        // General routes
        assert_eq!(
            concurrency
                .classify_path("/api/v1/files")
                .available_permits(),
            16
        );
    }
}
