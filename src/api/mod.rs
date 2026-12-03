//! API module: Local HTTP server for Headless/GUI control.
//!
//! Provides a REST API on localhost for:
//! - Node status and metrics
//! - File listing and management
//! - File upload/download

mod config_handlers;
mod file_handlers;
mod init_server;
mod misc_handlers;
mod owner_uploads;
mod peer_handlers;
mod server;
mod state;
mod transfer_handlers;
mod types;

pub mod auth;
pub mod concurrency;
pub mod local_client;

#[cfg(test)]
mod tests;

// Re-export public items for backward compatibility
pub use auth::{ApiToken, IssuedLaunchCode, LaunchCodeStore};
pub use init_server::InitApi;
pub use misc_handlers::sample_telemetry_gauge;
pub use server::{
    DEFAULT_API_PORT, WebUiSource, configured_api_bind_ip, configured_api_port,
    configured_api_port_for, create_router, create_router_with_source, create_router_with_web_ui,
    is_allowed_origin, resolve_web_ui_source, start_api_server, start_api_server_with_launch_codes,
    start_api_server_with_options,
};
pub use state::ApiState;
pub use types::*;

pub mod error;
mod error_contract;
