//! Backdit: A serverless, "Optimistic" P2P storage network.
//!
//! CLI Application with commands for initialization, daemon, and file operations.

#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

mod cli;

use backdit::config::BackditConfig;
use backdit::paths;

fn main() -> std::process::ExitCode {
    // Parse CLI arguments before initializing file logging so `--version`, `--help`,
    // and argument errors never create `logs/` on disk or pollute stdout.
    let action = cli::parse_args();
    if let cli::ParsedAction::Command(ref parsed) = action
        && let Some(ref config_dir) = parsed.config_dir
        && let Err(e) = paths::set_cli_config_dir(config_dir.clone())
    {
        eprintln!("Fatal: invalid --config-dir override: {e}");
        return std::process::ExitCode::FAILURE;
    }

    // Initialize tracing/logging with file output
    // Logs go to <exe_dir>/logs in Portable Mode or <data_dir>/logs otherwise.
    let log_dir = match paths::try_logs_dir() {
        Ok(p) => p,
        Err(e) => {
            eprintln!(
                "Fatal: could not determine Backdit log directory: {e}.\n\
Set BACKDIT_DATA_DIR to an absolute path to override."
            );
            return std::process::ExitCode::FAILURE;
        }
    };

    // Create log directory if it doesn't exist, failing cleanly with an actionable message
    // instead of panicking inside tracing-appender if permissions deny writes (e.g. Docker bind mount).
    if let Err(e) = std::fs::create_dir_all(&log_dir) {
        eprintln!(
            "Fatal: failed to create Backdit log directory '{}': {e}.\n\
Ensure the directory is writable by the current user (in Docker with a host bind mount, run: sudo chown -R 10001:10001 <host_dir>).",
            log_dir.display()
        );
        return std::process::ExitCode::FAILURE;
    }

    // Create rolling file appender (daily rotation) without panicking on I/O errors.
    let file_appender = match tracing_appender::rolling::Builder::new()
        .rotation(tracing_appender::rolling::Rotation::DAILY)
        .filename_prefix("backdit.log")
        .build(&log_dir)
    {
        Ok(appender) => appender,
        Err(e) => {
            eprintln!(
                "Fatal: failed to initialize Backdit log file in '{}': {e}.\n\
Ensure the directory is writable by the current user (in Docker with a host bind mount, run: sudo chown -R 10001:10001 <host_dir>).",
                log_dir.display()
            );
            return std::process::ExitCode::FAILURE;
        }
    };
    let (non_blocking, _guard) = tracing_appender::non_blocking(file_appender);

    // Set up subscriber that writes to both stdout and file.
    //
    // UX note: the stdout layer is intentionally kept message-only (no timestamps/levels)
    // so CLI output remains readable after switching commands from println!/eprintln! to tracing.
    use tracing_subscriber::prelude::*;
    let stdout_format = tracing_subscriber::fmt::format()
        .without_time()
        .with_level(false)
        .with_target(false)
        .with_source_location(false);

    let stdout_layer = tracing_subscriber::fmt::layer()
        .with_ansi(true)
        .event_format(stdout_format);
    let file_layer = tracing_subscriber::fmt::layer()
        .with_ansi(false)
        .with_writer(non_blocking);

    let env_filter = if std::env::var_os("RUST_LOG").is_some() {
        tracing_subscriber::EnvFilter::from_default_env()
    } else {
        let from_config = BackditConfig::load()
            .ok()
            .and_then(|c| c.log_level)
            .unwrap_or_else(|| "info".to_string());

        match from_config.parse::<tracing_subscriber::EnvFilter>() {
            Ok(f) => f,
            Err(e) => {
                eprintln!(
                    "Invalid log_level '{from_config}' in config (expected error|warn|info|debug|trace): {e}. Falling back to 'info'."
                );
                tracing_subscriber::EnvFilter::new("info")
            }
        }
    };

    tracing_subscriber::registry()
        .with(env_filter)
        .with(stdout_layer)
        .with(file_layer)
        .init();

    // Avoid logging a duplicate startup banner from the transient zero-arg Windows Explorer
    // launcher process that immediately respawns `backdit daemon --background --open`.
    let is_windows_launcher_respawn = cfg!(target_os = "windows")
        && std::env::args_os().len() <= 1
        && std::env::var_os("BACKDIT_DETACHED").is_none();
    if is_windows_launcher_respawn {
        tracing::debug!("📝 Logs written to: {}", log_dir.display());
    } else {
        tracing::info!("📝 Logs written to: {}", log_dir.display());
    }

    if let Err(e) = cli::execute(action) {
        // Use tracing so errors are recorded in the log file even when the CLI is run headless.
        tracing::error!("❌ Error: {}", e);
        return std::process::ExitCode::FAILURE;
    }

    std::process::ExitCode::SUCCESS
}
