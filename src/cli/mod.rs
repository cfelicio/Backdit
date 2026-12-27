//! CLI module for Backdit.
//!
//! This module contains all command-line interface logic including:
//! - Init wizard for first-time setup
//! - Daemon startup and management
//! - File commands (put/get/repair)
//! - OS service management

mod autostart;
mod daemon;
mod daemon_delegate;
mod file_commands;
mod helpers;
mod init;
mod node;
mod recover;
mod recovery_cmd;
mod service;
mod status_cmd;
mod web;
mod wipe;

use std::path::PathBuf;

use clap::{Parser, Subcommand};

// ============================================================================
// CLI Definition
// ============================================================================

#[derive(Parser)]
#[command(
    name = "backdit",
    version = env!("CARGO_PKG_VERSION"),
    about = "Backdit: Encrypted, tokenless P2P offsite backup storage daemon",
    long_about = "Encrypted, tokenless peer-to-peer offsite backup storage daemon built with Rust.\n\n\
                  Use 'backdit init' to set up your node for the first time.\n\
                  Use 'backdit daemon' to start the node.\n\
                  Use 'backdit web' to open the embedded Web UI.\n\
                  Use 'backdit put/get' to upload/download files."
)]
pub(crate) struct Cli {
    /// Override the configuration directory path (disables portable auto-detection).
    #[arg(long, global = true, value_name = "DIR")]
    pub(crate) config_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize Backdit (first-time setup wizard)
    Init {
        /// Run without prompts (intended for containers/headless automation).
        ///
        /// IMPORTANT: When enabled, Backdit will generate a new recovery phrase and write it
        /// to stdout (if `--print-mnemonic`) and to `${BACKDIT_CONFIG_DIR}/recovery_words.txt`.
        #[arg(long)]
        non_interactive: bool,

        /// Required acknowledgement for non-interactive init.
        ///
        /// This confirms you understand the generated recovery words are the ONLY way to
        /// recover this node if the metadata/config volume is lost.
        #[arg(long)]
        accept_recovery_words_risk: bool,

        /// Where Backdit will store metadata DB + logs (and, by default, config/token).
        #[arg(long)]
        data_dir: Option<PathBuf>,

        /// Where Backdit will store hosted shards.
        #[arg(long)]
        chunks_dir: Option<PathBuf>,

        /// Storage quota offered to the network.
        #[arg(long)]
        quota_gb: Option<u64>,

        /// P2P port to listen on.
        #[arg(long)]
        port: Option<u16>,

        /// Print recovery words to stdout (in addition to writing to the config directory).
        #[arg(long)]
        print_mnemonic: bool,
    },

    /// Recover an existing node from a 24-word recovery phrase (headless-friendly).
    Recover {
        /// 24-word recovery phrase as a single space-delimited string.
        #[arg(long, conflicts_with = "mnemonic_file")]
        mnemonic: Option<String>,

        /// Path to a file containing the 24-word recovery phrase (space or newline delimited).
        #[arg(long, value_name = "PATH", conflicts_with = "mnemonic")]
        mnemonic_file: Option<PathBuf>,

        /// Where Backdit will store metadata DB + logs.
        #[arg(long)]
        data_dir: Option<PathBuf>,

        /// Where Backdit will store hosted shards.
        #[arg(long)]
        chunks_dir: Option<PathBuf>,

        /// Storage quota offered to the network.
        #[arg(long)]
        quota_gb: Option<u64>,

        /// P2P port to listen on.
        #[arg(long)]
        port: Option<u16>,
    },

    /// Start the Backdit daemon
    Daemon {
        /// Disable the embedded Web UI HTTP server routes (API-only mode).
        #[arg(long)]
        no_web_ui: bool,

        /// Open the embedded Web UI in the default browser after startup.
        #[arg(long)]
        open: bool,

        /// Detach and run silently in the background with no console window (Windows).
        #[arg(long)]
        background: bool,

        /// Disable the desktop system tray icon (Windows).
        #[arg(long)]
        no_tray: bool,
    },

    /// Open the embedded Backdit Web UI in the default browser
    Web {
        /// Local API/Web UI port (defaults to BACKDIT_API_PORT or 9011)
        #[arg(long)]
        port: Option<u16>,
    },

    /// Show node status, connectivity, hosted storage, and economic runway
    Status,

    /// Manage OS service (install/uninstall)
    Service {
        #[command(subcommand)]
        action: ServiceAction,
    },

    /// Upload a file to the network
    Put {
        /// Path to the file to upload
        file: PathBuf,

        /// Direct mode: bypass the HTTP daemon and stream directly to the network
        /// in-process. Fails while a daemon holds the metadata database; without this
        /// flag the upload is delegated to the running daemon.
        #[arg(long, short = 'd')]
        direct: bool,
    },

    /// Download a file from the network
    Get {
        /// File ID (UUID) returned from 'put' command
        file_id: String,

        /// Output path for the downloaded file
        output: PathBuf,

        /// Direct mode: restore in-process instead of through the running daemon.
        #[arg(long, short = 'd')]
        direct: bool,
    },

    /// Repair a file by reconstructing missing shards
    Repair {
        /// File ID (UUID) to repair
        file_id: String,

        /// Direct mode: repair in-process instead of through the running daemon.
        #[arg(long, short = 'd')]
        direct: bool,
    },

    /// Manage autostart (run daemon on login)
    Autostart {
        #[command(subcommand)]
        action: AutostartAction,
    },

    /// Disaster recovery capsule operations (export, restore)
    Recovery {
        #[command(subcommand)]
        action: recovery_cmd::RecoveryAction,
    },

    /// Manage backed-up files (delete)
    File {
        #[command(subcommand)]
        action: file_commands::FileAction,
    },

    /// Wipe Backdit local data (intended for uninstall/troubleshooting)
    #[command(hide = true)]
    WipeData {
        #[command(flatten)]
        args: wipe::WipeArgs,
    },
}

#[derive(Subcommand)]
enum ServiceAction {
    /// Install Backdit as an OS service
    Install,
    /// Uninstall Backdit OS service
    Uninstall,
}

#[derive(Subcommand)]
enum AutostartAction {
    /// Enable autostart (daemon runs on login)
    Enable,
    /// Disable autostart
    Disable,
    /// Show autostart status
    Status,
}

// ============================================================================
// Entry Point
// ============================================================================

pub(crate) enum ParsedAction {
    #[cfg(target_os = "windows")]
    WindowsDoubleClick,
    Command(Box<Cli>),
}

/// Parse CLI arguments before initializing file logging so `--version`, `--help`,
/// and invalid invocations exit cleanly without creating `logs/` or polluting stdout.
pub(crate) fn parse_args() -> ParsedAction {
    #[cfg(target_os = "windows")]
    if std::env::args_os().len() <= 1 && daemon::is_windows_double_click() {
        return ParsedAction::WindowsDoubleClick;
    }

    ParsedAction::Command(Box::new(Cli::parse()))
}

/// Execute the already-parsed CLI action.
pub(crate) fn execute(action: ParsedAction) -> anyhow::Result<()> {
    let cli = match action {
        #[cfg(target_os = "windows")]
        ParsedAction::WindowsDoubleClick => return daemon::handle_windows_double_click(),
        ParsedAction::Command(cli) => *cli,
    };

    if let Some(config_dir) = cli.config_dir {
        backdit::paths::set_cli_config_dir(config_dir)?;
    }

    match cli.command {
        Commands::Init {
            non_interactive,
            accept_recovery_words_risk,
            data_dir,
            chunks_dir,
            quota_gb,
            port,
            print_mnemonic,
        } => init::run_init(
            non_interactive,
            accept_recovery_words_risk,
            data_dir,
            chunks_dir,
            quota_gb,
            port,
            print_mnemonic,
        ),
        Commands::Recover {
            mnemonic,
            mnemonic_file,
            data_dir,
            chunks_dir,
            quota_gb,
            port,
        } => recover::run_recover(
            mnemonic,
            mnemonic_file,
            data_dir,
            chunks_dir,
            quota_gb,
            port,
        ),
        Commands::Daemon {
            no_web_ui,
            open,
            background,
            no_tray,
        } => daemon::run_daemon(no_web_ui, open, background, no_tray),
        Commands::Web { port } => web::run_web(port),
        Commands::Status => status_cmd::run_status(),
        Commands::Service { action } => match action {
            ServiceAction::Install => service::install_service(),
            ServiceAction::Uninstall => service::uninstall_service(),
        },
        Commands::Put { file, direct } => file_commands::run_put(file, direct),
        Commands::Get {
            file_id,
            output,
            direct,
        } => file_commands::run_get(file_id, output, direct),
        Commands::Repair { file_id, direct } => file_commands::run_repair(file_id, direct),
        Commands::Autostart { action } => match action {
            AutostartAction::Enable => autostart::enable_autostart(),
            AutostartAction::Disable => autostart::disable_autostart(),
            AutostartAction::Status => autostart::show_status(),
        },
        Commands::Recovery { action } => recovery_cmd::run_recovery(action),
        Commands::File { action } => file_commands::run_file_action(action),
        Commands::WipeData { args } => wipe::run_wipe(args),
    }
}
