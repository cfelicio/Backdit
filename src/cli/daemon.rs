//! Daemon startup, Windows background detach, desktop system tray, and init server.

use backdit::config::{self, BackditConfig, NetworkProfile};
use backdit::identity;
use fs2::FileExt;
use std::path::PathBuf;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

use super::node::run_node_with_tray;

#[derive(Clone, Default)]
pub(super) struct DesktopTray {
    #[cfg(target_os = "windows")]
    inner: Option<Arc<backdit::tray::TrayHandle>>,
}

impl DesktopTray {
    pub(super) fn none() -> Self {
        Self::default()
    }

    pub(super) fn is_active(&self) -> bool {
        #[cfg(target_os = "windows")]
        {
            self.inner.is_some()
        }
        #[cfg(not(target_os = "windows"))]
        {
            false
        }
    }

    pub(super) fn spawn(
        api_port: u16,
        logs_dir: PathBuf,
        status_label: &str,
        launch_codes: Option<backdit::api::LaunchCodeStore>,
        cancel: CancellationToken,
    ) -> Self {
        #[cfg(target_os = "windows")]
        {
            Self {
                inner: backdit::tray::TrayHandle::spawn(
                    api_port,
                    logs_dir,
                    status_label,
                    launch_codes,
                    cancel,
                )
                .map(Arc::new),
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = (api_port, logs_dir, status_label, launch_codes, cancel);
            Self {}
        }
    }

    pub(super) fn update_state(
        &self,
        api_port: u16,
        status_label: impl Into<String>,
        launch_codes: Option<backdit::api::LaunchCodeStore>,
        cancel: CancellationToken,
    ) {
        #[cfg(target_os = "windows")]
        if let Some(ref handle) = self.inner {
            handle.update_state(api_port, status_label, launch_codes, cancel);
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = (api_port, status_label.into(), launch_codes, cancel);
        }
    }

    pub(super) fn shutdown(&mut self) {
        #[cfg(target_os = "windows")]
        if let Some(handle) = self.inner.take()
            && let Ok(mut owned) = Arc::try_unwrap(handle)
        {
            owned.shutdown();
        }
    }
}

// =============================================================================
// Windows Console Detection, Parent Inspection & Background Detach
// =============================================================================

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
#[cfg(target_os = "windows")]
const DETACHED_PROCESS: u32 = 0x0000_0008;

/// Returns true when the process owns a standalone console (or is detached), such as when
/// double-clicked in Windows Explorer or started via Registry autostart rather than an active shell.
#[cfg(target_os = "windows")]
pub fn has_standalone_console() -> bool {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetConsoleProcessList(list: *mut u32, count: u32) -> u32;
    }

    let mut pids = [0u32; 2];
    // SAFETY: `pids` is a valid writable 2-element u32 buffer.
    let count = unsafe { GetConsoleProcessList(pids.as_mut_ptr(), 2) };
    count <= 1
}

#[cfg(target_os = "windows")]
fn parent_process_name() -> Option<String> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };

    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE || snapshot.is_null() {
        return None;
    }

    let current_pid = std::process::id();
    let mut parent_pid: Option<u32> = None;

    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

    if unsafe { Process32FirstW(snapshot, &mut entry) } != 0 {
        loop {
            if entry.th32ProcessID == current_pid {
                parent_pid = Some(entry.th32ParentProcessID);
                break;
            }
            if unsafe { Process32NextW(snapshot, &mut entry) } == 0 {
                break;
            }
        }
    }

    let mut parent_name = None;
    if let Some(ppid) = parent_pid
        && ppid != 0
    {
        let mut parent_entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
        parent_entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if unsafe { Process32FirstW(snapshot, &mut parent_entry) } != 0 {
            loop {
                if parent_entry.th32ProcessID == ppid {
                    let len = parent_entry
                        .szExeFile
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(parent_entry.szExeFile.len());
                    parent_name = Some(String::from_utf16_lossy(&parent_entry.szExeFile[..len]));
                    break;
                }
                if unsafe { Process32NextW(snapshot, &mut parent_entry) } == 0 {
                    break;
                }
            }
        }
    }

    unsafe {
        let _ = CloseHandle(snapshot);
    }
    parent_name
}

#[cfg(target_os = "windows")]
fn is_windows_service_session() -> bool {
    use windows_sys::Win32::System::Threading::GetCurrentProcessId;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn ProcessIdToSessionId(dw_process_id: u32, p_session_id: *mut u32) -> i32;
    }

    let mut session_id: u32 = 1;
    let in_session_zero = unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session_id) }
        != 0
        && session_id == 0;
    if in_session_zero {
        return true;
    }
    parent_process_name().is_some_and(|name| name.eq_ignore_ascii_case("services.exe"))
}

#[cfg(not(target_os = "windows"))]
fn is_windows_service_session() -> bool {
    false
}

/// Returns true when launched with zero arguments by a desktop shell (e.g., Explorer double-click)
/// rather than an interactive terminal (`cmd.exe`, `powershell.exe`, `pwsh.exe`, `WindowsTerminal.exe`, etc.).
#[cfg(target_os = "windows")]
pub fn is_windows_double_click() -> bool {
    if is_windows_service_session() {
        return false;
    }
    if let Some(parent) = parent_process_name() {
        let lower = parent.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "cmd.exe"
                | "powershell.exe"
                | "pwsh.exe"
                | "bash.exe"
                | "sh.exe"
                | "zsh.exe"
                | "fish.exe"
                | "nu.exe"
                | "nushell.exe"
                | "windowsterminal.exe"
                | "wt.exe"
                | "openconsole.exe"
                | "mintty.exe"
                | "wezterm-gui.exe"
                | "alacritty.exe"
                | "cargo.exe"
                | "services.exe"
        ) {
            return false;
        }
        if matches!(
            lower.as_str(),
            "explorer.exe" | "startmenuexperiencehost.exe" | "searchhost.exe"
        ) {
            return true;
        }
    }
    has_standalone_console()
}

/// Hide the console window on Windows unless `BACKDIT_SHOW_CONSOLE` is set.
#[cfg(target_os = "windows")]
fn hide_console_window() {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetConsoleWindow() -> *mut std::ffi::c_void;
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn ShowWindow(hwnd: *mut std::ffi::c_void, cmd: i32) -> i32;
    }

    const SW_HIDE: i32 = 0;

    if std::env::var_os("BACKDIT_SHOW_CONSOLE").is_none() {
        unsafe {
            let console = GetConsoleWindow();
            if !console.is_null() {
                ShowWindow(console, SW_HIDE);
            }
        }
    }
}

#[cfg(target_os = "windows")]
fn spawn_detached_daemon<I, S>(args: I) -> anyhow::Result<()>
where
    I: IntoIterator<Item = S>,
    S: AsRef<std::ffi::OsStr>,
{
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};

    let exe = std::env::current_exe()?;
    Command::new(exe)
        .args(args)
        .env("BACKDIT_DETACHED", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(DETACHED_PROCESS | CREATE_NO_WINDOW)
        .spawn()?;
    Ok(())
}

/// Handle zero-arg Windows Explorer double-click:
/// - If daemon is already running (`daemon.lock` held), open Web UI in browser with fresh `#code=` and exit 0.
/// - Otherwise respawn cleanly detached (`daemon --background --open`) with no console window and exit 0.
#[cfg(target_os = "windows")]
pub fn handle_windows_double_click() -> anyhow::Result<()> {
    hide_console_window();

    let directory = backdit::paths::try_config_dir()?;
    std::fs::create_dir_all(&directory)?;
    let lock_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(directory.join("daemon.lock"))?;
    if lock_file.try_lock_exclusive().is_err() {
        return super::web::run_web(None);
    }
    drop(lock_file);

    spawn_detached_daemon(["daemon", "--background", "--open"])
}

// =============================================================================
// Daemon Entry Point
// =============================================================================

/// Run the daemon (main entry point after init).
pub fn run_daemon(
    no_web_ui: bool,
    open: bool,
    background: bool,
    no_tray: bool,
) -> anyhow::Result<()> {
    #[cfg(target_os = "windows")]
    if background
        && std::env::var_os("BACKDIT_DETACHED").is_none()
        && std::env::var_os("BACKDIT_SHOW_CONSOLE").is_none()
        && !is_windows_service_session()
    {
        spawn_detached_daemon(std::env::args_os().skip(1))?;
        return Ok(());
    }

    #[cfg(target_os = "windows")]
    if background || (cfg!(not(debug_assertions)) && has_standalone_console()) {
        hide_console_window();
    }
    #[cfg(not(target_os = "windows"))]
    let _ = background;

    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        "Backdit daemon starting"
    );

    // Self-integrity check (logs executable hash for operator visibility).
    let _ = backdit::security::log_self_integrity_snapshot();

    let directory = backdit::paths::try_config_dir()?;
    std::fs::create_dir_all(&directory)?;
    let daemon_lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(directory.join("daemon.lock"))?;
    match daemon_lock.try_lock_exclusive() {
        Ok(()) => {}
        Err(_) if open => {
            tracing::info!("Backdit daemon is already running; opening Web UI");
            return super::web::run_web(None);
        }
        Err(_) => {
            return Err(anyhow::anyhow!(
                "A daemon already owns this configuration directory"
            ));
        }
    }

    let mut opened_browser = false;
    let logs_dir = backdit::paths::try_logs_dir().unwrap_or_else(|_| directory.clone());
    let tray_allowed = cfg!(target_os = "windows")
        && !no_tray
        && !no_web_ui
        && !is_windows_service_session()
        && backdit::api::resolve_web_ui_source(None, no_web_ui).is_enabled();
    let daemon_cancel = CancellationToken::new();
    let mut tray = DesktopTray::none();

    // Check if node is already initialized
    let is_initialized = BackditConfig::try_default_config_path()
        .map(|p| p.exists())
        .unwrap_or(false);

    if !is_initialized {
        let config_path_dbg = BackditConfig::try_default_config_path().ok();
        tracing::info!(
            config_path = %config_path_dbg.as_ref().map(|p| p.display().to_string()).unwrap_or_else(|| "<unavailable>".to_string()),
            "Not initialized; waiting for initialization via Web UI or CLI"
        );

        if tray_allowed {
            tray = DesktopTray::spawn(
                backdit::api::configured_api_port(),
                logs_dir.clone(),
                "Setup required (click to open)",
                None,
                daemon_cancel.clone(),
            );
        }

        // Run init API server and wait for initialization
        let rt = tokio::runtime::Runtime::new()?;
        rt.block_on(async {
            run_init_server(no_web_ui, open, &tray, daemon_cancel.clone()).await
        })?;
        if daemon_cancel.is_cancelled() {
            tray.shutdown();
            return Ok(());
        }
        if open && backdit::api::resolve_web_ui_source(None, no_web_ui).is_enabled() {
            opened_browser = true;
        }

        // After init server exits, continue to start full node
        tracing::info!("Initialization complete; starting full node");
    }

    // Load configuration (should exist now)
    let config = match BackditConfig::load() {
        Ok(c) => c,
        Err(config::ConfigError::NotFound { path }) => {
            tracing::error!(path = %path.display(), "Configuration not found");
            tracing::error!("Run 'backdit init' to set up your node first");
            tray.shutdown();
            return Err(config::ConfigError::NotFound { path }.into());
        }
        Err(e) => {
            tray.shutdown();
            return Err(e.into());
        }
    };

    if config.network.profile == NetworkProfile::Bootstrap {
        tray.shutdown();
    } else if !tray.is_active()
        && tray_allowed
        && backdit::api::resolve_web_ui_source(Some(&config), no_web_ui).is_enabled()
    {
        tray = DesktopTray::spawn(
            backdit::api::configured_api_port_for(Some(&config)),
            logs_dir,
            "Starting node...",
            None,
            daemon_cancel.clone(),
        );
    }

    let identity_path = backdit::paths::try_identity_bundle_path()?;
    let mut bundle = identity::IdentityBundle::load(&identity_path)?;
    backdit::init::validate_storage_account(&config, &bundle)?;
    let now = backdit::common::time::unix_timestamp()?;
    if now >= bundle.certificate().expires_at {
        bundle.renew_device_certificate(now)?;
        bundle.save(&identity_path)?;
    }
    bundle.certificate().authorize(
        bundle.account().account_id(),
        bundle.device_keypair().public().to_peer_id(),
        now,
        &[],
    )?;
    tracing::info!(peer_id = %bundle.device_keypair().public().to_peer_id(),
        account_id = %bundle.account().account_id(), "Authorized device");

    tracing::info!(port = config.network.port, "Listening port");
    tracing::info!(storage_gb = config.storage.max_capacity_gb, "Storage quota");
    tracing::info!("Starting network (Ctrl+C to stop)");

    // Create tokio runtime and run the node
    let rt = tokio::runtime::Runtime::new()?;
    let run_result = rt.block_on(async {
        run_node_with_tray(
            config,
            Arc::new(bundle),
            no_web_ui,
            open && !opened_browser,
            daemon_cancel,
            tray.clone(),
        )
        .await
    });
    tray.shutdown();
    run_result
}

/// Bind before issuing an ephemeral setup credential; gracefully drain the
/// successful request before handing the same port to the initialized API.
async fn run_init_server(
    no_web_ui: bool,
    open: bool,
    tray: &DesktopTray,
    external_cancel: CancellationToken,
) -> anyhow::Result<()> {
    use backdit::api::{
        InitApi, configured_api_bind_ip, configured_api_port, resolve_web_ui_source,
    };
    let api_port = configured_api_port();
    let bind_ip = configured_api_bind_ip();
    let listener =
        tokio::net::TcpListener::bind(std::net::SocketAddr::from((bind_ip, api_port))).await?;
    let directory = backdit::paths::try_config_dir()?;
    let setup = InitApi::new(directory.clone())?;
    let done = setup.shutdown_token();
    tray.update_state(
        api_port,
        format!("Setup on 127.0.0.1:{api_port}"),
        Some(setup.launch_codes()),
        external_cancel.clone(),
    );
    let web_ui_source = resolve_web_ui_source(None, no_web_ui);
    if web_ui_source.is_enabled() {
        if open {
            let code = setup.issue_launch_code();
            let _ = super::web::open_web_with_launch_code(api_port, &code, &directory);
        } else {
            super::web::log_web_ui_access_hint(api_port, &directory);
        }
    }
    let router = setup.router_with_web_ui(web_ui_source);
    let shutdown = async move {
        tokio::select! {
            _ = done.cancelled() => {},
            _ = external_cancel.cancelled() => {},
            _ = tokio::signal::ctrl_c() => {
                external_cancel.cancel();
            },
            _ = async {
                loop {
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                    if directory.join("config.toml").exists() && directory.join("identity.bundle").exists() { break; }
                }
            } => {},
        }
        setup.complete();
    };
    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown)
        .await?;
    Ok(())
}
