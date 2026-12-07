//! OS service management.

#[cfg(windows)]
use service_manager as _;

#[cfg(not(windows))]
use std::ffi::OsString;

#[cfg(not(windows))]
use service_manager::{
    RestartPolicy, ServiceInstallCtx, ServiceLabel, ServiceManager, ServiceStartCtx,
    ServiceStopCtx, ServiceUninstallCtx,
};

#[cfg(not(windows))]
const SERVICE_LABEL: &str = "io.backdit.daemon";

#[cfg(windows)]
fn windows_service_unsupported_error() -> anyhow::Error {
    anyhow::anyhow!(
        "Windows SCM service installation is not supported in v0.1.0 because `backdit daemon` \
         does not implement the Windows Service Control Manager dispatcher.\n\
         Use `backdit autostart enable` instead to run Backdit automatically at login with \
         the silent system tray (`--background`), or `backdit autostart disable` to remove it."
    )
}

/// Install Backdit as an OS service.
#[cfg(windows)]
pub fn install_service() -> anyhow::Result<()> {
    Err(windows_service_unsupported_error())
}

/// Uninstall Backdit OS service.
#[cfg(windows)]
pub fn uninstall_service() -> anyhow::Result<()> {
    Err(windows_service_unsupported_error())
}

/// Install Backdit as an OS service.
#[cfg(not(windows))]
pub fn install_service() -> anyhow::Result<()> {
    tracing::info!("📦 Installing Backdit as a system service...");

    let manager = get_service_manager()?;
    let label: ServiceLabel = SERVICE_LABEL.parse()?;

    // Get the path to the current executable
    let exe_path = std::env::current_exe()?;
    let config_dir = backdit::paths::try_config_dir().ok();
    #[cfg(target_os = "linux")]
    let contents = {
        let mut exec_line = format!("\"{}\" daemon", exe_path.display());
        if let Some(ref cfg) = config_dir {
            exec_line.push_str(&format!(" --config-dir \"{}\"", cfg.display()));
        }
        Some(format!(
            "[Unit]\n\
             Description=Backdit P2P Backup Storage Daemon\n\
             After=network-online.target\n\
             Wants=network-online.target\n\n\
             [Service]\n\
             Type=simple\n\
             ExecStart={exec_line}\n\
             Restart=on-failure\n\
             RestartSec=5\n\
             LimitMEMLOCK=256M\n\n\
             [Install]\n\
             WantedBy=multi-user.target\n"
        ))
    };
    #[cfg(not(target_os = "linux"))]
    let contents = None;

    let mut args = vec![OsString::from("daemon")];
    if let Some(ref cfg) = config_dir {
        args.push(OsString::from("--config-dir"));
        args.push(cfg.as_os_str().to_os_string());
    }

    let ctx = ServiceInstallCtx {
        label: label.clone(),
        program: exe_path,
        args,
        contents,
        username: None,
        working_directory: None,
        environment: None,
        autostart: true,
        restart_policy: RestartPolicy::default(),
    };

    manager.install(ctx)?;

    tracing::info!("✅ Service installed successfully!");
    tracing::info!("");
    tracing::info!("   Service Label: {}", SERVICE_LABEL);
    tracing::info!("");

    // Try to start the service
    match manager.start(ServiceStartCtx { label }) {
        Ok(_) => tracing::info!("🚀 Service started!"),
        Err(e) => tracing::warn!("⚠️  Service installed but failed to start: {}", e),
    }

    Ok(())
}

/// Uninstall Backdit OS service.
#[cfg(not(windows))]
pub fn uninstall_service() -> anyhow::Result<()> {
    tracing::info!("🗑️  Uninstalling Backdit service...");

    let manager = get_service_manager()?;
    let label: ServiceLabel = SERVICE_LABEL.parse()?;

    // Stop the service first
    if manager
        .stop(ServiceStopCtx {
            label: label.clone(),
        })
        .is_ok()
    {
        tracing::info!("   Service stopped.");
    }

    manager.uninstall(ServiceUninstallCtx { label })?;

    tracing::info!("✅ Service uninstalled successfully!");

    Ok(())
}

#[cfg(not(windows))]
fn get_service_manager() -> anyhow::Result<Box<dyn ServiceManager>> {
    let manager = <dyn ServiceManager>::native()?;
    Ok(manager)
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn windows_service_commands_direct_users_to_autostart() {
        let install_err = install_service().expect_err("windows install should error cleanly");
        assert!(install_err.to_string().contains("backdit autostart enable"));

        let uninstall_err =
            uninstall_service().expect_err("windows uninstall should error cleanly");
        assert!(
            uninstall_err
                .to_string()
                .contains("backdit autostart disable")
        );
    }
}
