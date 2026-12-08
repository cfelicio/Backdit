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
    let contents = Some(build_systemd_unit(&exe_path, config_dir.as_deref())?);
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

/// Quote a single argument for a systemd `ExecStart=` double-quoted token, rejecting control/newline
/// characters and escaping `\`, `"`, and `%` specifiers.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
fn systemd_exec_quote(input: &str) -> anyhow::Result<String> {
    if input.chars().any(|c| matches!(c, '\0' | '\r' | '\n')) {
        anyhow::bail!("Systemd ExecStart path contains forbidden control or newline characters");
    }
    let mut out = String::with_capacity(input.len() + 2);
    out.push('"');
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str(r"\\"),
            '"' => out.push_str(r#"\""#),
            '%' => out.push_str("%%"),
            _ => out.push(ch),
        }
    }
    out.push('"');
    Ok(out)
}

#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
fn build_systemd_unit(
    exe_path: &std::path::Path,
    config_dir: Option<&std::path::Path>,
) -> anyhow::Result<String> {
    let mut exec_line = format!(
        "{} daemon",
        systemd_exec_quote(&exe_path.to_string_lossy())?
    );
    if let Some(cfg) = config_dir {
        exec_line.push_str(&format!(
            " --config-dir {}",
            systemd_exec_quote(&cfg.to_string_lossy())?
        ));
    }
    Ok(format!(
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
}

#[cfg(test)]
mod systemd_tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn systemd_unit_escapes_specifiers_quotes_backslashes_and_rejects_newlines() {
        let unit = build_systemd_unit(
            Path::new(r#"/opt/backdit/%h/bin/"backdit""#),
            Some(Path::new(r"/etc/backdit\cfg%i")),
        )
        .unwrap();
        assert!(unit.contains(
            r#"ExecStart="/opt/backdit/%%h/bin/\"backdit\"" daemon --config-dir "/etc/backdit\\cfg%%i""#
        ));
        assert!(build_systemd_unit(Path::new("/opt/backdit\nExecStart=/bin/sh"), None).is_err());
        assert!(
            build_systemd_unit(
                Path::new("/usr/bin/backdit"),
                Some(Path::new("/etc/backdit\r\nUser=root"))
            )
            .is_err()
        );
    }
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
