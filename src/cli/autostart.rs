//! Autostart management for the daemon CLI.

/// Enable autostart for the daemon.
pub fn enable_autostart() -> anyhow::Result<()> {
    backdit::autostart::enable_autostart()
}

/// Disable autostart for the daemon.
pub fn disable_autostart() -> anyhow::Result<()> {
    backdit::autostart::disable_autostart()
}

/// Show autostart status.
pub fn show_status() -> anyhow::Result<()> {
    let status = backdit::autostart::status()?;
    if !status.supported {
        tracing::info!("Autostart is UNSUPPORTED in this environment");
    } else if status.enabled {
        tracing::info!("Autostart is ENABLED");
    } else {
        tracing::info!("Autostart is DISABLED");
    }
    Ok(())
}
