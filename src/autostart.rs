//! Cross-platform OS autostart management for the Backdit daemon.

use std::path::{Path, PathBuf};

#[allow(dead_code)]
const APP_NAME: &str = "Backdit";

/// Return true when running inside a container environment where OS login autostart
/// does not apply.
pub fn is_container_env() -> bool {
    is_container_env_with(
        |key| std::env::var(key).ok(),
        |path| Path::new(path).exists(),
    )
}

fn is_container_env_with<F, P>(env: F, path_exists: P) -> bool
where
    F: Fn(&str) -> Option<String>,
    P: Fn(&str) -> bool,
{
    if path_exists("/.dockerenv") || path_exists("/run/.containerenv") {
        return true;
    }
    if let Some(val) = env("BACKDIT_CONTAINER")
        && matches!(
            val.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    {
        return true;
    }
    env("container").is_some_and(|val| !val.trim().is_empty())
}

/// Return true if OS login autostart management is supported in this environment.
pub fn is_supported() -> bool {
    if is_container_env() {
        return false;
    }
    platform_supported()
}

#[cfg(any(target_os = "windows", target_os = "macos"))]
fn platform_supported() -> bool {
    true
}

#[cfg(target_os = "linux")]
fn platform_supported() -> bool {
    dirs::config_dir().is_some()
}

#[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
fn platform_supported() -> bool {
    false
}

/// Current autostart support and registration state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutostartStatus {
    pub supported: bool,
    pub enabled: bool,
    pub executable_path: String,
    pub temporary_location_warning: Option<String>,
}

/// Get the path to the daemon executable.
fn get_daemon_path() -> anyhow::Result<PathBuf> {
    Ok(std::env::current_exe()?)
}

fn format_exe_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    #[cfg(windows)]
    {
        if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
            return format!(r"\\{unc}");
        }
        if let Some(stripped) = raw.strip_prefix(r"\\?\") {
            return stripped.to_string();
        }
    }
    raw.into_owned()
}

/// Detect whether the executable resides in a temporary, Downloads, or AppTranslocation folder
/// where OS autostart entries may later break or get cleaned up.
pub fn temporary_location_warning_for(path: &Path) -> Option<String> {
    let temp_dir = std::env::temp_dir();
    let is_under_os_temp = !temp_dir.as_os_str().is_empty() && path.starts_with(&temp_dir);
    let downloads_dir = dirs::download_dir();
    let is_under_downloads = downloads_dir
        .as_ref()
        .is_some_and(|dir| path.starts_with(dir));

    let normalized = format_exe_path(path)
        .replace('\\', "/")
        .to_ascii_lowercase();
    let is_translocated = normalized.contains("/apptranslocation/");
    let has_temp_segment = normalized.starts_with("/tmp/")
        || normalized.contains("/tmp/")
        || normalized.contains("/var/tmp/")
        || normalized.contains("/appdata/local/temp/");
    let has_downloads_segment = normalized.contains("/downloads/");

    if is_translocated
        || is_under_os_temp
        || is_under_downloads
        || has_temp_segment
        || has_downloads_segment
    {
        Some(
            "Backdit is running from a Downloads, temporary, or AppTranslocation folder. Move the backdit executable to a permanent folder before enabling autostart."
                .to_string(),
        )
    } else {
        None
    }
}

fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn xdg_exec_quote(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('"');
    for ch in input.chars() {
        match ch {
            '\\' | '"' | '`' | '$' => {
                out.push('\\');
                out.push(ch);
            }
            '%' => out.push_str("%%"),
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

fn active_explicit_config_dir() -> Option<PathBuf> {
    std::env::var_os("BACKDIT_CONFIG_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
fn build_windows_run_command(daemon_path: &Path, config_dir: Option<&Path>) -> String {
    let mut cmd = format!("\"{}\" daemon --background", daemon_path.display());
    if let Some(cfg) = config_dir {
        cmd.push_str(&format!(" --config-dir \"{}\"", cfg.display()));
    }
    cmd
}

#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn build_macos_plist(daemon_path: &Path, config_dir: Option<&Path>) -> String {
    let mut args = format!(
        "        <string>{}</string>\n        <string>daemon</string>",
        xml_escape(&daemon_path.display().to_string())
    );
    if let Some(cfg) = config_dir {
        args.push_str(&format!(
            "\n        <string>--config-dir</string>\n        <string>{}</string>",
            xml_escape(&cfg.display().to_string())
        ));
    }
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>io.backdit.daemon</string>
    <key>ProgramArguments</key>
    <array>
{args}
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <false/>
</dict>
</plist>
"#
    )
}

#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
fn build_linux_desktop_entry(daemon_path: &Path, config_dir: Option<&Path>) -> String {
    let mut exec = format!(
        "{} daemon",
        xdg_exec_quote(&daemon_path.display().to_string())
    );
    if let Some(cfg) = config_dir {
        exec.push_str(&format!(
            " --config-dir {}",
            xdg_exec_quote(&cfg.display().to_string())
        ));
    }
    format!(
        r#"[Desktop Entry]
Type=Application
Name=Backdit Daemon
Comment=Backdit P2P Backup Storage Daemon
Exec={exec}
Terminal=false
StartupNotify=false
"#
    )
}

#[cfg(target_os = "windows")]
mod platform {
    use std::path::Path;

    const REG_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";

    pub fn enable(daemon_path: &Path, config_dir: Option<&Path>) -> anyhow::Result<()> {
        use winreg::RegKey;
        use winreg::enums::*;

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let (key, _) = hkcu.create_subkey(REG_KEY)?;

        let command = super::build_windows_run_command(daemon_path, config_dir);
        key.set_value(super::APP_NAME, &command)?;

        Ok(())
    }

    pub fn disable() -> anyhow::Result<()> {
        use winreg::RegKey;
        use winreg::enums::*;

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let key = match hkcu.open_subkey_with_flags(REG_KEY, KEY_WRITE) {
            Ok(k) => k,
            Err(_) => return Ok(()),
        };

        let _ = key.delete_value(super::APP_NAME);
        Ok(())
    }

    pub fn is_enabled() -> anyhow::Result<bool> {
        use winreg::RegKey;
        use winreg::enums::*;

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let key = match hkcu.open_subkey(REG_KEY) {
            Ok(k) => k,
            Err(_) => return Ok(false),
        };

        Ok(key.get_value::<String, _>(super::APP_NAME).is_ok())
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use super::*;
    use std::fs;
    use std::path::Path;

    const PLIST_NAME: &str = "io.backdit.daemon.plist";

    fn get_launch_agents_dir() -> anyhow::Result<PathBuf> {
        let home =
            dirs::home_dir().ok_or_else(|| anyhow::anyhow!("Failed to get home directory"))?;
        Ok(home.join("Library").join("LaunchAgents"))
    }

    fn plist_path() -> anyhow::Result<PathBuf> {
        Ok(get_launch_agents_dir()?.join(PLIST_NAME))
    }

    pub fn enable(daemon_path: &Path, config_dir: Option<&Path>) -> anyhow::Result<()> {
        let launch_agents = get_launch_agents_dir()?;
        fs::create_dir_all(&launch_agents)?;

        let plist_content = super::build_macos_plist(daemon_path, config_dir);

        let path = plist_path()?;
        fs::write(&path, plist_content)?;

        Ok(())
    }

    pub fn disable() -> anyhow::Result<()> {
        let path = plist_path()?;
        if path.exists() {
            fs::remove_file(&path)?;
        }
        Ok(())
    }

    pub fn is_enabled() -> anyhow::Result<bool> {
        Ok(plist_path()?.exists())
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use super::*;
    use std::fs;
    use std::path::Path;

    const DESKTOP_NAME: &str = "backdit.desktop";

    fn get_autostart_dir() -> anyhow::Result<PathBuf> {
        let config =
            dirs::config_dir().ok_or_else(|| anyhow::anyhow!("Failed to get config directory"))?;
        Ok(config.join("autostart"))
    }

    fn desktop_path() -> anyhow::Result<PathBuf> {
        Ok(get_autostart_dir()?.join(DESKTOP_NAME))
    }

    pub fn enable(daemon_path: &Path, config_dir: Option<&Path>) -> anyhow::Result<()> {
        let autostart_dir = get_autostart_dir()?;
        fs::create_dir_all(&autostart_dir)?;

        let desktop_content = super::build_linux_desktop_entry(daemon_path, config_dir);

        let path = desktop_path()?;
        fs::write(&path, desktop_content)?;

        Ok(())
    }

    pub fn disable() -> anyhow::Result<()> {
        let path = desktop_path()?;
        if path.exists() {
            fs::remove_file(&path)?;
        }
        Ok(())
    }

    pub fn is_enabled() -> anyhow::Result<bool> {
        Ok(desktop_path()?.exists())
    }
}

#[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
mod platform {
    use std::path::Path;

    pub fn enable(_daemon_path: &Path, _config_dir: Option<&Path>) -> anyhow::Result<()> {
        anyhow::bail!("OS autostart is not supported on this platform")
    }

    pub fn disable() -> anyhow::Result<()> {
        anyhow::bail!("OS autostart is not supported on this platform")
    }

    pub fn is_enabled() -> anyhow::Result<bool> {
        Ok(false)
    }
}

/// Enable autostart for the daemon.
pub fn enable_autostart() -> anyhow::Result<()> {
    if !is_supported() {
        anyhow::bail!("OS autostart is not supported in this runtime environment");
    }
    let daemon_path = get_daemon_path()?;
    let config_dir = active_explicit_config_dir();
    platform::enable(&daemon_path, config_dir.as_deref())?;
    tracing::info!("Autostart enabled for daemon at {:?}", daemon_path);
    Ok(())
}

/// Disable autostart for the daemon.
pub fn disable_autostart() -> anyhow::Result<()> {
    if !is_supported() {
        anyhow::bail!("OS autostart is not supported in this runtime environment");
    }
    platform::disable()?;
    tracing::info!("Autostart disabled");
    Ok(())
}

/// Check if autostart is currently enabled.
pub fn is_autostart_enabled() -> anyhow::Result<bool> {
    if !is_supported() {
        return Ok(false);
    }
    platform::is_enabled()
}

/// Query autostart capability and current state.
pub fn status() -> anyhow::Result<AutostartStatus> {
    let supported = is_supported();
    let enabled = if supported {
        platform::is_enabled()?
    } else {
        false
    };
    let daemon_path = get_daemon_path().ok();
    let executable_path = daemon_path
        .as_deref()
        .map(format_exe_path)
        .unwrap_or_default();
    let temporary_location_warning = daemon_path
        .as_deref()
        .and_then(temporary_location_warning_for);
    Ok(AutostartStatus {
        supported,
        enabled,
        executable_path,
        temporary_location_warning,
    })
}

/// Set autostart state and return the resulting status.
pub fn set_enabled(enabled: bool) -> anyhow::Result<AutostartStatus> {
    if enabled {
        enable_autostart()?;
    } else {
        disable_autostart()?;
    }
    status()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn container_detection_disables_autostart_cleanly() {
        assert!(!is_container_env_with(|_| None, |_| false));
        assert!(is_container_env_with(|_| None, |p| p == "/.dockerenv"));
        assert!(is_container_env_with(
            |_| None,
            |p| p == "/run/.containerenv"
        ));
        assert!(is_container_env_with(
            |k| (k == "BACKDIT_CONTAINER").then(|| "true".to_string()),
            |_| false
        ));
        assert!(is_container_env_with(
            |k| (k == "container").then(|| "podman".to_string()),
            |_| false
        ));
    }

    #[test]
    fn temporary_location_warning_flags_downloads_temp_and_apptranslocation() {
        let dl_win = Path::new(r"C:\Users\Alice\Downloads\backdit.exe");
        let dl_unix = Path::new("/home/alice/Downloads/backdit");
        let tmp_unix = Path::new("/tmp/backdit-extract/backdit");
        let translocation = Path::new("/private/var/folders/xx/T/AppTranslocation/1234/d/backdit");
        let os_temp_child = std::env::temp_dir().join("backdit-probe").join("backdit");
        let perm_unix = Path::new("/usr/local/bin/backdit");
        let perm_win = Path::new(r"C:\Program Files\Backdit\backdit.exe");

        assert!(temporary_location_warning_for(dl_win).is_some());
        assert!(temporary_location_warning_for(dl_unix).is_some());
        assert!(temporary_location_warning_for(tmp_unix).is_some());
        assert!(temporary_location_warning_for(translocation).is_some());
        assert!(temporary_location_warning_for(&os_temp_child).is_some());
        assert!(temporary_location_warning_for(perm_unix).is_none());
        assert!(temporary_location_warning_for(perm_win).is_none());
    }

    #[test]
    fn autostart_builders_escape_special_chars_and_preserve_config_dir() {
        let plist = build_macos_plist(
            Path::new("/Users/A&B/Apps/<Backdit>/backdit"),
            Some(Path::new("/Users/A&B/cfg")),
        );
        assert!(plist.contains("&amp;"));
        assert!(plist.contains("&lt;Backdit&gt;"));
        assert!(plist.contains("<string>--config-dir</string>"));
        assert!(plist.contains("<string>/Users/A&amp;B/cfg</string>"));

        let desktop = build_linux_desktop_entry(
            Path::new("/home/user/$100%dir/backdit"),
            Some(Path::new("/home/user/my cfg")),
        );
        assert!(desktop.contains(
            r#"Exec="/home/user/\$100%%dir/backdit" daemon --config-dir "/home/user/my cfg""#
        ));

        let win = build_windows_run_command(
            Path::new(r"C:\Backdit\backdit.exe"),
            Some(Path::new(r"C:\Backdit\cfg")),
        );
        assert_eq!(
            win,
            r#""C:\Backdit\backdit.exe" daemon --background --config-dir "C:\Backdit\cfg""#
        );
    }
}
