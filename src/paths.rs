//! Centralized path policy for Backdit.
//!
//! ## Policy
//! - **Portable Mode** (default when running from a writable non-system directory outside
//!   containers with no explicit `BACKDIT_CONFIG_DIR` / `--config-dir` override):
//!   - Config/keys/tokens/lock live in `<exe_dir>/config`
//!   - Logs live in `<exe_dir>/logs`
//!   - Default data directory is `<exe_dir>/data`
//! - **Explicit / Container / System Install Mode**:
//!   - Config/token/identity live in `--config-dir`, `BACKDIT_CONFIG_DIR`, or the OS config dir.
//!   - DB/shards/logs live in `BACKDIT_DATA_DIR` or the OS data dir.
//!
//! This module exists to prevent drift between daemon/CLI/Web UI components.

#[cfg(windows)]
use std::path::Component;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use thiserror::Error;

/// Folder name used under OS base directories.
pub const APP_DIR_NAME: &str = "backdit";

static CLI_CONFIG_DIR: OnceLock<PathBuf> = OnceLock::new();
static PROBE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Path resolution errors.
///
/// We intentionally do **not** fall back to `.` (current working directory)
/// for any OS base directory, because that can cause secrets (token/identity)
/// and config to be written into surprising locations.
#[derive(Debug, Error, Clone)]
#[non_exhaustive]
pub enum PathError {
    #[error("Failed to determine OS config directory (set BACKDIT_CONFIG_DIR to override)")]
    ConfigDirUnavailable,

    #[error("Failed to determine OS data directory (set BACKDIT_DATA_DIR to override)")]
    DataDirUnavailable,

    #[error("Invalid override {var}={value}: {reason}")]
    InvalidOverride {
        var: &'static str,
        value: String,
        reason: &'static str,
    },
}

/// Register an explicit `--config-dir` CLI override early in startup before logging/config loads.
pub fn set_cli_config_dir(path: PathBuf) -> Result<(), PathError> {
    if path.as_os_str().is_empty() {
        return Err(PathError::InvalidOverride {
            var: "--config-dir",
            value: String::new(),
            reason: "path cannot be empty",
        });
    }
    let abs = if path.is_absolute() {
        path
    } else {
        std::env::current_dir()
            .map_err(|_| PathError::ConfigDirUnavailable)?
            .join(path)
    };
    let _ = CLI_CONFIG_DIR.set(abs);
    Ok(())
}

/// Returns the explicitly configured config directory if set via `--config-dir` or
/// `BACKDIT_CONFIG_DIR`, or `None` when using default/portable resolution.
pub fn explicit_config_dir() -> Option<PathBuf> {
    if let Some(cli) = CLI_CONFIG_DIR.get() {
        return Some(cli.clone());
    }
    override_dir("BACKDIT_CONFIG_DIR").ok().flatten()
}

/// Pre-scan process arguments for `--config-dir <DIR>` or `--config-dir=<DIR>` before clap runs.
pub fn init_cli_config_dir_from_args() -> Result<(), PathError> {
    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        let lossy = arg.to_string_lossy();
        if lossy == "--" {
            break;
        }
        if lossy == "--config-dir" {
            if let Some(val) = args.next() {
                set_cli_config_dir(PathBuf::from(val))?;
            }
            break;
        }
        if let Some(val) = lossy.strip_prefix("--config-dir=") {
            set_cli_config_dir(PathBuf::from(val))?;
            break;
        }
    }
    Ok(())
}

fn override_dir(var: &'static str) -> Result<Option<PathBuf>, PathError> {
    let Some(value_os) = std::env::var_os(var) else {
        return Ok(None);
    };
    if value_os.is_empty() {
        return Ok(None);
    }

    let value_str = value_os.to_string_lossy().to_string();
    let p = PathBuf::from(value_os);
    if !p.is_absolute() {
        return Err(PathError::InvalidOverride {
            var,
            value: value_str,
            reason: "path must be absolute",
        });
    }

    Ok(Some(p))
}

/// Returns true if `dir` is inside an OS system install location where portable config/logs
/// must not be created.
pub fn is_system_install_dir(dir: &Path) -> bool {
    #[cfg(windows)]
    {
        let normalized = dir
            .to_string_lossy()
            .strip_prefix(r"\\?\")
            .unwrap_or(&dir.to_string_lossy())
            .replace('/', "\\")
            .to_ascii_lowercase();

        for env_key in ["ProgramFiles", "ProgramFiles(x86)", "SystemRoot", "WINDIR"] {
            if let Some(root) = std::env::var_os(env_key) {
                let root_norm = root
                    .to_string_lossy()
                    .replace('/', "\\")
                    .trim_end_matches('\\')
                    .to_ascii_lowercase();
                if !root_norm.is_empty()
                    && (normalized == root_norm
                        || normalized.starts_with(&format!("{root_norm}\\")))
                {
                    return true;
                }
            }
        }

        let mut comps = Path::new(&normalized).components();
        if matches!(comps.next(), Some(Component::Prefix(_)))
            && matches!(comps.next(), Some(Component::RootDir))
            && let Some(Component::Normal(top)) = comps.next()
        {
            let top_str = top.to_string_lossy();
            if matches!(
                top_str.as_ref(),
                "program files" | "program files (x86)" | "windows"
            ) {
                return true;
            }
        }
        false
    }

    #[cfg(not(windows))]
    {
        let prefixes = ["/usr", "/bin", "/sbin", "/opt", "/Applications"];
        if prefixes.iter().any(|p| dir.starts_with(p)) {
            return true;
        }
        dir.components()
            .any(|c| c.as_os_str() == "AppTranslocation")
    }
}

fn is_dir_writable(dir: &Path) -> bool {
    if !dir.is_dir() {
        return false;
    }
    let seq = PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
    let probe = dir.join(format!(
        ".backdit_write_probe_{}_{}",
        std::process::id(),
        seq
    ));
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
    {
        Ok(file) => {
            drop(file);
            let _ = std::fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

fn resolve_portable_exe_dir_with<F, E, C, W>(
    cli_override: Option<&Path>,
    env_config: Option<PathBuf>,
    in_container: bool,
    current_exe: E,
    is_system: C,
    is_writable: W,
    _unused: F,
) -> Option<PathBuf>
where
    E: FnOnce() -> Option<PathBuf>,
    C: FnOnce(&Path) -> bool,
    W: FnOnce(&Path) -> bool,
{
    if cli_override.is_some() || env_config.is_some() || in_container {
        return None;
    }
    let exe_path = current_exe()?;
    let exe_dir = exe_path.parent()?.to_path_buf();
    if is_system(&exe_dir) || !is_writable(&exe_dir) {
        return None;
    }
    Some(exe_dir)
}

/// Returns the executable's parent directory when Backdit should run in Portable Mode.
///
/// The filesystem writability probe for the executable directory is cached once per process
/// so repeated path lookups never touch disk, while dynamic CLI/env overrides remain live.
pub fn portable_root_dir() -> Option<PathBuf> {
    static CACHED_PORTABLE_EXE_DIR: OnceLock<Option<PathBuf>> = OnceLock::new();
    let env_cfg = override_dir("BACKDIT_CONFIG_DIR").ok().flatten();
    if CLI_CONFIG_DIR.get().is_some() || env_cfg.is_some() || crate::autostart::is_container_env() {
        return None;
    }
    CACHED_PORTABLE_EXE_DIR
        .get_or_init(|| {
            resolve_portable_exe_dir_with(
                None,
                None,
                false,
                || std::env::current_exe().ok(),
                is_system_install_dir,
                is_dir_writable,
                (),
            )
        })
        .clone()
}

/// Returns true when Backdit resolves configuration and logs using Portable Mode (`<exe_dir>/config`, `<exe_dir>/logs`).
pub fn is_portable_mode() -> bool {
    portable_root_dir().is_some()
}

/// Returns the Backdit config directory (config/token/identity/lock).
///
/// Precedence:
/// 1. `--config-dir` CLI flag
/// 2. `BACKDIT_CONFIG_DIR` environment variable
/// 3. Portable Mode: `<exe_dir>/config`
/// 4. OS standard config directory (`%APPDATA%\backdit` / `~/.config/backdit` / `~/Library/Application Support/backdit`)
pub fn try_config_dir() -> Result<PathBuf, PathError> {
    if let Some(p) = CLI_CONFIG_DIR.get() {
        return Ok(p.clone());
    }
    if let Some(p) = override_dir("BACKDIT_CONFIG_DIR")? {
        return Ok(p);
    }
    if let Some(portable_root) = portable_root_dir() {
        return Ok(portable_root.join("config"));
    }

    dirs::config_dir()
        .map(|p| p.join(APP_DIR_NAME))
        .ok_or(PathError::ConfigDirUnavailable)
}

/// Returns the Backdit data directory (db/shards/logs base).
///
/// Precedence:
/// 1. `BACKDIT_DATA_DIR` environment variable
/// 2. Portable Mode: `<exe_dir>/data`
/// 3. OS standard data directory
pub fn try_data_dir() -> Result<PathBuf, PathError> {
    if let Some(p) = override_dir("BACKDIT_DATA_DIR")? {
        return Ok(p);
    }
    if let Some(portable_root) = portable_root_dir() {
        return Ok(portable_root.join("data"));
    }

    dirs::data_dir()
        .map(|p| p.join(APP_DIR_NAME))
        .ok_or(PathError::DataDirUnavailable)
}

/// Returns the Backdit local data directory (best-effort; may not exist on all platforms).
///
/// Windows: `%LOCALAPPDATA%\backdit`
pub fn local_data_dir() -> Option<PathBuf> {
    dirs::data_local_dir().map(|p| p.join(APP_DIR_NAME))
}

pub fn try_config_path() -> Result<PathBuf, PathError> {
    Ok(try_config_dir()?.join("config.toml"))
}

pub fn try_identity_path() -> Result<PathBuf, PathError> {
    Ok(try_config_dir()?.join("identity.key"))
}

pub fn try_token_path() -> Result<PathBuf, PathError> {
    Ok(try_config_dir()?.join("api_token"))
}

pub fn try_logs_dir() -> Result<PathBuf, PathError> {
    if let Some(p) = override_dir("BACKDIT_DATA_DIR")? {
        return Ok(p.join("logs"));
    }
    if let Some(portable_root) = portable_root_dir() {
        return Ok(portable_root.join("logs"));
    }
    Ok(try_data_dir()?.join("logs"))
}

/// Versioned account secrets, device key and signed authorization certificate.
pub fn try_identity_bundle_path() -> Result<PathBuf, PathError> {
    Ok(try_config_dir()?.join("identity.bundle"))
}

/// Ephemeral setup credential, replaced for each initialization server session.
pub fn try_init_token_path() -> Result<PathBuf, PathError> {
    Ok(try_config_dir()?.join("init_token"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_install_dir_detection_matches_platform_locations() {
        #[cfg(windows)]
        {
            assert!(is_system_install_dir(Path::new(
                r"C:\Program Files\Backdit"
            )));
            assert!(is_system_install_dir(Path::new(
                r"C:\Program Files (x86)\Backdit"
            )));
            assert!(is_system_install_dir(Path::new(r"C:\Windows\System32")));
            assert!(!is_system_install_dir(Path::new(
                r"C:\Users\Alice\Portable\Backdit"
            )));
        }
        #[cfg(not(windows))]
        {
            assert!(is_system_install_dir(Path::new("/usr/local/bin")));
            assert!(is_system_install_dir(Path::new("/bin")));
            assert!(is_system_install_dir(Path::new("/sbin")));
            assert!(is_system_install_dir(Path::new("/opt/backdit")));
            assert!(is_system_install_dir(Path::new(
                "/Applications/Backdit.app/Contents/MacOS"
            )));
            assert!(is_system_install_dir(Path::new(
                "/private/var/folders/xx/T/AppTranslocation/1234/d"
            )));
            assert!(!is_system_install_dir(Path::new("/home/alice/backdit")));
        }
    }

    #[test]
    fn portable_resolution_respects_overrides_containers_and_writability() {
        let tmp = tempfile::tempdir().unwrap();
        let exe_path = tmp.path().join("backdit.exe");

        // Normal writable directory outside containers -> portable mode active
        let resolved = resolve_portable_exe_dir_with(
            None,
            None,
            false,
            || Some(exe_path.clone()),
            |_| false,
            is_dir_writable,
            (),
        );
        assert_eq!(resolved.as_deref(), Some(tmp.path()));

        // Explicit CLI --config-dir -> disables portable mode
        assert!(
            resolve_portable_exe_dir_with(
                Some(Path::new("/tmp/custom")),
                None,
                false,
                || Some(exe_path.clone()),
                |_| false,
                is_dir_writable,
                (),
            )
            .is_none()
        );

        // Explicit BACKDIT_CONFIG_DIR -> disables portable mode
        assert!(
            resolve_portable_exe_dir_with(
                None,
                Some(PathBuf::from("/tmp/custom")),
                false,
                || Some(exe_path.clone()),
                |_| false,
                is_dir_writable,
                (),
            )
            .is_none()
        );

        // Inside container -> disables portable mode
        assert!(
            resolve_portable_exe_dir_with(
                None,
                None,
                true,
                || Some(exe_path.clone()),
                |_| false,
                is_dir_writable,
                (),
            )
            .is_none()
        );

        // System install dir or read-only dir -> disables portable mode
        assert!(
            resolve_portable_exe_dir_with(
                None,
                None,
                false,
                || Some(exe_path.clone()),
                |_| true,
                is_dir_writable,
                (),
            )
            .is_none()
        );
        assert!(
            resolve_portable_exe_dir_with(
                None,
                None,
                false,
                || Some(exe_path),
                |_| false,
                |_| false,
                (),
            )
            .is_none()
        );
    }
}
