//! Data wipe command.
//!
//! Intended for use by the Windows NSIS uninstaller ("Delete application data" checkbox)
//! and for manual troubleshooting.

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

use clap::Args;

use backdit::paths;

#[derive(Debug, Args)]
pub struct WipeArgs {
    /// Required confirmation flag (non-interactive safety).
    #[arg(long)]
    pub yes: bool,
}

pub fn run_wipe(args: WipeArgs) -> anyhow::Result<()> {
    if !args.yes {
        anyhow::bail!(
            "Refusing to wipe data without --yes (this command deletes local Backdit data)"
        );
    }

    let config = backdit::config::BackditConfig::load().ok();

    // Dirs we may remove entirely *if safe*.
    let mut candidate_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    if let Ok(p) = paths::try_config_dir() {
        candidate_dirs.insert(p);
    }
    if let Ok(p) = paths::try_data_dir() {
        candidate_dirs.insert(p);
    }
    if let Some(local) = paths::local_data_dir() {
        candidate_dirs.insert(local);
    }

    // Specific Backdit-owned paths to remove.
    let mut owned_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    let mut owned_files: BTreeSet<PathBuf> = BTreeSet::new();

    if let Ok(p) = paths::try_config_path() {
        owned_files.insert(p);
    }
    if let Ok(p) = paths::try_identity_path() {
        owned_files.insert(p);
    }
    if let Ok(p) = paths::try_token_path() {
        owned_files.insert(p);
    }

    if let Ok(p) = paths::try_identity_bundle_path() {
        owned_files.insert(p);
    }
    if let Ok(p) = paths::try_init_token_path() {
        owned_files.insert(p);
    }

    // Default data subpaths
    if let Ok(data) = paths::try_data_dir() {
        owned_dirs.insert(data.join("chunks"));
        owned_dirs.insert(data.join("logs"));
        owned_files.insert(data.join("metadata.redb"));
    }
    if let Some(local) = paths::local_data_dir() {
        owned_dirs.insert(local.join("chunks"));
        owned_dirs.insert(local.join("logs"));
    }
    if let Some(local) = paths::local_data_dir() {
        owned_files.insert(local.join("metadata.redb"));
    }

    // Configured storage (supports custom locations)
    if let Some(cfg) = &config {
        owned_dirs.insert(cfg.storage.chunks_dir.clone());
        owned_dirs.insert(cfg.storage.data_dir.join("logs"));
        owned_files.insert(cfg.storage.data_dir.join("metadata.redb"));
    }

    // 1) Delete owned subpaths/files first before removing base directories.
    for dir in owned_dirs {
        if is_dangerous_dir(&dir) {
            tracing::warn!(path = %dir.display(), "Refusing to delete dangerous path");
            continue;
        }
        if dir.exists() {
            tracing::info!(path = %dir.display(), "Removing Backdit-owned directory");
            // Best-effort: if deletion fails due to locks, continue other removals.
            if let Err(e) = std::fs::remove_dir_all(&dir) {
                tracing::warn!(path = %dir.display(), error = %e, "Failed to remove directory");
            }
        }
    }

    for file in owned_files {
        if file.exists() {
            tracing::info!(path = %file.display(), "Removing Backdit-owned file");
            if let Err(e) = std::fs::remove_file(&file) {
                tracing::warn!(path = %file.display(), error = %e, "Failed to remove file");
            }
        }
    }

    // 2) Remove top-level Backdit directories if safe.
    for dir in candidate_dirs {
        if is_dangerous_dir(&dir) {
            tracing::warn!(path = %dir.display(), "Refusing to delete dangerous path");
            continue;
        }

        // Remove directory if it still exists.
        if dir.exists() {
            tracing::info!(path = %dir.display(), "Removing Backdit base directory");
            if let Err(e) = std::fs::remove_dir_all(&dir) {
                tracing::warn!(path = %dir.display(), error = %e, "Failed to remove directory");
            }
        }
    }

    // Best-effort cleanup: remove now-empty config dir.
    if let Ok(dir) = paths::try_config_dir() {
        let _ = std::fs::remove_dir(dir);
    }

    Ok(())
}

fn is_dangerous_dir(path: &Path) -> bool {
    // Reject empty / current directory
    if path.as_os_str().is_empty() || path == Path::new(".") {
        return true;
    }

    // Reject filesystem root (e.g., C:\ or /)
    if is_filesystem_root(path) {
        return true;
    }

    false
}

fn is_filesystem_root(path: &Path) -> bool {
    // Windows: `C:\` is Prefix + RootDir and nothing else.
    // Unix: `/` is RootDir and nothing else.
    let mut components = path.components();

    let first = components.next();
    let second = components.next();
    let third = components.next();

    match (first, second, third) {
        // Unix: just RootDir
        (Some(Component::RootDir), None, None) => true,

        // Windows: Prefix + RootDir only
        (Some(Component::Prefix(_)), Some(Component::RootDir), None) => true,

        // Anything else is not filesystem root
        _ => false,
    }
}
