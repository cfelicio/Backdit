//! Self-integrity checks for runtime binaries.

use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::{OnceLock, RwLock};
use std::time::{Duration, SystemTime};
use tracing::{info, warn};

use crate::common::time::unix_timestamp;

/// Default interval for periodic self-integrity checks (6 hours).
pub const DEFAULT_SELF_CHECK_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);

#[derive(Debug, Clone)]
pub struct SelfCheckSnapshot {
    pub hash: String,
    pub path: PathBuf,
    pub size_bytes: u64,
    pub modified: Option<SystemTime>,
}

#[derive(Debug, Clone, Default)]
struct SelfCheckState {
    last_snapshot: Option<SelfCheckSnapshot>,
    last_checked_at: Option<u64>,
    last_change_detected_at: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct SelfIntegrityStatus {
    pub hash: Option<String>,
    pub checked_at: Option<u64>,
    pub last_change_detected_at: Option<u64>,
}

static SELF_CHECK_STATE: OnceLock<RwLock<SelfCheckState>> = OnceLock::new();

fn state_lock() -> &'static RwLock<SelfCheckState> {
    SELF_CHECK_STATE.get_or_init(|| RwLock::new(SelfCheckState::default()))
}

fn record_snapshot(snapshot: SelfCheckSnapshot, changed: bool) {
    let checked_at = unix_timestamp().ok();
    let mut guard = state_lock().write().unwrap_or_else(|e| e.into_inner());
    guard.last_snapshot = Some(snapshot);
    guard.last_checked_at = checked_at;
    if changed {
        guard.last_change_detected_at = checked_at;
    }
}

pub fn compute_file_hash(path: &Path) -> io::Result<(String, u64, Option<SystemTime>)> {
    let mut file = File::open(path)?;
    let metadata = file.metadata()?;

    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }

    let hash = hex::encode(hasher.finalize());
    let size_bytes = metadata.len();
    let modified = metadata.modified().ok();

    Ok((hash, size_bytes, modified))
}

pub fn compute_executable_hash() -> io::Result<SelfCheckSnapshot> {
    let exe_path = std::env::current_exe()?;
    let (hash, size_bytes, modified) = compute_file_hash(&exe_path)?;

    Ok(SelfCheckSnapshot {
        hash,
        path: exe_path,
        size_bytes,
        modified,
    })
}

pub fn log_self_integrity_snapshot() -> Option<SelfCheckSnapshot> {
    match compute_executable_hash() {
        Ok(snapshot) => {
            info!(
                hash = %snapshot.hash,
                size_bytes = snapshot.size_bytes,
                path = %snapshot.path.display(),
                "Self-integrity hash"
            );
            record_snapshot(snapshot.clone(), false);
            Some(snapshot)
        }
        Err(e) => {
            warn!(error = %e, "Self-integrity check failed to read executable");
            None
        }
    }
}

pub async fn periodic_self_check(interval: Duration, cancel: tokio_util::sync::CancellationToken) {
    let mut baseline = log_self_integrity_snapshot();

    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return,
            _ = tokio::time::sleep(interval) => {},
        }

        let current = match compute_executable_hash() {
            Ok(snapshot) => snapshot,
            Err(e) => {
                warn!(error = %e, "Self-integrity check failed to read executable");
                continue;
            }
        };

        match &baseline {
            Some(prev) if prev.hash == current.hash => {
                record_snapshot(current.clone(), false);
            }
            Some(prev) => {
                warn!(
                    previous_hash = %prev.hash,
                    current_hash = %current.hash,
                    path = %current.path.display(),
                    "Self-integrity hash changed while running"
                );
                record_snapshot(current.clone(), true);
                baseline = Some(current);
            }
            None => {
                info!(
                    hash = %current.hash,
                    size_bytes = current.size_bytes,
                    path = %current.path.display(),
                    "Self-integrity hash"
                );
                record_snapshot(current.clone(), false);
                baseline = Some(current);
            }
        }
    }
}

pub fn current_self_integrity_status() -> SelfIntegrityStatus {
    let mut state = state_lock()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();

    if state.last_snapshot.is_none()
        && let Ok(snapshot) = compute_executable_hash()
    {
        record_snapshot(snapshot.clone(), false);
        state = state_lock()
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
    }

    SelfIntegrityStatus {
        hash: state.last_snapshot.map(|s| s.hash),
        checked_at: state.last_checked_at,
        last_change_detected_at: state.last_change_detected_at,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::Digest;

    #[test]
    fn compute_file_hash_matches_expected_digest() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("self_check.bin");
        let data = b"backdit-integrity";
        std::fs::write(&path, data).unwrap();

        let (hash, size, _) = compute_file_hash(&path).unwrap();
        let expected = hex::encode(Sha256::digest(data));

        assert_eq!(size, data.len() as u64);
        assert_eq!(hash, expected);
    }
}
