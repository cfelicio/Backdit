//! One configuration owner for the daemon and its workers.
//!
//! Quota and repair policy/bandwidth changes are live. Worker capacity remains
//! active until restart, while their saved values and pending status are explicit.

use crate::config::{BackditConfig, ConfigError, absolute_config_path};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

pub struct RuntimeConfig {
    path: PathBuf,
    state: RwLock<ConfigState>,
    updates: Mutex<()>,
}
struct ConfigState {
    active: BackditConfig,
    persisted: BackditConfig,
    revision: u64,
}
#[derive(Debug, Clone, Serialize)]
pub struct ConfigStatus {
    pub revision: u64,
    pub restart_required: bool,
    pub pending_fields: Vec<String>,
}
#[derive(Debug, Clone)]
pub struct ConfigUpdate {
    pub active: BackditConfig,
    pub persisted: BackditConfig,
    pub status: ConfigStatus,
}
impl RuntimeConfig {
    pub fn new(config: BackditConfig, path: &Path) -> Result<Self, ConfigError> {
        let path = absolute_config_path(path)?;
        let config = config.normalized_for(&path)?;
        Ok(Self {
            path,
            updates: Mutex::new(()),
            state: RwLock::new(ConfigState {
                active: config.clone(),
                persisted: config,
                revision: 0,
            }),
        })
    }
    /// A short-lived read snapshot for a single operation, not an independent owner.
    pub fn active(&self) -> BackditConfig {
        self.state
            .read()
            .unwrap_or_else(|poison| poison.into_inner())
            .active
            .clone()
    }
    /// Compatibility with async API readers; no lock is held across await points.
    pub async fn read(&self) -> BackditConfig {
        self.active()
    }
    pub fn persisted(&self) -> BackditConfig {
        self.state
            .read()
            .unwrap_or_else(|poison| poison.into_inner())
            .persisted
            .clone()
    }
    pub fn status(&self) -> ConfigStatus {
        let state = self
            .state
            .read()
            .unwrap_or_else(|poison| poison.into_inner());
        status(&state)
    }
    pub fn snapshot(&self) -> ConfigUpdate {
        let state = self
            .state
            .read()
            .unwrap_or_else(|poison| poison.into_inner());
        ConfigUpdate {
            active: state.active.clone(),
            persisted: state.persisted.clone(),
            status: status(&state),
        }
    }
    pub fn path(&self) -> &Path {
        &self.path
    }
    /// Track disk persistence independently of the HTTP request future so a
    /// canceled caller cannot detach a write from daemon shutdown accounting.
    pub async fn update_async<F>(
        self: &Arc<Self>,
        workers: &crate::workers::WorkerSet,
        change: F,
    ) -> Result<ConfigUpdate, ConfigError>
    where
        F: FnOnce(&mut BackditConfig) -> Result<(), ConfigError> + Send + 'static,
    {
        let owner = self.clone();
        workers
            .spawn_blocking(move || owner.update(change))
            .await
            .map_err(|error| ConfigError::IoError(std::io::Error::other(error)))?
    }
    /// Serialize read-modify-save so concurrent requests cannot lose each other's edits.
    /// Neither active nor saved state changes when validation or persistence fails.
    pub fn update<F>(&self, change: F) -> Result<ConfigUpdate, ConfigError>
    where
        F: FnOnce(&mut BackditConfig) -> Result<(), ConfigError>,
    {
        let _serial = self
            .updates
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let prev = self.persisted();
        let mut next = prev.clone();
        change(&mut next)?;
        // Keep the single authoritative repair bandwidth setting synchronized across both sections.
        if next.repair.bytes_per_second != prev.repair.bytes_per_second
            && next.bandwidth.repair_bandwidth_bytes_per_sec
                == prev.bandwidth.repair_bandwidth_bytes_per_sec
        {
            next.bandwidth.repair_bandwidth_bytes_per_sec = next.repair.bytes_per_second;
        } else if next.bandwidth.repair_bandwidth_bytes_per_sec
            != prev.bandwidth.repair_bandwidth_bytes_per_sec
            && next.repair.bytes_per_second == prev.repair.bytes_per_second
        {
            next.repair.bytes_per_second = next.bandwidth.repair_bandwidth_bytes_per_sec;
        }
        let next = next.normalized_for(&self.path)?;
        if next != prev {
            next.save_to(&self.path)?;
            let mut state = self
                .state
                .write()
                .unwrap_or_else(|poison| poison.into_inner());
            state.active.storage.max_capacity_gb = next.storage.max_capacity_gb;
            state.active.storage.offered_storage_gb = next.storage.offered_storage_gb;
            state.active.network.allow_degraded_open_mesh = next.network.allow_degraded_open_mesh;
            // Preserve startup capacity while publishing live repair controls together.
            let repair_capacity = state.active.repair.max_concurrent_jobs;
            state.active.repair = next.repair.clone();
            state.active.repair.max_concurrent_jobs = repair_capacity;
            state.active.bandwidth = next.bandwidth.clone();
            state.active.economy = next.economy.clone();
            state.persisted = next;
            state.revision += 1;
        }
        Ok(self.snapshot())
    }
}
fn status(state: &ConfigState) -> ConfigStatus {
    let a = &state.active;
    let p = &state.persisted;
    let mut pending_fields = Vec::new();
    let mut saved_network = p.network.clone();
    saved_network.allow_degraded_open_mesh = a.network.allow_degraded_open_mesh;
    if a.network != saved_network {
        pending_fields.push("network".to_string());
    }
    if a.metadata != p.metadata {
        pending_fields.push("metadata".to_string());
    }
    if a.log_level != p.log_level {
        pending_fields.push("log_level".to_string());
    }
    if a.repair.max_concurrent_jobs != p.repair.max_concurrent_jobs {
        pending_fields.push("repair.max_concurrent_jobs".to_string());
    }
    let mut saved_storage = p.storage.clone();
    saved_storage.max_capacity_gb = a.storage.max_capacity_gb;
    saved_storage.offered_storage_gb = a.storage.offered_storage_gb;
    if a.storage != saved_storage {
        pending_fields.push("storage".to_string());
    }
    ConfigStatus {
        revision: state.revision,
        restart_required: !pending_fields.is_empty(),
        pending_fields,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn repair_live_controls_preserve_pending_capacity_until_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let owner = RuntimeConfig::new(BackditConfig::default(), &path).unwrap();
        let changed = owner
            .update(|config| {
                config.repair.enabled = false;
                config.repair.max_concurrent_jobs = 4;
                config.repair.bytes_per_second = 2 * 1024 * 1024;
                config.repair.burst_bytes = 64 * 1024;
                config.repair.lease_secs = 600;
                config.repair.policy.required_confirmations = 3;
                Ok(())
            })
            .unwrap();
        assert_eq!(
            changed.status.pending_fields,
            ["repair.max_concurrent_jobs"]
        );
        assert!(changed.status.restart_required);
        assert_eq!(changed.active.repair.max_concurrent_jobs, 2);
        let mut expected_active = changed.persisted.repair.clone();
        expected_active.max_concurrent_jobs = 2;
        assert_eq!(changed.active.repair, expected_active);
        assert_eq!(BackditConfig::load_from(&path).unwrap(), changed.persisted);

        // A later live update must keep the saved restart value, not overwrite it
        // from the still-running worker's capacity.
        let resumed = owner
            .update(|config| {
                config.repair.enabled = true;
                Ok(())
            })
            .unwrap();
        assert_eq!(resumed.persisted.repair.max_concurrent_jobs, 4);
        assert_eq!(resumed.active.repair.max_concurrent_jobs, 2);
        assert!(resumed.active.repair.enabled);
        let restarted =
            RuntimeConfig::new(BackditConfig::load_from(&path).unwrap(), &path).unwrap();
        assert_eq!(restarted.active().repair, resumed.persisted.repair);
        assert!(!restarted.status().restart_required);
        let reverted = owner
            .update(|config| {
                config.repair.max_concurrent_jobs = 2;
                Ok(())
            })
            .unwrap();
        assert!(!reverted.status.restart_required);
    }

    #[test]
    fn repair_only_live_update_needs_no_restart_and_invalid_update_is_atomic() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let owner = RuntimeConfig::new(BackditConfig::default(), &path).unwrap();
        let before = owner
            .update(|config| {
                config.repair.enabled = false;
                config.repair.bytes_per_second = 1024;
                config.repair.policy.cooldown_secs *= 2;
                Ok(())
            })
            .unwrap();
        assert!(!before.status.restart_required);
        assert_eq!(before.active.repair, before.persisted.repair);
        let saved = std::fs::read(&path).unwrap();
        assert!(
            owner
                .update(|config| {
                    config.repair.enabled = true;
                    config.repair.burst_bytes = 1;
                    Ok(())
                })
                .is_err()
        );
        let after = owner.snapshot();
        assert_eq!(after.active, before.active);
        assert_eq!(after.persisted, before.persisted);
        assert_eq!(after.status.revision, before.status.revision);
        assert_eq!(std::fs::read(path).unwrap(), saved);
    }
    #[tokio::test]
    async fn canceled_request_keeps_disk_update_tracked_without_blocking_reads() {
        let dir = tempfile::tempdir().unwrap();
        let owner = Arc::new(
            RuntimeConfig::new(BackditConfig::default(), &dir.path().join("config.toml")).unwrap(),
        );
        let workers = crate::workers::WorkerSet::new(tokio_util::sync::CancellationToken::new());
        let (started_tx, started) = tokio::sync::oneshot::channel();
        let (release, held) = std::sync::mpsc::channel();
        let task_owner = owner.clone();
        let task_workers = workers.clone();
        let caller = tokio::spawn(async move {
            task_owner
                .update_async(&task_workers, move |config| {
                    let _ = started_tx.send(());
                    held.recv().unwrap();
                    config.storage.max_capacity_gb = 31;
                    Ok(())
                })
                .await
        });
        started.await.unwrap();
        assert_eq!(
            owner.active().storage.max_capacity_gb,
            BackditConfig::default().storage.max_capacity_gb
        );
        caller.abort();
        assert!(
            workers
                .shutdown(std::time::Duration::from_millis(20))
                .await
                .is_err()
        );
        release.send(()).unwrap();
        workers
            .drain(std::time::Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(owner.active().storage.max_capacity_gb, 31);
        assert_eq!(
            BackditConfig::load_from(owner.path())
                .unwrap()
                .storage
                .max_capacity_gb,
            31
        );
    }
    #[test]
    fn concurrent_updates_live_quota_and_saved_restart_settings_remain_consistent() {
        let dir = tempfile::tempdir().unwrap();
        let owner = Arc::new(
            RuntimeConfig::new(BackditConfig::default(), &dir.path().join("config.toml")).unwrap(),
        );
        let first = owner.clone();
        let second = owner.clone();
        let quota = std::thread::spawn(move || {
            first
                .update(|c| {
                    c.storage.max_capacity_gb = 27;
                    Ok(())
                })
                .unwrap()
        });
        let port = std::thread::spawn(move || {
            second
                .update(|c| {
                    c.network.port = 9876;
                    Ok(())
                })
                .unwrap()
        });
        quota.join().unwrap();
        port.join().unwrap();
        let snapshot = owner.snapshot();
        assert_eq!(snapshot.active.storage.max_capacity_gb, 27);
        assert_eq!(snapshot.active.network.port, 9010);
        assert_eq!(snapshot.persisted.network.port, 9876);
        assert_eq!(snapshot.status.revision, 2);
        assert_eq!(snapshot.status.pending_fields, ["network"]);
        let loaded = BackditConfig::load_from(owner.path()).unwrap();
        assert_eq!(loaded, snapshot.persisted);
        let restarted = RuntimeConfig::new(loaded, owner.path()).unwrap();
        assert_eq!(restarted.active().network.port, 9876);
        assert!(!restarted.status().restart_required);
        owner
            .update(|c| {
                c.network.port = 9010;
                Ok(())
            })
            .unwrap();
        assert!(!owner.status().restart_required);
    }
    #[test]
    fn persistence_failure_leaves_every_runtime_view_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let owner = RuntimeConfig::new(BackditConfig::default(), &path).unwrap();
        std::fs::create_dir(&path).unwrap();
        let before = owner.snapshot();
        assert!(
            owner
                .update(|c| {
                    c.storage.max_capacity_gb = 29;
                    Ok(())
                })
                .is_err()
        );
        let after = owner.snapshot();
        assert_eq!(after.active, before.active);
        assert_eq!(after.persisted, before.persisted);
        assert_eq!(after.status.revision, before.status.revision);
    }
}
