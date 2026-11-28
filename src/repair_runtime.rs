//! Repair admission belongs to actual producers, not their waiters or lease clocks.
use crate::metadata::repair_policy::RepairKey;
use std::{
    collections::HashSet,
    sync::{Arc, Mutex},
};
use uuid::Uuid;

pub(crate) struct RepairRuntime {
    run: Uuid,
    active: Mutex<HashSet<Uuid>>,
    // Retain redb's exclusive open even if the enclosing metadata handle goes
    // away while a canceled waiter's CPU/network producer still owns admission.
    _database: Arc<redb::Database>,
}

pub(crate) struct RepairAdmission {
    runtime: Arc<RepairRuntime>,
    key: RepairKey,
    id: Uuid,
    maximum: usize,
}
impl RepairRuntime {
    pub(crate) fn new(database: Arc<redb::Database>) -> Self {
        Self {
            run: Uuid::new_v4(),
            active: Mutex::new(HashSet::new()),
            _database: database,
        }
    }
    pub(crate) fn try_admit(
        self: &Arc<Self>,
        key: RepairKey,
        maximum: usize,
    ) -> Option<Arc<RepairAdmission>> {
        if !(1..=8).contains(&maximum) || key.file.is_nil() || key.version.is_nil() {
            return None;
        }
        let mut active = self.active.lock().unwrap_or_else(|e| e.into_inner());
        if active.len() >= maximum || !active.insert(key.file) {
            return None;
        }
        Some(Arc::new(RepairAdmission {
            runtime: self.clone(),
            key,
            id: Uuid::new_v4(),
            maximum,
        }))
    }
}
impl RepairAdmission {
    pub(crate) fn run(&self) -> Uuid {
        self.runtime.run
    }
    pub(crate) fn id(&self) -> Uuid {
        self.id
    }
    pub(crate) fn maximum(&self) -> usize {
        self.maximum
    }
    pub(crate) fn owns(&self, runtime: &Arc<RepairRuntime>, key: RepairKey) -> bool {
        Arc::ptr_eq(&self.runtime, runtime) && self.key == key
    }
}
impl Drop for RepairAdmission {
    fn drop(&mut self) {
        self.runtime
            .active
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.key.file);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        metadata::MetadataDb,
        workers::{PlacementCpu, WorkerSet},
    };
    use std::time::Duration;
    use tokio_util::sync::CancellationToken;
    fn key(file: u128, stripe: u32) -> RepairKey {
        RepairKey {
            file: Uuid::from_u128(file),
            version: Uuid::from_u128(99),
            stripe,
        }
    }
    #[test]
    fn global_and_physical_file_limits_survive_guard_clones() {
        let dir = tempfile::tempdir().unwrap();
        let db = MetadataDb::open(&dir.path().join("repair.redb"), &Default::default()).unwrap();
        let runtime = &db.repair_runtime;
        let first = runtime.try_admit(key(1, 0), 2).unwrap();
        assert!(runtime.try_admit(key(1, 1), 2).is_none());
        let retained = first.clone();
        drop(first);
        let second = runtime.try_admit(key(2, 0), 2).unwrap();
        assert!(runtime.try_admit(key(3, 0), 2).is_none());
        // Lowering a limit cannot cancel existing work or grant another slot.
        assert!(runtime.try_admit(key(3, 0), 1).is_none());
        drop(retained);
        assert!(runtime.try_admit(key(1, 0), 2).is_some());
        assert!(runtime.try_admit(key(3, 0), 1).is_none());
        drop(second);
        assert!(runtime.try_admit(key(3, 0), 1).is_some());
    }
    #[tokio::test]
    async fn canceled_cpu_waiter_retains_admission_and_database_exclusivity_until_producer_exit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("repair.redb");
        let db = MetadataDb::open(&path, &Default::default()).unwrap();
        let runtime = db.repair_runtime.clone();
        let guard = runtime.try_admit(key(1, 0), 1).unwrap();
        let workers = WorkerSet::new(CancellationToken::new());
        let cpu = PlacementCpu::with_workers(workers.clone());
        let (started_tx, started) = tokio::sync::oneshot::channel();
        let (release, held) = std::sync::mpsc::channel();
        let waiter = tokio::spawn(async move {
            cpu.run(move || {
                let _ = started_tx.send(());
                held.recv().unwrap();
                guard
            })
            .await
            .unwrap()
        });
        started.await.unwrap();
        waiter.abort();
        assert!(matches!(waiter.await, Err(error) if error.is_cancelled()));
        assert!(runtime.try_admit(key(1, 0), 1).is_none());
        assert!(runtime.try_admit(key(2, 0), 1).is_none());
        drop(db);
        drop(runtime);
        assert!(MetadataDb::open(&path, &Default::default()).is_err());
        assert!(workers.shutdown(Duration::from_millis(20)).await.is_err());
        release.send(()).unwrap();
        workers.drain(Duration::from_secs(2)).await.unwrap();
        assert!(MetadataDb::open(&path, &Default::default()).is_ok());
    }
}
