//! Track producers so shutdown waits for async work and already-running disk work.
//!
//! Cancellation is explicit in each worker. A dropped JoinHandle does not detach
//! it from this registry, and a blocking closure remains tracked until it exits.

use std::{future::Future, io, sync::Arc, time::Duration};
use thiserror::Error;
use tokio::task::JoinHandle;
use tokio_util::{sync::CancellationToken, task::TaskTracker};

#[derive(Clone)]
pub struct WorkerSet {
    tracker: TaskTracker,
    cancel: CancellationToken,
    cpu_slots: Arc<tokio::sync::Semaphore>,
    cpu_jobs: Arc<tokio::sync::Semaphore>,
}

#[derive(Debug, Clone, Error)]
#[error("Shutdown deadline exceeded with {pending} workers still running")]
pub struct ShutdownError {
    pub pending: usize,
}

impl WorkerSet {
    /// Computes the optimal CPU slot capacity adhering to Guardrail 5:
    /// On systems with <= 4 cores, cap to max(1, cores / 2) to preserve cores for Tokio.
    pub fn optimal_cpu_slots() -> usize {
        let cores = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(2);
        if cores <= 4 {
            (cores / 2).max(1)
        } else {
            cores.saturating_sub(2).clamp(2, 16)
        }
    }

    pub fn new(cancel: CancellationToken) -> Self {
        Self::with_slots(cancel, Self::optimal_cpu_slots())
    }

    pub fn with_slots(cancel: CancellationToken, cpu_slots: usize) -> Self {
        Self {
            tracker: TaskTracker::new(),
            cancel,
            cpu_slots: Arc::new(tokio::sync::Semaphore::new(cpu_slots)),
            cpu_jobs: Arc::new(tokio::sync::Semaphore::new(128)),
        }
    }

    pub fn cpu_slots_capacity(&self) -> usize {
        self.cpu_slots.available_permits()
    }

    pub fn cancellation_token(&self) -> CancellationToken {
        self.cancel.clone()
    }

    pub fn spawn<F>(&self, future: F) -> JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        self.tracker.spawn(future)
    }

    pub fn spawn_on<F>(&self, future: F, handle: &tokio::runtime::Handle) -> JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        self.tracker.spawn_on(future, handle)
    }

    pub fn spawn_blocking<F, T>(&self, work: F) -> JoinHandle<T>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        self.tracker.spawn_blocking(work)
    }

    /// Call after admission has stopped and all producers received cancellation.
    /// A timeout is a shutdown failure, never evidence that disk work was aborted.
    pub async fn drain(&self, timeout: Duration) -> Result<(), ShutdownError> {
        self.tracker.close();
        tokio::time::timeout(timeout, self.tracker.wait())
            .await
            .map_err(|_| ShutdownError {
                pending: self.tracker.len(),
            })
    }

    pub async fn shutdown(&self, timeout: Duration) -> Result<(), ShutdownError> {
        self.cancel.cancel();
        self.drain(timeout).await
    }
}

/// Large placement scans share admission with the owner's other placement CPU
/// jobs. The blocking closure owns its slot and buffers even if its waiter exits.
#[derive(Clone)]
pub(crate) struct PlacementCpu {
    workers: WorkerSet,
}
impl Default for PlacementCpu {
    fn default() -> Self {
        Self::with_workers(WorkerSet::new(CancellationToken::new()))
    }
}
impl PlacementCpu {
    pub fn with_workers(workers: WorkerSet) -> Self {
        Self { workers }
    }
    pub async fn run<F, T>(&self, work: F) -> io::Result<T>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        let queued = self
            .workers
            .cpu_jobs
            .clone()
            .try_acquire_owned()
            .map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "Placement CPU queue full"))?;
        let workers = self.workers.clone();
        let (mut sender, receiver) = tokio::sync::oneshot::channel();
        // Register the producer before its admission wait. It owns the blocking
        // handoff and output disposal, closing the queued-work shutdown gap.
        drop(self.workers.spawn(async move {
            let _queued = queued;
            let slot = tokio::select! {
                biased;
                _ = sender.closed() => return,
                slot = workers.cpu_slots.clone().acquire_owned() => match slot {
                    Ok(slot) => slot,
                    Err(_) => { let _ = sender.send(Err(io::Error::other("Placement CPU admission closed"))); return; }
                },
            };
            let result = workers.spawn_blocking(move || {
                let _slot = slot;
                work()
            }).await.map_err(|_| io::Error::other("Placement CPU worker failed"));
            let _ = sender.send(result);
        }));
        receiver
            .await
            .map_err(|_| io::Error::other("Placement CPU producer failed"))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    };

    #[tokio::test]
    async fn cpu_admission_survives_waiter_cancellation_and_drain_includes_queued_work() {
        let workers = WorkerSet::with_slots(CancellationToken::new(), 2);
        let cpu = PlacementCpu::with_workers(workers.clone());
        let mut releases = Vec::new();
        let mut waiters = Vec::new();
        for _ in 0..2 {
            let (release, held) = mpsc::channel();
            let (started_tx, started) = tokio::sync::oneshot::channel();
            let cpu = cpu.clone();
            waiters.push(tokio::spawn(async move {
                cpu.run(move || {
                    let _ = started_tx.send(());
                    held.recv().unwrap();
                })
                .await
                .unwrap();
            }));
            started.await.unwrap();
            releases.push(release);
        }
        for waiter in waiters {
            waiter.abort();
            assert!(waiter.await.unwrap_err().is_cancelled());
        }
        assert_eq!(workers.cpu_slots.available_permits(), 0);
        let (started_tx, mut started) = tokio::sync::oneshot::channel();
        let third = tokio::spawn(async move {
            cpu.run(move || {
                let _ = started_tx.send(());
            })
            .await
            .unwrap();
        });
        // The current-thread reactor remains available while both blocking jobs
        // retain their slots. A third CPU closure cannot start after waiter loss.
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut started)
                .await
                .is_err()
        );
        assert!(workers.shutdown(Duration::from_millis(20)).await.is_err());
        for release in releases {
            release.send(()).unwrap();
        }
        workers.drain(Duration::from_secs(2)).await.unwrap();
        started.await.unwrap();
        third.await.unwrap();
        assert_eq!(workers.cpu_slots.available_permits(), 2);
        assert_eq!(workers.cpu_jobs.available_permits(), 128);
    }

    #[tokio::test]
    async fn shutdown_joins_dropped_handles_and_reports_running_disk_work() {
        let workers = WorkerSet::new(CancellationToken::new());
        let cancel = workers.cancellation_token();
        let async_done = Arc::new(AtomicBool::new(false));
        let completion = async_done.clone();
        drop(workers.spawn(async move {
            cancel.cancelled().await;
            completion.store(true, Ordering::Release);
        }));
        let (release, held) = mpsc::channel();
        let (started_tx, started) = tokio::sync::oneshot::channel();
        let disk_done = Arc::new(AtomicBool::new(false));
        let disk_completion = disk_done.clone();
        drop(workers.spawn_blocking(move || {
            let _ = started_tx.send(());
            held.recv().unwrap();
            disk_completion.store(true, Ordering::Release);
        }));
        started.await.unwrap();
        let error = workers
            .shutdown(Duration::from_millis(20))
            .await
            .unwrap_err();
        assert!(error.pending >= 1);
        assert!(async_done.load(Ordering::Acquire));
        assert!(!disk_done.load(Ordering::Acquire));
        release.send(()).unwrap();
        workers.drain(Duration::from_secs(2)).await.unwrap();
        assert!(disk_done.load(Ordering::Acquire));
    }
}
