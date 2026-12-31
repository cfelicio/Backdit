//! Private owner input staging, separate from the host's RAM-only Store admission.
//!
//! Prepared sources are retained without expiry: deleting them would invalidate
//! crash resume. Count and byte limits include retained files across restarts.
use crate::{
    metadata::{MetadataDb, TransferDirection, TransferStatus},
    workers::WorkerSet,
};
use std::{
    collections::{HashMap, HashSet},
    fs::{self, File, OpenOptions},
    io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use tokio::sync::OnceCell;
use uuid::Uuid;

const MAX_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_SOURCES: usize = crate::config::MAX_CONCURRENT_UPLOADS;

struct State {
    root: PathBuf,
    sizes: HashMap<PathBuf, u64>,
    active: HashSet<PathBuf>,
    chunk_writers: HashMap<PathBuf, usize>,
    _lock: File,
}
pub(crate) struct OwnerSources {
    root: PathBuf,
    state: OnceCell<Arc<Mutex<State>>>,
    db: Arc<MetadataDb>,
    workers: WorkerSet,
    #[cfg(test)]
    creation_checkpoint: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}
pub(crate) struct SourceLease {
    path: PathBuf,
    state: Arc<Mutex<State>>,
    db: Arc<MetadataDb>,
    workers: WorkerSet,
    handed_off: bool,
}

impl OwnerSources {
    pub(crate) fn new(root: PathBuf, db: Arc<MetadataDb>, workers: WorkerSet) -> Self {
        Self {
            root,
            state: OnceCell::new(),
            db,
            workers,
            #[cfg(test)]
            creation_checkpoint: Mutex::new(None),
        }
    }
    async fn state(&self) -> io::Result<Arc<Mutex<State>>> {
        self.state
            .get_or_try_init(|| async {
                let root = self.root.clone();
                let db = self.db.clone();
                self.workers
                    .spawn_blocking(move || {
                        if !root.is_absolute() {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "Owner staging requires an absolute root",
                            ));
                        }
                        fs::create_dir_all(
                            root.parent()
                                .ok_or_else(|| invalid("Staging root has no parent"))?,
                        )?;
                        crate::common::fs::create_private_dir(&root)?;
                        let root = fs::canonicalize(root)?;
                        let lock_path = root.join("store.lock");
                        if lock_path.exists()
                            && !fs::symlink_metadata(&lock_path)?.file_type().is_file()
                        {
                            return Err(invalid("Invalid staging lock"));
                        }
                        let lock = OpenOptions::new()
                            .read(true)
                            .write(true)
                            .create(true)
                            .truncate(false)
                            .open(lock_path)?;
                        crate::common::fs::try_lock_exclusive(&lock)?;
                        crate::storage::claim_root(&root, b"backdit/owner-sources")?;
                        let transfers = db.list_all_transfers().map_err(io::Error::other)?;
                        let mut retained: HashSet<_> = transfers
                            .into_iter()
                            .filter(|t| {
                                t.direction == TransferDirection::Upload
                                    && t.status != TransferStatus::Completed
                            })
                            .filter_map(|t| t.source_path.map(PathBuf::from))
                            .collect();
                        retained.extend(
                            db.list_pending_uploads()
                                .map_err(io::Error::other)?
                                .into_iter()
                                .map(|upload| PathBuf::from(upload.temp_file_path)),
                        );
                        let mut sizes = HashMap::new();
                        for entry in fs::read_dir(&root)? {
                            let entry = entry?;
                            if matches!(
                                entry.file_name().to_str(),
                                Some("store.lock" | "store.kind")
                            ) {
                                continue;
                            }
                            let path = entry.path();
                            if path.extension().and_then(|s| s.to_str()) != Some("source")
                                || path
                                    .file_stem()
                                    .and_then(|s| s.to_str())
                                    .and_then(|s| Uuid::parse_str(s).ok())
                                    .is_none()
                                || !fs::symlink_metadata(&path)?.file_type().is_file()
                            {
                                return Err(invalid("Unknown staging entry"));
                            }
                            if retained.contains(&path) {
                                sizes.insert(path, entry.metadata()?.len());
                            } else {
                                fs::remove_file(path)?;
                            }
                        }
                        Ok(Arc::new(Mutex::new(State {
                            root,
                            sizes,
                            active: HashSet::new(),
                            chunk_writers: HashMap::new(),
                            _lock: lock,
                        })))
                    })
                    .await
                    .map_err(io::Error::other)?
            })
            .await
            .cloned()
    }
    pub(crate) async fn create(&self) -> io::Result<(SourceLease, tokio::fs::File)> {
        let state = self.state().await?;
        let db = self.db.clone();
        let workers = self.workers.clone();
        let cleanup_workers = workers.clone();
        #[cfg(test)]
        let checkpoint = self.creation_checkpoint.lock().unwrap().take();
        let (send, receive) = tokio::sync::oneshot::channel();
        // The async producer stays tracked while a canceled caller's blocking
        // result is discarded. Lease cleanup is then registered before this
        // producer exits, so shutdown cannot observe a false empty registry.
        self.workers.spawn(async move {
            let result = workers
                .spawn_blocking(move || {
                    let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
                    if guard.sizes.len() >= MAX_SOURCES {
                        return Err(io::Error::new(
                            io::ErrorKind::WouldBlock,
                            "Owner staging source limit reached; resume existing uploads",
                        ));
                    }
                    let path = guard.root.join(format!("{}.source", Uuid::new_v4()));
                    let file = crate::common::fs::create_new_file(&path, Some(0o600))?;
                    guard.sizes.insert(path.clone(), 0);
                    guard.active.insert(path.clone());
                    drop(guard);
                    #[cfg(test)]
                    if let Some(checkpoint) = checkpoint {
                        checkpoint();
                    }
                    Ok((
                        SourceLease {
                            path,
                            state,
                            db,
                            workers: cleanup_workers,
                            handed_off: false,
                        },
                        file,
                    ))
                })
                .await
                .map_err(io::Error::other)
                .and_then(|result| result);
            if let Err(result) = send.send(result) {
                drop(result);
            }
        });
        let (lease, file) = receive.await.map_err(io::Error::other)??;
        Ok((lease, tokio::fs::File::from_std(file)))
    }
    pub(crate) async fn acquire(&self, path: &Path) -> io::Result<Option<SourceLease>> {
        let state = self.state().await?;
        let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.sizes.contains_key(path) {
            return Ok(None);
        }
        if guard.chunk_writers.get(path).copied().unwrap_or(0) > 0
            || !guard.active.insert(path.to_path_buf())
        {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "Upload source is already active",
            ));
        }
        drop(guard);
        Ok(Some(SourceLease {
            path: path.to_path_buf(),
            state,
            db: self.db.clone(),
            workers: self.workers.clone(),
            handed_off: true,
        }))
    }

    pub(crate) async fn is_staged_path(&self, path: &Path) -> bool {
        let Ok(state) = self.state().await else {
            return false;
        };
        let guard = state.lock().unwrap_or_else(|e| e.into_inner());
        guard.sizes.contains_key(path) || path.starts_with(&guard.root)
    }
}
impl SourceLease {
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
    pub(crate) fn reserve(&self, additional: usize) -> io::Result<()> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let used = state
            .sizes
            .values()
            .try_fold(0u64, |total, size| total.checked_add(*size))
            .ok_or_else(|| invalid("Staging size overflow"))?;
        if used.saturating_add(additional as u64) > MAX_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "Owner staging byte limit reached; resume existing uploads",
            ));
        }
        *state
            .sizes
            .get_mut(&self.path)
            .ok_or_else(|| invalid("Staging source is missing"))? += additional as u64;
        Ok(())
    }
    /// Return bytes reserved past `size` after the source file was truncated to it.
    pub(crate) fn reset_reservation(&self, size: u64) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(reserved) = state.sizes.get_mut(&self.path) {
            *reserved = size;
        }
    }
    pub(crate) fn hand_off(&mut self) {
        self.handed_off = true;
    }
    pub(crate) async fn sync_parent(&self) -> io::Result<()> {
        #[cfg(unix)]
        {
            let parent = self
                .path
                .parent()
                .ok_or_else(|| invalid("Source has no parent"))?
                .to_path_buf();
            self.workers
                .spawn_blocking(move || File::open(parent)?.sync_all())
                .await
                .map_err(io::Error::other)??;
        }
        // Windows directory power-loss durability remains an explicit platform gap.
        Ok(())
    }
    /// Only after the producer has settled, so a detached DB prepare cannot race deletion.
    pub(crate) async fn settle(&mut self) -> io::Result<()> {
        let db = self.db.clone();
        let path = self.path.clone();
        let keep = self
            .workers
            .spawn_blocking(move || {
                let transfer = db
                    .list_all_transfers()
                    .map_err(io::Error::other)?
                    .iter()
                    .any(|t| {
                        t.direction == TransferDirection::Upload
                            && t.status != TransferStatus::Completed
                            && t.source_path.as_deref() == path.to_str()
                    });
                let pending = db
                    .list_pending_uploads()
                    .map_err(io::Error::other)?
                    .iter()
                    .any(|upload| Some(upload.temp_file_path.as_str()) == path.to_str());
                Ok::<_, io::Error>(transfer || pending)
            })
            .await
            .map_err(io::Error::other)??;
        if !keep {
            self.handed_off = false;
        }
        Ok(())
    }
}
impl Drop for SourceLease {
    fn drop(&mut self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if self.handed_off {
            state.active.remove(&self.path);
            return;
        }
        // Keep the slot and active lease until the cleanup worker closes the file.
        drop(state);
        let state = self.state.clone();
        let path = self.path.clone();
        self.workers.spawn(async move {
            let mut removed = false;
            for attempt in 0..4 {
                match tokio::fs::remove_file(&path).await {
                    Ok(()) => {
                        removed = true;
                        break;
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        removed = true;
                        break;
                    }
                    Err(e) if attempt == 3 => tracing::warn!(%e, "Owner staging cleanup failed"),
                    Err(_) => tokio::time::sleep(std::time::Duration::from_millis(25)).await,
                }
            }
            let mut state = state.lock().unwrap_or_else(|e| e.into_inner());
            state.active.remove(&path);
            if removed {
                state.sizes.remove(&path);
            }
        });
    }
}
fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;
    fn retain(db: &MetadataDb, path: &Path) {
        let progress = crate::metadata::TransferProgress {
            id: Uuid::new_v4(),
            file_id: Some(Uuid::new_v4()),
            direction: TransferDirection::Upload,
            status: TransferStatus::Paused,
            file_name: "source.bin".into(),
            file_size: 1,
            total_chunks: 1,
            chunks_completed: 0,
            bytes_transferred: 0,
            started_at: 1,
            updated_at: 1,
            error: None,
            source_path: Some(path.to_str().unwrap().into()),
            nonce: Some([1; 24]),
            content_hash: Some([2; 32]),
        };
        db.put_transfer(&progress).unwrap();
    }
    #[tokio::test]
    async fn cancellation_during_creation_keeps_handoff_and_cleanup_in_shutdown_drain() {
        let temp = tempfile::tempdir().unwrap();
        let db = Arc::new(
            MetadataDb::open(&temp.path().join("metadata.redb"), &Default::default()).unwrap(),
        );
        let workers = WorkerSet::new(tokio_util::sync::CancellationToken::new());
        let sources = Arc::new(OwnerSources::new(
            temp.path().join("sources"),
            db,
            workers.clone(),
        ));
        let (ready, started) = tokio::sync::oneshot::channel();
        let (release, held) = std::sync::mpsc::channel();
        *sources.creation_checkpoint.lock().unwrap() = Some(Box::new(move || {
            ready.send(()).unwrap();
            held.recv().unwrap();
        }));
        let producer = sources.clone();
        let call = tokio::spawn(async move { producer.create().await });
        started.await.unwrap();
        call.abort();
        assert!(matches!(call.await, Err(error) if error.is_cancelled()));
        assert!(
            workers
                .drain(std::time::Duration::from_millis(20))
                .await
                .is_err()
        );
        release.send(()).unwrap();
        workers
            .drain(std::time::Duration::from_secs(3))
            .await
            .unwrap();
        let state = sources.state().await.unwrap();
        let guard = state.lock().unwrap();
        assert!(guard.sizes.is_empty());
        assert!(guard.active.is_empty());
        assert!(
            !std::fs::read_dir(&guard.root)
                .unwrap()
                .flatten()
                .any(|entry| entry
                    .path()
                    .extension()
                    .is_some_and(|extension| extension == "source"))
        );
    }

    #[tokio::test]
    async fn aggregate_budget_and_canceled_reception_release_admission() {
        let temp = tempfile::tempdir().unwrap();
        let db = Arc::new(
            MetadataDb::open(&temp.path().join("metadata.redb"), &Default::default()).unwrap(),
        );
        let workers = WorkerSet::new(tokio_util::sync::CancellationToken::new());
        let sources = OwnerSources::new(temp.path().join("sources"), db, workers.clone());
        let (first, first_file) = sources.create().await.unwrap();
        let (second, second_file) = sources.create().await.unwrap();
        first.reserve((MAX_BYTES - 1) as usize).unwrap();
        second.reserve(1).unwrap();
        assert_eq!(
            second.reserve(1).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        let first_path = first.path().to_path_buf();
        let second_path = second.path().to_path_buf();
        drop(first_file);
        drop(second_file);
        drop(first);
        drop(second);
        workers
            .drain(std::time::Duration::from_secs(3))
            .await
            .unwrap();
        assert!(!first_path.exists());
        assert!(!second_path.exists());
        let (replacement, file) = sources.create().await.unwrap();
        replacement.reserve(MAX_BYTES as usize).unwrap();
        drop(file);
        drop(replacement);
        workers
            .drain(std::time::Duration::from_secs(3))
            .await
            .unwrap();
    }
    #[tokio::test]
    async fn restart_preserves_prepared_sources_and_count_limit_but_removes_orphan() {
        let temp = tempfile::tempdir().unwrap();
        let db = Arc::new(
            MetadataDb::open(&temp.path().join("metadata.redb"), &Default::default()).unwrap(),
        );
        let workers = WorkerSet::new(tokio_util::sync::CancellationToken::new());
        let root = temp.path().join("sources");
        let sources = OwnerSources::new(root.clone(), db.clone(), workers.clone());
        let mut paths = Vec::new();
        for _ in 0..MAX_SOURCES {
            let (mut source, mut file) = sources.create().await.unwrap();
            source.reserve(1).unwrap();
            file.write_all(b"x").await.unwrap();
            file.sync_all().await.unwrap();
            retain(&db, source.path());
            paths.push(source.path().to_path_buf());
            source.hand_off();
            drop(file);
            source.settle().await.unwrap();
            drop(source);
        }
        assert!(matches!(sources.create().await, Err(e) if e.kind() == io::ErrorKind::WouldBlock));
        let orphan = root.join(format!("{}.source", Uuid::new_v4()));
        fs::write(&orphan, b"unprepared original").unwrap();
        drop(sources);
        let reopened = OwnerSources::new(root, db, workers.clone());
        assert!(matches!(reopened.create().await, Err(e) if e.kind() == io::ErrorKind::WouldBlock));
        assert!(!orphan.exists());
        for path in paths {
            assert_eq!(fs::read(&path).unwrap(), b"x");
        }
        // Retained sources can still be leased while new admission is exhausted.
        let path = reopened
            .state()
            .await
            .unwrap()
            .lock()
            .unwrap()
            .sizes
            .keys()
            .next()
            .unwrap()
            .clone();
        let lease = reopened.acquire(&path).await.unwrap().unwrap();
        assert!(
            matches!(reopened.acquire(&path).await, Err(e) if e.kind() == io::ErrorKind::WouldBlock)
        );
        drop(lease);
    }
}
