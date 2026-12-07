//! Core database handle and initialization.

use redb::{
    Database, Durability, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableHandle,
    WriteTransaction,
};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use crate::paths;

use super::tables::*;
use super::types::MetadataError;
use crate::config::{MetadataConfig, MetadataDurability};

/// Metadata schema is independent from individual record envelope versions.
pub const METADATA_SCHEMA_VERSION: u32 = 5;

#[derive(Debug, Clone, Copy)]
struct MetadataWriteOptions {
    critical_durability: Durability,
    soft_state_durability: Durability,
    two_phase_commit: bool,
    quick_repair: bool,
}

impl MetadataWriteOptions {
    fn from_config(cfg: &MetadataConfig) -> Self {
        fn map(d: MetadataDurability) -> Durability {
            match d {
                MetadataDurability::None => Durability::None,
                MetadataDurability::Immediate => Durability::Immediate,
            }
        }

        Self {
            critical_durability: map(cfg.critical_durability),
            soft_state_durability: map(cfg.soft_state.durability),
            two_phase_commit: cfg.two_phase_commit,
            quick_repair: cfg.quick_repair,
        }
    }
}

#[derive(Default)]
pub(crate) struct SoftStatePending {
    pub(crate) last_seen: HashMap<Vec<u8>, u64>,
    pub(crate) last_shard_served: HashMap<Vec<u8>, u64>,
}

impl SoftStatePending {
    fn is_empty(&self) -> bool {
        self.last_seen.is_empty() && self.last_shard_served.is_empty()
    }

    fn approx_key_count(&self) -> usize {
        self.last_seen.len() + self.last_shard_served.len()
    }
}

struct SoftStateInner {
    pending: Mutex<SoftStatePending>,
    cv: Condvar,
    closed: AtomicBool,
    flush_interval: Duration,
    max_pending_entries: usize,
}

/// Handle to the Backdit metadata database.
pub struct MetadataDb {
    pub(crate) db: Arc<Database>,
    pub(crate) repair_runtime: Arc<crate::repair_runtime::RepairRuntime>,
    write_opts: MetadataWriteOptions,
    soft_state: Option<Arc<SoftStateInner>>,
    worker: Mutex<Option<std::thread::JoinHandle<Result<(), MetadataError>>>>,
    closed: AtomicBool,
    summary_epoch: AtomicU64,
    pub(crate) summary_counters: Arc<super::summary_counters::SummaryCountersCell>,
    pub(crate) partner_hint_seen:
        Mutex<std::collections::HashMap<crate::account::AccountId, (Vec<u8>, Vec<String>, u64)>>,
    pub(crate) pending_ledger_traffic:
        Mutex<std::collections::HashMap<crate::account::AccountId, (u64, u64)>>,
}

impl MetadataDb {
    /// Open or create the database at the specified path.
    pub fn open(path: &PathBuf, config: &MetadataConfig) -> Result<Self, MetadataError> {
        // Ensure parent directory exists
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        Self::open_database(Database::create(path)?, config)
    }

    /// Open an isolated in-memory redb instance (same ACID B-tree tables, zero disk churn).
    pub fn open_in_memory(config: &MetadataConfig) -> Result<Self, MetadataError> {
        let db = Database::builder().create_with_backend(redb::backends::InMemoryBackend::new())?;
        Self::open_database(db, config)
    }

    fn open_database(raw_db: Database, config: &MetadataConfig) -> Result<Self, MetadataError> {
        let db = Arc::new(raw_db);
        let write_opts = MetadataWriteOptions::from_config(config);

        // A tableless redb is fresh. Any versionless alpha database, even with
        // empty tables, must be deliberately discarded outside this API.
        let read_txn = db.begin_read()?;
        let has_tables = read_txn.list_tables()?.next().is_some()
            || read_txn.list_multimap_tables()?.next().is_some();
        if has_tables {
            let table = read_txn.open_table(TABLE_SCHEMA).map_err(|_| {
                MetadataError::UnsupportedSchema(
                    "versionless database; fresh Backdit data directory required".into(),
                )
            })?;
            let version = table.get(0)?.map(|v| v.value());
            if version != Some(METADATA_SCHEMA_VERSION) || table.len()? != 1 {
                return Err(MetadataError::UnsupportedSchema(format!(
                    "Alpha database schema changed in v0.1.19 (expected schema {METADATA_SCHEMA_VERSION}, found {version:?}); reset the local metadata directory"
                )));
            }
            let expected_tables = [
                TABLE_SCHEMA.name(),
                TABLE_BILATERAL_LEDGER.name(),
                TABLE_BANDWIDTH_USAGE.name(),
                TABLE_PLACEMENT_OBSERVATIONS.name(),
                TABLE_STRIPE_REPAIR_STATE.name(),
                TABLE_REPAIR_JOBS.name(),
                TABLE_REPAIR_DUE.name(),
                TABLE_BACKUP_DELETIONS.name(),
                TABLE_REPAIR_CLAIMS.name(),
                TABLE_REPAIR_PLANS.name(),
                TABLE_ACTIVE_REPAIR_PLANS.name(),
                TABLE_PLACEMENTS.name(),
                TABLE_JOURNAL.name(),
                TABLE_HOST_PLACEMENTS.name(),
                TABLE_DEVICE_REVOCATIONS.name(),
                TABLE_BACKUP_INTENTS.name(),
                TABLE_BACKUP_STRIPE_HASHES.name(),
                TABLE_PACKS.name(),
                TABLE_PACK_MEMBERS.name(),
                TABLE_PLACEMENT_INDEX.name(),
                TABLE_PLACEMENT_DELETE_INDEX.name(),
                TABLE_FILES.name(),
                TABLE_PEERS.name(),
                TABLE_PENDING_UPLOADS.name(),
                TABLE_UPLOAD_COMPLETIONS.name(),
                TABLE_FILE_HEALTH.name(),
                TABLE_TRANSFERS.name(),
                TABLE_PEER_AUDIT_QUEUE.name(),
                TABLE_PEER_AUDIT_SCHEDULE.name(),
                TABLE_PEER_OFFLINE_QUEUE.name(),
                TABLE_PEER_OFFLINE_SCHEDULE.name(),
                TABLE_STORAGE_METRICS.name(),
                TABLE_LOCAL_SOURCES.name(),
            ];
            let actual_tables = read_txn
                .list_tables()?
                .map(|table| table.name().to_owned())
                .collect::<std::collections::HashSet<_>>();
            if actual_tables.len() != expected_tables.len()
                || expected_tables
                    .iter()
                    .any(|name| !actual_tables.contains(*name))
                || read_txn.list_multimap_tables()?.next().is_some()
            {
                return Err(MetadataError::InvalidRecord(
                    "metadata table inventory is incomplete or contains unknown tables".into(),
                ));
            }
        }
        drop(read_txn);

        // Initialize schema and all tables in one durable commit.
        let mut write_txn = db.begin_write()?;
        write_txn.set_two_phase_commit(write_opts.two_phase_commit);
        write_txn.set_quick_repair(write_opts.quick_repair);
        write_txn.set_durability(Durability::Immediate)?;
        {
            write_txn
                .open_table(TABLE_SCHEMA)?
                .insert(0, METADATA_SCHEMA_VERSION)?;
            let _ = write_txn.open_table(TABLE_PLACEMENT_OBSERVATIONS)?;
            let _ = write_txn.open_table(TABLE_STRIPE_REPAIR_STATE)?;
            let _ = write_txn.open_table(TABLE_REPAIR_JOBS)?;
            let _ = write_txn.open_table(TABLE_REPAIR_DUE)?;
            let _ = write_txn.open_table(TABLE_BACKUP_DELETIONS)?;
            let _ = write_txn.open_table(TABLE_REPAIR_CLAIMS)?;
            let _ = write_txn.open_table(TABLE_REPAIR_PLANS)?;
            let _ = write_txn.open_table(TABLE_ACTIVE_REPAIR_PLANS)?;
            let _ = write_txn.open_table(TABLE_PLACEMENTS)?;
            let _ = write_txn.open_table(TABLE_JOURNAL)?;
            let _ = write_txn.open_table(TABLE_HOST_PLACEMENTS)?;
            let _ = write_txn.open_table(TABLE_DEVICE_REVOCATIONS)?;
            let _ = write_txn.open_table(TABLE_BACKUP_INTENTS)?;
            let _ = write_txn.open_table(TABLE_BACKUP_STRIPE_HASHES)?;
            let _ = write_txn.open_table(TABLE_PACKS)?;
            let _ = write_txn.open_table(TABLE_PACK_MEMBERS)?;
            let _ = write_txn.open_table(TABLE_PLACEMENT_INDEX)?;
            let _ = write_txn.open_table(TABLE_PLACEMENT_DELETE_INDEX)?;
            let _ = write_txn.open_table(TABLE_FILES)?;
            // Owned caches and hosted objects live in independent filesystem stores.
            let _ = write_txn.open_table(TABLE_PEERS)?;
            let _ = write_txn.open_table(TABLE_PENDING_UPLOADS)?;
            let _ = write_txn.open_table(TABLE_UPLOAD_COMPLETIONS)?;
            let _ = write_txn.open_table(TABLE_BILATERAL_LEDGER)?;
            let _ = write_txn.open_table(TABLE_BANDWIDTH_USAGE)?;
            let _ = write_txn.open_table(TABLE_FILE_HEALTH)?;
            let _ = write_txn.open_table(TABLE_TRANSFERS)?;

            // Sentinel performance indexes
            let _ = write_txn.open_table(TABLE_PEER_AUDIT_QUEUE)?;
            let _ = write_txn.open_table(TABLE_PEER_AUDIT_SCHEDULE)?;
            let _ = write_txn.open_table(TABLE_PEER_OFFLINE_QUEUE)?;
            let _ = write_txn.open_table(TABLE_PEER_OFFLINE_SCHEDULE)?;

            // Persistent counters for shard store disk usage.
            let _ = write_txn.open_table(TABLE_STORAGE_METRICS)?;
            let _ = write_txn.open_table(TABLE_LOCAL_SOURCES)?;
        }
        write_txn.commit()?;

        let summary_counters = Arc::new(super::summary_counters::SummaryCountersCell::new());
        let (soft_state, worker) = if config.soft_state.enabled {
            let inner = Arc::new(SoftStateInner {
                pending: Mutex::new(SoftStatePending::default()),
                cv: Condvar::new(),
                closed: AtomicBool::new(false),
                flush_interval: Duration::from_millis(config.soft_state.flush_interval_ms.max(1)),
                max_pending_entries: config.soft_state.max_pending_entries,
            });
            let db_for_thread = db.clone();
            let counters_for_thread = summary_counters.clone();
            let thread_inner = inner.clone();
            let worker = std::thread::Builder::new()
                .name("backdit-metadata-softstate".into())
                .spawn(move || {
                    let mut pending = thread_inner.pending.lock().unwrap_or_else(|e| e.into_inner());
                    loop {
                        let closing = thread_inner.closed.load(Ordering::Acquire);
                        if !pending.is_empty() {
                            // Retain queued work on failure. Shutdown retries it with
                            // immediate durability and reports a failure to its caller.
                            let mut opts = write_opts;
                            if closing { opts.soft_state_durability = Durability::Immediate; }
                            match Self::apply_soft_state_pending(&db_for_thread, &counters_for_thread, &opts, &pending) {
                                Ok(()) => *pending = SoftStatePending::default(),
                                Err(error) if closing => return Err(error),
                                Err(error) => tracing::warn!(%error, "Soft-state metadata flush failed; retained for retry"),
                            }
                        }
                        if closing { return Ok(()); }
                        let (guard, _) = thread_inner.cv.wait_timeout(pending, thread_inner.flush_interval)
                            .unwrap_or_else(|e| e.into_inner());
                        pending = guard;
                    }
                })?;
            (Some(inner), Some(worker))
        } else {
            (None, None)
        };

        Ok(Self {
            repair_runtime: Arc::new(crate::repair_runtime::RepairRuntime::new(db.clone())),
            db,
            write_opts,
            soft_state,
            worker: Mutex::new(worker),
            closed: AtomicBool::new(false),
            summary_epoch: AtomicU64::new(1),
            summary_counters,
            partner_hint_seen: Mutex::new(std::collections::HashMap::new()),
            pending_ledger_traffic: Mutex::new(std::collections::HashMap::new()),
        })
    }

    /// Stop and join the background writer, then durably commit all queued work.
    /// Producers must stop first. Repeated calls are safe; writes after shutdown
    /// fail explicitly and readers remain usable until the last database owner drops.
    pub fn shutdown(&self) -> Result<(), MetadataError> {
        let mut worker = self.worker.lock().unwrap_or_else(|e| e.into_inner());
        self.closed.store(true, Ordering::Release);
        if let Some(inner) = &self.soft_state {
            let _pending = inner.pending.lock().unwrap_or_else(|e| e.into_inner());
            inner.closed.store(true, Ordering::Release);
            inner.cv.notify_all();
        }
        let worker_result = match worker.take() {
            Some(handle) => handle.join().map_err(|_| MetadataError::WorkerPanicked)?,
            None => Ok(()),
        };
        // A final immediate commit is also required if the worker had already
        // written its last snapshot with non-durable soft-state settings.
        self.flush_soft_state()?;
        let mut transaction = self.db.begin_write()?;
        transaction.set_durability(Durability::Immediate)?;
        transaction.commit()?;
        worker_result
    }

    /// Returns the monotonic write/invalidation epoch for cached read summaries.
    pub fn summary_epoch(&self) -> u64 {
        self.summary_epoch.load(Ordering::Acquire)
    }

    /// Marks cached read summaries stale immediately after metadata mutations.
    pub fn bump_summary_epoch(&self) {
        self.summary_epoch.fetch_add(1, Ordering::Release);
    }

    pub(crate) fn begin_write_critical(&self) -> Result<WriteTransaction, MetadataError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(MetadataError::Closed);
        }
        self.bump_summary_epoch();
        let mut txn = self.db.begin_write()?;
        txn.set_two_phase_commit(self.write_opts.two_phase_commit);
        txn.set_quick_repair(self.write_opts.quick_repair);
        txn.set_durability(self.write_opts.critical_durability)?;
        Ok(txn)
    }

    /// Persist whether local metadata has un-published Recovery Capsule changes.
    pub fn set_capsule_dirty(&self, dirty: bool) -> Result<(), MetadataError> {
        const KEY: &[u8] = b"recovery_capsule_dirty";
        let write_txn = self.begin_write_critical()?;
        {
            let mut table = write_txn.open_table(TABLE_STORAGE_METRICS)?;
            let val: [u8; 1] = [u8::from(dirty)];
            table.insert(KEY, val.as_slice())?;
        }
        write_txn.commit()?;
        Ok(())
    }

    /// Read persisted Recovery Capsule dirty flag (survives crashes inside debounce window).
    pub fn is_capsule_dirty(&self) -> Result<bool, MetadataError> {
        const KEY: &[u8] = b"recovery_capsule_dirty";
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(TABLE_STORAGE_METRICS)?;
        Ok(table
            .get(KEY)?
            .is_some_and(|v| v.value().first().copied().unwrap_or(0) != 0))
    }

    /// Persist the sequence number of the last successfully published Recovery Capsule.
    pub fn set_last_published_capsule_seq(&self, seq: u64) -> Result<(), MetadataError> {
        const KEY: &[u8] = b"recovery_capsule_last_published_seq";
        let write_txn = self.begin_write_critical()?;
        {
            let mut table = write_txn.open_table(TABLE_STORAGE_METRICS)?;
            table.insert(KEY, seq.to_be_bytes().as_slice())?;
        }
        write_txn.commit()?;
        Ok(())
    }

    /// Read the sequence number of the last successfully published Recovery Capsule.
    pub fn last_published_capsule_seq(&self) -> Result<u64, MetadataError> {
        const KEY: &[u8] = b"recovery_capsule_last_published_seq";
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(TABLE_STORAGE_METRICS)?;
        if let Some(val) = table.get(KEY)?
            && val.value().len() == 8
        {
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(val.value());
            return Ok(u64::from_be_bytes(bytes));
        }
        Ok(0)
    }

    /// Persist known healthy Recovery Capsule replica PeerIds (`libp2p::PeerId::to_bytes()`).
    pub fn set_recovery_replicas(&self, peers: &[Vec<u8>]) -> Result<(), MetadataError> {
        const KEY: &[u8] = b"recovery_capsule_replicas";
        const MAX_RECOVERY_REPLICAS_BYTES: usize = 1024 * 1024;
        let encoded = postcard::to_allocvec(peers)
            .map_err(|e| MetadataError::InvalidRecord(e.to_string()))?;
        if encoded.len() > MAX_RECOVERY_REPLICAS_BYTES {
            return Err(MetadataError::InvalidRecord(
                "recovery replicas exceed size limit".into(),
            ));
        }
        let write_txn = self.begin_write_critical()?;
        {
            let mut table = write_txn.open_table(TABLE_STORAGE_METRICS)?;
            table.insert(KEY, encoded.as_slice())?;
        }
        write_txn.commit()?;
        Ok(())
    }

    /// Read remembered healthy Recovery Capsule replica PeerIds.
    pub fn get_recovery_replicas(&self) -> Result<Vec<Vec<u8>>, MetadataError> {
        const KEY: &[u8] = b"recovery_capsule_replicas";
        const MAX_RECOVERY_REPLICAS_BYTES: usize = 1024 * 1024;
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(TABLE_STORAGE_METRICS)?;
        match table.get(KEY)? {
            Some(val) => {
                let raw = val.value();
                if raw.len() > MAX_RECOVERY_REPLICAS_BYTES {
                    return Err(MetadataError::InvalidRecord(
                        "recovery replicas exceed size limit".into(),
                    ));
                }
                let (peers, trailing): (Vec<Vec<u8>>, &[u8]) = postcard::take_from_bytes(raw)
                    .map_err(|e| MetadataError::InvalidRecord(e.to_string()))?;
                if !trailing.is_empty() {
                    return Err(MetadataError::InvalidRecord(
                        "trailing bytes in recovery replicas".into(),
                    ));
                }
                Ok(peers)
            }
            None => Ok(Vec::new()),
        }
    }

    /// Force-flush any queued soft-state updates.
    pub fn flush_soft_state(&self) -> Result<(), MetadataError> {
        let Some(inner) = &self.soft_state else {
            return Ok(());
        };

        let mut pending = inner.pending.lock().unwrap_or_else(|e| e.into_inner());
        if pending.is_empty() {
            return Ok(());
        }
        let mut opts = self.write_opts;
        opts.soft_state_durability = Durability::Immediate;
        Self::apply_soft_state_pending(&self.db, &self.summary_counters, &opts, &pending)?;
        *pending = SoftStatePending::default();
        Ok(())
    }

    pub(crate) fn soft_state_enabled(&self) -> bool {
        self.soft_state.is_some()
    }

    fn apply_soft_state_pending(
        db: &Database,
        _summary_counters: &super::summary_counters::SummaryCountersCell,
        write_opts: &MetadataWriteOptions,
        pending: &SoftStatePending,
    ) -> Result<(), MetadataError> {
        if pending.is_empty() {
            return Ok(());
        }

        let mut write_txn = db.begin_write()?;
        write_txn.set_two_phase_commit(write_opts.two_phase_commit);
        write_txn.set_quick_repair(write_opts.quick_repair);
        write_txn.set_durability(write_opts.soft_state_durability)?;

        // Peer soft-state writes
        if !pending.last_seen.is_empty() || !pending.last_shard_served.is_empty() {
            let mut table = write_txn.open_table(TABLE_PEERS)?;
            for (peer_id, ts) in &pending.last_seen {
                let mut stats = match table.get(peer_id.as_slice())? {
                    Some(value) => {
                        super::envelope::deserialize::<super::types::PeerStats>(value.value())?
                    }
                    None => super::types::PeerStats::default(),
                };
                stats.last_seen = *ts;
                let value = super::envelope::serialize(&stats)?;
                table.insert(peer_id.as_slice(), value.as_slice())?;
            }
            for (peer_id, ts) in &pending.last_shard_served {
                let mut stats = match table.get(peer_id.as_slice())? {
                    Some(value) => {
                        super::envelope::deserialize::<super::types::PeerStats>(value.value())?
                    }
                    None => super::types::PeerStats::default(),
                };
                stats.last_shard_served = *ts;
                let value = super::envelope::serialize(&stats)?;
                table.insert(peer_id.as_slice(), value.as_slice())?;
            }
        }

        write_txn.commit()?;
        Ok(())
    }

    pub(crate) fn enqueue_soft_state<F>(&self, f: F) -> Result<(), MetadataError>
    where
        F: FnOnce(&mut SoftStatePending),
    {
        let Some(inner) = &self.soft_state else {
            return Ok(());
        };

        let should_flush_now = {
            let mut guard = inner.pending.lock().unwrap_or_else(|e| e.into_inner());
            if inner.closed.load(Ordering::Acquire) {
                return Err(MetadataError::Closed);
            }
            f(&mut guard);
            let over = guard.approx_key_count() >= inner.max_pending_entries;
            // Wake the flush thread promptly.
            inner.cv.notify_one();
            over
        };

        // Backpressure: if we've buffered too many distinct keys, flush synchronously.
        if should_flush_now {
            self.flush_soft_state()?;
        }

        Ok(())
    }

    /// Get the default database path.
    pub fn try_default_path() -> Result<PathBuf, crate::paths::PathError> {
        Ok(paths::try_data_dir()?.join("metadata.redb"))
    }
}

impl Drop for MetadataDb {
    fn drop(&mut self) {
        if let Err(error) = self.shutdown() {
            tracing::error!(%error, "Metadata shutdown failed");
        }
    }
}
