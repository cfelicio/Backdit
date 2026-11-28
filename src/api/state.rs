//! Shared API state.

use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};
use std::time::{Duration, Instant};
use tokio::sync::RwLock;

use super::types::{DurabilitySummary, HostedPeerInfo, RemoteHostPeerInfo};
use crate::controller::Controller;
use crate::metadata::MetadataDb;
use crate::network::NetworkHandle;
use crate::runtime_config::RuntimeConfig;

/// TTL for cached aggregate status/peer summaries (invalidated earlier on any write epoch bump).
pub const SUMMARY_CACHE_TTL: Duration = Duration::from_secs(15);

#[derive(Clone, Debug)]
pub struct StatusDbSnapshot {
    pub files_count: usize,
    pub storage_used_bytes: u64,
    pub bilateral_balance_gib_hours: Option<f64>,
    pub storage_runway_days: Option<f64>,
    pub audit_challenges_passed: Option<u64>,
    pub bootstrap_debt_bytes: Option<u64>,
    pub weakest_file_id: Option<String>,
    pub weakest_chunk_shards: Option<u8>,
    pub survival_state: Option<String>,
    pub durability: DurabilitySummary,
}

struct CachedEntry<T> {
    value: Arc<T>,
    epoch: u64,
    expires_at: Instant,
}

#[derive(Default)]
struct SummaryCacheInner {
    status: Option<CachedEntry<StatusDbSnapshot>>,
    hosted_peers: Option<CachedEntry<Vec<HostedPeerInfo>>>,
    my_data_hosts: Option<CachedEntry<Vec<RemoteHostPeerInfo>>>,
}

/// Short-TTL (`15s`), write-invalidated aggregate snapshot cache eliminating `O(N)`
/// table scans across `/api/v1/status`, `/api/v1/peers/hosting`, and `/api/v1/peers/hosting-my-data`.
#[derive(Default)]
pub struct ApiSummaryCache {
    manual_epoch: AtomicU64,
    inner: Mutex<SummaryCacheInner>,
}

impl ApiSummaryCache {
    fn effective_epoch(&self, db_epoch: u64) -> u64 {
        db_epoch ^ self.manual_epoch.load(Ordering::Acquire).rotate_left(17)
    }

    pub fn invalidate(&self) {
        self.manual_epoch.fetch_add(1, Ordering::Release);
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.status = None;
        inner.hosted_peers = None;
        inner.my_data_hosts = None;
    }

    pub fn get_status(&self, db_epoch: u64) -> Option<Arc<StatusDbSnapshot>> {
        let epoch = self.effective_epoch(db_epoch);
        let now = Instant::now();
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner
            .status
            .as_ref()
            .filter(|e| e.epoch == epoch && e.expires_at > now)
            .map(|e| Arc::clone(&e.value))
    }

    pub fn current_epoch_token(&self, db_epoch: u64) -> u64 {
        self.effective_epoch(db_epoch)
    }

    pub fn put_status(&self, built_epoch: u64, db: &MetadataDb, snapshot: StatusDbSnapshot) {
        let current = self.effective_epoch(db.summary_epoch());
        if current != built_epoch {
            return;
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.status = Some(CachedEntry {
            value: Arc::new(snapshot),
            epoch: current,
            expires_at: Instant::now() + SUMMARY_CACHE_TTL,
        });
    }

    pub fn get_hosted_peers(&self, db_epoch: u64) -> Option<Arc<Vec<HostedPeerInfo>>> {
        let epoch = self.effective_epoch(db_epoch);
        let now = Instant::now();
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner
            .hosted_peers
            .as_ref()
            .filter(|e| e.epoch == epoch && e.expires_at > now)
            .map(|e| Arc::clone(&e.value))
    }

    pub fn put_hosted_peers(&self, built_epoch: u64, db: &MetadataDb, list: Vec<HostedPeerInfo>) {
        let current = self.effective_epoch(db.summary_epoch());
        if current != built_epoch {
            return;
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.hosted_peers = Some(CachedEntry {
            value: Arc::new(list),
            epoch: current,
            expires_at: Instant::now() + SUMMARY_CACHE_TTL,
        });
    }

    pub fn get_my_data_hosts(&self, db_epoch: u64) -> Option<Arc<Vec<RemoteHostPeerInfo>>> {
        let epoch = self.effective_epoch(db_epoch);
        let now = Instant::now();
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner
            .my_data_hosts
            .as_ref()
            .filter(|e| e.epoch == epoch && e.expires_at > now)
            .map(|e| Arc::clone(&e.value))
    }

    pub fn put_my_data_hosts(
        &self,
        built_epoch: u64,
        db: &MetadataDb,
        list: Vec<RemoteHostPeerInfo>,
    ) {
        let current = self.effective_epoch(db.summary_epoch());
        if current != built_epoch {
            return;
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.my_data_hosts = Some(CachedEntry {
            value: Arc::new(list),
            epoch: current,
            expires_at: Instant::now() + SUMMARY_CACHE_TTL,
        });
    }
}

/// Shared state for the API server.
pub struct ApiState {
    pub db: Arc<MetadataDb>,
    pub hosted_store: Option<Arc<crate::storage::HostedObjectStore>>,
    pub workers: crate::workers::WorkerSet,
    pub controller: Arc<RwLock<Option<Controller>>>,
    pub network: Arc<RwLock<Option<NetworkHandle>>>,
    pub config: Arc<RuntimeConfig>,
    pub bandwidth_tracker: Option<Arc<crate::bandwidth::TransferVolumeTracker>>,
    /// The local peer ID (set on startup)
    pub peer_id: Option<String>,
    /// Startup time for uptime tracking
    pub start_time: std::time::Instant,
    /// P1-6: Shutdown token for graceful daemon termination.
    /// When triggered, the daemon will finish in-flight requests and exit cleanly.
    pub shutdown_token: Option<tokio_util::sync::CancellationToken>,
    /// Short-TTL (`15s`), write-invalidated aggregate snapshot cache.
    pub summary_cache: Arc<ApiSummaryCache>,
}

impl ApiState {
    pub fn invalidate_summary_cache(&self) {
        self.db.bump_summary_epoch();
        self.summary_cache.invalidate();
    }
}
