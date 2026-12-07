//! Owner file operations connect account-derived file transforms to authenticated placements.
//! Upload binds its original source and version before Store; a placement commits
//! only after owner restoration and hash verification. Public backup completion
//! requires all 14 sibling shards on distinct host accounts. Private repeated-host
//! placement requires an explicit opt-in and does not claim that durability.
//! Download needs at least eight owner-verified shards. Hosted persistence is
//! reachable only through HostService; the controller holds the owned cache.
//! Repair and Recovery Capsule integration.

pub mod distribution;
mod download;
pub mod durability;
mod error;
pub(crate) mod packs;
pub mod placements;

pub mod repair;
mod retrieval;
mod retrieval_dispatch;
pub(crate) mod sources;
mod storage;
mod upload;

#[cfg(test)]
mod tests;

use std::sync::Arc;

use crate::metadata::MetadataDb;
use crate::network::NetworkHandle;
use crate::runtime_config::RuntimeConfig;
use crate::storage::OwnedShardStore;

// Re-export public items for backward compatibility
pub use error::ControllerError;
pub use repair::{AuditFileResult, FileHealth, RepairResult};

/// Admission remains attached until the reconstructed bytes have been consumed.
pub(crate) struct ReconstructedStripe {
    data: Vec<u8>,
    range: Option<std::ops::Range<usize>>,
    _permit: Arc<tokio::sync::OwnedSemaphorePermit>,
}
impl std::ops::Deref for ReconstructedStripe {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.data[self.range.clone().unwrap_or(0..self.data.len())]
    }
}
impl AsRef<[u8]> for ReconstructedStripe {
    fn as_ref(&self) -> &[u8] {
        self
    }
}

/// The Controller orchestrates uploads, downloads, and storage operations.
///
/// This is the "glue" layer that connects the Vault (encryption/erasure coding)
/// with the Network (P2P distribution) and Database (metadata persistence).
///
/// # Architecture Role
///
/// ```text
/// ┌─────────────────────────────────────────────────────────────────┐
/// │                         Controller                              │
/// │  ┌───────────┐    ┌───────────┐    ┌───────────────────────┐   │
/// │  │   Vault   │◄──►│Controller │◄──►│      Network          │   │
/// │  │ encrypt,  │    │ orchestr- │    │ P2P distribution      │   │
/// │  │ shard     │    │ ate flows │    │ Kademlia DHT          │   │
/// │  └───────────┘    └─────┬─────┘    └───────────────────────┘   │
/// │                         │                                       │
/// │                  ┌──────▼──────┐                                │
/// │                  │  MetadataDb │                                │
/// │                  │  (redb)     │                                │
/// │                  └─────────────┘                                │
/// └─────────────────────────────────────────────────────────────────┘
/// ```
///
/// # Key Operations
///
/// - [`upload_file`](Controller::upload_file): Chunk → Vault → Distribute → Persist
/// - [`download_file`](Controller::download_file): Fetch → Reconstruct → Verify
/// - [`repair_file`](Controller::repair_file): Self-healing for degraded files
#[derive(Default)]
struct RecoveryDebounce {
    notify: tokio::sync::Notify,
    generation: std::sync::atomic::AtomicU64,
    started: std::sync::atomic::AtomicBool,
}

#[derive(Clone)]
pub struct Controller {
    /// Handle to the P2P network for shard distribution.
    pub(crate) network: NetworkHandle,
    /// Handle to the metadata database for persistence.
    pub(crate) db: Arc<MetadataDb>,
    /// File-based shard storage.
    pub(crate) shard_store: Arc<OwnedShardStore>,
    /// Application configuration (storage quotas, etc).
    pub(crate) config: Arc<RuntimeConfig>,
    /// Independent account file-root key used by the file encryption layer.
    pub(crate) encryption_key: [u8; 32],
    pack_index_key: zeroize::Zeroizing<[u8; 32]>,

    /// Identity keypair for signing upload metadata.
    #[allow(dead_code)]
    pub(crate) signing_keypair: libp2p::identity::Keypair,
    pub(crate) identity: Arc<crate::identity::IdentityBundle>,
    owner_transfers: placements::OwnerTransfers,
    durability: Arc<durability::DurabilityMonitor>,
    /// At most 64 MiB of admitted source stripes across upload and reconstruction.
    /// Transform intermediates and network buffers have their own amplification.
    stripe_budget: Arc<tokio::sync::Semaphore>,
    pub(crate) workers: crate::workers::WorkerSet,
    pub(crate) upload_sources: Arc<sources::OwnerSources>,
    pub(crate) active_uploads: Arc<std::sync::Mutex<std::collections::HashSet<uuid::Uuid>>>,
    pub(crate) upload_cancellations: Arc<
        std::sync::Mutex<
            std::collections::HashMap<uuid::Uuid, tokio_util::sync::CancellationToken>,
        >,
    >,
    /// Live in-memory sub-stripe upload progress (`transfer_id -> monotonic plaintext bytes`),
    /// merged into `/api/v1/transfers` without adding mid-stripe `metadata.redb` writes.
    pub(crate) live_upload_progress: Arc<
        std::sync::Mutex<std::collections::HashMap<uuid::Uuid, Arc<std::sync::atomic::AtomicU64>>>,
    >,
    pub(crate) bandwidth: Option<Arc<crate::bandwidth::BandwidthManager>>,
    pub(crate) buffer_pool: Arc<crate::storage::StripeBufferPool>,
    recovery_debounce: Arc<RecoveryDebounce>,
    capsule_publish_lock: Arc<tokio::sync::Mutex<()>>,
    pub(crate) local_source_repairs: Arc<std::sync::atomic::AtomicU64>,
    pub(crate) p2p_repairs: Arc<std::sync::atomic::AtomicU64>,
    pub(crate) repair_p2p_bytes_fetched: Arc<std::sync::atomic::AtomicU64>,
}

impl Controller {
    /// Create a new Controller.
    pub fn new(
        network: NetworkHandle,
        db: Arc<MetadataDb>,
        shard_store: Arc<OwnedShardStore>,
        config: Arc<RuntimeConfig>,
        identity: Arc<crate::identity::IdentityBundle>,
        workers: crate::workers::WorkerSet,
    ) -> Self {
        let clients = Arc::new(crate::network::protocol::PlacementClientPool::new(
            identity.clone(),
            network.clone(),
            workers.clone(),
        ));
        let owner_transfers =
            placements::OwnerTransfers::new(identity.clone(), db.clone(), clients, workers.clone())
                .with_config(config.clone());
        let upload_sources = Arc::new(sources::OwnerSources::new(
            config
                .active()
                .storage
                .data_dir
                .join("owner-upload-sources"),
            db.clone(),
            workers.clone(),
        ));
        let buffer_pool = crate::storage::StripeBufferPool::new(64 * 1024 * 1024, 4);
        Self {
            network,
            db,
            shard_store,
            config,
            encryption_key: *identity.account().file_root(),
            pack_index_key: identity.account().recovery_key(),
            signing_keypair: identity.device_keypair().clone(),
            identity: identity.clone(),
            owner_transfers,
            durability: Arc::default(),
            stripe_budget: Arc::new(tokio::sync::Semaphore::new(4)),
            workers,
            upload_sources,
            active_uploads: Arc::default(),
            upload_cancellations: Arc::default(),
            live_upload_progress: Arc::default(),
            bandwidth: None,
            buffer_pool,
            recovery_debounce: Arc::default(),
            capsule_publish_lock: Arc::new(tokio::sync::Mutex::new(())),
            local_source_repairs: Arc::default(),
            p2p_repairs: Arc::default(),
            repair_p2p_bytes_fetched: Arc::default(),
        }
    }

    /// Returns the live in-memory monotonic plaintext bytes transferred for an active upload,
    /// if currently running.
    pub fn live_upload_bytes(&self, transfer_id: &uuid::Uuid) -> Option<u64> {
        self.live_upload_progress
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(transfer_id)
            .map(|counter| counter.load(std::sync::atomic::Ordering::Acquire))
    }

    pub fn buffer_pool(&self) -> &Arc<crate::storage::StripeBufferPool> {
        &self.buffer_pool
    }

    pub fn default_stripe_profile(&self) -> crate::metadata::StripeProfile {
        self.config.active().storage.default_stripe_profile()
    }

    pub fn with_bandwidth(mut self, bandwidth: Arc<crate::bandwidth::BandwidthManager>) -> Self {
        self.owner_transfers = self.owner_transfers.with_bandwidth(bandwidth.clone());
        self.bandwidth = Some(bandwidth);
        self
    }

    pub fn owner_transfers(&self) -> &placements::OwnerTransfers {
        &self.owner_transfers
    }

    /// Return a handle to the shared placement client pool for background workers.
    pub fn placement_clients(&self) -> Arc<crate::network::protocol::PlacementClientPool> {
        self.owner_transfers.clients_arc()
    }

    /// Return a handle to the shared durability monitor for Sentinel health updates.
    pub fn durability_monitor(&self) -> Arc<durability::DurabilityMonitor> {
        Arc::clone(&self.durability)
    }

    /// Return the shared Recovery Capsule publish/repair lock for Sentinel coordination.
    pub fn capsule_publish_lock(&self) -> Arc<tokio::sync::Mutex<()>> {
        Arc::clone(&self.capsule_publish_lock)
    }

    pub async fn delete_placement(
        &self,
        id: crate::metadata::PlacementId,
    ) -> Result<(), ControllerError> {
        self.owner_transfers.delete_placement(id).await
    }

    /// Persist the dirty capsule flag and coalesce rapid metadata mutations behind an
    /// 8-second debounce window before publishing across bounded replicas.
    pub fn mark_capsule_dirty(&self) {
        let _ = self.db.set_capsule_dirty(true);
        self.recovery_debounce
            .generation
            .fetch_add(1, std::sync::atomic::Ordering::Release);
        self.recovery_debounce.notify.notify_one();

        if !self
            .recovery_debounce
            .started
            .swap(true, std::sync::atomic::Ordering::AcqRel)
            && !self.workers.cancellation_token().is_cancelled()
        {
            let controller = self.clone();
            let cancel = self.workers.cancellation_token();
            self.workers.spawn(async move {
                const DEBOUNCE: std::time::Duration = std::time::Duration::from_secs(8);
                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        _ = controller.recovery_debounce.notify.notified() => {}
                    }
                    let mut deadline = tokio::time::Instant::now() + DEBOUNCE;
                    loop {
                        tokio::select! {
                            _ = cancel.cancelled() => return,
                            _ = controller.recovery_debounce.notify.notified() => {
                                deadline = tokio::time::Instant::now() + DEBOUNCE;
                            }
                            _ = tokio::time::sleep_until(deadline) => break,
                        }
                    }
                    if controller.db.is_capsule_dirty().unwrap_or(false) {
                        tokio::select! {
                            _ = cancel.cancelled() => break,
                            _ = controller.publish_recovery_capsule() => {}
                        }
                    }
                }
            });
        }
    }

    /// Discover the latest published recovery capsule across DHT/connected peers.
    pub async fn discover_recovery_capsule(
        &self,
    ) -> Result<crate::recovery::DiscoveredRecoveryCapsule, crate::recovery::RecoveryError> {
        crate::recovery::discover_recovery_capsule(&self.identity, &self.network, None).await
    }

    /// Publish the latest recovery capsule to bounded connected peers immediately.
    pub async fn publish_recovery_capsule(&self) -> Result<u64, crate::recovery::RecoveryError> {
        self.recovery_debounce
            .generation
            .fetch_add(1, std::sync::atomic::Ordering::Release);
        let connected_peers = self.network.get_connected_peers().await.unwrap_or_default();
        if connected_peers.is_empty() {
            return Err(crate::recovery::RecoveryError::NoBackupFound);
        }
        let _guard = self.capsule_publish_lock.lock().await;
        let cfg = self.config.active();
        let allow_degraded_hosts = cfg.network.allows_degraded_hosts();
        crate::recovery::engine::publish_recovery_capsule_with_config(
            &self.identity,
            &self.db,
            &self.network,
            Some(self.owner_transfers.clients()),
            &connected_peers,
            0,
            crate::recovery::segment::RecoveryPublishConfig {
                allow_degraded_hosts,
                ..crate::recovery::segment::RecoveryPublishConfig::default()
            },
        )
        .await
    }

    async fn acquire_stripe(
        &self,
        profile: crate::metadata::StripeProfile,
        source_length: u64,
    ) -> Result<Arc<tokio::sync::OwnedSemaphorePermit>, ControllerError> {
        profile.validate()?;
        if source_length > profile.stripe_bytes as u64 {
            return Err(ControllerError::Internal(
                "Stripe admission length exceeds profile".into(),
            ));
        }
        let cancel = self.workers.cancellation_token();
        let permit = tokio::select! {
            _ = cancel.cancelled() => return Err(ControllerError::Internal("Stripe work cancelled".into())),
            permit = self.stripe_budget.clone().acquire_many_owned(source_length.div_ceil(16 * 1024 * 1024).max(1) as u32) => permit,
        }.map_err(|_| ControllerError::Internal("Stripe admission closed".into()))?;
        Ok(Arc::new(permit))
    }

    #[cfg(test)]
    pub(crate) async fn test_hold_stripe(
        &self,
        profile: crate::metadata::StripeProfile,
    ) -> Arc<tokio::sync::OwnedSemaphorePermit> {
        self.acquire_stripe(profile, profile.stripe_bytes as u64)
            .await
            .unwrap()
    }
}
