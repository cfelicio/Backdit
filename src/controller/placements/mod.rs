//! Owner intent survives uncertain remote outcomes; only owner verification commits it.
use crate::controller::{
    ControllerError,
    retrieval::{Observation, RetrievalQuality},
};
use crate::{
    identity::IdentityBundle,
    metadata::{
        JournalEntry, JournalKind, JournalState, MetadataDb, MetadataError, PlacementHost,
        PlacementId, PlacementRecord, PlacementState,
    },
    network::protocol::{HostEndpoint, PlacementClient, PlacementClientPool},
    storage::memory::LockedBuffer,
    workers::WorkerSet,
};
use libp2p::PeerId;
use std::sync::Arc;
use uuid::Uuid;

pub(crate) mod operations;

#[cfg(test)]
pub(super) type ReceiptHook = Box<dyn FnOnce() + Send>;

pub(super) type RetrievalStarted = Box<dyn FnOnce(std::time::Instant) + Send>;

pub(crate) type RetrievalGuards = (
    tokio::sync::OwnedSemaphorePermit,
    Arc<tokio::sync::OwnedSemaphorePermit>,
);

pub struct OwnerPlacementIntent {
    pub file_id: Uuid,
    pub file_version_id: Uuid,
    pub chunk_index: u64,
    pub shard_index: u16,
    pub source_size: u64,
    pub source_hash: [u8; 32],
    pub host: PlacementHost,
    pub kind: JournalKind,
}

#[derive(Clone)]
pub struct OwnerTransfers {
    pub(super) identity: Arc<IdentityBundle>,
    pub(super) db: Arc<MetadataDb>,
    pub(super) clients: Arc<PlacementClientPool>,
    pub(super) workers: WorkerSet,
    pub(super) operations: Arc<tokio::sync::Semaphore>,
    pub(super) retrieval_quality: Arc<std::sync::Mutex<RetrievalQuality<HostEndpoint>>>,
    pub(super) bandwidth: Option<Arc<crate::bandwidth::BandwidthManager>>,
    pub(super) config: Option<Arc<crate::runtime_config::RuntimeConfig>>,
    #[cfg(test)]
    pub(super) receipt_hook: Arc<std::sync::Mutex<Option<ReceiptHook>>>,
}
impl OwnerTransfers {
    pub fn with_bandwidth(mut self, bandwidth: Arc<crate::bandwidth::BandwidthManager>) -> Self {
        self.bandwidth = Some(bandwidth);
        self
    }

    pub fn with_config(mut self, config: Arc<crate::runtime_config::RuntimeConfig>) -> Self {
        self.config = Some(config);
        self
    }

    pub async fn prepare_or_existing_delete(
        &self,
        id: PlacementId,
    ) -> Result<Uuid, ControllerError> {
        let previous = self
            .disk(move |db| db.delete_journal_for_placement(id))
            .await?;
        if let Some(journal) = previous {
            Ok(journal)
        } else {
            self.prepare_delete(id).await
        }
    }

    pub async fn delete_placement(&self, id: PlacementId) -> Result<(), ControllerError> {
        let journal = self.prepare_or_existing_delete(id).await?;
        self.apply_delete(journal).await
    }
    pub fn account_id(&self) -> crate::account::AccountId {
        self.identity.account().account_id()
    }
    pub async fn discover_host(&self, peer: PeerId) -> Result<HostEndpoint, ControllerError> {
        self.check_running()?;
        Ok(self.clients.discover(peer).await?.endpoint())
    }
    pub(crate) async fn reconnect_host(
        &self,
        row: &PlacementRecord,
    ) -> Result<HostEndpoint, ControllerError> {
        self.check_running()?;
        self.validate_owner(row)?;
        let client = self.client(row).await?;
        client.authenticate().await?;
        Ok(client.endpoint())
    }
    pub fn new(
        identity: Arc<IdentityBundle>,
        db: Arc<MetadataDb>,
        clients: Arc<PlacementClientPool>,
        workers: WorkerSet,
    ) -> Self {
        Self {
            identity,
            db,
            clients,
            workers,
            operations: Arc::new(tokio::sync::Semaphore::new(8)),
            retrieval_quality: Arc::default(),
            bandwidth: None,
            config: None,
            #[cfg(test)]
            receipt_hook: Arc::new(std::sync::Mutex::new(None)),
        }
    }

    /// Look up a cached `PeerId -> AccountId` binding observed during previous `Hello` handshakes.
    pub fn cached_peer_account(&self, peer: &PeerId) -> Option<crate::account::AccountId> {
        self.clients.cached_peer_account(peer)
    }

    #[cfg(test)]
    pub fn record_peer_account(&self, peer: PeerId, account: crate::account::AccountId) {
        self.clients.record_peer_account(peer, account);
    }

    pub(crate) fn clients(&self) -> &PlacementClientPool {
        &self.clients
    }

    pub fn clients_arc(&self) -> Arc<PlacementClientPool> {
        Arc::clone(&self.clients)
    }

    #[cfg(test)]
    pub(crate) fn test_hold_operations(
        &self,
        count: usize,
    ) -> Vec<tokio::sync::OwnedSemaphorePermit> {
        (0..count).map(|_| self.admit().unwrap()).collect()
    }

    #[cfg(test)]
    pub(crate) fn test_available_operations(&self) -> usize {
        self.operations.available_permits()
    }

    #[cfg(test)]
    pub(crate) async fn test_before_unseal(
        &self,
        id: PlacementId,
        hook: impl FnOnce() + Send + 'static,
    ) -> Result<(), ControllerError> {
        let placement = self
            .disk(move |db| db.get_placement(id))
            .await?
            .ok_or_else(|| invalid("Owner placement is missing"))?;
        self.client(&placement).await?.test_before_unseal(hook);
        Ok(())
    }
    #[cfg(test)]
    pub(crate) fn test_after_receipt(&self, hook: impl FnOnce() + Send + 'static) {
        *self.receipt_hook.lock().unwrap() = Some(Box::new(hook));
    }

    /// The returned journal ID is the retry handle. Persist it with the upload's
    /// progress before calling apply_store; a timeout never requires a fresh ID.
    pub async fn prepare_store(
        &self,
        intent: OwnerPlacementIntent,
    ) -> Result<Uuid, ControllerError> {
        Ok(self.prepare_stores(vec![intent]).await?.remove(0))
    }

    /// One durable preparation for a bounded stripe's independent retry handles.
    pub(crate) async fn prepare_stores(
        &self,
        intents: Vec<OwnerPlacementIntent>,
    ) -> Result<Vec<Uuid>, ControllerError> {
        self.check_running()?;
        let _slot = self.admit()?;
        if intents.is_empty() || intents.len() > crate::config::TOTAL_SHARDS {
            return Err(invalid("Store preparation exceeds one stripe"));
        }
        let now = crate::common::time::unix_timestamp()?;
        let mut records = Vec::with_capacity(intents.len());
        for intent in intents {
            if !matches!(intent.kind, JournalKind::Upload | JournalKind::Repair) {
                return Err(invalid("Store intent must be upload or repair"));
            }
            let placement = PlacementRecord {
                id: PlacementId::random(),
                owner_account_id: self.identity.account().account_id(),
                file_id: intent.file_id,
                file_version_id: intent.file_version_id,
                chunk_index: intent.chunk_index,
                shard_index: intent.shard_index,
                source_size: intent.source_size,
                source_hash: intent.source_hash,
                storage_recipient_public_key: self.identity.account().storage_recipient_public(),
                host: Some(intent.host),
                state: PlacementState::Pending,
                receipt: None,
                created_at: now,
                updated_at: now,
            };
            let entry = JournalEntry {
                id: Uuid::new_v4(),
                owner_account_id: placement.owner_account_id,
                kind: intent.kind,
                state: JournalState::Prepared,
                revision: 0,
                placements: vec![placement.id],
                created_at: now,
                updated_at: now,
            };
            records.push((entry, placement));
        }
        let ids = records.iter().map(|(entry, _)| entry.id).collect();
        self.disk(move |db| {
            let batch = records
                .iter()
                .map(|(entry, placement)| (entry, std::slice::from_ref(placement)))
                .collect::<Vec<_>>();
            db.begin_journals(&batch)
        })
        .await?;
        Ok(ids)
    }

    /// Returns the assigned host `PeerId` for `journal_id` without mutating journal state.
    pub(crate) async fn journal_host_peer(
        &self,
        journal_id: Uuid,
    ) -> Result<Option<libp2p::PeerId>, ControllerError> {
        let (_, placement) = self.load(journal_id).await?;
        Ok(placement
            .host
            .as_ref()
            .and_then(|h| libp2p::PeerId::from_bytes(&h.device_peer_id).ok()))
    }

    /// Rolls back a `Prepared` or `Applying` `Upload`/`Repair` journal whose remote `Store`
    /// never committed on the target host (e.g., rejected for `InsufficientCredit`,
    /// `UnsupportedProtocols`, or relayed-only `PeerUnreachable`), returning the failed host's
    /// `PeerId` when present.
    pub(crate) async fn abort_prepared_store(
        &self,
        journal_id: Uuid,
    ) -> Result<Option<libp2p::PeerId>, ControllerError> {
        let (mut journal, mut placement) = self.load(journal_id).await?;
        let failed_peer = placement
            .host
            .as_ref()
            .and_then(|h| libp2p::PeerId::from_bytes(&h.device_peer_id).ok());
        if !matches!(journal.kind, JournalKind::Upload | JournalKind::Repair)
            || journal.state.is_terminal()
        {
            return Ok(failed_peer);
        }
        let now = crate::common::time::unix_timestamp()?.max(journal.updated_at);
        if placement
            .state
            .can_transition_to(PlacementState::OrphanCandidate)
        {
            placement.state = PlacementState::OrphanCandidate;
            placement.updated_at = now;
        }
        if journal.state != JournalState::RollingBack {
            journal = self
                .advance(&journal, JournalState::RollingBack, vec![])
                .await?;
        }
        self.advance(&journal, JournalState::RolledBack, vec![placement])
            .await?;
        Ok(failed_peer)
    }

    /// Performs network store and verification for a prepared placement without committing final state.
    pub async fn store_and_verify(
        &self,
        journal_id: Uuid,
        source: Arc<[u8]>,
    ) -> Result<(JournalEntry, PlacementRecord), ControllerError> {
        self.store_and_verify_with_mode(journal_id, source, false, None)
            .await
    }

    /// Performs network store and verification for a prepared placement without committing final state.
    ///
    /// Runs full HPKE unseal + `source_hash` verification (`get_verified`) whenever
    /// `force_full_verify` is set (e.g. per-stripe random spot-check) OR the target host
    /// is an unproven Intern (`full_fetch_audits_pass < 5`). Tenured hosts with `>= 5`
    /// verified full checks use the lightweight 64 KiB Merkle block audit (~1.75x WAN).
    pub async fn store_and_verify_with_mode(
        &self,
        journal_id: Uuid,
        source: Arc<[u8]>,
        force_full_verify: bool,
        on_progress: Option<crate::network::protocol::wire::WireProgressCallback>,
    ) -> Result<(JournalEntry, PlacementRecord), ControllerError> {
        self.check_running()?;
        let _slot = self.admit()?;
        let (mut journal, mut placement) = self.load(journal_id).await?;
        if !matches!(journal.kind, JournalKind::Upload | JournalKind::Repair) {
            return Err(invalid("Journal is not a Store intent"));
        }
        if source.len() as u64 != placement.source_size {
            return Err(ControllerError::HashMismatch {
                context: "owner Store retry length".into(),
            });
        }
        #[cfg(debug_assertions)]
        {
            use sha2::{Digest, Sha256};
            debug_assert_eq!(
                Sha256::digest(&source)[..],
                placement.source_hash[..],
                "outbound shard digest mismatch before Store"
            );
        }
        if journal.state == JournalState::Committed && placement.state == PlacementState::Committed
        {
            return Ok((journal, placement));
        }
        if !matches!(
            journal.state,
            JournalState::Prepared | JournalState::Applying
        ) || placement.state != PlacementState::Pending
        {
            return Err(invalid("Store intent no longer accepts publication"));
        }
        journal = self
            .advance(&journal, JournalState::Applying, vec![])
            .await?;
        let client = self.client(&placement).await?;
        if placement.receipt.is_none() {
            if let Some(bw) = &self.bandwidth {
                let now = crate::common::time::unix_timestamp().unwrap_or(0);
                let bw_cfg = self
                    .config
                    .as_ref()
                    .map(|c| c.active().bandwidth)
                    .unwrap_or_default();
                let admitted = if matches!(journal.kind, JournalKind::Repair) {
                    bw.acquire_repair(source.len(), &bw_cfg, false, now).await
                } else {
                    bw.acquire_upload(source.len(), &bw_cfg, now).await
                };
                if !admitted {
                    return Err(ControllerError::Network(
                        crate::network::NetworkError::ResourceUnavailable,
                    ));
                }
            }
            let receipt = match client
                .store_owned_with_progress(
                    placement.id,
                    source.clone(),
                    placement.source_hash,
                    on_progress,
                )
                .await
            {
                Ok(receipt) => receipt,
                Err(err) => {
                    if matches!(
                        err,
                        crate::network::NetworkError::PlacementRejected(
                            crate::network::protocol::RemoteError::BootstrapOnly
                        )
                    ) {
                        self.clients.mark_bootstrap_only(client.endpoint().peer);
                    } else if matches!(
                        err,
                        crate::network::NetworkError::PlacementRejected(
                            crate::network::protocol::RemoteError::InsufficientCredit
                        )
                    ) {
                        self.clients
                            .mark_insufficient_credit(client.endpoint().peer);
                    }
                    return Err(err.into());
                }
            };
            if matches!(journal.kind, JournalKind::Repair) {
                crate::metrics::add_peer_upload_bytes(source.len() as u64);
            } else {
                crate::metrics::add_owner_upload_bytes(source.len() as u64);
            }
            self.verify_binding(&placement, &receipt)?;
            placement.receipt = Some(receipt);
            placement.updated_at = crate::common::time::unix_timestamp()?.max(placement.updated_at);
            journal = self
                .advance(&journal, JournalState::Applying, vec![placement.clone()])
                .await?;
            #[cfg(test)]
            {
                let hook = self.receipt_hook.lock().unwrap().take();
                if let Some(hook) = hook {
                    self.workers.spawn_blocking(hook).await.map_err(|_| {
                        ControllerError::Internal("Owner receipt checkpoint failed".into())
                    })?;
                }
            }
        }
        let receipt = placement
            .receipt
            .as_ref()
            .ok_or_else(|| invalid("Stored receipt is missing"))?;
        self.verify_binding(&placement, receipt)?;
        let peer_bytes = client.endpoint().peer.to_bytes();
        let peer_full_passes = self
            .db
            .get_peer(&peer_bytes)
            .ok()
            .flatten()
            .map_or(0, |s| s.full_fetch_audits_pass);
        let do_full_verify = force_full_verify || peer_full_passes < 5;
        let audited_bytes = if do_full_verify {
            receipt.sealed_size
        } else {
            (crate::storage::audit::BLOCK_BYTES as u64).min(receipt.sealed_size)
        };
        if let Some(bw) = &self.bandwidth {
            let now = crate::common::time::unix_timestamp().unwrap_or(0);
            let bw_cfg = self
                .config
                .as_ref()
                .map(|c| c.active().bandwidth)
                .unwrap_or_default();
            let _ = bw
                .acquire_download(audited_bytes as usize, &bw_cfg, now)
                .await;
        }
        if do_full_verify {
            // Serialize concurrent upload-time full HPKE read-backs so parallel 8 MiB shard
            // waves cannot exhaust the process-wide LockedBuffer memory budget.
            static UPLOAD_FULL_VERIFY_GATE: std::sync::LazyLock<tokio::sync::Semaphore> =
                std::sync::LazyLock::new(|| tokio::sync::Semaphore::new(1));
            let _full_verify_permit = UPLOAD_FULL_VERIFY_GATE
                .acquire()
                .await
                .map_err(|_| crate::network::NetworkError::ResourceUnavailable)?;
            if let Err(err) = client.get_verified(receipt, placement.source_hash).await {
                if matches!(err, crate::network::NetworkError::CorruptedPlacement) {
                    let now = crate::common::time::unix_timestamp().unwrap_or(0);
                    let _ = self.db.record_outbound_audit(
                        &peer_bytes,
                        crate::metadata::OutboundAuditOutcome::FullFetchFail,
                        now,
                    );
                    let _ = self
                        .db
                        .slash_partner_prepaid_credit(client.endpoint().account, now);
                }
                return Err(err.into());
            }
            let now = crate::common::time::unix_timestamp().unwrap_or(0);
            let _ = self.db.record_upload_full_verify_pass(&peer_bytes, now);
        } else {
            // Verify upload via signed StorageReceipt binding + a single random 64 KiB Merkle block
            // audit challenge instead of reading back 100% of every uploaded shard.
            client.audit(receipt).await?;
        }
        self.db
            .record_bilateral_traffic(client.endpoint().account, 128, audited_bytes);
        placement.state = PlacementState::Committed;
        placement.updated_at = crate::common::time::unix_timestamp()?.max(placement.updated_at);
        Ok((journal, placement))
    }

    /// Atomically commits a batch of verified stores in a single redb transaction (Phase 14 Decision 3).
    pub async fn commit_stores_batch(
        &self,
        batch: Vec<(JournalEntry, PlacementRecord)>,
    ) -> Result<Vec<PlacementRecord>, ControllerError> {
        if batch.is_empty() {
            return Ok(Vec::new());
        }
        let mut to_advance = Vec::new();
        let mut placements = Vec::with_capacity(batch.len());
        for (j, p) in batch {
            placements.push(p.clone());
            if !(j.state == JournalState::Committed && p.state == PlacementState::Committed) {
                to_advance.push((j, JournalState::Committed, vec![p]));
            }
        }
        if !to_advance.is_empty() {
            self.advance_batch(to_advance).await?;
        }
        Ok(placements)
    }

    pub async fn apply_store(
        &self,
        journal_id: Uuid,
        source: Arc<[u8]>,
    ) -> Result<PlacementRecord, ControllerError> {
        let (journal, placement) = self.store_and_verify(journal_id, source).await?;
        if journal.state == JournalState::Committed && placement.state == PlacementState::Committed
        {
            return Ok(placement);
        }
        let committed = self.commit_stores_batch(vec![(journal, placement)]).await?;
        committed
            .into_iter()
            .next()
            .ok_or_else(|| invalid("Failed to commit store"))
    }

    pub async fn get_verified(&self, id: PlacementId) -> Result<LockedBuffer, ControllerError> {
        self.retrieve_verified_retained(id, false, false, (), None)
            .await
            .map(|(buffer, _)| buffer)
    }

    #[cfg(test)]
    pub(crate) async fn get_verified_leased(
        &self,
        id: PlacementId,
        lease: Arc<tokio::sync::OwnedSemaphorePermit>,
    ) -> Result<(LockedBuffer, RetrievalGuards), ControllerError> {
        self.retrieve_verified_retained(id, false, true, lease, None)
            .await
    }
    pub(crate) async fn get_verified_leased_observed(
        &self,
        id: PlacementId,
        lease: Arc<tokio::sync::OwnedSemaphorePermit>,
        started: impl FnOnce(std::time::Instant) + Send + 'static,
    ) -> Result<(LockedBuffer, RetrievalGuards), ControllerError> {
        self.retrieve_verified_retained(id, false, true, lease, Some(Box::new(started)))
            .await
    }

    pub(crate) fn is_metered(&self) -> bool {
        self.config
            .as_ref()
            .is_some_and(|c| c.active().bandwidth.metered_mode)
    }
}
pub(super) fn metadata_invalid(message: &str) -> MetadataError {
    MetadataError::InvalidRecord(message.into())
}
pub(super) fn invalid(message: &str) -> ControllerError {
    metadata_invalid(message).into()
}
