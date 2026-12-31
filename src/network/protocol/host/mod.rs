//! Owned, bounded host jobs spanning metadata intent, sealed publication and receipt.
use crate::network::address_hygiene::SubnetPrefix;
use crate::network::protocol::{
    Admission, RemoteError, Request, RequestControl, RequestOperation, Response, ResponseOperation,
    wire::{current_time, denied, invalid},
};
use crate::{
    identity::IdentityBundle,
    metadata::{
        HostedPlacementRecord, HostedPlacementState, MetadataDb, MetadataError, ReceiptBinding,
        StorageReceipt,
    },
    storage::{HostedObjectStore, HostedStorageError, SealedHostedObject},
    workers::{PlacementCpu, WorkerSet},
};
use libp2p::{Multiaddr, PeerId};
use std::{io, sync::Arc};
use tokio::sync::{Mutex, Semaphore};

pub(crate) mod guards;
mod operations;

pub(super) use guards::{InboundSubnetGuard, PeerRpcRateLimiter};

pub(crate) const MAX_HOST_JOBS: usize = 8;

pub const DEFAULT_CAPSULE_REPROVIDE_INTERVAL: std::time::Duration =
    std::time::Duration::from_secs(12 * 3600);

#[derive(Default)]
pub(super) struct InFlightBootstrapReservations {
    pub(super) total_incoming_bytes: u64,
    pub(super) total_unbacked_bytes: u64,
    pub(super) by_account: std::collections::HashMap<crate::account::AccountId, (u64, u64, u64)>,
}

pub(super) struct BootstrapReservationGuard {
    reservations: Arc<std::sync::Mutex<InFlightBootstrapReservations>>,
    account: crate::account::AccountId,
    incoming_bytes: u64,
    unbacked_bytes: u64,
}

impl Drop for BootstrapReservationGuard {
    fn drop(&mut self) {
        let mut guard = self.reservations.lock().unwrap_or_else(|e| e.into_inner());
        guard.total_incoming_bytes = guard
            .total_incoming_bytes
            .saturating_sub(self.incoming_bytes);
        guard.total_unbacked_bytes = guard
            .total_unbacked_bytes
            .saturating_sub(self.unbacked_bytes);
        if let Some((hosted, unbacked, objects)) = guard.by_account.get_mut(&self.account) {
            *hosted = hosted.saturating_sub(self.incoming_bytes);
            *unbacked = unbacked.saturating_sub(self.unbacked_bytes);
            *objects = objects.saturating_sub(1);
            if *hosted == 0 && *unbacked == 0 && *objects == 0 {
                guard.by_account.remove(&self.account);
            }
        }
    }
}

pub(super) struct StoreAdmissionParams<'a> {
    pub(super) storage_cfg: &'a crate::config::StorageConfig,
    pub(super) profile: crate::config::NetworkProfile,
    pub(super) economy_cfg: &'a crate::config::EconomyConfig,
    pub(super) allow_local_network: bool,
    pub(super) is_friend: bool,
    pub(super) observed_subnet: Option<SubnetPrefix>,
    pub(super) committed_bytes: u64,
    pub(super) total_debt: u64,
    pub(super) committed_objects: u64,
    pub(super) ledger: &'a crate::metadata::BilateralAccountLedger,
    pub(super) subnet_committed_debts: &'a [(crate::account::AccountId, u64)],
    pub(super) incoming_bytes: u64,
    pub(super) admission_ctx: crate::storage::PartnerAdmissionContext,
}

impl InFlightBootstrapReservations {
    pub(super) fn try_reserve(
        reservations: &Arc<std::sync::Mutex<Self>>,
        subnet_guard: &Arc<std::sync::Mutex<InboundSubnetGuard>>,
        params: StoreAdmissionParams<'_>,
    ) -> Result<BootstrapReservationGuard, crate::storage::HeadroomError> {
        let StoreAdmissionParams {
            storage_cfg,
            profile,
            economy_cfg,
            allow_local_network,
            is_friend,
            observed_subnet,
            committed_bytes,
            total_debt,
            committed_objects,
            ledger,
            subnet_committed_debts,
            incoming_bytes,
            admission_ctx,
        } = params;
        let mut guard = reservations.lock().unwrap_or_else(|e| e.into_inner());
        let mut subnets = subnet_guard.lock().unwrap_or_else(|e| e.into_inner());
        let effective_committed = committed_bytes.saturating_add(guard.total_incoming_bytes);
        let effective_total_debt = total_debt.saturating_add(guard.total_unbacked_bytes);

        let (acc_hosted, acc_unbacked, acc_objects) = guard
            .by_account
            .get(&ledger.remote_account)
            .copied()
            .unwrap_or((0, 0, 0));
        let mut effective_ledger = ledger.clone();
        effective_ledger.bytes_hosted_for_peer = effective_ledger
            .bytes_hosted_for_peer
            .saturating_add(acc_hosted);
        effective_ledger.bootstrap_debt_bytes = effective_ledger
            .bootstrap_debt_bytes
            .saturating_add(acc_unbacked)
            .min(storage_cfg.max_bootstrap_debt_bytes);

        let snapshot = crate::storage::StorageHeadroomSnapshot::compute_for_profile(
            storage_cfg,
            profile,
            effective_committed,
            effective_total_debt,
        );
        snapshot.admit_shard_store_with_context(
            storage_cfg,
            Some(economy_cfg),
            &effective_ledger,
            incoming_bytes,
            admission_ctx,
        )?;

        let is_trusted = economy_cfg.trusted_quota(&ledger.remote_account).is_some();
        let unbacked_delta = if is_trusted {
            0
        } else {
            let credit_backed: u64 = if effective_ledger.balance_byte_seconds < 0 {
                (effective_ledger.balance_byte_seconds.unsigned_abs()
                    / crate::metadata::bilateral::SPEND_HORIZON_SECS)
                    .min(u64::MAX as u128) as u64
            } else {
                0
            };
            let mult = if admission_ctx.elastic_multiplier.is_finite() {
                admission_ctx.elastic_multiplier.max(1.0)
            } else {
                1.0
            };
            let elastic_stored = ((effective_ledger.bytes_stored_by_peer as f64) * mult)
                .floor()
                .min(u64::MAX as f64) as u64;
            let total_backed = elastic_stored.saturating_add(credit_backed);
            let new_hosted = effective_ledger
                .bytes_hosted_for_peer
                .saturating_add(incoming_bytes);
            let new_pool_contrib = new_hosted
                .min(storage_cfg.max_bootstrap_debt_bytes)
                .saturating_sub(total_backed);
            let prev_pool_contrib = effective_ledger
                .bootstrap_debt_bytes
                .min(storage_cfg.max_bootstrap_debt_bytes);
            new_pool_contrib.saturating_sub(prev_pool_contrib)
        };

        if !is_trusted {
            let next_objects = committed_objects
                .saturating_add(acc_objects)
                .saturating_add(1);
            let new_hosted_bytes = effective_ledger
                .bytes_hosted_for_peer
                .saturating_add(incoming_bytes);
            let relies_on_unbacked =
                unbacked_delta > 0 || effective_ledger.bootstrap_debt_bytes > 0;
            crate::storage::StorageHeadroomSnapshot::admit_dust_object_quota(
                next_objects,
                new_hosted_bytes,
                relies_on_unbacked,
            )?;
        }

        if unbacked_delta > 0
            && !is_trusted
            && !is_friend
            && let Some(subnet) = observed_subnet
            && subnet.enforces_inbound_cap(allow_local_network)
        {
            let subnet_cap = match subnet {
                SubnetPrefix::Relayed => snapshot.relayed_bootstrap_pool_limit(storage_cfg),
                SubnetPrefix::V4(_) | SubnetPrefix::V6(_) => storage_cfg.max_bootstrap_debt_bytes,
            };
            let mut current_subnet_debt = effective_ledger
                .bootstrap_debt_bytes
                .min(storage_cfg.max_bootstrap_debt_bytes);
            let mut zero_debt_accounts = Vec::new();
            for (acct, committed_debt) in subnet_committed_debts {
                if *acct == ledger.remote_account {
                    continue;
                }
                let in_flight = guard.by_account.get(acct).map_or(0, |(_, u, _)| *u);
                if *committed_debt == 0 && in_flight == 0 {
                    zero_debt_accounts.push(*acct);
                    continue;
                }
                let acct_debt = committed_debt
                    .saturating_add(in_flight)
                    .min(storage_cfg.max_bootstrap_debt_bytes);
                current_subnet_debt = current_subnet_debt.saturating_add(acct_debt);
            }
            snapshot.admit_subnet_bootstrap_debt(
                &subnet.to_string(),
                current_subnet_debt,
                unbacked_delta,
                subnet_cap,
            )?;
            subnets.record_starter_account(subnet, ledger.remote_account, &zero_debt_accounts);
        }

        guard.total_incoming_bytes = guard.total_incoming_bytes.saturating_add(incoming_bytes);
        guard.total_unbacked_bytes = guard.total_unbacked_bytes.saturating_add(unbacked_delta);
        let entry = guard
            .by_account
            .entry(ledger.remote_account)
            .or_insert((0, 0, 0));
        entry.0 = entry.0.saturating_add(incoming_bytes);
        entry.1 = entry.1.saturating_add(unbacked_delta);
        entry.2 = entry.2.saturating_add(1);

        Ok(BootstrapReservationGuard {
            reservations: Arc::clone(reservations),
            account: ledger.remote_account,
            incoming_bytes,
            unbacked_bytes: unbacked_delta,
        })
    }

    pub(super) fn total_unbacked(&self) -> u64 {
        self.total_unbacked_bytes
    }
}

pub struct HostService {
    pub(super) identity: Arc<IdentityBundle>,
    pub(super) metadata: Arc<MetadataDb>,
    pub(super) objects: HostedObjectStore,
    pub(super) admission: Arc<Admission>,
    workers: WorkerSet,
    pub(super) cpu: PlacementCpu,
    jobs: Arc<Semaphore>,
    // Serialize lifecycle mutations and reads across filesystem/DB boundaries.
    // Job admission stays bounded; an awaiting caller does not own cancellation.
    lifecycle: Mutex<()>,
    pub(super) bootstrap_reservations: Arc<std::sync::Mutex<InFlightBootstrapReservations>>,
    pub(super) subnet_guard: Arc<std::sync::Mutex<InboundSubnetGuard>>,
    pub(super) rpc_rate_limiter: Arc<std::sync::Mutex<PeerRpcRateLimiter>>,
    network: tokio::sync::RwLock<Option<crate::network::NetworkHandle>>,
    pub(super) bandwidth_tracker:
        tokio::sync::RwLock<Option<Arc<crate::bandwidth::TransferVolumeTracker>>>,
    #[cfg(test)]
    checkpoint_hook:
        std::sync::Mutex<Option<(Checkpoint, Box<dyn FnOnce() -> io::Result<()> + Send>)>>,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Checkpoint {
    Prepared,
    Published,
    DeleteIntent,
    ObjectDeleted,
    #[cfg(test)]
    ReadComplete,
}

impl HostService {
    pub async fn open(
        identity: Arc<IdentityBundle>,
        metadata: Arc<MetadataDb>,
        objects: HostedObjectStore,
        workers: WorkerSet,
    ) -> io::Result<Arc<Self>> {
        Self::open_with_max_ready_sessions(
            identity,
            metadata,
            objects,
            workers,
            super::admission::DEFAULT_MAX_READY_SESSIONS,
        )
        .await
    }

    pub async fn open_with_max_ready_sessions(
        identity: Arc<IdentityBundle>,
        metadata: Arc<MetadataDb>,
        objects: HostedObjectStore,
        workers: WorkerSet,
        max_ready_sessions: usize,
    ) -> io::Result<Arc<Self>> {
        let db = metadata.clone();
        let revocations = workers
            .spawn_blocking(move || db.device_revocations())
            .await
            .map_err(|_| invalid())?
            .map_err(metadata_error)?;
        let admission = Arc::new(Admission::with_max_ready_sessions(
            identity.account().account_id(),
            revocations,
            max_ready_sessions,
        )?);
        Ok(Arc::new(Self {
            identity,
            metadata,
            objects,
            admission,
            cpu: PlacementCpu::with_workers(workers.clone()),
            workers,
            jobs: Arc::new(Semaphore::new(MAX_HOST_JOBS)),
            lifecycle: Mutex::new(()),
            bootstrap_reservations: Arc::default(),
            subnet_guard: Arc::default(),
            rpc_rate_limiter: Arc::default(),
            network: tokio::sync::RwLock::new(None),
            bandwidth_tracker: tokio::sync::RwLock::new(None),
            #[cfg(test)]
            checkpoint_hook: std::sync::Mutex::new(None),
        }))
    }
    pub async fn set_network_handle(self: &Arc<Self>, handle: crate::network::NetworkHandle) {
        *self.network.write().await = Some(handle);
        self.spawn_capsule_reprovider(DEFAULT_CAPSULE_REPROVIDE_INTERVAL);
    }

    pub(crate) fn is_zero_storage(&self) -> bool {
        let full_cfg = self.objects.config().active();
        full_cfg.storage.is_zero_storage(full_cfg.network.profile)
    }

    pub(super) async fn live_pool_open(&self) -> bool {
        let full_cfg = self.objects.config().active();
        if full_cfg.storage.is_zero_storage(full_cfg.network.profile) {
            return false;
        }
        let db = self.metadata.clone();
        let total_debt = self
            .workers
            .spawn_blocking(move || db.total_bootstrap_debt())
            .await
            .ok()
            .and_then(|r| r.ok())
            .unwrap_or(0);
        let reserved = self
            .bootstrap_reservations
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .total_unbacked();
        total_debt.saturating_add(reserved)
            < full_cfg
                .storage
                .bootstrap_pool_limit_bytes_for(full_cfg.network.profile)
    }
    /// Maximum concurrent DHT `StartProviding` requests per capsule reprovide sweep.
    pub const CAPSULE_REPROVIDE_CONCURRENCY: usize = 4;

    async fn run_reprovide_stream(net: crate::network::NetworkHandle, locators: Vec<[u8; 32]>) {
        use futures::stream::{self, StreamExt};

        stream::iter(locators)
            .map(move |locator| {
                let net = net.clone();
                async move {
                    if let Err(e) = net.start_providing(locator).await {
                        tracing::debug!(
                            locator = %hex::encode(locator),
                            error = ?e,
                            "Capsule reprovide query skipped or failed"
                        );
                    }
                }
            })
            .buffer_unordered(Self::CAPSULE_REPROVIDE_CONCURRENCY)
            .collect::<Vec<_>>()
            .await;
    }

    /// Lists all persisted Recovery Capsules on disk and schedules a bounded (`buffer_unordered(4)`)
    /// provider announcement sweep in one background task so startup/ticks return immediately without
    /// spawning per-locator DHT floods.
    pub async fn announce_persisted_capsules(&self) -> Result<usize, HostedStorageError> {
        let locators = self.objects.list_capsule_locators().await?;
        let count = locators.len();
        if count == 0 {
            return Ok(0);
        }
        if let Some(net) = self.network.read().await.clone() {
            let cancel = self.workers.cancellation_token();
            tokio::spawn(async move {
                tokio::select! {
                    _ = cancel.cancelled() => {}
                    _ = Self::run_reprovide_stream(net, locators) => {}
                }
            });
        }
        Ok(count)
    }

    async fn announce_persisted_capsules_paced(&self) -> Result<usize, HostedStorageError> {
        let locators = self.objects.list_capsule_locators().await?;
        let count = locators.len();
        if count == 0 {
            return Ok(0);
        }
        if let Some(net) = self.network.read().await.clone() {
            Self::run_reprovide_stream(net, locators).await;
        }
        Ok(count)
    }

    /// Spawns background reprovider loop for persisted Recovery Capsules (startup + jittered ticks).
    pub fn spawn_capsule_reprovider(
        self: &Arc<Self>,
        interval: std::time::Duration,
    ) -> tokio::task::JoinHandle<()> {
        let host = self.clone();
        let cancel = self.workers.cancellation_token();
        tokio::spawn(async move {
            // Bounded startup stagger (100ms + proportional jitter <= 2s) avoids bursty boots
            // while keeping short-interval test harnesses responsive.
            let max_startup_jitter_ms = (interval.as_millis() as u64 / 10).min(2_000);
            let startup_jitter_ms = if max_startup_jitter_ms > 0 {
                rand::random::<u64>() % max_startup_jitter_ms
            } else {
                0
            };
            tokio::select! {
                _ = cancel.cancelled() => return,
                _ = tokio::time::sleep(std::time::Duration::from_millis(100 + startup_jitter_ms)) => {}
            }
            if let Err(e) = host.announce_persisted_capsules_paced().await {
                tracing::warn!(error = ?e, "Initial capsule provider re-announcement failed");
            } else {
                tracing::debug!("Initial capsule provider re-announcement completed");
            }

            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            ticker.tick().await;

            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        let max_tick_jitter_ms = (interval.as_millis() as u64 / 10).min(15_000);
                        if max_tick_jitter_ms > 0 {
                            let jitter = std::time::Duration::from_millis(
                                rand::random::<u64>() % max_tick_jitter_ms,
                            );
                            tokio::select! {
                                _ = cancel.cancelled() => break,
                                _ = tokio::time::sleep(jitter) => {}
                            }
                        }
                        if let Err(e) = host.announce_persisted_capsules_paced().await {
                            tracing::warn!(error = ?e, "Periodic capsule provider re-announcement failed");
                        } else {
                            tracing::debug!("Periodic capsule provider re-announcement tick completed");
                        }
                    }
                }
            }
        })
    }
    pub async fn set_bandwidth_tracker(
        &self,
        tracker: Arc<crate::bandwidth::TransferVolumeTracker>,
    ) {
        *self.bandwidth_tracker.write().await = Some(tracker);
    }
    pub fn admission(&self) -> Arc<Admission> {
        self.admission.clone()
    }
    pub fn host_account(&self) -> crate::account::AccountId {
        self.identity.account().account_id()
    }
    pub(crate) fn cpu(&self) -> PlacementCpu {
        self.cpu.clone()
    }

    /// The job stays in WorkerSet even if its network waiter disappears. Once
    /// publication begins it finishes commit/reconciliation rather than aborting
    /// between disk and DB. New jobs stop when shutdown cancellation is set.
    pub async fn handle(self: &Arc<Self>, request: Request, peer: PeerId) -> io::Result<Response> {
        self.handle_with_addr(request, peer, None).await
    }

    /// Variant of [`HostService::handle`] carrying the observed remote socket `Multiaddr`
    /// from the active transport connection (`ConnectedPoint`), never self-reported hints.
    pub async fn handle_with_addr(
        self: &Arc<Self>,
        request: Request,
        peer: PeerId,
        remote_addr: Option<&Multiaddr>,
    ) -> io::Result<Response> {
        let observed_subnet =
            remote_addr.and_then(crate::network::address_hygiene::classify_observed_subnet);
        match self.start_owned_with_subnet(request, peer, observed_subnet) {
            Ok(job) => job.await.map_err(|_| invalid())?,
            Err(request) => self.error_response(&request.control, RemoteError::ResourceUnavailable),
        }
    }

    pub(crate) fn start_owned_with_subnet(
        self: &Arc<Self>,
        request: Request,
        peer: PeerId,
        observed_subnet: Option<SubnetPrefix>,
    ) -> Result<tokio::task::JoinHandle<io::Result<Response>>, Request> {
        let slot = if self.workers.cancellation_token().is_cancelled() {
            None
        } else {
            self.jobs.clone().try_acquire_owned().ok()
        };
        let Some(slot) = slot else {
            return Err(request);
        };
        let service = self.clone();
        Ok(self.workers.spawn(async move {
            let _slot = slot;
            service.execute(request, peer, observed_subnet).await
        }))
    }

    pub(crate) fn error_response(
        &self,
        control: &RequestControl,
        code: RemoteError,
    ) -> io::Result<Response> {
        self.reply(
            control,
            control.auth.session,
            ResponseOperation::Error { code },
            vec![],
            current_time()?,
        )
    }

    #[cfg(test)]
    pub(crate) fn test_after_publication(
        &self,
        hook: impl FnOnce() -> io::Result<()> + Send + 'static,
    ) {
        *self.checkpoint_hook.lock().unwrap() = Some((Checkpoint::Published, Box::new(hook)));
    }

    #[cfg(test)]
    pub(crate) fn test_before_read_reply(
        &self,
        hook: impl FnOnce() -> io::Result<()> + Send + 'static,
    ) {
        *self.checkpoint_hook.lock().unwrap() = Some((Checkpoint::ReadComplete, Box::new(hook)));
    }

    pub(crate) async fn drain(&self) -> Result<(), crate::workers::ShutdownError> {
        self.workers.drain(std::time::Duration::from_secs(30)).await
    }

    async fn execute(
        &self,
        request: Request,
        peer: PeerId,
        observed_subnet: Option<SubnetPrefix>,
    ) -> io::Result<Response> {
        let _serial = self.lifecycle.lock().await;
        let now = current_time()?;
        let control = request.control.clone();
        if self.workers.cancellation_token().is_cancelled() {
            return self.reply(
                &control,
                control.auth.session,
                ResponseOperation::Error {
                    code: RemoteError::ResourceUnavailable,
                },
                vec![],
                now,
            );
        }
        let admission = self.admission.clone();
        // Retain the protected payload in the owned CPU job. Dropping a network
        // waiter cannot detach this validation from shutdown or release its slot.
        let (authorization, mut request) = self
            .cpu
            .run(move || {
                let authorization = current_time().and_then(|now| {
                    if matches!(
                        request.control.body,
                        RequestOperation::Hello | RequestOperation::Prove { .. }
                    ) {
                        request.validate(now)
                    } else {
                        request.authorize(&admission, peer, now).map(|_| ())
                    }
                });
                (authorization, request)
            })
            .await?;
        let req_payload_len = request.payload.as_ref().map_or(0, |p| p.len() as u64);
        let req_owner = request.permit.as_ref().map(|p| p.owner());
        let result = match authorization {
            Ok(()) => {
                self.operation(&mut request, peer, observed_subnet, current_time()?)
                    .await
            }
            Err(error) => Err(error),
        };
        let is_ok = result.is_ok();
        let (session, body, payload) = match result {
            Ok(value) => value,
            Err(error) => (
                control.auth.session,
                ResponseOperation::Error {
                    code: remote_error(&error),
                },
                vec![],
            ),
        };
        if is_ok {
            let now = current_time().unwrap_or(0);
            match &body {
                ResponseOperation::Audit { proof, .. } => {
                    let bytes = (payload.len() + proof.len() * 32 + 128) as u64;
                    crate::metrics::add_peer_upload_bytes(bytes);
                    let tracker_guard = self.bandwidth_tracker.read().await;
                    if let Some(tracker) = tracker_guard.as_ref() {
                        tracker.record_transfer(bytes, now);
                    }
                    if let Some(owner) = req_owner {
                        self.metadata.record_bilateral_traffic(owner, bytes, 0);
                    }
                }
                ResponseOperation::CapsuleHeaderFound { .. } => {
                    crate::metrics::add_peer_upload_bytes(188);
                    let tracker_guard = self.bandwidth_tracker.read().await;
                    if let Some(tracker) = tracker_guard.as_ref() {
                        tracker.record_transfer(188, now);
                    }
                    if let Some(owner) = req_owner {
                        self.metadata.record_bilateral_traffic(owner, 188, 0);
                    }
                }
                ResponseOperation::CapsuleFound { .. } => {
                    let bytes = (payload.len() + 188) as u64;
                    crate::metrics::add_peer_upload_bytes(bytes);
                    let tracker_guard = self.bandwidth_tracker.read().await;
                    if let Some(tracker) = tracker_guard.as_ref() {
                        tracker.record_transfer(bytes, now);
                    }
                    if let Some(owner) = req_owner {
                        self.metadata.record_bilateral_traffic(owner, bytes, 0);
                    }
                }
                ResponseOperation::Found { .. } => {
                    let bytes = payload.len() as u64;
                    crate::metrics::add_peer_upload_bytes(bytes);
                    let tracker_guard = self.bandwidth_tracker.read().await;
                    if let Some(tracker) = tracker_guard.as_ref() {
                        tracker.record_transfer(bytes, now);
                    }
                    if let Some(owner) = req_owner {
                        self.metadata.record_bilateral_traffic(owner, bytes, 0);
                    }
                }
                ResponseOperation::Stored { .. } if req_payload_len > 0 => {
                    crate::metrics::add_peer_download_bytes(req_payload_len);
                    let tracker_guard = self.bandwidth_tracker.read().await;
                    if let Some(tracker) = tracker_guard.as_ref() {
                        tracker.record_transfer(req_payload_len, now);
                    }
                }
                ResponseOperation::CapsuleStored { .. } if req_payload_len > 0 => {
                    crate::metrics::add_peer_download_bytes(req_payload_len);
                    let tracker_guard = self.bandwidth_tracker.read().await;
                    if let Some(tracker) = tracker_guard.as_ref() {
                        tracker.record_transfer(req_payload_len, now);
                    }
                    if let Some(owner) = req_owner {
                        self.metadata
                            .record_bilateral_traffic(owner, 0, req_payload_len);
                    }
                }
                _ => {}
            }
        }
        let identity = self.identity.clone();
        let admission = self.admission.clone();
        let permit = request.permit.take();
        #[cfg(test)]
        if matches!(
            body,
            ResponseOperation::Found { .. } | ResponseOperation::Audit { .. }
        ) {
            self.checkpoint(Checkpoint::ReadComplete).await?;
        }
        // A slow disk operation or CPU queue must not produce an expired packet.
        // Reads must also retain their live owner capability through that wait.
        // Admitted mutations still finish their durable lifecycle after disconnect.
        self.cpu
            .run(move || {
                let now = current_time()?;
                let (body, payload) = if matches!(
                    body,
                    ResponseOperation::Found { .. } | ResponseOperation::Audit { .. }
                ) {
                    match permit.as_ref().ok_or_else(denied).and_then(|permit| {
                        admission.authorize_request_permit(permit, &control, peer, now)
                    }) {
                        Ok(()) => (body, payload),
                        Err(error) => (
                            ResponseOperation::Error {
                                code: remote_error(&error),
                            },
                            vec![],
                        ),
                    }
                } else {
                    (body, payload)
                };
                Response::signed(&identity, &control, session, body, payload, now)
            })
            .await?
    }

    pub(super) async fn checkpoint(&self, point: Checkpoint) -> io::Result<()> {
        #[cfg(test)]
        {
            let hook = {
                let mut slot = self.checkpoint_hook.lock().unwrap();
                if slot
                    .as_ref()
                    .is_some_and(|(expected, _)| *expected == point)
                {
                    slot.take().map(|(_, hook)| hook)
                } else {
                    None
                }
            };
            if let Some(hook) = hook {
                self.workers
                    .spawn_blocking(hook)
                    .await
                    .map_err(|_| internal())??;
            }
        }
        #[cfg(not(test))]
        let _ = point;
        Ok(())
    }

    pub(super) async fn db<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> Result<T, MetadataError> + Send + 'static,
    ) -> io::Result<T> {
        self.workers
            .spawn_blocking(work)
            .await
            .map_err(|_| internal())?
            .map_err(metadata_error)
    }
    pub(super) fn reply(
        &self,
        request: &RequestControl,
        session: [u8; 32],
        body: ResponseOperation,
        payload: Vec<u8>,
        now: u64,
    ) -> io::Result<Response> {
        Response::signed(&self.identity, request, session, body, payload, now)
    }
}

pub(super) fn verify_object(
    record: &HostedPlacementRecord,
    object: &SealedHostedObject,
) -> io::Result<()> {
    if object.placement_id() != record.receipt.placement_id
        || object.owner() != record.receipt.owner_account_id
        || object.storage_recipient() != &record.receipt.storage_recipient_public_key
        || object.sealed_bytes().len() as u64 != record.receipt.sealed_size
        || object.sealed_root() != record.receipt.sealed_root
        || object.sealed_audit_root() != record.receipt.sealed_audit_root
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Hosted object failed receipt verification",
        ));
    }
    Ok(())
}
pub(super) fn metadata_error(error: MetadataError) -> io::Error {
    match error {
        MetadataError::JournalConflict(_) => conflict(),
        MetadataError::RevocationCapacity => io::Error::new(
            io::ErrorKind::WouldBlock,
            "Host revocation capacity exhausted",
        ),
        _ => internal(),
    }
}
pub(super) fn object_error(error: HostedStorageError) -> io::Error {
    match error {
        HostedStorageError::InvalidObject(msg) => io::Error::new(io::ErrorKind::InvalidData, msg),
        HostedStorageError::QuotaExceeded => {
            io::Error::new(io::ErrorKind::QuotaExceeded, "Configured quota exceeded")
        }
        HostedStorageError::DiskFull => {
            io::Error::new(io::ErrorKind::StorageFull, "Physical disk full")
        }
        HostedStorageError::Conflict => {
            io::Error::new(io::ErrorKind::AlreadyExists, "Placement conflict")
        }
        HostedStorageError::Io(e) => {
            let kind = e.kind();
            if kind == io::ErrorKind::StorageFull || kind == io::ErrorKind::QuotaExceeded {
                io::Error::new(kind, e.to_string())
            } else {
                io::Error::other(e.to_string())
            }
        }
        _ => io::Error::other("Hosted operation failed"),
    }
}
pub(super) fn remote_error(error: &io::Error) -> RemoteError {
    match error.kind() {
        io::ErrorKind::PermissionDenied => RemoteError::Unauthorized,
        io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput => RemoteError::InvalidRequest,
        io::ErrorKind::WouldBlock | io::ErrorKind::OutOfMemory => RemoteError::ResourceUnavailable,
        io::ErrorKind::AlreadyExists => RemoteError::Conflict,
        io::ErrorKind::NotFound => RemoteError::NotFound,
        io::ErrorKind::QuotaExceeded => RemoteError::QuotaExceeded,
        io::ErrorKind::StorageFull => RemoteError::DiskFull,
        _ => RemoteError::Internal,
    }
}
pub(super) fn conflict() -> io::Error {
    io::Error::new(io::ErrorKind::AlreadyExists, "Placement conflict")
}
pub(super) fn not_found() -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, "Placement not found")
}
pub(super) fn internal() -> io::Error {
    io::Error::other("Host operation failed")
}

#[cfg(test)]
#[path = "../host_tests/mod.rs"]
mod tests;
