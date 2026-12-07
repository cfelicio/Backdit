use super::*;

impl OwnerTransfers {
    pub(super) async fn prepare_verified_operation(
        &self,
        id: PlacementId,
        background: bool,
        wait_for_slot: bool,
    ) -> Result<
        (
            tokio::sync::OwnedSemaphorePermit,
            PlacementRecord,
            HostEndpoint,
        ),
        ControllerError,
    > {
        self.check_running()?;
        let slot = if wait_for_slot {
            let cancel = self.workers.cancellation_token();
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(crate::network::NetworkError::ChannelClosed.into()),
                slot = self.operations.clone().acquire_owned() => slot.map_err(|_| crate::network::NetworkError::ResourceUnavailable)?,
            }
        } else {
            self.admit()?
        };
        // Health polling must leave capacity for uploads, restores and deletion.
        if background && self.operations.available_permits() < 4 {
            return Err(crate::network::NetworkError::ResourceUnavailable.into());
        }
        let placement = self
            .disk(move |db| {
                db.get_placement(id)?
                    .ok_or_else(|| metadata_invalid("Owner placement is missing"))
            })
            .await?;
        self.validate_owner(&placement)?;
        if !matches!(
            placement.state,
            PlacementState::Committed | PlacementState::Superseded
        ) {
            return Err(invalid("Placement is not available for restore"));
        }
        let receipt = placement
            .receipt
            .as_ref()
            .ok_or_else(|| invalid("Owner receipt is missing"))?;
        self.verify_binding(&placement, receipt)?;
        let host = placement
            .host
            .as_ref()
            .ok_or_else(|| invalid("Missing retrieval host"))?;
        let endpoint = HostEndpoint {
            account: host.account_id,
            peer: PeerId::from_bytes(&host.device_peer_id)
                .map_err(|_| invalid("Invalid retrieval route"))?,
        };
        Ok((slot, placement, endpoint))
    }

    fn record_retrieval_observation<T>(
        &self,
        endpoint: HostEndpoint,
        started: std::time::Instant,
        result: &Result<T, ControllerError>,
    ) {
        let observation = match result {
            Ok(_) => Observation::Verified(started.elapsed()),
            Err(ControllerError::Network(
                crate::network::NetworkError::PeerUnreachable(_)
                | crate::network::NetworkError::PlacementRejected(
                    crate::network::protocol::RemoteError::NotFound,
                ),
            )) => Observation::Unavailable,
            Err(ControllerError::Network(crate::network::NetworkError::CorruptedPlacement)) => {
                Observation::InvalidData
            }
            _ => Observation::Unknown,
        };
        self.retrieval_quality
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .observe(endpoint, observation, std::time::Instant::now());
    }

    /// Background durability check using a 16 KiB Merkle block audit instead of
    /// downloading the entire sealed shard.
    pub(crate) async fn audit_background(&self, id: PlacementId) -> Result<(), ControllerError> {
        let (slot, placement, endpoint) = self.prepare_verified_operation(id, true, false).await?;
        let receipt = placement
            .receipt
            .as_ref()
            .ok_or_else(|| invalid("Owner receipt is missing"))?;
        let started = std::time::Instant::now();
        let result = async {
            let _slot = slot;
            if let Some(bw) = &self.bandwidth {
                let now = crate::common::time::unix_timestamp().unwrap_or(0);
                let bw_cfg = self
                    .config
                    .as_ref()
                    .map(|c| c.active().bandwidth)
                    .unwrap_or_default();
                if !bw
                    .acquire_audit(crate::storage::audit::BLOCK_BYTES, &bw_cfg, now)
                    .await
                {
                    return Err(ControllerError::Network(
                        crate::network::NetworkError::ResourceUnavailable,
                    ));
                }
            }
            self.client(&placement)
                .await?
                .audit(receipt)
                .await
                .map_err(ControllerError::from)
        }
        .await;
        let outcome = match &result {
            Ok(()) => {
                let audited_bytes =
                    (crate::storage::audit::BLOCK_BYTES as u64).min(receipt.sealed_size);
                self.db
                    .record_bilateral_traffic(endpoint.account, 128, audited_bytes);
                Some(crate::metadata::OutboundAuditOutcome::MerklePass)
            }
            Err(ControllerError::Network(
                crate::network::NetworkError::PeerUnreachable(_)
                | crate::network::NetworkError::ResourceUnavailable
                | crate::network::NetworkError::ChannelClosed
                | crate::network::NetworkError::PlacementRejected(
                    crate::network::protocol::RemoteError::ResourceUnavailable
                    | crate::network::protocol::RemoteError::Internal,
                ),
            )) => Some(crate::metadata::OutboundAuditOutcome::Unreachable),
            Err(ControllerError::Network(crate::network::NetworkError::PlacementRejected(
                crate::network::protocol::RemoteError::Evicted,
            ))) => None,
            Err(ControllerError::Network(_)) => {
                Some(crate::metadata::OutboundAuditOutcome::MerkleFail)
            }
            Err(_) => None,
        };
        if let Some(outcome) = outcome
            && let Some(host) = &placement.host
        {
            let db = self.db.clone();
            let peer_bytes = host.device_peer_id.clone();
            let now = crate::common::time::unix_timestamp().unwrap_or(0);
            let _ = self
                .workers
                .spawn_blocking(move || {
                    db.record_outbound_audit(&peer_bytes, outcome, now)?;
                    Ok::<_, MetadataError>(())
                })
                .await;
        }
        self.record_retrieval_observation(endpoint, started, &result);
        result
    }

    pub(super) async fn retrieve_verified_retained<G: Send + 'static>(
        &self,
        id: PlacementId,
        background: bool,
        wait_for_slot: bool,
        lease: G,
        started_notify: Option<RetrievalStarted>,
    ) -> Result<(LockedBuffer, (tokio::sync::OwnedSemaphorePermit, G)), ControllerError> {
        let (slot, placement, endpoint) = self
            .prepare_verified_operation(id, background, wait_for_slot)
            .await?;
        let receipt = placement
            .receipt
            .as_ref()
            .ok_or_else(|| invalid("Owner receipt is missing"))?;
        let started = std::time::Instant::now();
        if let Some(notify) = started_notify {
            notify(started);
        }
        let result = async {
            if let Some(bw) = &self.bandwidth {
                let now = crate::common::time::unix_timestamp().unwrap_or(0);
                let bw_cfg = self
                    .config
                    .as_ref()
                    .map(|c| c.active().bandwidth)
                    .unwrap_or_default();
                if background {
                    if !bw
                        .acquire_audit(receipt.sealed_size as usize, &bw_cfg, now)
                        .await
                    {
                        return Err(ControllerError::Network(
                            crate::network::NetworkError::ResourceUnavailable,
                        ));
                    }
                } else {
                    let _ = bw
                        .acquire_download(receipt.sealed_size as usize, &bw_cfg, now)
                        .await;
                }
            }
            self.client(&placement)
                .await?
                .get_verified_retained(receipt, placement.source_hash, (slot, lease))
                .await
                .inspect(|_| {
                    if background {
                        crate::metrics::add_peer_download_bytes(receipt.sealed_size);
                    } else {
                        crate::metrics::add_owner_download_bytes(receipt.sealed_size);
                    }
                    self.db
                        .record_bilateral_traffic(endpoint.account, 0, receipt.sealed_size);
                })
                .map_err(ControllerError::from)
        }
        .await;
        self.record_retrieval_observation(endpoint, started, &result);
        result
    }

    pub(crate) fn with_retrieval_quality<T>(
        &self,
        inspect: impl FnOnce(&RetrievalQuality<HostEndpoint>) -> T,
    ) -> T {
        inspect(
            &self
                .retrieval_quality
                .lock()
                .unwrap_or_else(|e| e.into_inner()),
        )
    }

    /// Unknown Store outcomes remain unresolved. A known receipt is required to
    /// delete safely: an absent host record cannot tombstone a delayed Store.
    pub async fn prepare_delete(&self, id: PlacementId) -> Result<Uuid, ControllerError> {
        self.check_running()?;
        let _slot = self.admit()?;
        let mut placement = self
            .disk(move |db| {
                db.get_placement(id)?
                    .ok_or_else(|| metadata_invalid("Owner placement is missing"))
            })
            .await?;
        self.validate_owner(&placement)?;
        if placement.receipt.is_none()
            || matches!(
                placement.state,
                PlacementState::DeletePending | PlacementState::Deleted
            )
        {
            return Err(invalid(
                "Delete requires a known live receipt or its existing retry journal",
            ));
        }
        let now = crate::common::time::unix_timestamp()?.max(placement.updated_at);
        placement.state = PlacementState::DeletePending;
        placement.updated_at = now;
        let entry = JournalEntry {
            id: Uuid::new_v4(),
            owner_account_id: placement.owner_account_id,
            kind: JournalKind::Delete,
            state: JournalState::Prepared,
            revision: 0,
            placements: vec![id],
            created_at: now,
            updated_at: now,
        };
        let journal_id = entry.id;
        self.disk(move |db| db.begin_journal(&entry, &[placement]))
            .await?;
        Ok(journal_id)
    }

    pub async fn apply_delete(&self, id: Uuid) -> Result<(), ControllerError> {
        self.check_running()?;
        let _slot = self.admit()?;
        execute_delete_journal_with_pool(
            &self.db,
            &self.clients,
            &self.workers,
            self.identity.account().account_id(),
            self.identity.account().storage_recipient_public(),
            id,
        )
        .await
    }

    pub(crate) async fn client(
        &self,
        placement: &PlacementRecord,
    ) -> Result<Arc<PlacementClient>, ControllerError> {
        placement_client_with_pool(&self.db, &self.clients, &self.workers, placement).await
    }

    pub(super) async fn load(
        &self,
        id: Uuid,
    ) -> Result<(JournalEntry, PlacementRecord), ControllerError> {
        let result = self
            .disk(move |db| {
                let entry = db
                    .get_journal(id)?
                    .ok_or_else(|| metadata_invalid("Owner journal is missing"))?;
                if entry.placements.len() != 1 {
                    return Err(metadata_invalid("Expected a single-placement journal"));
                }
                let row = db
                    .get_placement(entry.placements[0])?
                    .ok_or_else(|| metadata_invalid("Owner placement is missing"))?;
                Ok((entry, row))
            })
            .await?;
        self.validate_owner(&result.1)?;
        if result.0.owner_account_id != self.identity.account().account_id() {
            return Err(invalid("Foreign owner journal"));
        }
        Ok(result)
    }

    pub(super) fn validate_owner(&self, row: &PlacementRecord) -> Result<(), ControllerError> {
        row.validate()?;
        if row.owner_account_id != self.identity.account().account_id()
            || row.storage_recipient_public_key
                != self.identity.account().storage_recipient_public()
        {
            return Err(invalid("Foreign owner placement"));
        }
        Ok(())
    }
    pub(crate) fn verify_binding(
        &self,
        row: &PlacementRecord,
        receipt: &crate::metadata::StorageReceipt,
    ) -> Result<(), ControllerError> {
        self.validate_owner(row)?;
        receipt.validate()?;
        let fingerprint = RequestOperation::Store {
            placement: row.id,
            length: row.source_size,
            digest: row.source_hash,
        }
        .store_fingerprint(row.owner_account_id, row.storage_recipient_public_key)?;
        if receipt.placement_id != row.id
            || receipt.owner_account_id != row.owner_account_id
            || receipt.storage_recipient_public_key != row.storage_recipient_public_key
            || receipt.source_size != row.source_size
            || receipt.store_fingerprint != fingerprint
            || Some(receipt.host_account_id) != row.host.as_ref().map(|h| h.account_id)
        {
            return Err(invalid("Receipt differs from owner Store intent"));
        }
        Ok(())
    }
    pub(super) async fn advance(
        &self,
        journal: &JournalEntry,
        state: JournalState,
        rows: Vec<PlacementRecord>,
    ) -> Result<JournalEntry, ControllerError> {
        let (id, revision) = (journal.id, journal.revision);
        let now = crate::common::time::unix_timestamp()?.max(journal.updated_at);
        self.disk(move |db| db.advance_journal(id, revision, state, now, &rows))
            .await
    }
    /// Atomically advances a batch of journals and placement rows in a single redb transaction (Phase 14 Decision 3).
    pub async fn advance_batch(
        &self,
        batch: Vec<(JournalEntry, JournalState, Vec<PlacementRecord>)>,
    ) -> Result<Vec<JournalEntry>, ControllerError> {
        if batch.is_empty() {
            return Ok(Vec::new());
        }
        let now = crate::common::time::unix_timestamp()?;
        let max_updated = batch
            .iter()
            .map(|(j, _, _)| j.updated_at)
            .max()
            .unwrap_or(0);
        let clamped_now = now.max(max_updated);
        self.disk(move |db| {
            let prepared: Vec<_> = batch
                .into_iter()
                .map(|(j, s, rows)| (j.id, j.revision, s, rows))
                .collect();
            db.advance_journals_batch(&prepared, clamped_now)
        })
        .await
    }
    pub(super) async fn disk<T: Send + 'static>(
        &self,
        work: impl FnOnce(&MetadataDb) -> Result<T, MetadataError> + Send + 'static,
    ) -> Result<T, ControllerError> {
        let db = self.db.clone();
        self.workers
            .spawn_blocking(move || work(&db))
            .await
            .map_err(|_| ControllerError::Internal("Owner metadata worker failed".into()))?
            .map_err(ControllerError::from)
    }
    pub(super) fn check_running(&self) -> Result<(), ControllerError> {
        if self.workers.cancellation_token().is_cancelled() {
            return Err(crate::network::NetworkError::ChannelClosed.into());
        }
        Ok(())
    }
    pub(super) fn admit(&self) -> Result<tokio::sync::OwnedSemaphorePermit, ControllerError> {
        self.operations
            .clone()
            .try_acquire_owned()
            .map_err(|_| crate::network::NetworkError::ResourceUnavailable.into())
    }
}

async fn run_db<T: Send + 'static>(
    db: &Arc<MetadataDb>,
    workers: &WorkerSet,
    work: impl FnOnce(&MetadataDb) -> Result<T, MetadataError> + Send + 'static,
) -> Result<T, ControllerError> {
    let db = db.clone();
    workers
        .spawn_blocking(move || work(&db))
        .await
        .map_err(|_| ControllerError::Internal("Owner metadata worker failed".into()))?
        .map_err(ControllerError::from)
}

pub(crate) async fn placement_client_with_pool(
    db: &Arc<MetadataDb>,
    clients: &PlacementClientPool,
    workers: &WorkerSet,
    placement: &PlacementRecord,
) -> Result<Arc<PlacementClient>, ControllerError> {
    let host = placement
        .host
        .as_ref()
        .ok_or_else(|| invalid("Owner placement has no host"))?;
    let peer = PeerId::from_bytes(&host.device_peer_id)
        .map_err(|_| invalid("Invalid owner placement route"))?;
    let account = host.account_id;
    clients
        .connect_hint(HostEndpoint { account, peer }, &host.addresses)
        .await?;
    let revocations = run_db(db, workers, move |db| {
        Ok(db
            .device_revocations()?
            .into_iter()
            .filter(|r| r.account_id == account)
            .collect())
    })
    .await?;
    Ok(clients
        .pinned(HostEndpoint { account, peer }, revocations)
        .await?)
}

/// Executes or resumes a single-placement `JournalKind::Delete` intent using `clients`,
/// treating `RemoteError::NotFound` and `RemoteError::Evicted` as idempotently deleted.
pub(crate) async fn execute_delete_journal_with_pool(
    db: &Arc<MetadataDb>,
    clients: &PlacementClientPool,
    workers: &WorkerSet,
    owner_account: crate::account::AccountId,
    owner_recipient: [u8; 32],
    id: Uuid,
) -> Result<(), ControllerError> {
    let (mut journal, mut placement) = run_db(db, workers, move |db| {
        let entry = db
            .get_journal(id)?
            .ok_or_else(|| metadata_invalid("Owner journal is missing"))?;
        if entry.placements.len() != 1 {
            return Err(metadata_invalid("Expected a single-placement journal"));
        }
        let row = db
            .get_placement(entry.placements[0])?
            .ok_or_else(|| metadata_invalid("Owner placement is missing"))?;
        Ok((entry, row))
    })
    .await?;
    placement.validate()?;
    if placement.owner_account_id != owner_account
        || placement.storage_recipient_public_key != owner_recipient
        || journal.owner_account_id != owner_account
    {
        return Err(invalid("Foreign owner delete journal"));
    }
    if journal.kind != JournalKind::Delete {
        return Err(invalid("Journal is not a Delete intent"));
    }
    if journal.state == JournalState::Committed && placement.state == PlacementState::Deleted {
        return Ok(());
    }
    if !matches!(
        journal.state,
        JournalState::Prepared | JournalState::Applying
    ) || placement.state != PlacementState::DeletePending
    {
        return Err(invalid("Delete intent no longer accepts operations"));
    }
    if journal.state == JournalState::Prepared {
        let (jid, rev) = (journal.id, journal.revision);
        let ts = crate::common::time::unix_timestamp()?.max(journal.updated_at);
        journal = run_db(db, workers, move |db| {
            db.advance_journal(jid, rev, JournalState::Applying, ts, &[])
        })
        .await?;
    }
    let client = placement_client_with_pool(db, clients, workers, &placement).await?;
    match client.delete(placement.id).await {
        Ok(()) => {
            clients.clear_credit_limits(client.endpoint().peer);
        }
        Err(crate::network::NetworkError::PlacementRejected(
            crate::network::protocol::RemoteError::NotFound
            | crate::network::protocol::RemoteError::Evicted,
        )) => {
            tracing::debug!(
                placement_id = %placement.id,
                "Remote placement already absent or evicted during delete"
            );
        }
        Err(err) => return Err(err.into()),
    }
    placement.state = PlacementState::Deleted;
    placement.updated_at = crate::common::time::unix_timestamp()?.max(placement.updated_at);
    let (jid, rev) = (journal.id, journal.revision);
    let ts = placement.updated_at.max(journal.updated_at);
    run_db(db, workers, move |db| {
        db.advance_journal(jid, rev, JournalState::Committed, ts, &[placement])
    })
    .await?;
    Ok(())
}
