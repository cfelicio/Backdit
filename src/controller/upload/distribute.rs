use super::*;
use crate::account::AccountId;

fn is_peer_failover_error(error: &ControllerError) -> bool {
    matches!(
        error,
        ControllerError::Network(
            crate::network::NetworkError::PlacementRejected(
                crate::network::protocol::RemoteError::InsufficientCredit
                    | crate::network::protocol::RemoteError::BootstrapOnly
                    | crate::network::protocol::RemoteError::Unauthorized
                    | crate::network::protocol::RemoteError::QuotaExceeded
                    | crate::network::protocol::RemoteError::DiskFull
                    | crate::network::protocol::RemoteError::Internal
                    | crate::network::protocol::RemoteError::ResourceUnavailable
            ) | crate::network::NetworkError::Protocol(_)
                | crate::network::NetworkError::PeerUnreachable(_)
        )
    )
}

impl Controller {
    pub(crate) async fn distribute_shards(
        &self,
        shards: Vec<Shard>,
        manifest: &ChunkManifest,
        backup: &BackupIntent,
        stripe_lease: Arc<tokio::sync::OwnedSemaphorePermit>,
        verified_pool: &mut Vec<crate::network::protocol::HostEndpoint>,
        stripe_progress: Option<&Arc<super::progress::StripeProgressTracker>>,
    ) -> Result<usize, ControllerError> {
        let file = backup.file_id;
        let version = backup.file_version_id;
        let chunk = manifest.chunk_index;
        let existing = self
            .metadata_work(move |db| db.placements_for_chunk(file, version, chunk as u64))
            .await?;
        let mut used = HashSet::new();
        for (_, row) in &existing {
            if matches!(
                row.state,
                PlacementState::Pending | PlacementState::Committed
            ) && let Some(host) = &row.host
            {
                used.insert(host.account_id);
            }
        }
        let needs_new = shards.iter().any(|shard| {
            !existing.iter().any(|(_, row)| {
                row.shard_index == shard.shard_index as u16
                    && matches!(
                        row.state,
                        PlacementState::Pending | PlacementState::Committed
                    )
            })
        });
        let mut hosts = Vec::<HostEndpoint>::new();
        if needs_new {
            // On restart the live peer list is empty. Authenticate saved routes
            // before choosing hosts for siblings that have not yet been prepared.
            let mut routes = HashSet::new();
            let saved: Vec<_> = existing
                .iter()
                .filter_map(|(_, row)| {
                    let host = row.host.as_ref()?;
                    (matches!(
                        row.state,
                        PlacementState::Pending | PlacementState::Committed
                    ) && routes.insert(host.device_peer_id.clone()))
                    .then_some(row.clone())
                })
                .collect();
            let transfers = self.owner_transfers.clone();
            let reconnects: Vec<_> = stream::iter(saved)
                .map(move |row| {
                    let transfers = transfers.clone();
                    async move { transfers.reconnect_host(&row).await }
                })
                .buffer_unordered(4)
                .collect()
                .await;
            for result in reconnects {
                if let Err(ControllerError::Network(
                    crate::network::NetworkError::ChannelClosed
                    | crate::network::NetworkError::Shutdown(_),
                )) = result
                {
                    return Err(crate::network::NetworkError::ChannelClosed.into());
                }
            }
            let missing = shards
                .iter()
                .filter(|shard| {
                    !existing.iter().any(|(_, row)| {
                        row.shard_index == shard.shard_index as u16
                            && matches!(
                                row.state,
                                PlacementState::Pending | PlacementState::Committed
                            )
                    })
                })
                .count();
            hosts = self
                .select_candidate_hosts(
                    backup.owner_account_id,
                    &used,
                    backup.policy == BackupPolicy::IndependentHosts,
                    missing,
                    verified_pool,
                )
                .await?;
            let available = hosts
                .iter()
                .filter(|host| !used.contains(&host.account))
                .count();
            if hosts.is_empty()
                || (backup.policy == BackupPolicy::IndependentHosts && available < missing)
            {
                let clients = self.owner_transfers.clients();
                let credit_banned = clients.insufficient_credit_peers();
                let quota_banned = clients.quota_exceeded_peers();
                let bootstrap_banned = clients.bootstrap_only_peers();
                let pool_closed = clients.pool_closed_peers();
                let relayed_only = self.network.relayed_only_peers().await;
                let zero_storage = self.network.zero_storage_peers().await;
                let connected = self.network.get_connected_peers().await.unwrap_or_default();
                let connected_count = connected.len();
                let relayed_count = connected
                    .iter()
                    .filter(|p| relayed_only.contains(p))
                    .count();
                let credit_limited = connected
                    .iter()
                    .filter(|p| {
                        credit_banned.contains(p)
                            || bootstrap_banned.contains(p)
                            || pool_closed.contains(p)
                    })
                    .count();
                let quota_or_zero = connected
                    .iter()
                    .filter(|p| quota_banned.contains(p) || zero_storage.contains(p))
                    .count();
                let needed = if backup.policy == BackupPolicy::IndependentHosts {
                    TOTAL_SHARDS
                } else {
                    1
                };
                let required = if backup.policy == BackupPolicy::IndependentHosts {
                    missing
                } else {
                    1
                };
                let eligible = used.len() + available;
                let breakdown = format_peer_eligibility_breakdown(
                    connected_count,
                    eligible,
                    relayed_count,
                    credit_limited,
                    quota_or_zero,
                );
                tracing::warn!(
                    needed = needed,
                    eligible = eligible,
                    connected = connected_count,
                    relayed_only = relayed_count,
                    credit_limited = credit_limited,
                    quota_or_zero = quota_or_zero,
                    breakdown = %breakdown,
                    "Insufficient eligible storage peers for upload placement"
                );
                if credit_limited > 0 && available + credit_limited >= required {
                    return Err(ControllerError::InsufficientCredit {
                        needed,
                        eligible,
                        credit_limited,
                    });
                }
                return Err(ControllerError::InsufficientPeersWithBreakdown {
                    needed,
                    have: eligible,
                    connected: connected_count,
                    breakdown,
                });
            }
        }
        let mut journals: Vec<(Option<Uuid>, Option<libp2p::PeerId>)> =
            Vec::with_capacity(shards.len());
        let mut new_intents = Vec::new();
        let mut new_slots = Vec::new();
        let mut used_counts: std::collections::HashMap<AccountId, usize> =
            std::collections::HashMap::new();
        for (_, row) in &existing {
            if matches!(
                row.state,
                PlacementState::Pending | PlacementState::Committed
            ) && let Some(host) = &row.host
            {
                *used_counts.entry(host.account_id).or_insert(0) += 1;
            }
        }
        for shard in &shards {
            self.check_transfer_running()?;
            let index = shard.shard_index as usize;
            let hash = *manifest
                .shard_hashes
                .get(index)
                .ok_or_else(|| ControllerError::Internal("Invalid shard index".into()))?;
            let previous = existing.iter().find(|(_, row)| {
                row.shard_index == shard.shard_index as u16
                    && matches!(
                        row.state,
                        PlacementState::Pending | PlacementState::Committed
                    )
            });
            let journal = if let Some((journal, row)) = previous {
                if row.source_hash != hash
                    || row.source_size != shard.data.len() as u64
                    || row.owner_account_id != backup.owner_account_id
                {
                    return Err(ControllerError::FileModified);
                }
                if !matches!(
                    journal.state,
                    JournalState::Prepared | JournalState::Applying | JournalState::Committed
                ) {
                    return Err(ControllerError::Internal(
                        "Placement needs explicit reconciliation".into(),
                    ));
                }
                let peer_id = row
                    .host
                    .as_ref()
                    .and_then(|h| libp2p::PeerId::from_bytes(&h.device_peer_id).ok());
                (Some(journal.id), peer_id)
            } else {
                // Maximize distinct accounts & subnets first; in degraded policies
                // (DegradedPrivate / DegradedAlpha), wrap round-robin across eligible hosts.
                let host = if backup.policy == BackupPolicy::IndependentHosts {
                    hosts.iter().find(|host| !used.contains(&host.account))
                } else {
                    hosts
                        .iter()
                        .find(|host| !used.contains(&host.account))
                        .or_else(|| {
                            hosts.iter().min_by_key(|host| {
                                used_counts.get(&host.account).copied().unwrap_or(0)
                            })
                        })
                }
                .ok_or(ControllerError::InsufficientPeers {
                    needed: TOTAL_SHARDS,
                    have: used.len(),
                })?;
                used.insert(host.account);
                *used_counts.entry(host.account).or_insert(0) += 1;
                new_slots.push(journals.len());
                new_intents.push(OwnerPlacementIntent {
                    file_id: file,
                    file_version_id: version,
                    chunk_index: chunk as u64,
                    shard_index: shard.shard_index as u16,
                    source_size: shard.data.len() as u64,
                    source_hash: hash,
                    host: PlacementHost {
                        account_id: host.account,
                        device_peer_id: host.peer.to_bytes(),
                        addresses: self.network.placement_addresses(host.peer).await?,
                    },
                    kind: JournalKind::Upload,
                });
                (None, Some(host.peer))
            };
            journals.push(journal);
        }
        if !new_intents.is_empty() {
            let prepared = self.owner_transfers.prepare_stores(new_intents).await?;
            for (slot, id) in new_slots.into_iter().zip(prepared) {
                journals[slot].0 = Some(id);
            }
        }
        // Four admitted operations per wave. Join every admitted sibling before
        // reporting failure; later waves stay Prepared with their original IDs.
        // Convert only the active wave's owned Vecs to retryable shared sources
        // on CPU workers, retaining stripe admission through output handoff.
        const MAX_CREDIT_FAILOVERS_PER_STRIPE: usize = 16;
        let spot_check_slot: u16 = rand::random_range(0..TOTAL_SHARDS as u16);
        let mut successful = 0;
        let mut peer_failovers = 0usize;
        let mut stripe_excluded_peers: HashSet<libp2p::PeerId> = HashSet::new();
        let cpu = PlacementCpu::with_workers(self.workers.clone());
        let mut pending_items = Vec::with_capacity(shards.len());
        for (shard, (id, target_peer)) in shards.into_iter().zip(journals) {
            let idx = shard.shard_index as usize;
            let hash = *manifest
                .shard_hashes
                .get(idx)
                .ok_or_else(|| ControllerError::Internal("Invalid shard index".into()))?;
            pending_items.push((shard, hash, id, target_peer));
        }
        const MAX_CONCURRENT_SHARDS: usize = 4;
        let mut pending = pending_items.into_iter();
        let mut retry_queue: std::collections::VecDeque<(u16, [u8; 32], Arc<[u8]>, Uuid)> =
            std::collections::VecDeque::new();
        let mut in_flight = futures::stream::FuturesUnordered::new();
        let mut pending_commits = Vec::with_capacity(MAX_CONCURRENT_SHARDS);
        let mut pending_completed_shards = Vec::with_capacity(MAX_CONCURRENT_SHARDS);

        let owner_transfers = &self.owner_transfers;
        let spawn_shard = |item: (u16, [u8; 32], Arc<[u8]>, Uuid)| {
            let progress_cb: Option<crate::network::protocol::wire::WireProgressCallback> =
                stripe_progress.map(|tracker| {
                    let tracker = Arc::clone(tracker);
                    let idx = item.0 as usize;
                    Arc::new(move |sent: u64| tracker.report_shard_wire_bytes(idx, sent))
                        as crate::network::protocol::wire::WireProgressCallback
                });
            async move {
                let result = owner_transfers
                    .store_and_verify_with_mode(
                        item.3,
                        Arc::clone(&item.2),
                        item.0 == spot_check_slot,
                        progress_cb,
                    )
                    .await;
                (item, result)
            }
        };

        let mut fatal_error: Option<ControllerError> = None;
        loop {
            if let Err(err) = self.check_transfer_running() {
                fatal_error = Some(err);
                break;
            }
            while in_flight.len() < MAX_CONCURRENT_SHARDS {
                if let Some(item) = retry_queue.pop_front() {
                    in_flight.push(spawn_shard(item));
                } else {
                    break;
                }
            }
            let remaining_slots = MAX_CONCURRENT_SHARDS.saturating_sub(in_flight.len());
            if remaining_slots > 0 {
                let fresh_raw: Vec<_> = pending.by_ref().take(remaining_slots).collect();
                if !fresh_raw.is_empty() {
                    let lease = stripe_lease.clone();
                    let (converted, _wave_lease) = cpu
                        .run(move || {
                            let converted: Result<Vec<_>, ControllerError> = fresh_raw
                                .into_iter()
                                .map(|(shard, hash, id, target_peer)| {
                                    let jid = id.ok_or_else(|| {
                                        ControllerError::Internal(
                                            "Missing prepared Store journal".into(),
                                        )
                                    })?;
                                    Ok((
                                        shard.shard_index as u16,
                                        hash,
                                        Arc::<[u8]>::from(shard.data),
                                        jid,
                                        target_peer,
                                    ))
                                })
                                .collect();
                            (converted, lease)
                        })
                        .await?;
                    for (shard_idx, hash, source, jid, target_peer) in converted? {
                        if target_peer.is_some_and(|p| stripe_excluded_peers.contains(&p)) {
                            // Peer was already excluded by an earlier shard in this stripe (#9);
                            // find a replacement host before rolling back the Prepared journal so
                            // no placement is orphaned if the stripe runs out of backup hosts.
                            let host = match self
                                .next_backup_host_for_stripe(
                                    backup,
                                    &mut hosts,
                                    &mut used,
                                    &stripe_excluded_peers,
                                    1,
                                    verified_pool,
                                )
                                .await
                            {
                                Ok(h) => h,
                                Err(err) => {
                                    fatal_error = Some(err);
                                    break;
                                }
                            };
                            let addresses = self.network.placement_addresses(host.peer).await?;
                            let _ = self.owner_transfers.abort_prepared_store(jid).await;
                            used.insert(host.account);
                            let new_jid = self
                                .owner_transfers
                                .prepare_store(OwnerPlacementIntent {
                                    file_id: file,
                                    file_version_id: version,
                                    chunk_index: chunk as u64,
                                    shard_index: shard_idx,
                                    source_size: source.len() as u64,
                                    source_hash: hash,
                                    host: PlacementHost {
                                        account_id: host.account,
                                        device_peer_id: host.peer.to_bytes(),
                                        addresses,
                                    },
                                    kind: JournalKind::Upload,
                                })
                                .await?;
                            in_flight.push(spawn_shard((shard_idx, hash, source, new_jid)));
                        } else {
                            in_flight.push(spawn_shard((shard_idx, hash, source, jid)));
                        }
                    }
                    if fatal_error.is_some() {
                        break;
                    }
                }
            }
            let Some((item, result)) = futures::StreamExt::next(&mut in_flight).await else {
                break;
            };
            match result {
                Ok(verified) => {
                    pending_completed_shards.push(item.0 as usize);
                    pending_commits.push(verified);
                    if pending_commits.len() >= MAX_CONCURRENT_SHARDS {
                        let batch = std::mem::take(&mut pending_commits);
                        let completed_shards = std::mem::take(&mut pending_completed_shards);
                        let committed = self.owner_transfers.commit_stores_batch(batch).await?;
                        successful += committed.len();
                        if let Some(tracker) = stripe_progress {
                            for shard_idx in completed_shards {
                                tracker.on_shard_complete(shard_idx);
                            }
                        }
                    }
                }
                Err(rejection_err) if is_peer_failover_error(&rejection_err) => {
                    let (shard_idx, hash, source, old_jid) = item;
                    if let Some(tracker) = stripe_progress {
                        tracker.on_shard_retry(shard_idx as usize);
                    }
                    let failed_peer = self
                        .owner_transfers
                        .journal_host_peer(old_jid)
                        .await
                        .ok()
                        .flatten();
                    if let Some(failed_peer) = failed_peer {
                        stripe_excluded_peers.insert(failed_peer);
                        if matches!(
                            rejection_err,
                            ControllerError::Network(
                                crate::network::NetworkError::PlacementRejected(
                                    crate::network::protocol::RemoteError::QuotaExceeded
                                        | crate::network::protocol::RemoteError::DiskFull
                                )
                            )
                        ) {
                            self.owner_transfers
                                .clients()
                                .mark_quota_exceeded(failed_peer);
                        }
                    }
                    let clients = self.owner_transfers.clients();
                    let credit_banned = clients.insufficient_credit_peers();
                    let bootstrap_banned = clients.bootstrap_only_peers();
                    let quota_banned = clients.quota_exceeded_peers();
                    verified_pool.retain(|h| {
                        !credit_banned.contains(&h.peer)
                            && !bootstrap_banned.contains(&h.peer)
                            && !quota_banned.contains(&h.peer)
                            && !stripe_excluded_peers.contains(&h.peer)
                    });
                    hosts.retain(|h| !stripe_excluded_peers.contains(&h.peer));
                    if peer_failovers >= MAX_CREDIT_FAILOVERS_PER_STRIPE {
                        fatal_error = Some(rejection_err);
                        break;
                    }
                    peer_failovers += 1;
                    let host = match self
                        .next_backup_host_for_stripe(
                            backup,
                            &mut hosts,
                            &mut used,
                            &stripe_excluded_peers,
                            1,
                            verified_pool,
                        )
                        .await
                    {
                        Ok(h) => h,
                        Err(
                            ControllerError::InsufficientPeers { .. }
                            | ControllerError::InsufficientPeersWithBreakdown { .. },
                        ) => {
                            // Preserve `old_jid` in `JournalState::Applying` when no replacement
                            // host exists so `resume_upload` can retry the exact original
                            // placement ID idempotently (critical for uncertain post-publication
                            // `RemoteError::Internal` failures).
                            fatal_error = Some(rejection_err);
                            break;
                        }
                        Err(err) => {
                            fatal_error = Some(err);
                            break;
                        }
                    };
                    let addresses = match self.network.placement_addresses(host.peer).await {
                        Ok(addresses) => addresses,
                        Err(err) => {
                            fatal_error = Some(err.into());
                            break;
                        }
                    };
                    let _ = self.owner_transfers.abort_prepared_store(old_jid).await;
                    if let Some(failed_peer) = failed_peer {
                        tracing::warn!(
                            peer = %failed_peer,
                            shard_index = shard_idx,
                            error = %rejection_err,
                            "Per-peer placement failure; excluding peer for this stripe and failing over to replacement host"
                        );
                    }
                    let new_jid = match self
                        .owner_transfers
                        .prepare_store(OwnerPlacementIntent {
                            file_id: file,
                            file_version_id: version,
                            chunk_index: chunk as u64,
                            shard_index: shard_idx,
                            source_size: source.len() as u64,
                            source_hash: hash,
                            host: PlacementHost {
                                account_id: host.account,
                                device_peer_id: host.peer.to_bytes(),
                                addresses,
                            },
                            kind: JournalKind::Upload,
                        })
                        .await
                    {
                        Ok(jid) => jid,
                        Err(err) => {
                            fatal_error = Some(err);
                            break;
                        }
                    };
                    retry_queue.push_back((shard_idx, hash, source, new_jid));
                }
                Err(error) => {
                    fatal_error = Some(error);
                    break;
                }
            }
        }
        // Drain any still-in-flight sibling placements before returning an error so completed
        // remote receipts are durably committed to redb and never duplicated on restart.
        if fatal_error.is_some() {
            while let Some((sib_item, sib_result)) = futures::StreamExt::next(&mut in_flight).await
            {
                if let Ok(verified) = sib_result {
                    pending_completed_shards.push(sib_item.0 as usize);
                    pending_commits.push(verified);
                }
            }
        }
        if !pending_commits.is_empty() {
            let committed = self
                .owner_transfers
                .commit_stores_batch(pending_commits)
                .await?;
            successful += committed.len();
            if let Some(tracker) = stripe_progress {
                for shard_idx in pending_completed_shards {
                    tracker.on_shard_complete(shard_idx);
                }
            }
        }
        if let Some(error) = fatal_error {
            return Err(error);
        }
        Ok(successful)
    }

    async fn next_backup_host_for_stripe(
        &self,
        backup: &BackupIntent,
        hosts: &mut Vec<HostEndpoint>,
        used: &mut HashSet<AccountId>,
        excluded_peers: &HashSet<libp2p::PeerId>,
        needed_more: usize,
        verified_pool: &mut Vec<HostEndpoint>,
    ) -> Result<HostEndpoint, ControllerError> {
        let pick_eligible = |candidates: &[HostEndpoint], used_accounts: &HashSet<AccountId>| {
            let clients = self.owner_transfers.clients();
            let credit_banned = clients.insufficient_credit_peers();
            let bootstrap_banned = clients.bootstrap_only_peers();
            let quota_banned = clients.quota_exceeded_peers();
            candidates
                .iter()
                .find(|host| {
                    !credit_banned.contains(&host.peer)
                        && !bootstrap_banned.contains(&host.peer)
                        && !quota_banned.contains(&host.peer)
                        && !excluded_peers.contains(&host.peer)
                        && !used_accounts.contains(&host.account)
                })
                .or_else(|| {
                    (backup.policy != BackupPolicy::IndependentHosts).then(|| {
                        candidates.iter().find(|host| {
                            !credit_banned.contains(&host.peer)
                                && !bootstrap_banned.contains(&host.peer)
                                && !quota_banned.contains(&host.peer)
                                && !excluded_peers.contains(&host.peer)
                        })
                    })?
                })
                .copied()
        };
        if let Some(host) = pick_eligible(hosts, used) {
            used.insert(host.account);
            return Ok(host);
        }
        *hosts = self
            .select_candidate_hosts(
                backup.owner_account_id,
                used,
                backup.policy == BackupPolicy::IndependentHosts,
                needed_more.max(1),
                verified_pool,
            )
            .await?;
        let host = pick_eligible(hosts, used).ok_or(ControllerError::InsufficientPeers {
            needed: if backup.policy == BackupPolicy::IndependentHosts {
                TOTAL_SHARDS
            } else {
                1
            },
            have: used.len(),
        })?;
        used.insert(host.account);
        Ok(host)
    }

    pub fn list_resumable_uploads(&self) -> Result<Vec<TransferProgress>, ControllerError> {
        Ok(self
            .db
            .list_all_transfers()?
            .into_iter()
            .filter(|t| {
                t.direction == TransferDirection::Upload
                    && matches!(
                        t.status,
                        TransferStatus::InProgress | TransferStatus::Paused
                    )
            })
            .collect())
    }
    pub(crate) async fn metadata_work<T: Send + 'static>(
        &self,
        work: impl FnOnce(&MetadataDb) -> Result<T, MetadataError> + Send + 'static,
    ) -> Result<T, ControllerError> {
        let db = self.db.clone();
        self.workers
            .spawn_blocking(move || work(&db))
            .await
            .map_err(|_| ControllerError::Internal("File metadata worker failed".into()))?
            .map_err(ControllerError::from)
    }
    pub(super) fn check_transfer_running(&self) -> Result<(), ControllerError> {
        if self.workers.cancellation_token().is_cancelled() {
            return Err(crate::network::NetworkError::ChannelClosed.into());
        }
        Ok(())
    }
    pub(crate) async fn fingerprint_source(
        &self,
        path: PathBuf,
    ) -> Result<crate::metadata::SourceFingerprint, ControllerError> {
        self.workers
            .spawn_blocking(move || crate::metadata::SourceFingerprint::compute(&path))
            .await
            .map_err(|_| ControllerError::Internal("Source fingerprint worker failed".into()))?
            .map_err(ControllerError::from)
    }

    pub(crate) async fn hash_source(
        &self,
        path: PathBuf,
    ) -> Result<(u64, [u8; 32]), ControllerError> {
        let cancel = self.workers.cancellation_token();
        self.workers
            .spawn_blocking(move || {
                use std::io::Read;
                let mut file = std::fs::File::open(path)?;
                if !file.metadata()?.is_file() {
                    return Err(ControllerError::Internal(
                        "Backup source must be a regular file".into(),
                    ));
                }
                let mut hash = Sha256::new();
                let mut size = 0u64;
                let mut buffer = [0; 65536];
                loop {
                    if cancel.is_cancelled() {
                        return Err(crate::network::NetworkError::ChannelClosed.into());
                    }
                    let count = file.read(&mut buffer)?;
                    if count == 0 {
                        break;
                    }
                    hash.update(&buffer[..count]);
                    size += count as u64;
                }
                let root = if size == 0 {
                    vault::compute_stripe_root_hash(0, &[])
                } else {
                    let stripe_hash: [u8; 32] = hash.finalize().into();
                    vault::compute_stripe_root_hash(size, &[stripe_hash])
                };
                Ok((size, root))
            })
            .await
            .map_err(|_| ControllerError::Internal("Source verification worker failed".into()))?
    }
}

pub(crate) fn format_peer_eligibility_breakdown(
    connected: usize,
    eligible: usize,
    relayed_only: usize,
    credit_limited: usize,
    quota_or_zero: usize,
) -> String {
    let mut parts = Vec::new();
    if relayed_only > 0 {
        parts.push(format!("{relayed_only} relayed-only"));
    }
    if credit_limited > 0 {
        parts.push(format!("{credit_limited} insufficient credit/bootstrap"));
    }
    if quota_or_zero > 0 {
        parts.push(format!("{quota_or_zero} quota/zero-storage"));
    }
    let accounted = eligible
        .saturating_add(relayed_only)
        .saturating_add(credit_limited)
        .saturating_add(quota_or_zero);
    let other = connected.saturating_sub(accounted);
    if other > 0 {
        parts.push(format!("{other} cooldown/unidentified"));
    }
    if parts.is_empty() {
        "no connected peers".to_string()
    } else {
        parts.join(", ")
    }
}

#[cfg(test)]
mod eligibility_tests {
    use super::*;
    use crate::controller::upload::pause_message_for_error;

    #[test]
    fn breakdown_formats_distinct_rejection_reasons() {
        let s = format_peer_eligibility_breakdown(6, 0, 2, 1, 1);
        assert_eq!(
            s,
            "2 relayed-only, 1 insufficient credit/bootstrap, 1 quota/zero-storage, 2 cooldown/unidentified"
        );
        let err = ControllerError::InsufficientPeersWithBreakdown {
            needed: 1,
            have: 0,
            connected: 6,
            breakdown: s.clone(),
        };
        let msg = pause_message_for_error(&err, true);
        assert!(msg.contains("0 eligible of 6 connected"));
        assert!(msg.contains("2 relayed-only"));
        assert!(msg.contains("1 insufficient credit/bootstrap"));
    }

    #[test]
    fn protocol_and_relayed_only_errors_are_per_peer_failover_not_upload_abort() {
        let proto_err = ControllerError::Network(crate::network::NetworkError::Protocol(
            "Peer does not support placement stream protocol".into(),
        ));
        let relayed_err = ControllerError::Network(crate::network::NetworkError::PeerUnreachable(
            "Peer is only reachable via circuit relay; direct connection required for storage data"
                .into(),
        ));
        assert!(is_peer_failover_error(&proto_err));
        assert!(is_peer_failover_error(&relayed_err));
        assert!(!is_peer_failover_error(&ControllerError::TransferCancelled));

        let retained_msg = pause_message_for_error(&proto_err, true);
        assert!(retained_msg.contains("Peer does not support placement stream protocol"));
        assert!(!retained_msg.contains("resume requires the original source"));
    }

    #[test]
    fn remote_per_host_rejections_fail_over_while_local_and_auth_corruption_stay_fatal() {
        use crate::network::NetworkError;
        use crate::network::protocol::RemoteError;

        for code in [
            RemoteError::InsufficientCredit,
            RemoteError::BootstrapOnly,
            RemoteError::Unauthorized,
            RemoteError::QuotaExceeded,
            RemoteError::DiskFull,
            RemoteError::Internal,
            RemoteError::ResourceUnavailable,
        ] {
            assert!(
                is_peer_failover_error(&ControllerError::Network(NetworkError::PlacementRejected(
                    code
                ))),
                "remote {code:?} must trigger per-peer upload failover"
            );
        }

        // Local outbound stream contention, auth/corruption failures, and shutdown stay fatal.
        for fatal in [
            NetworkError::ResourceUnavailable,
            NetworkError::PlacementAuthenticationFailed,
            NetworkError::CorruptedPlacement,
            NetworkError::ChannelClosed,
            NetworkError::Shutdown(crate::workers::ShutdownError { pending: 1 }),
        ] {
            assert!(
                !is_peer_failover_error(&ControllerError::Network(fatal)),
                "local/auth/corruption error must not silently blacklist peer"
            );
        }
    }
}
