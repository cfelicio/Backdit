use super::*;
use crate::recovery::segment::{
    ROOT_BODY_VERSION, RecoveryPublishConfig, RecoveryRootBody, SealedSegment,
    partition_payload_into_segments, seal_root_capsule, seal_segment,
};
use compact::{cleanup_pending_recovery_retirements_with_pool, retire_old_placements};

#[allow(clippy::too_many_arguments)]
async fn store_segment_erasure_coded_staged(
    metadata: &MetadataDb,
    local_state: &mut crate::metadata::LocalRecoveryState,
    sealed: &SealedSegment,
    cursor: &mut ReplicaCandidateCursor,
    pool: &PlacementClientPool,
    network: &NetworkHandle,
    segment_rotation: usize,
    allow_degraded_hosts: bool,
) -> Result<LocalSegmentRecord, RecoveryError> {
    while cursor.distinct_hosts.len() < TOTAL_SHARDS {
        if cursor
            .discover_next_distinct(pool, network)
            .await
            .is_empty()
        {
            break;
        }
    }
    if cursor.distinct_hosts.is_empty()
        || (!allow_degraded_hosts && cursor.distinct_hosts.len() < TOTAL_SHARDS)
    {
        return Err(RecoveryError::InsufficientCreditOrHosts {
            available: cursor.distinct_hosts.len(),
            needed: TOTAL_SHARDS,
        });
    }

    let ciphertext = sealed.ciphertext.clone();
    let shards = tokio::task::spawn_blocking(move || crate::vault::rs_encode_raw(&ciphertext))
        .await
        .map_err(|e| RecoveryError::InvalidBackup(format!("RS segment encode task failed: {e}")))?
        .map_err(|e| RecoveryError::InvalidBackup(format!("RS segment encode failed: {e}")))?;

    let total_hosts = cursor.distinct_hosts.len();
    let mut primary_indices = Vec::with_capacity(TOTAL_SHARDS);
    let mut fallback_indices = Vec::with_capacity(total_hosts.saturating_sub(TOTAL_SHARDS));
    if total_hosts >= TOTAL_SHARDS {
        for offset in 0..total_hosts {
            let idx = (segment_rotation + offset) % total_hosts;
            if offset < TOTAL_SHARDS {
                primary_indices.push(idx);
            } else {
                fallback_indices.push(idx);
            }
        }
    } else {
        for offset in 0..TOTAL_SHARDS {
            primary_indices.push((segment_rotation + offset) % total_hosts);
        }
    }

    // Pre-register every planned primary placement before sending `Store` so a mid-upload crash
    // can clean up shards committed on remote hosts even if the receipt never returned locally.
    let mut primary_jobs = Vec::with_capacity(TOTAL_SHARDS);
    let mut planned_unconfirmed = Vec::with_capacity(TOTAL_SHARDS);
    for (shard_idx, data) in shards.iter().enumerate() {
        let (client, hints) = &cursor.distinct_hosts[primary_indices[shard_idx]];
        let placement_id = PlacementId::random();
        let ep = client.endpoint();
        let host = PlacementHost {
            account_id: ep.account,
            device_peer_id: ep.peer.to_bytes(),
            addresses: hints.clone(),
        };
        planned_unconfirmed.push(RetiringSegmentPlacement {
            placement_id,
            host,
            sealed_size: (data.len() as u64).saturating_add(72),
        });
        primary_jobs.push((
            shard_idx,
            placement_id,
            Arc::clone(client),
            hints.clone(),
            data.clone(),
        ));
    }
    local_state
        .unconfirmed_staged_placements
        .extend(planned_unconfirmed);
    run_db_blocking(|| metadata.commit_recovery_publish(local_state, None))
        .map_err(RecoveryError::MetadataError)?;

    let mut saw_credit_or_pool_rejection = false;
    let upload_results: Vec<(
        usize,
        Result<
            (PlacementId, PlacementHost, StorageReceipt, [u8; 32]),
            crate::network::NetworkError,
        >,
    )> = stream::iter(primary_jobs.into_iter().map(
        |(shard_idx, placement_id, client, hints, data)| async move {
            let shard_hash: [u8; 32] = Sha256::digest(&data).into();
            match client
                .store_owned(placement_id, Arc::from(data), shard_hash)
                .await
            {
                Ok(receipt) => {
                    // Always run full HPKE unseal + source_hash verification on capsule segment
                    // shards (~2 MiB) to eliminate store-time capsule poisoning completely.
                    if let Err(err) = client.get_verified(&receipt, shard_hash).await {
                        if matches!(err, crate::network::NetworkError::CorruptedPlacement) {
                            let ep = client.endpoint();
                            let now = current_time().unwrap_or(0);
                            let _ = metadata.record_outbound_audit(
                                &ep.peer.to_bytes(),
                                crate::metadata::OutboundAuditOutcome::FullFetchFail,
                                now,
                            );
                            let _ = metadata.slash_partner_prepaid_credit(ep.account, now);
                        }
                        return (shard_idx, Err(err));
                    }
                    let ep = client.endpoint();
                    let now = current_time().unwrap_or(0);
                    let _ = metadata.record_upload_full_verify_pass(&ep.peer.to_bytes(), now);
                    let host = PlacementHost {
                        account_id: ep.account,
                        device_peer_id: ep.peer.to_bytes(),
                        addresses: hints,
                    };
                    (shard_idx, Ok((placement_id, host, receipt, shard_hash)))
                }
                Err(err) => {
                    let peer = client.endpoint().peer;
                    if matches!(
                        err,
                        crate::network::NetworkError::PlacementRejected(
                            crate::network::protocol::RemoteError::InsufficientCredit
                        )
                    ) {
                        pool.mark_insufficient_credit(peer);
                    } else if matches!(
                        err,
                        crate::network::NetworkError::PlacementRejected(
                            crate::network::protocol::RemoteError::BootstrapOnly
                        )
                    ) {
                        pool.mark_bootstrap_only(peer);
                    }
                    (shard_idx, Err(err))
                }
            }
        },
    ))
    .buffer_unordered(CAPSULE_PUBLISH_CONCURRENCY)
    .collect()
    .await;

    let mut ordered_slots: Vec<Option<(PlacementId, PlacementHost, StorageReceipt, [u8; 32])>> =
        vec![None; TOTAL_SHARDS];
    let mut failed_shards = Vec::new();
    let mut failed_peers: HashSet<PeerId> = HashSet::new();
    for (shard_idx, res) in upload_results {
        match res {
            Ok(tuple) => ordered_slots[shard_idx] = Some(tuple),
            Err(err) => {
                let failed_peer = cursor.distinct_hosts[primary_indices[shard_idx]]
                    .0
                    .endpoint()
                    .peer;
                failed_peers.insert(failed_peer);
                if matches!(
                    err,
                    crate::network::NetworkError::PlacementRejected(
                        crate::network::protocol::RemoteError::InsufficientCredit
                            | crate::network::protocol::RemoteError::BootstrapOnly
                    )
                ) {
                    saw_credit_or_pool_rejection = true;
                }
                failed_shards.push(shard_idx);
            }
        }
    }

    if !failed_shards.is_empty() {
        let mut fallback_queue: std::collections::VecDeque<usize> = fallback_indices.into();
        let remaining_failures = failed_shards.len();
        for (failed_pos, shard_idx) in failed_shards.into_iter().enumerate() {
            let mut stored = None;
            let data = &shards[shard_idx];
            let est_sealed = (data.len() as u64).saturating_add(72);
            let mut tried_for_shard: HashSet<PeerId> = HashSet::new();
            let mut degraded_wrapped = false;

            loop {
                let host_idx = match fallback_queue.pop_front() {
                    Some(idx) => idx,
                    None => {
                        let newly_found = cursor.discover_next_distinct(pool, network).await;
                        if !newly_found.is_empty() {
                            fallback_queue.extend(newly_found);
                            match fallback_queue.pop_front() {
                                Some(idx) => idx,
                                None => break,
                            }
                        } else if allow_degraded_hosts && !degraded_wrapped {
                            degraded_wrapped = true;
                            let total = cursor.distinct_hosts.len();
                            for offset in 0..total {
                                let idx = (segment_rotation + shard_idx + offset) % total;
                                let peer = cursor.distinct_hosts[idx].0.endpoint().peer;
                                if !failed_peers.contains(&peer)
                                    && !tried_for_shard.contains(&peer)
                                    && !pool.insufficient_credit_peers().contains(&peer)
                                    && !pool.bootstrap_only_peers().contains(&peer)
                                {
                                    fallback_queue.push_back(idx);
                                }
                            }
                            match fallback_queue.pop_front() {
                                Some(idx) => idx,
                                None => break,
                            }
                        } else {
                            break;
                        }
                    }
                };
                let (client, hints) = &cursor.distinct_hosts[host_idx];
                let ep = client.endpoint();
                if !tried_for_shard.insert(ep.peer)
                    || pool.insufficient_credit_peers().contains(&ep.peer)
                    || pool.bootstrap_only_peers().contains(&ep.peer)
                {
                    continue;
                }
                let placement_id = PlacementId::random();
                let client = Arc::clone(client);
                let hints = hints.clone();
                local_state
                    .unconfirmed_staged_placements
                    .push(RetiringSegmentPlacement {
                        placement_id,
                        host: PlacementHost {
                            account_id: ep.account,
                            device_peer_id: ep.peer.to_bytes(),
                            addresses: hints.clone(),
                        },
                        sealed_size: est_sealed,
                    });
                run_db_blocking(|| metadata.commit_recovery_publish(local_state, None))
                    .map_err(RecoveryError::MetadataError)?;

                let shard_hash: [u8; 32] = Sha256::digest(data).into();
                match client
                    .store_owned(placement_id, Arc::from(data.clone()), shard_hash)
                    .await
                {
                    Ok(receipt) => {
                        if let Err(err) = client.get_verified(&receipt, shard_hash).await {
                            if matches!(err, crate::network::NetworkError::CorruptedPlacement) {
                                let now = current_time().unwrap_or(0);
                                let _ = metadata.record_outbound_audit(
                                    &ep.peer.to_bytes(),
                                    crate::metadata::OutboundAuditOutcome::FullFetchFail,
                                    now,
                                );
                                let _ = metadata.slash_partner_prepaid_credit(ep.account, now);
                            }
                            continue;
                        }
                        let now = current_time().unwrap_or(0);
                        let _ = metadata.record_upload_full_verify_pass(&ep.peer.to_bytes(), now);
                        let host = PlacementHost {
                            account_id: ep.account,
                            device_peer_id: ep.peer.to_bytes(),
                            addresses: hints,
                        };
                        stored = Some((placement_id, host, receipt, shard_hash));
                        break;
                    }
                    Err(err) => {
                        failed_peers.insert(ep.peer);
                        if matches!(
                            err,
                            crate::network::NetworkError::PlacementRejected(
                                crate::network::protocol::RemoteError::InsufficientCredit
                            )
                        ) {
                            pool.mark_insufficient_credit(ep.peer);
                            saw_credit_or_pool_rejection = true;
                        } else if matches!(
                            err,
                            crate::network::NetworkError::PlacementRejected(
                                crate::network::protocol::RemoteError::BootstrapOnly
                            )
                        ) {
                            pool.mark_bootstrap_only(ep.peer);
                            saw_credit_or_pool_rejection = true;
                        }
                    }
                }
            }
            let Some(tuple) = stored else {
                if saw_credit_or_pool_rejection {
                    return Err(RecoveryError::InsufficientCreditOrHosts {
                        available: TOTAL_SHARDS.saturating_sub(remaining_failures - failed_pos),
                        needed: TOTAL_SHARDS,
                    });
                }
                return Err(RecoveryError::CapsuleResolutionFailed);
            };
            ordered_slots[shard_idx] = Some(tuple);
        }
    }

    let mut placements_vec = Vec::with_capacity(TOTAL_SHARDS);
    let mut shard_receipts = Vec::with_capacity(TOTAL_SHARDS);
    let mut succeeded_ids = HashSet::with_capacity(TOTAL_SHARDS);
    let mut shard_sealed_size = 0u64;
    for slot in ordered_slots {
        let (placement_id, host, receipt, source_hash) =
            slot.ok_or(RecoveryError::CapsuleResolutionFailed)?;
        shard_sealed_size = receipt.sealed_size;
        succeeded_ids.insert(placement_id);
        placements_vec.push(SegmentPlacementRef {
            host_idx: 0,
            placement_id,
            sealed_root: receipt.sealed_root,
            source_hash,
        });
        shard_receipts.push((host, receipt));
    }

    let placements: [SegmentPlacementRef; TOTAL_SHARDS] = placements_vec
        .try_into()
        .map_err(|_| RecoveryError::CapsuleResolutionFailed)?;

    let record = LocalSegmentRecord {
        segment_ref: CapsuleSegmentRef {
            segment_id: sealed.segment_id,
            kind: sealed.kind,
            sequence: sealed.sequence,
            plaintext_blake3: sealed.plaintext_blake3,
            compressed_len: sealed.ciphertext.len() as u64,
            shard_sealed_size,
            nonce: sealed.nonce,
            placements,
        },
        shard_receipts,
        repair_needed: false,
    };
    local_state
        .unconfirmed_staged_placements
        .retain(|p| !succeeded_ids.contains(&p.placement_id));
    local_state.staged_segments.push(record.clone());
    run_db_blocking(|| metadata.commit_recovery_publish(local_state, None))
        .map_err(RecoveryError::MetadataError)?;

    Ok(record)
}

fn build_root_body(
    owner: AccountId,
    sequence: u64,
    timestamp: u64,
    active_segments: &[LocalSegmentRecord],
) -> Result<RecoveryRootBody, RecoveryError> {
    let mut host_directory = Vec::new();
    let mut host_map: HashMap<(AccountId, Vec<u8>), u32> = HashMap::new();
    let mut segments = Vec::with_capacity(active_segments.len());

    for seg in active_segments {
        if seg.shard_receipts.len() != TOTAL_SHARDS {
            return Err(RecoveryError::InvalidBackup(
                "Local segment receipt count mismatch".into(),
            ));
        }
        let mut ref_copy = seg.segment_ref.clone();
        for (slot, (host, receipt)) in seg.shard_receipts.iter().enumerate() {
            let key = (host.account_id, host.device_peer_id.clone());
            let host_idx = if let Some(&existing) = host_map.get(&key) {
                existing
            } else {
                let next = u32::try_from(host_directory.len()).map_err(|_| {
                    RecoveryError::InvalidBackup("Root host_directory overflow".into())
                })?;
                host_directory.push(CapsuleHostDirEntry {
                    account_id: host.account_id,
                    device_peer_id: host.device_peer_id.clone(),
                    address_hints: crate::network::sanitize_and_bound_address_strings(
                        &host.addresses,
                        crate::network::MAX_PEER_ADDRESS_HINTS,
                    ),
                });
                host_map.insert(key, next);
                next
            };
            ref_copy.placements[slot].host_idx = host_idx;
            ref_copy.placements[slot].placement_id = receipt.placement_id;
            ref_copy.placements[slot].sealed_root = receipt.sealed_root;
        }
        segments.push(ref_copy);
    }

    Ok(RecoveryRootBody {
        format_version: ROOT_BODY_VERSION,
        account_id: owner,
        sequence,
        timestamp,
        host_directory,
        segments,
    })
}

/// Publishes the owner's two-tier Recovery Capsule across up to `MAX_CAPSULE_REPLICAS = 24`
/// hosts (`16-20` confirmed), using uniform Root + Segment storage with incremental Delta &
/// automatic compaction.
pub async fn publish_recovery_capsule(
    identity: &IdentityBundle,
    metadata: &MetadataDb,
    network: &NetworkHandle,
    target_hosts: &[PeerId],
    prev_sequence: u64,
) -> Result<u64, RecoveryError> {
    publish_recovery_capsule_with_pool(
        identity,
        metadata,
        network,
        None,
        target_hosts,
        prev_sequence,
    )
    .await
}

/// Variant of `publish_recovery_capsule` reusing an existing `PlacementClientPool`.
pub async fn publish_recovery_capsule_with_pool(
    identity: &IdentityBundle,
    metadata: &MetadataDb,
    network: &NetworkHandle,
    clients: Option<&PlacementClientPool>,
    target_hosts: &[PeerId],
    prev_sequence: u64,
) -> Result<u64, RecoveryError> {
    publish_recovery_capsule_with_config(
        identity,
        metadata,
        network,
        clients,
        target_hosts,
        prev_sequence,
        RecoveryPublishConfig::default(),
    )
    .await
}

/// Configurable uniform two-tier Recovery Capsule publisher (used in production & 5 TiB tests).
#[cfg(test)]
#[derive(Clone, Copy, Debug)]
pub(super) enum TestPublishFault {
    AbortBeforeRootStore,
    AbortBeforeRetireWithPartialDeletes(usize),
}

pub async fn publish_recovery_capsule_with_config(
    identity: &IdentityBundle,
    metadata: &MetadataDb,
    network: &NetworkHandle,
    clients: Option<&PlacementClientPool>,
    target_hosts: &[PeerId],
    prev_sequence: u64,
    publish_cfg: RecoveryPublishConfig,
) -> Result<u64, RecoveryError> {
    publish_recovery_capsule_internal(
        identity,
        metadata,
        network,
        clients,
        target_hosts,
        prev_sequence,
        publish_cfg,
        #[cfg(test)]
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn publish_recovery_capsule_internal(
    identity: &IdentityBundle,
    metadata: &MetadataDb,
    network: &NetworkHandle,
    clients: Option<&PlacementClientPool>,
    target_hosts: &[PeerId],
    prev_sequence: u64,
    publish_cfg: RecoveryPublishConfig,
    #[cfg(test)] test_fault: Option<TestPublishFault>,
) -> Result<u64, RecoveryError> {
    if target_hosts.is_empty() {
        return Err(RecoveryError::NoBackupFound);
    }

    let owned_pool;
    let pool = match clients {
        Some(p) => p,
        None => {
            owned_pool = ephemeral_pool(identity, network);
            &owned_pool
        }
    };

    let mut cursor = ReplicaCandidateCursor::discover_initial(
        identity,
        metadata,
        network,
        pool,
        target_hosts,
        MAX_CAPSULE_REPLICAS,
    )
    .await;
    if cursor.replica_clients.is_empty() {
        return Err(RecoveryError::InsufficientCreditOrHosts {
            available: 0,
            needed: TOTAL_SHARDS,
        });
    }

    let mut local_state =
        run_db_blocking(|| metadata.load_local_recovery_state()).unwrap_or_default();
    let _ = cleanup_pending_recovery_retirements_with_pool(metadata, pool, &mut local_state).await;

    let persisted_prev = run_db_blocking(|| metadata.last_published_capsule_seq()).unwrap_or(0);
    let sequence = next_capsule_sequence(
        prev_sequence
            .max(persisted_prev)
            .max(local_state.last_published_sequence),
    );
    let now = current_time().map_err(|e| RecoveryError::InvalidBackup(e.to_string()))?;

    let mut clear_dirty_gen: Option<u64> = None;
    let mut replaced_active_segments = false;

    if local_state.published_root.is_none() || local_state.active_segments.is_empty() {
        let (dirty_gen, payload, ledgers) = run_db_blocking(|| {
            metadata
                .export_recovery_snapshot_with_gen()
                .map_err(RecoveryError::MetadataError)
        })?;
        let target_compressed = publish_cfg.target_segment_compressed_bytes;
        let account = identity.account().clone();
        let sealed_parts = tokio::task::spawn_blocking(move || {
            let parts = partition_payload_into_segments(&payload, &ledgers, target_compressed)?;
            parts
                .iter()
                .map(|part| {
                    seal_segment(
                        part,
                        CapsuleSegmentKind::Base,
                        Uuid::new_v4(),
                        sequence,
                        &account,
                    )
                })
                .collect::<Result<Vec<SealedSegment>, RecoveryError>>()
        })
        .await
        .map_err(|e| {
            RecoveryError::InvalidBackup(format!("Recovery segment seal task failed: {e}"))
        })??;
        for (idx, sealed) in sealed_parts.iter().enumerate() {
            let _ = store_segment_erasure_coded_staged(
                metadata,
                &mut local_state,
                sealed,
                &mut cursor,
                pool,
                network,
                idx,
                publish_cfg.allow_degraded_hosts,
            )
            .await?;
        }
        replaced_active_segments = true;
        clear_dirty_gen = Some(dirty_gen);
    } else if let Some((dirty_gen, delta_payload)) = run_db_blocking(|| {
        metadata
            .build_recovery_delta_with_gen()
            .map_err(RecoveryError::MetadataError)
    })? {
        let account = identity.account().clone();
        let sealed_delta = tokio::task::spawn_blocking(move || {
            seal_segment(
                &delta_payload,
                CapsuleSegmentKind::Delta,
                Uuid::new_v4(),
                sequence,
                &account,
            )
        })
        .await
        .map_err(|e| {
            RecoveryError::InvalidBackup(format!("Delta segment seal task failed: {e}"))
        })??;
        let existing_deltas = local_state
            .active_segments
            .iter()
            .filter(|s| s.segment_ref.kind == CapsuleSegmentKind::Delta)
            .count();
        let base_bytes: u64 = local_state
            .active_segments
            .iter()
            .filter(|s| s.segment_ref.kind == CapsuleSegmentKind::Base)
            .map(|s| s.segment_ref.compressed_len)
            .sum();
        let delta_bytes: u64 = local_state
            .active_segments
            .iter()
            .filter(|s| s.segment_ref.kind == CapsuleSegmentKind::Delta)
            .map(|s| s.segment_ref.compressed_len)
            .sum();
        let next_delta_count = existing_deltas + 1;
        let next_delta_bytes = delta_bytes.saturating_add(sealed_delta.ciphertext.len() as u64);

        let should_compact = next_delta_count >= publish_cfg.compact_delta_count
            || (base_bytes >= publish_cfg.target_segment_compressed_bytes as u64
                && next_delta_bytes.saturating_mul(4) > base_bytes);

        if should_compact {
            let (full_gen, payload, ledgers) = run_db_blocking(|| {
                metadata
                    .export_recovery_snapshot_with_gen()
                    .map_err(RecoveryError::MetadataError)
            })?;
            let target_compressed = publish_cfg.target_segment_compressed_bytes;
            let account = identity.account().clone();
            let sealed_parts = tokio::task::spawn_blocking(move || {
                let parts = partition_payload_into_segments(&payload, &ledgers, target_compressed)?;
                parts
                    .iter()
                    .map(|part| {
                        seal_segment(
                            part,
                            CapsuleSegmentKind::Base,
                            Uuid::new_v4(),
                            sequence,
                            &account,
                        )
                    })
                    .collect::<Result<Vec<SealedSegment>, RecoveryError>>()
            })
            .await
            .map_err(|e| {
                RecoveryError::InvalidBackup(format!("Compaction segment seal task failed: {e}"))
            })??;
            for (idx, sealed) in sealed_parts.iter().enumerate() {
                let _ = store_segment_erasure_coded_staged(
                    metadata,
                    &mut local_state,
                    sealed,
                    &mut cursor,
                    pool,
                    network,
                    idx,
                    publish_cfg.allow_degraded_hosts,
                )
                .await?;
            }
            replaced_active_segments = true;
            clear_dirty_gen = Some(full_gen);
            info!(
                previous_deltas = existing_deltas,
                new_base_segments = local_state.staged_segments.len(),
                "Compacted recovery deltas into fresh Base segment(s)"
            );
        } else {
            let rotation = local_state.active_segments.len();
            let _ = store_segment_erasure_coded_staged(
                metadata,
                &mut local_state,
                &sealed_delta,
                &mut cursor,
                pool,
                network,
                rotation,
                publish_cfg.allow_degraded_hosts,
            )
            .await?;
            clear_dirty_gen = Some(dirty_gen);
        }
    }

    #[cfg(test)]
    if matches!(test_fault, Some(TestPublishFault::AbortBeforeRootStore)) {
        return Err(RecoveryError::InvalidBackup(
            "simulated crash before StoreCapsule".into(),
        ));
    }

    let planned_active: Vec<LocalSegmentRecord> = if replaced_active_segments {
        local_state.staged_segments.clone()
    } else {
        local_state
            .active_segments
            .iter()
            .chain(local_state.staged_segments.iter())
            .cloned()
            .collect()
    };

    let root_body = build_root_body(
        identity.account().account_id(),
        sequence,
        now,
        &planned_active,
    )?;
    let (chain_prev_sequence, chain_prev_hash) = match local_state.last_published_capsule_hash {
        Some(prev_hash)
            if local_state.last_published_sequence > 0
                && local_state.last_published_sequence < sequence
                && prev_hash != [0u8; 32] =>
        {
            (local_state.last_published_sequence, prev_hash)
        }
        _ => (0, [0u8; 32]),
    };
    let seal_account = identity.account().clone();
    let (root_body, root_capsule) = tokio::task::spawn_blocking(move || {
        let sealed = seal_root_capsule(
            &root_body,
            &seal_account,
            sequence,
            chain_prev_sequence,
            chain_prev_hash,
        )?;
        Ok::<_, RecoveryError>((root_body, sealed))
    })
    .await
    .map_err(|e| RecoveryError::InvalidBackup(format!("Root capsule seal task failed: {e}")))??;
    let published_capsule_hash = root_capsule.header.canonical_hash();
    let locator = compute_capsule_locator(identity.account());
    let root_bytes: Arc<[u8]> = Arc::from(root_capsule.encode());

    async fn push_store_capsule(
        client: Arc<PlacementClient>,
        locator: [u8; 32],
        bytes: Arc<[u8]>,
    ) -> (HostEndpoint, bool) {
        let ep = client.endpoint();
        let ok = client.store_capsule(locator, bytes).await.is_ok();
        (ep, ok)
    }

    let mut confirmed_accounts = HashSet::new();
    let mut confirmed_peers: Vec<Vec<u8>> = Vec::new();
    let mut client_iter = cursor.replica_clients.into_iter();
    let mut in_flight = FuturesUnordered::new();

    for _ in 0..CAPSULE_PUBLISH_CONCURRENCY {
        if let Some(client) = client_iter.next() {
            in_flight.push(push_store_capsule(client, locator, Arc::clone(&root_bytes)));
        }
    }

    while let Some((ep, ok)) = in_flight.next().await {
        if ok && confirmed_accounts.insert(ep.account) {
            confirmed_peers.push(ep.peer.to_bytes());
            if confirmed_accounts.len() >= TARGET_CONFIRMED_REPLICAS {
                break;
            }
        }
        if confirmed_accounts.len() < TARGET_CONFIRMED_REPLICAS
            && let Some(client) = client_iter.next()
        {
            in_flight.push(push_store_capsule(client, locator, Arc::clone(&root_bytes)));
        }
    }
    drop(in_flight);

    if confirmed_peers.is_empty() {
        return Err(RecoveryError::CapsuleResolutionFailed);
    }

    let staged = std::mem::take(&mut local_state.staged_segments);
    if replaced_active_segments {
        for old in local_state.active_segments.drain(..) {
            for (host, receipt) in old.shard_receipts {
                local_state
                    .retiring_placements
                    .push(RetiringSegmentPlacement {
                        placement_id: receipt.placement_id,
                        host,
                        sealed_size: receipt.sealed_size,
                    });
            }
        }
        local_state.active_segments = staged;
    } else {
        local_state.active_segments.extend(staged);
    }
    local_state.published_root = Some(root_body);
    local_state.last_published_sequence = sequence;
    local_state.last_published_capsule_hash = Some(published_capsule_hash);

    // Persist new root/segments AND pending retirements durably BEFORE deleting old shards.
    run_db_blocking(|| {
        metadata
            .commit_recovery_publish(&mut local_state, clear_dirty_gen)
            .map_err(RecoveryError::MetadataError)?;
        if let Err(err) = metadata.set_recovery_replicas(&confirmed_peers) {
            debug!(?err, "Failed persisting recovery replica list");
        }
        Ok::<_, RecoveryError>(())
    })?;

    #[cfg(test)]
    if let Some(TestPublishFault::AbortBeforeRetireWithPartialDeletes(count)) = test_fault {
        let partial: Vec<_> = local_state
            .retiring_placements
            .iter()
            .take(count)
            .cloned()
            .collect();
        let _ = retire_old_placements(pool, partial).await;
        return Err(RecoveryError::InvalidBackup(
            "simulated crash during retire_old_placements".into(),
        ));
    }

    let pending_retire = std::mem::take(&mut local_state.retiring_placements);
    local_state.retiring_placements = retire_old_placements(pool, pending_retire).await;
    let pending_unconfirmed = std::mem::take(&mut local_state.unconfirmed_staged_placements);
    local_state.unconfirmed_staged_placements =
        retire_old_placements(pool, pending_unconfirmed).await;
    if let Err(err) = metadata.commit_recovery_publish(&mut local_state, None) {
        debug!(?err, "Failed committing post-retirement recovery state");
    }

    const RECOMMENDED_QUORUM_HOSTS: usize = 3;
    if confirmed_accounts.len() < RECOMMENDED_QUORUM_HOSTS {
        warn!(
            sequence,
            segments = local_state.active_segments.len(),
            confirmed_accounts = confirmed_accounts.len(),
            recommended_quorum = RECOMMENDED_QUORUM_HOSTS,
            "RecoveryRootCapsule published with degraded/under-replicated host quorum (< {} distinct accounts); background replication will continue",
            RECOMMENDED_QUORUM_HOSTS
        );
    }
    info!(
        "Published RecoveryRootCapsule seq {} ({} segment(s)) to {} distinct-account hosts ({} total replicas)",
        sequence,
        local_state.active_segments.len(),
        confirmed_accounts.len(),
        confirmed_peers.len()
    );
    Ok(sequence)
}
