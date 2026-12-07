use super::*;

pub(super) async fn retire_old_placements(
    pool: &PlacementClientPool,
    retiring: Vec<RetiringSegmentPlacement>,
) -> Vec<RetiringSegmentPlacement> {
    if retiring.is_empty() {
        return Vec::new();
    }
    let results: Vec<Option<RetiringSegmentPlacement>> = stream::iter(retiring)
        .map(|entry| async move {
            let Ok(peer) = PeerId::from_bytes(&entry.host.device_peer_id) else {
                return None;
            };
            let ep = HostEndpoint {
                account: entry.host.account_id,
                peer,
            };
            let Ok(client) = connect_or_fallback(pool, ep, &entry.host.addresses).await else {
                return Some(entry);
            };
            match client.delete(entry.placement_id).await {
                Ok(())
                | Err(crate::network::NetworkError::PlacementRejected(
                    crate::network::protocol::RemoteError::NotFound,
                )) => None,
                Err(_) => Some(entry),
            }
        })
        .buffer_unordered(CAPSULE_PUBLISH_CONCURRENCY)
        .collect()
        .await;

    results.into_iter().flatten().collect()
}

/// Flushes any orphaned staged/unconfirmed segments or pending retirements persisted in
/// `LocalRecoveryState` (e.g. after a mid-compaction crash), reconciling `TABLE_BILATERAL_LEDGER`.
pub async fn cleanup_pending_recovery_retirements(
    identity: &IdentityBundle,
    metadata: &MetadataDb,
    network: &NetworkHandle,
    clients: Option<&PlacementClientPool>,
) -> Result<usize, RecoveryError> {
    let owned_pool;
    let pool = match clients {
        Some(p) => p,
        None => {
            owned_pool = ephemeral_pool(identity, network);
            &owned_pool
        }
    };
    let mut local_state =
        run_db_blocking(|| metadata.load_local_recovery_state()).unwrap_or_default();
    cleanup_pending_recovery_retirements_with_pool(metadata, pool, &mut local_state).await
}

pub(super) async fn cleanup_pending_recovery_retirements_with_pool(
    metadata: &MetadataDb,
    pool: &PlacementClientPool,
    local_state: &mut crate::metadata::LocalRecoveryState,
) -> Result<usize, RecoveryError> {
    if local_state.staged_segments.is_empty()
        && local_state.unconfirmed_staged_placements.is_empty()
        && local_state.retiring_placements.is_empty()
    {
        return Ok(0);
    }

    if !local_state.staged_segments.is_empty() {
        for seg in local_state.staged_segments.drain(..) {
            for (host, receipt) in seg.shard_receipts {
                local_state
                    .retiring_placements
                    .push(RetiringSegmentPlacement {
                        placement_id: receipt.placement_id,
                        host,
                        sealed_size: receipt.sealed_size,
                    });
            }
        }
        metadata
            .commit_recovery_publish(local_state, None)
            .map_err(RecoveryError::MetadataError)?;
    }

    let unconfirmed_before = local_state.unconfirmed_staged_placements.len();
    if unconfirmed_before > 0 {
        let pending_unconfirmed = std::mem::take(&mut local_state.unconfirmed_staged_placements);
        local_state.unconfirmed_staged_placements =
            retire_old_placements(pool, pending_unconfirmed).await;
    }

    let retiring_before = local_state.retiring_placements.len();
    if retiring_before > 0 {
        // Never retire old shards when a published sequence exists without a known
        // published_root snapshot, or when shards are still referenced by the currently
        // published RecoveryRootCapsule (e.g. restored segments or deferred segment-repair
        // retirements awaiting the next root publish).
        if local_state.published_root.is_none() && local_state.last_published_sequence > 0 {
            tracing::debug!(
                pending = retiring_before,
                last_published_sequence = local_state.last_published_sequence,
                "Deferring recovery segment retirements until replacement root capsule is published"
            );
        } else {
            let published_ids: HashSet<PlacementId> = local_state
                .published_root
                .as_ref()
                .map(|root| {
                    root.segments
                        .iter()
                        .flat_map(|seg| seg.placements.iter().map(|p| p.placement_id))
                        .collect()
                })
                .unwrap_or_default();
            let (still_published, safe_to_retire): (Vec<_>, Vec<_>) =
                std::mem::take(&mut local_state.retiring_placements)
                    .into_iter()
                    .partition(|entry| published_ids.contains(&entry.placement_id));
            let mut remaining = retire_old_placements(pool, safe_to_retire).await;
            remaining.extend(still_published);
            local_state.retiring_placements = remaining;
        }
    }

    metadata
        .commit_recovery_publish(local_state, None)
        .map_err(RecoveryError::MetadataError)?;

    let cleaned = unconfirmed_before
        .saturating_sub(local_state.unconfirmed_staged_placements.len())
        + retiring_before.saturating_sub(local_state.retiring_placements.len());
    Ok(cleaned)
}

/// Audits active recovery segment shards and reconstructs + re-uploads any degraded slots (`< 14`).
/// Invoked by `Sentinel` during periodic maintenance cycles.
pub async fn repair_degraded_capsule_segments(
    identity: &IdentityBundle,
    metadata: &MetadataDb,
    network: &NetworkHandle,
    clients: Option<&PlacementClientPool>,
    target_hosts: &[PeerId],
    now: u64,
) -> Result<usize, RecoveryError> {
    let owned_pool;
    let pool = match clients {
        Some(p) => p,
        None => {
            owned_pool = ephemeral_pool(identity, network);
            &owned_pool
        }
    };

    let mut local_state =
        run_db_blocking(|| metadata.load_local_recovery_state()).unwrap_or_default();
    let _ = cleanup_pending_recovery_retirements_with_pool(metadata, pool, &mut local_state).await;

    if local_state.active_segments.is_empty() || target_hosts.is_empty() {
        return Ok(0);
    }

    // Lazily discover replacement hosts ONLY if at least one active segment has degraded shards.
    let mut candidate_cursor: Option<ReplicaCandidateCursor> = None;
    let mut total_shards_repaired = 0usize;

    for seg in &mut local_state.active_segments {
        if seg.shard_receipts.len() != TOTAL_SHARDS {
            continue;
        }
        let audit_outcomes: Vec<(usize, bool)> = stream::iter(0..TOTAL_SHARDS)
            .map(|slot| {
                let (host, receipt) = seg.shard_receipts[slot].clone();
                let is_banned = metadata
                    .get_peer(&host.device_peer_id)
                    .ok()
                    .flatten()
                    .is_some_and(|s| s.ban_state(now).is_banned());
                async move {
                    if is_banned {
                        return (slot, false);
                    }
                    let Ok(peer) = PeerId::from_bytes(&host.device_peer_id) else {
                        return (slot, false);
                    };
                    let Ok(client) = connect_or_fallback(
                        pool,
                        HostEndpoint {
                            account: host.account_id,
                            peer,
                        },
                        &host.addresses,
                    )
                    .await
                    else {
                        return (slot, false);
                    };
                    let ok = client.audit(&receipt).await.is_ok();
                    (slot, ok)
                }
            })
            .buffer_unordered(CAPSULE_PUBLISH_CONCURRENCY)
            .collect()
            .await;

        let degraded_slots: Vec<usize> = audit_outcomes
            .iter()
            .filter_map(|&(slot, ok)| if !ok { Some(slot) } else { None })
            .collect();
        if degraded_slots.is_empty() {
            continue;
        }
        let healthy_slots: Vec<usize> = audit_outcomes
            .iter()
            .filter_map(|&(slot, ok)| if ok { Some(slot) } else { None })
            .collect();
        if healthy_slots.len() < ERASURE_K {
            warn!(
                segment_id = %seg.segment_ref.segment_id,
                healthy = healthy_slots.len(),
                "Recovery segment critically degraded (< 8 healthy shards)"
            );
            continue;
        }

        if candidate_cursor.is_none() {
            candidate_cursor = Some(
                ReplicaCandidateCursor::discover_initial(
                    identity,
                    metadata,
                    network,
                    pool,
                    target_hosts,
                    MAX_CAPSULE_REPLICAS,
                )
                .await,
            );
        }

        let mut recovered_shards: Vec<Option<Vec<u8>>> = vec![None; TOTAL_SHARDS];
        let mut recovered_count = 0usize;
        let mut fetches = stream::iter(healthy_slots)
            .map(|slot| {
                let (host, receipt) = seg.shard_receipts[slot].clone();
                let expected_source_hash = seg.segment_ref.placements[slot].source_hash;
                async move {
                    let peer = PeerId::from_bytes(&host.device_peer_id).ok()?;
                    let client = connect_or_fallback(
                        pool,
                        HostEndpoint {
                            account: host.account_id,
                            peer,
                        },
                        &host.addresses,
                    )
                    .await
                    .ok()?;
                    match client
                        .get_recovered(
                            receipt.placement_id,
                            receipt.sealed_root,
                            expected_source_hash,
                        )
                        .await
                    {
                        Ok((_, buf)) => Some((slot, buf.as_slice().to_vec())),
                        Err(err) => {
                            if matches!(err, crate::network::NetworkError::CorruptedPlacement) {
                                warn!(
                                    peer = %peer,
                                    slot,
                                    "Capsule segment repair: host returned corrupted/poisoned shard; penalizing and skipping"
                                );
                                let now = current_time().unwrap_or(0);
                                let _ = metadata.record_outbound_audit(
                                    &peer.to_bytes(),
                                    crate::metadata::OutboundAuditOutcome::FullFetchFail,
                                    now,
                                );
                                let _ = metadata.slash_partner_prepaid_credit(host.account_id, now);
                            }
                            None
                        }
                    }
                }
            })
            .buffer_unordered(CAPSULE_PUBLISH_CONCURRENCY);

        while let Some(item) = fetches.next().await {
            if let Some((slot, bytes)) = item {
                recovered_shards[slot] = Some(bytes);
                recovered_count += 1;
                if recovered_count >= ERASURE_K {
                    break;
                }
            }
        }
        drop(fetches);

        if recovered_count < ERASURE_K {
            continue;
        }
        let seg_ref_owned = seg.segment_ref.clone();
        let account_owned = identity.account().clone();
        let compressed_len = seg.segment_ref.compressed_len as usize;
        let full_shards = tokio::task::spawn_blocking(move || {
            let reconstructed =
                crate::vault::rs_decode_raw(&mut recovered_shards, compressed_len).ok()?;
            // Always authenticate the reconstructed segment (AEAD + plaintext BLAKE3)
            // before re-encoding or republishing replacement shards.
            if let Err(err) =
                crate::recovery::segment::unseal_segment(&seg_ref_owned, &reconstructed, &account_owned)
            {
                warn!(
                    segment = %seg_ref_owned.segment_id,
                    %err,
                    "Capsule segment repair aborted: reconstructed ciphertext failed AEAD/BLAKE3 verification"
                );
                return None;
            }
            crate::vault::rs_encode_raw(&reconstructed).ok()
        })
        .await
        .ok()
        .flatten();
        let Some(full_shards) = full_shards else {
            continue;
        };

        let mut occupied_accounts: HashSet<AccountId> = seg
            .shard_receipts
            .iter()
            .enumerate()
            .filter(|(idx, _)| !degraded_slots.contains(idx))
            .map(|(_, (h, _))| h.account_id)
            .collect();

        for slot in degraded_slots {
            let Some(ref mut cursor) = candidate_cursor else {
                break;
            };
            let new_pid = PlacementId::random();
            let shard_bytes = full_shards[slot].clone();
            let shard_hash: [u8; 32] = Sha256::digest(&shard_bytes).into();
            let mut repaired_host: Option<(Arc<PlacementClient>, Vec<String>, StorageReceipt)> =
                None;
            let mut host_idx = 0usize;
            loop {
                if host_idx >= cursor.distinct_hosts.len()
                    && cursor
                        .discover_next_distinct(pool, network)
                        .await
                        .is_empty()
                {
                    break;
                }
                let (client, hints) = &cursor.distinct_hosts[host_idx];
                host_idx += 1;
                let ep = client.endpoint();
                if occupied_accounts.contains(&ep.account)
                    || pool.insufficient_credit_peers().contains(&ep.peer)
                    || pool.bootstrap_only_peers().contains(&ep.peer)
                {
                    continue;
                }
                let client = Arc::clone(client);
                let hints = hints.clone();
                match client
                    .store_owned(new_pid, Arc::from(shard_bytes.clone()), shard_hash)
                    .await
                {
                    Ok(new_receipt) => {
                        if let Err(err) = client.get_verified(&new_receipt, shard_hash).await {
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
                        repaired_host = Some((client, hints, new_receipt));
                        break;
                    }
                    Err(err) => {
                        if matches!(
                            err,
                            crate::network::NetworkError::PlacementRejected(
                                crate::network::protocol::RemoteError::InsufficientCredit
                            )
                        ) {
                            pool.mark_insufficient_credit(ep.peer);
                        } else if matches!(
                            err,
                            crate::network::NetworkError::PlacementRejected(
                                crate::network::protocol::RemoteError::BootstrapOnly
                            )
                        ) {
                            pool.mark_bootstrap_only(ep.peer);
                        }
                    }
                }
            }
            if let Some((client, hints, new_receipt)) = repaired_host {
                let (old_host, old_receipt) = seg.shard_receipts[slot].clone();
                local_state
                    .retiring_placements
                    .push(RetiringSegmentPlacement {
                        placement_id: old_receipt.placement_id,
                        host: old_host,
                        sealed_size: old_receipt.sealed_size,
                    });
                let ep = client.endpoint();
                occupied_accounts.insert(ep.account);
                seg.shard_receipts[slot] = (
                    PlacementHost {
                        account_id: ep.account,
                        device_peer_id: ep.peer.to_bytes(),
                        addresses: hints,
                    },
                    new_receipt.clone(),
                );
                seg.segment_ref.placements[slot].placement_id = new_receipt.placement_id;
                seg.segment_ref.placements[slot].sealed_root = new_receipt.sealed_root;
                seg.segment_ref.placements[slot].source_hash = shard_hash;
                seg.segment_ref.shard_sealed_size = new_receipt.sealed_size;
                seg.repair_needed = true;
                total_shards_repaired += 1;
            }
        }
    }

    if total_shards_repaired > 0 {
        // Keep replaced old shards live on their hosts until publish_recovery_capsule
        // confirms the updated RecoveryRootCapsule referencing the replacement shards.
        run_db_blocking(|| {
            metadata.commit_recovery_publish(&mut local_state, None)?;
            metadata.set_capsule_dirty(true)
        })
        .map_err(RecoveryError::MetadataError)?;
    }

    Ok(total_shards_repaired)
}
