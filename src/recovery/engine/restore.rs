use super::*;
use crate::recovery::capsule::{RecoveryCapsuleHeader, RecoveryCapsulePayload};
use crate::recovery::segment::{
    CapsuleHostDirEntry, CapsuleSegmentRef, RecoveryRootBody, SegmentPayload,
    merge_segments_to_payload, unseal_root_capsule_with_options, unseal_segment,
};
use discover::{
    DiscoveredRecoveryCapsule, poll_valid_capsule_replicas, summarize_discovered_replicas,
};

/// Options controlling clean-machine disaster recovery hydration.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RecoveryRestoreOptions {
    /// Explicitly allow hydrating an older/stale capsule if the newest replicas are unreachable
    /// or behind the local metadata monotonic sequence floor.
    pub allow_stale: bool,
    /// Honor the `< 14`-peer relaxation switch (`allow_degraded_open_mesh` /
    /// `allow_degraded_backups`) when validating segment distinct-account diversity.
    pub allow_degraded_hosts: bool,
    /// Optional external monotonic sequence floor (e.g. read from an existing `metadata.redb`
    /// prior to atomic staging-DB replacement).
    pub min_sequence_floor: Option<u64>,
}

async fn recover_single_segment(
    seg_ref: &CapsuleSegmentRef,
    host_directory: &[CapsuleHostDirEntry],
    pool: &PlacementClientPool,
    metadata: &MetadataDb,
    account: &crate::account::AccountKeys,
) -> Result<SegmentPayload, RecoveryError> {
    let mut shard_slots: Vec<Option<Vec<u8>>> = vec![None; TOTAL_SHARDS];
    let mut fetched = 0usize;

    let mut fetches = stream::iter(seg_ref.placements.iter().copied().enumerate())
        .map(|(slot, placement_ref)| async move {
            let entry = host_directory
                .get(placement_ref.host_idx as usize)
                .ok_or_else(|| {
                    RecoveryError::InvalidBackup("Segment placement host_idx out of bounds".into())
                })?;
            let peer = PeerId::from_bytes(&entry.device_peer_id).map_err(|_| {
                RecoveryError::InvalidBackup("Invalid peer_id in host_directory".into())
            })?;
            let ep = HostEndpoint {
                account: entry.account_id,
                peer,
            };
            let client = connect_or_fallback(pool, ep, &entry.address_hints).await?;
            match client
                .get_recovered(
                    placement_ref.placement_id,
                    placement_ref.sealed_root,
                    placement_ref.source_hash,
                )
                .await
            {
                Ok((_, buf)) => Ok::<_, RecoveryError>((slot, buf.as_slice().to_vec())),
                Err(err) => {
                    if matches!(err, crate::network::NetworkError::CorruptedPlacement) {
                        warn!(
                            peer = %peer,
                            slot,
                            segment = %seg_ref.segment_id,
                            "Recovery segment shard failed source_hash/HPKE verification; penalizing host and skipping shard"
                        );
                        let now = current_time().unwrap_or(0);
                        let _ = metadata.record_outbound_audit(
                            &peer.to_bytes(),
                            crate::metadata::OutboundAuditOutcome::FullFetchFail,
                            now,
                        );
                        let _ = metadata.slash_partner_prepaid_credit(entry.account_id, now);
                    }
                    Err(RecoveryError::NetworkError(err))
                }
            }
        })
        .buffer_unordered(CAPSULE_PUBLISH_CONCURRENCY);

    while let Some(res) = fetches.next().await {
        if let Ok((slot, bytes)) = res {
            shard_slots[slot] = Some(bytes);
            fetched += 1;
            if fetched >= ERASURE_K {
                break;
            }
        }
    }
    drop(fetches);

    if fetched < ERASURE_K {
        return Err(RecoveryError::InvalidBackup(format!(
            "Insufficient verified segment shards recovered for {} ({fetched}/{ERASURE_K})",
            seg_ref.segment_id
        )));
    }

    let seg_ref_owned = seg_ref.clone();
    let account_owned = account.clone();
    tokio::task::spawn_blocking(move || {
        let compressed =
            crate::vault::rs_decode_raw(&mut shard_slots, seg_ref_owned.compressed_len as usize)
                .map_err(|e| {
                    RecoveryError::InvalidBackup(format!("Segment RS decode failed: {e}"))
                })?;
        unseal_segment(&seg_ref_owned, &compressed, &account_owned)
    })
    .await
    .map_err(|e| RecoveryError::InvalidBackup(format!("Segment recovery task failed: {e}")))?
}

/// Discovers, validates, reconstructs all segments (`buffer_unordered(4)`), merges deltas,
/// and atomically hydrates a clean machine's `MetadataDb`.
///
/// Fails closed if all replicas advertising the highest verified `(sequence, created_at,
/// ciphertext_hash)` fail `GetCapsule`, or if the winning sequence is older than the local
/// `MetadataDb` sequence floor. Use [`restore_clean_machine_with_options`] with
/// `allow_stale = true` to explicitly override rollback protection.
pub async fn restore_clean_machine(
    identity: &IdentityBundle,
    metadata: &MetadataDb,
    network: &NetworkHandle,
    known_hosts: Option<&[PeerId]>,
) -> Result<(RecoveryCapsuleHeader, RecoveryCapsulePayload), RecoveryError> {
    restore_clean_machine_with_options(identity, metadata, network, known_hosts, false).await
}

/// Variant of [`restore_clean_machine`] with an explicit opt-in `allow_stale` override
/// for deliberate stale-capsule hydration after total loss of the newest replicas.
pub async fn restore_clean_machine_with_options(
    identity: &IdentityBundle,
    metadata: &MetadataDb,
    network: &NetworkHandle,
    known_hosts: Option<&[PeerId]>,
    allow_stale: bool,
) -> Result<(RecoveryCapsuleHeader, RecoveryCapsulePayload), RecoveryError> {
    let (header, payload, _) = restore_clean_machine_with_config(
        identity,
        metadata,
        network,
        known_hosts,
        RecoveryRestoreOptions {
            allow_stale,
            ..RecoveryRestoreOptions::default()
        },
    )
    .await?;
    Ok((header, payload))
}

/// Full-featured variant of [`restore_clean_machine`] accepting [`RecoveryRestoreOptions`]
/// and returning the discovery summary from the single DHT query pass.
pub async fn restore_clean_machine_with_config(
    identity: &IdentityBundle,
    metadata: &MetadataDb,
    network: &NetworkHandle,
    known_hosts: Option<&[PeerId]>,
    options: RecoveryRestoreOptions,
) -> Result<
    (
        RecoveryCapsuleHeader,
        RecoveryCapsulePayload,
        Option<DiscoveredRecoveryCapsule>,
    ),
    RecoveryError,
> {
    let account = identity.account();
    let locator = compute_capsule_locator(account);
    let valid_replicas =
        poll_valid_capsule_replicas(identity, network, Some(metadata), known_hosts).await?;
    let Some((_, top_header)) = valid_replicas.first() else {
        return Err(RecoveryError::CapsuleResolutionFailed);
    };
    let winning_key = (
        top_header.sequence,
        top_header.created_at,
        top_header.ciphertext_hash,
    );
    let discovery_summary = summarize_discovered_replicas(&valid_replicas);
    if let Some(ref summary) = discovery_summary {
        info!(
            sequence = summary.capsule_sequence,
            published_unix = summary.capsule_published_unix,
            confirming_hosts = summary.confirming_hosts,
            equivocation_detected = summary.equivocation_detected,
            "Discovered Recovery Capsule #{} · Published {} · Confirmed across {} distinct host accounts",
            summary.capsule_sequence,
            summary.capsule_published_unix,
            summary.confirming_hosts
        );
    }

    // Enforce local monotonic sequence floor on non-empty databases unless explicitly overridden.
    let db_floor = metadata.last_published_capsule_seq().unwrap_or(0);
    let effective_floor = db_floor.max(options.min_sequence_floor.unwrap_or(0));
    if !options.allow_stale && effective_floor > 0 && winning_key.0 < effective_floor {
        return Err(RecoveryError::InvalidBackup(format!(
            "Refusing capsule rollback: discovered sequence {} is older than local monotonic floor {}",
            winning_key.0, effective_floor
        )));
    }

    // Fail closed on the highest verified (sequence, created_at, ciphertext_hash) unless
    // the caller explicitly opted into stale-capsule fallback.
    let candidate_replicas: Vec<_> = if options.allow_stale {
        valid_replicas
    } else {
        valid_replicas
            .into_iter()
            .filter(|(_, h)| (h.sequence, h.created_at, h.ciphertext_hash) == winning_key)
            .collect()
    };

    let allow_degraded_hosts = options.allow_degraded_hosts;
    let mut fetched_root: Option<(RecoveryCapsuleHeader, RecoveryRootBody)> = None;
    for (winner_session, winner_header) in candidate_replicas {
        let Ok(now) = current_time() else {
            continue;
        };
        let Ok(get_req) = Request::signed(
            identity,
            Some(winner_session.host),
            winner_session.session,
            RequestOperation::GetCapsule { locator },
            None,
            now,
        ) else {
            continue;
        };
        let Ok(get_resp) = network
            .placement_request(winner_session.peer, get_req, vec![])
            .await
        else {
            continue;
        };
        let ResponseOperation::CapsuleFound { header } = get_resp.control.body else {
            continue;
        };
        if *header != winner_header {
            continue;
        }
        let hdr_owned = winner_header.clone();
        let payload_owned = get_resp.payload.clone();
        let acct_owned = account.clone();
        let unseal_res = tokio::task::spawn_blocking(move || {
            unseal_root_capsule_with_options(
                &hdr_owned,
                &payload_owned,
                &acct_owned,
                allow_degraded_hosts,
            )
        })
        .await
        .map_err(|e| {
            RecoveryError::InvalidBackup(format!("Root capsule unseal task failed: {e}"))
        })?;
        let body = match unseal_res {
            Ok(b) => b,
            Err(err) => {
                warn!(
                    "Root capsule decode failed from {}: {err}",
                    winner_session.peer
                );
                continue;
            }
        };
        fetched_root = Some((winner_header, body));
        break;
    }

    let Some((winner_header, root_body)) = fetched_root else {
        return Err(RecoveryError::CapsuleResolutionFailed);
    };

    let pool = Arc::new(ephemeral_pool(identity, network));
    let host_dir = Arc::new(root_body.host_directory.clone());
    let total_segments = root_body.segments.len();

    let indexed_segments: Vec<Result<(usize, SegmentPayload), RecoveryError>> =
        stream::iter(root_body.segments.clone().into_iter().enumerate())
            .map(|(idx, seg_ref)| {
                let pool = Arc::clone(&pool);
                let host_dir = Arc::clone(&host_dir);
                async move {
                    let seg_payload =
                        recover_single_segment(&seg_ref, &host_dir, &pool, metadata, account)
                            .await?;
                    Ok((idx, seg_payload))
                }
            })
            .buffer_unordered(CAPSULE_PUBLISH_CONCURRENCY)
            .collect()
            .await;

    let mut ordered: Vec<Option<SegmentPayload>> = vec![None; total_segments];
    for item in indexed_segments {
        let (idx, seg_payload) = item?;
        ordered[idx] = Some(seg_payload);
    }
    let ordered_segments: Vec<SegmentPayload> = ordered
        .into_iter()
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| RecoveryError::InvalidBackup("Missing recovered segment slot".into()))?;

    let account_id = account.account_id();
    let (payload, ledgers) = tokio::task::spawn_blocking(move || {
        merge_segments_to_payload(account_id, &ordered_segments)
    })
    .await
    .map_err(|e| RecoveryError::InvalidBackup(format!("Segment merge task failed: {e}")))??;

    info!(
        "Atomically hydrating local recovery tables ({} files, {} placements, {} segments)...",
        payload.files.len(),
        payload.placements.len(),
        total_segments
    );
    run_db_blocking(|| {
        metadata.hydrate_recovery_capsule_with_segments(&payload, &ledgers, Some(&root_body))?;
        let _ = metadata.set_last_published_capsule_seq(winner_header.sequence);
        let _ = metadata.set_capsule_dirty(false);
        Ok::<_, RecoveryError>(())
    })?;
    info!("Clean-machine disaster recovery successfully completed!");

    Ok((winner_header, payload, discovery_summary))
}
