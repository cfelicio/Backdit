use super::*;
use crate::network::NetworkError;
use crate::network::protocol::RemoteError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AuditErrorClass {
    Unreachable,
    /// The host answered, but is too busy to prove this piece right now.
    Busy,
    /// The host answered that it cannot read this piece (e.g. a disk I/O error).
    Unreadable,
    Evicted,
    Failed,
}

pub(super) fn classify_audit_rpc_error(err: &NetworkError) -> AuditErrorClass {
    match err {
        NetworkError::PeerUnreachable(_)
        | NetworkError::ChannelClosed
        | NetworkError::ResourceUnavailable => AuditErrorClass::Unreachable,
        NetworkError::PlacementRejected(RemoteError::ResourceUnavailable) => AuditErrorClass::Busy,
        NetworkError::PlacementRejected(RemoteError::Internal) => AuditErrorClass::Unreadable,
        NetworkError::PlacementRejected(RemoteError::Evicted) => AuditErrorClass::Evicted,
        _ => AuditErrorClass::Failed,
    }
}

/// Selects up to `intensity` placements for a peer using a Least-Recently-Audited (LRA) sweep
/// plus 1 uniformly random placement from the remaining pool so a host cannot predict exact
/// audit targets while eliminating coupon-collector starvation on multi-TB nodes.
pub(super) fn select_lra_plus_random_placements<R: rand::Rng + ?Sized>(
    mut peer_placements: Vec<crate::metadata::PlacementRecord>,
    intensity: usize,
    last_audited: &std::collections::HashMap<crate::metadata::PlacementId, u64>,
    rng: &mut R,
) -> Vec<crate::metadata::PlacementRecord> {
    use rand::seq::SliceRandom;

    if intensity == 0 || peer_placements.is_empty() {
        return Vec::new();
    }
    if peer_placements.len() <= intensity {
        return peer_placements;
    }

    // Shuffle first so equal-timestamp ties (including never-audited `0`) break randomly.
    peer_placements.shuffle(rng);
    peer_placements.sort_by_key(|p| last_audited.get(&p.id).copied().unwrap_or(0));

    let lra_count = intensity.saturating_sub(1);
    let mut selected: Vec<crate::metadata::PlacementRecord> = Vec::with_capacity(intensity);
    let mut rest = peer_placements.split_off(lra_count);
    selected.extend(peer_placements);
    if !rest.is_empty() {
        let rand_idx = rng.random_range(0..rest.len());
        selected.push(rest.swap_remove(rand_idx));
    }
    selected
}

/// Counts a "busy" audit reply for `id` and returns `true` once the host has given
/// [`MAX_CONSECUTIVE_BUSY_AUDITS`] in a row, which also restarts the count.
pub(super) fn note_busy_audit(
    busy: &mut std::collections::HashMap<crate::metadata::PlacementId, u8>,
    id: crate::metadata::PlacementId,
) -> bool {
    let count = busy.entry(id).or_insert(0);
    *count += 1;
    if *count < MAX_CONSECUTIVE_BUSY_AUDITS {
        return false;
    }
    busy.remove(&id);
    true
}

/// Prunes in-memory LRA audit timestamps to only active committed placements.
pub(super) fn prune_last_audited_map(
    last_audited: &mut std::collections::HashMap<crate::metadata::PlacementId, u64>,
    active_ids: &HashSet<crate::metadata::PlacementId>,
) {
    last_audited.retain(|id, _| active_ids.contains(id));
}

impl Sentinel {
    /// Run risk-based audits for all peers holding committed owner placements.
    ///
    /// Samples owned placements directly from `TABLE_PLACEMENT_INDEX` (`PlacementRecord`),
    /// executes real remote sealed-block Merkle Proof-of-Storage audits (and bounded full-fetch
    /// possession checks) over `HostService` / `PlacementStreams`, updates `PeerStats`
    /// (`last_successful_audit`, pass/fail counters, risk score, `has_stats = true`),
    /// keeps `check_offline_bans` active, enqueues repairs on reachable failures, and
    /// transitions audited files from `"unknown"` to `"healthy"` / `"at_risk"` / `"critical"`.
    pub async fn run_risk_based_audits(&self, now: u64) {
        use crate::metadata::{
            BanReason, PlacementId, PlacementRecord, RiskLevel, repair_policy::RepairKey,
        };
        use crate::network::NetworkError;
        use crate::network::protocol::{HostEndpoint, PlacementClientPool, RemoteError};
        use futures::stream::{self, StreamExt};
        use libp2p::PeerId;
        use std::collections::HashMap;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let pool: Arc<PlacementClientPool> = if let Some(ref p) = self.placement_pool {
            Arc::clone(p)
        } else if let Some(ref id) = self.identity {
            Arc::new(PlacementClientPool::new(
                Arc::clone(id),
                self.network.clone(),
                crate::workers::WorkerSet::new(tokio_util::sync::CancellationToken::new()),
            ))
        } else {
            debug!("Sentinel skipping risk-based audits: no identity bound");
            return;
        };

        let committed_placements = match self.db.list_committed_placements_for_audit() {
            Ok(rows) => rows,
            Err(e) => {
                debug!("Failed to list committed placements for audit: {}", e);
                return;
            }
        };

        if committed_placements.is_empty() {
            if let Ok(mut map) = self.last_audited_placements.lock() {
                map.clear();
            }
            return;
        }

        let active_placement_ids: HashSet<PlacementId> =
            committed_placements.iter().map(|p| p.id).collect();
        let last_audited_snapshot: HashMap<PlacementId, u64> =
            if let Ok(mut map) = self.last_audited_placements.lock() {
                prune_last_audited_map(&mut map, &active_placement_ids);
                map.clone()
            } else {
                HashMap::new()
            };
        let last_audited_snapshot = Arc::new(last_audited_snapshot);
        if let Ok(mut busy) = self.busy_audits.lock() {
            busy.retain(|id, _| active_placement_ids.contains(id));
        }

        let mut placements_by_peer: HashMap<Vec<u8>, Vec<PlacementRecord>> = HashMap::new();
        for row in committed_placements {
            let Some(ref host) = row.host else {
                continue;
            };
            if !self.peer_allowed_bytes(&host.device_peer_id) {
                continue;
            }
            placements_by_peer
                .entry(host.device_peer_id.clone())
                .or_default()
                .push(row);
        }

        let host_peers: Vec<Vec<u8>> = placements_by_peer.keys().cloned().collect();
        if let Err(e) = self.db.ensure_peers_registered_for_audit(&host_peers, now) {
            debug!("Failed to register placement host peers for audit: {}", e);
        }

        // Bound each cycle to MAX_AUDITS_PER_CYCLE so large peer tables rotate smoothly.
        let due_peer_ids: Vec<Vec<u8>> =
            match self.db.take_due_audit_peers(now, MAX_AUDITS_PER_CYCLE) {
                Ok(p) => p,
                Err(e) => {
                    debug!("Failed to fetch due audit peers: {}", e);
                    return;
                }
            };

        let mut peers: Vec<(Vec<u8>, crate::metadata::PeerStats, Vec<PlacementRecord>)> =
            Vec::new();
        for peer_id in due_peer_ids {
            let Some(stats) = self.db.get_peer(&peer_id).ok().flatten() else {
                let _ = self.db.set_peer_next_audit_due(&peer_id, u64::MAX);
                continue;
            };
            if !self.peer_allowed_bytes(&peer_id) {
                continue;
            }
            let Some(peer_placements) = placements_by_peer.remove(&peer_id) else {
                let _ = self.db.update_peer_audit_timestamp(&peer_id, now);
                continue;
            };
            peers.push((peer_id, stats, peer_placements));
        }

        // Sort peers by risk level (Suspect first, then Intern, then Tenured).
        peers.sort_by_key(|(_, stats, _)| match stats.risk_level() {
            RiskLevel::Suspect => 0,
            RiskLevel::Intern => 1,
            RiskLevel::Tenured => 2,
        });

        let revocations = self.db.device_revocations().unwrap_or_default();
        let audits_performed = Arc::new(AtomicUsize::new(0));
        let full_fetches_this_cycle = Arc::new(AtomicUsize::new(0));
        let bw_cfg = self.config.active().bandwidth;

        struct PeerAuditOutcome {
            touched_files: HashSet<uuid::Uuid>,
            failed_stripes: HashSet<(uuid::Uuid, uuid::Uuid, u32)>,
            failed_placements: HashSet<PlacementId>,
            unreachable_placements: HashSet<PlacementId>,
            audited_placements: Vec<PlacementId>,
        }

        let outcomes: Vec<PeerAuditOutcome> = stream::iter(peers)
            .map(|(peer_id, stats, peer_placements)| {
                let db = self.db.clone();
                let pool = pool.clone();
                let revocations = revocations.clone();
                let bandwidth_manager = self.bandwidth_manager.clone();
                let audits_performed = audits_performed.clone();
                let full_fetches_this_cycle = full_fetches_this_cycle.clone();
                let bw_cfg = bw_cfg.clone();
                let last_audited_snapshot = Arc::clone(&last_audited_snapshot);
                let busy_audits = Arc::clone(&self.busy_audits);

                async move {
                    let mut out = PeerAuditOutcome {
                        touched_files: HashSet::new(),
                        failed_stripes: HashSet::new(),
                        failed_placements: HashSet::new(),
                        unreachable_placements: HashSet::new(),
                        audited_placements: Vec::new(),
                    };

                    let active_shards_on_host_usize = peer_placements.len();
                    let (intensity, audit_interval_secs) =
                        stats.audit_plan_for_host(active_shards_on_host_usize);

                    if !stats.should_audit_for_host(now, active_shards_on_host_usize) {
                        let next = if stats.last_audit_timestamp == 0 {
                            0
                        } else {
                            stats
                                .last_audit_timestamp
                                .saturating_add(audit_interval_secs)
                        };
                        let _ = db.set_peer_next_audit_due(&peer_id, next);
                        return out;
                    }

                    // Skip offline peers - offline != malicious proof failure.
                    let ban_state = stats.ban_state(now);
                    if matches!(
                        ban_state,
                        BanReason::OfflineFresh { .. } | BanReason::OfflineMature { .. }
                    ) {
                        debug!(
                            "Skipping audit for offline peer {:?}",
                            hex::encode(&peer_id)
                        );
                        let _ = db.update_peer_audit_timestamp(&peer_id, now);
                        return out;
                    }

                    let mut rng: rand::rngs::StdRng = rand::make_rng();

                    // Select up to `intensity` placements via LRA + 1 random sweep.
                    let active_shards_on_host = active_shards_on_host_usize as u64;
                    let sampled = select_lra_plus_random_placements(
                        peer_placements,
                        intensity,
                        &last_audited_snapshot,
                        &mut rng,
                    );

                    if sampled.is_empty() {
                        let _ = db.update_peer_audit_timestamp(&peer_id, now);
                        return out;
                    }

                    let risk = stats.risk_level();
                    let peer_label = PeerId::from_bytes(&peer_id)
                        .map(|p| p.to_string())
                        .unwrap_or_else(|_| hex::encode(&peer_id));
                    debug!(
                        "Risk-based audit: peer {} risk={:?} checking {} placement(s)",
                        peer_label,
                        risk,
                        sampled.len()
                    );

                    let Ok(peer) = PeerId::from_bytes(&peer_id) else {
                        debug!("Invalid PeerId bytes during audit (len={})", peer_id.len());
                        let _ = db.update_peer_audit_timestamp(&peer_id, now);
                        return out;
                    };

                    let mut merkle_pass: u64 = 0;
                    let mut merkle_fail: u64 = 0;
                    let mut full_fetch_pass: u64 = 0;
                    let mut full_fetch_fail: u64 = 0;
                    let mut unreachable: u64 = 0;
                    let mut peer_full_fetches = 0usize;

                    for placement in &sampled {
                        let Some(ref host) = placement.host else {
                            continue;
                        };
                        let Some(ref receipt) = placement.receipt else {
                            continue;
                        };

                        let want_full_fetch =
                            if peer_full_fetches >= MAX_FULL_FETCHES_PER_PEER_PER_CYCLE {
                                false
                            } else {
                                let roll: f64 = rng.random();
                                match risk {
                                    RiskLevel::Suspect => true,
                                    RiskLevel::Intern => roll < 0.20,
                                    RiskLevel::Tenured => roll < 0.05,
                                }
                            };

                        let verification_type = if want_full_fetch
                            && full_fetches_this_cycle
                                .try_update(Ordering::AcqRel, Ordering::Acquire, |c| {
                                    (c < MAX_FULL_FETCHES_PER_CYCLE).then_some(c + 1)
                                })
                                .is_ok()
                        {
                            AuditVerification::FullFetch
                        } else {
                            AuditVerification::MerkleOnly
                        };

                        if let Some(bw) = &bandwidth_manager
                            && !bw.acquire_audit(64 * 1024, &bw_cfg, now).await
                        {
                            continue;
                        }

                        let endpoint = HostEndpoint {
                            account: host.account_id,
                            peer,
                        };
                        let host_revocations: Vec<_> = revocations
                            .iter()
                            .filter(|r| r.account_id == host.account_id)
                            .cloned()
                            .collect();

                        if let Err(
                            NetworkError::PeerUnreachable(_)
                            | NetworkError::ResourceUnavailable
                            | NetworkError::ChannelClosed,
                        ) = pool.connect_hint(endpoint, &host.addresses).await
                        {
                            debug!(
                                "Risk audit: peer {} unreachable on dial (no penalty)",
                                peer
                            );
                            out.touched_files.insert(placement.file_id);
                            out.unreachable_placements.insert(placement.id);
                            unreachable += 1;
                            continue;
                        }

                        let client = match pool.pinned(endpoint, host_revocations).await {
                            Ok(c) => c,
                            Err(
                                NetworkError::PeerUnreachable(_)
                                | NetworkError::ResourceUnavailable
                                | NetworkError::ChannelClosed
                                | NetworkError::PlacementRejected(
                                    RemoteError::ResourceUnavailable | RemoteError::Internal,
                                ),
                            ) => {
                                debug!(
                                    "Risk audit: peer {} unreachable on session setup (no penalty)",
                                    peer
                                );
                                out.touched_files.insert(placement.file_id);
                                out.unreachable_placements.insert(placement.id);
                                unreachable += 1;
                                continue;
                            }
                            Err(e) => {
                                debug!("Risk audit: pinned client failed for {}: {}", peer, e);
                                match verification_type {
                                    AuditVerification::FullFetch => {
                                        metrics::inc_outbound_audit_failed();
                                        full_fetch_fail += 1;
                                    }
                                    AuditVerification::MerkleOnly => merkle_fail += 1,
                                }
                                out.touched_files.insert(placement.file_id);
                                out.failed_placements.insert(placement.id);
                                out.audited_placements.push(placement.id);
                                out.failed_stripes.insert((
                                    placement.file_id,
                                    placement.file_version_id,
                                    placement.chunk_index as u32,
                                ));
                                audits_performed.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }
                        };

                        let rpc_result = match verification_type {
                            AuditVerification::FullFetch => {
                                peer_full_fetches += 1;
                                client
                                    .get_verified(receipt, placement.source_hash)
                                    .await
                                    .map(|_| None)
                            }
                            AuditVerification::MerkleOnly => {
                                client.audit_with_notice(receipt).await
                            }
                        };

                        out.touched_files.insert(placement.file_id);
                        let error_class = rpc_result.as_ref().err().map(classify_audit_rpc_error);
                        // A host that answers but keeps failing to prove one piece would otherwise
                        // hold up that piece's repair forever while its other pieces pass.
                        let give_up_on_piece = match error_class {
                            Some(AuditErrorClass::Unreadable) => true,
                            Some(AuditErrorClass::Busy) => busy_audits
                                .lock()
                                .is_ok_and(|mut busy| note_busy_audit(&mut busy, placement.id)),
                            Some(AuditErrorClass::Unreachable) => false,
                            _ => {
                                if let Ok(mut busy) = busy_audits.lock() {
                                    busy.remove(&placement.id);
                                }
                                false
                            }
                        };
                        match rpc_result {
                            Ok(draining_deadline) => {
                                out.audited_placements.push(placement.id);
                                let audited_bytes = match verification_type {
                                    AuditVerification::FullFetch => {
                                        metrics::inc_outbound_audit_passed();
                                        full_fetch_pass += 1;
                                        receipt.sealed_size
                                    }
                                    AuditVerification::MerkleOnly => {
                                        // Do NOT award +1 reputation score on draining audit responses.
                                        if draining_deadline.is_none() {
                                            merkle_pass += 1;
                                        }
                                        (crate::storage::audit::BLOCK_BYTES as u64)
                                            .min(receipt.sealed_size)
                                    }
                                };
                                db.record_bilateral_traffic(host.account_id, 128, audited_bytes);
                                audits_performed.fetch_add(1, Ordering::Relaxed);
                                if let Some(deadline) = draining_deadline {
                                    match crate::metadata::classify_draining_deadline(deadline, now) {
                                        crate::metadata::DrainingDeadlineStatus::Valid(valid_dl) => {
                                            let allow_migration = db
                                                .record_draining_notice(
                                                    &peer_id,
                                                    now,
                                                    true,
                                                    active_shards_on_host,
                                                )
                                                .unwrap_or(false);
                                            if allow_migration {
                                                info!(
                                                    placement = %placement.id,
                                                    peer = ?hex::encode(&peer_id),
                                                    deadline = valid_dl,
                                                    "Risk audit: host advertised graceful Draining notice; queuing clean migration without score reward"
                                                );
                                                out.failed_stripes.insert((
                                                    placement.file_id,
                                                    placement.file_version_id,
                                                    placement.chunk_index as u32,
                                                ));
                                            } else {
                                                warn!(
                                                    placement = %placement.id,
                                                    peer = ?hex::encode(&peer_id),
                                                    "Risk audit: host exceeded daily draining migration cap; throttling churn"
                                                );
                                            }
                                        }
                                        crate::metadata::DrainingDeadlineStatus::Expired => {
                                            let allow_migration = db
                                                .record_draining_notice(
                                                    &peer_id,
                                                    now,
                                                    true,
                                                    active_shards_on_host,
                                                )
                                                .unwrap_or(false);
                                            warn!(
                                                placement = %placement.id,
                                                peer = ?hex::encode(&peer_id),
                                                deadline,
                                                "Risk audit: host advertised already-expired draining deadline; treating as ungraceful"
                                            );
                                            if allow_migration {
                                                out.failed_stripes.insert((
                                                    placement.file_id,
                                                    placement.file_version_id,
                                                    placement.chunk_index as u32,
                                                ));
                                            }
                                        }
                                        crate::metadata::DrainingDeadlineStatus::OutOfBounds => {
                                            let _ = db.record_draining_notice(
                                                &peer_id,
                                                now,
                                                false,
                                                active_shards_on_host,
                                            );
                                            warn!(
                                                placement = %placement.id,
                                                peer = ?hex::encode(&peer_id),
                                                deadline,
                                                "Risk audit: ignoring out-of-bounds draining_deadline (> now + 8d) and applying placement cooldown"
                                            );
                                        }
                                    }
                                }
                            }
                            Err(err) if give_up_on_piece => {
                                warn!(
                                    placement = %placement.id,
                                    peer = ?hex::encode(&peer_id),
                                    error = %err,
                                    "Risk audit: host answers but cannot prove this piece; neutral score, queuing replacement repair"
                                );
                                if verification_type == AuditVerification::FullFetch {
                                    metrics::inc_outbound_audit_unreachable();
                                }
                                out.failed_placements.insert(placement.id);
                                out.audited_placements.push(placement.id);
                                out.failed_stripes.insert((
                                    placement.file_id,
                                    placement.file_version_id,
                                    placement.chunk_index as u32,
                                ));
                                unreachable += 1;
                            }
                            Err(_)
                                if matches!(
                                    error_class,
                                    Some(AuditErrorClass::Unreachable | AuditErrorClass::Busy)
                                ) =>
                            {
                                debug!(
                                    "Risk audit: peer {:?} unreachable during RPC (no penalty)",
                                    hex::encode(&peer_id)
                                );
                                if verification_type == AuditVerification::FullFetch {
                                    metrics::inc_outbound_audit_unreachable();
                                }
                                out.unreachable_placements.insert(placement.id);
                                unreachable += 1;
                            }
                            Err(_) if error_class == Some(AuditErrorClass::Evicted) => {
                                info!(
                                    placement = %placement.id,
                                    peer = ?hex::encode(&peer_id),
                                    "Risk audit: host returned RemoteError::Evicted; neutral score, queuing replacement repair"
                                );
                                out.failed_placements.insert(placement.id);
                                out.audited_placements.push(placement.id);
                                out.failed_stripes.insert((
                                    placement.file_id,
                                    placement.file_version_id,
                                    placement.chunk_index as u32,
                                ));
                                audits_performed.fetch_add(1, Ordering::Relaxed);
                            }
                            Err(e) => {
                                warn!(
                                    placement = %placement.id,
                                    peer = ?hex::encode(&peer_id),
                                    error = %e,
                                    "Risk audit FAILED: penalizing peer and queuing repair"
                                );
                                let peer_label = libp2p::PeerId::from_bytes(&peer_id)
                                    .map(|p| p.to_string())
                                    .unwrap_or_else(|_| format!("hex:{}", hex::encode(&peer_id)));
                                metrics::record_incident(
                                    metrics::IncidentKind::AuditFailed,
                                    metrics::IncidentSeverity::Warning,
                                    format!(
                                        "Shard {} audit failed on stripe {}; queued repair",
                                        placement.shard_index, placement.chunk_index
                                    ),
                                    Some(placement.file_id.to_string()),
                                    Some(peer_label),
                                );
                                match verification_type {
                                    AuditVerification::FullFetch => {
                                        metrics::inc_outbound_audit_failed();
                                        full_fetch_fail += 1;
                                    }
                                    AuditVerification::MerkleOnly => merkle_fail += 1,
                                }
                                // Cryptographic-failure credit slash: clamp partner's banked
                                // prepaid credit to 0 so cheaters cannot spend prior credit.
                                if let Err(err) =
                                    db.slash_partner_prepaid_credit(host.account_id, now)
                                {
                                    warn!(
                                        account = %host.account_id,
                                        error = %err,
                                        "Failed slashing partner prepaid credit after audit failure"
                                    );
                                }
                                out.failed_placements.insert(placement.id);
                                out.audited_placements.push(placement.id);
                                out.failed_stripes.insert((
                                    placement.file_id,
                                    placement.file_version_id,
                                    placement.chunk_index as u32,
                                ));
                                audits_performed.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }

                    if let Err(err) = db.record_outbound_audit_batch(
                        &peer_id,
                        merkle_pass,
                        merkle_fail,
                        full_fetch_pass,
                        full_fetch_fail,
                        unreachable,
                        now,
                    ) {
                        warn!(
                            peer = %peer_label,
                            error = %err,
                            "Failed recording outbound audit batch"
                        );
                    }
                    let post_audit_risk = db
                        .get_peer(&peer_id)
                        .ok()
                        .flatten()
                        .map(|s| s.risk_level())
                        .unwrap_or(risk);
                    let no_scored_events = merkle_pass == 0
                        && merkle_fail == 0
                        && full_fetch_pass == 0
                        && full_fetch_fail == 0
                        && unreachable == 0;
                    if post_audit_risk == RiskLevel::Tenured
                        && (audit_interval_secs < crate::metadata::AUDIT_INTERVAL_TENURED_SECS
                            || no_scored_events)
                    {
                        if let Err(err) = db.set_peer_next_audit_due(
                            &peer_id,
                            now.saturating_add(audit_interval_secs),
                        ) {
                            warn!(peer = %peer_label, error = %err, "Failed updating peer next audit due");
                        }
                    } else if no_scored_events {
                        let fallback_secs = match post_audit_risk {
                            RiskLevel::Suspect => crate::metadata::AUDIT_INTERVAL_SUSPECT_SECS,
                            RiskLevel::Intern => crate::metadata::AUDIT_INTERVAL_INTERN_SECS,
                            RiskLevel::Tenured => audit_interval_secs,
                        };
                        if let Err(err) = db.set_peer_next_audit_due(
                            &peer_id,
                            now.saturating_add(fallback_secs),
                        ) {
                            warn!(peer = %peer_label, error = %err, "Failed updating peer fallback audit due");
                        }
                    }

                    out
                }
            })
            .buffer_unordered(RISK_AUDIT_CONCURRENCY)
            .collect()
            .await;

        let mut all_touched_files = HashSet::new();
        let mut all_failed_stripes = HashSet::new();
        let mut all_failed_placements = HashSet::new();
        let mut all_unreachable_placements = HashSet::new();
        let mut all_audited_placements = Vec::new();
        for item in outcomes {
            all_touched_files.extend(item.touched_files);
            all_failed_stripes.extend(item.failed_stripes);
            all_failed_placements.extend(item.failed_placements);
            all_unreachable_placements.extend(item.unreachable_placements);
            all_audited_placements.extend(item.audited_placements);
        }
        if !all_audited_placements.is_empty()
            && let Ok(mut map) = self.last_audited_placements.lock()
        {
            for id in all_audited_placements {
                map.insert(id, now);
            }
        }

        let policy = self.config.active().repair.policy;
        for (file, version, stripe) in all_failed_stripes {
            let key = RepairKey {
                file,
                version,
                stripe,
            };
            if self.db.request_manual_repair(key, now, &policy).is_ok() {
                metrics::inc_repair_queue_enqueued();
            }
        }

        self.reconcile_verified_file_health(
            now,
            &all_touched_files,
            &all_failed_placements,
            &all_unreachable_placements,
        );

        let performed = audits_performed.load(Ordering::Relaxed);
        if performed > 0 {
            info!(
                "Risk-based audits complete: {} placement checks executed",
                performed
            );
        }
    }

    pub(crate) fn reconcile_verified_file_health(
        &self,
        now: u64,
        touched_files: &HashSet<uuid::Uuid>,
        failed_placements: &HashSet<crate::metadata::PlacementId>,
        unreachable_placements: &HashSet<crate::metadata::PlacementId>,
    ) {
        reconcile_verified_file_health_with_db(
            &self.db,
            self.durability.as_deref(),
            now,
            touched_files,
            failed_placements,
            unreachable_placements,
        );
    }
}

pub(crate) fn reconcile_verified_file_health_with_db(
    db: &MetadataDb,
    durability: Option<&crate::controller::durability::DurabilityMonitor>,
    now: u64,
    touched_files: &HashSet<uuid::Uuid>,
    failed_placements: &HashSet<crate::metadata::PlacementId>,
    unreachable_placements: &HashSet<crate::metadata::PlacementId>,
) {
    use crate::metadata::{FileStorage, JournalState, PlacementState, independent_shard_hosts};

    let mut candidate_phys_ids = touched_files.clone();
    if let Ok(files) = db.list_files() {
        for file in files {
            let already_fresh = durability.is_some_and(|d| d.has_fresh_verified(&file.id));
            if already_fresh {
                continue;
            }
            match file.storage {
                FileStorage::Direct => {
                    candidate_phys_ids.insert(file.id);
                }
                FileStorage::Packed { pack_id, .. } => {
                    candidate_phys_ids.insert(pack_id);
                }
                FileStorage::PackData => {}
            }
        }
    }

    for phys_id in &candidate_phys_ids {
        let Ok(manifest) = db.get_file(phys_id) else {
            continue;
        };
        let Ok(Some(backup)) = db.get_backup_intent(*phys_id) else {
            continue;
        };
        let Ok(chunks) = manifest.profile.stripe_count(manifest.size) else {
            continue;
        };

        let mut total_verified_shards = 0usize;
        let mut minimum = crate::config::TOTAL_SHARDS;
        let mut independent = crate::config::TOTAL_SHARDS;
        let mut all_hosts_audited = true;
        let mut any_failed = false;

        for chunk in 0..chunks {
            let Ok(rows) = db.placements_for_chunk(*phys_id, backup.file_version_id, chunk as u64)
            else {
                all_hosts_audited = false;
                continue;
            };
            let mut graph = vec![Vec::new(); crate::config::TOTAL_SHARDS];
            for (journal, row) in rows {
                if journal.state != JournalState::Committed
                    || row.state != PlacementState::Committed
                {
                    continue;
                }
                if failed_placements.contains(&row.id) {
                    any_failed = true;
                    continue;
                }
                if unreachable_placements.contains(&row.id) {
                    // Probed during this cycle and confirmed unreachable: resolved as unhealthy
                    // without falsely leaving `all_hosts_audited = false`.
                    continue;
                }
                let Some(host) = row.host else {
                    continue;
                };
                let peer_stats = db.get_peer(&host.device_peer_id).ok().flatten();
                if peer_stats
                    .as_ref()
                    .is_some_and(|s| s.ban_state(now).is_banned())
                {
                    any_failed = true;
                    continue;
                }
                let recently_audited = peer_stats.as_ref().is_some_and(|s| {
                    s.last_successful_audit > 0
                        && now.saturating_sub(s.last_successful_audit) <= HEALTH_CHECK_INTERVAL_SECS
                });
                if !recently_audited {
                    all_hosts_audited = false;
                    continue;
                }
                if let Some(slot) = graph.get_mut(row.shard_index as usize) {
                    slot.push(host.account_id);
                }
            }
            let key = crate::metadata::repair_policy::RepairKey {
                file: *phys_id,
                version: backup.file_version_id,
                stripe: chunk,
            };
            let mut present = graph.iter().filter(|hosts| !hosts.is_empty()).count();
            let mut chunk_independent = independent_shard_hosts(&graph);
            if db.repair_job(key).ok().flatten().is_some() {
                let evidence_count = db
                    .repair_state(key)
                    .ok()
                    .flatten()
                    .and_then(|state| state.evidence.map(|e| usize::from(e.count())));
                // Opportunistic diversity rebalance on a healthy 14/14 DegradedAlpha stripe
                // must never clamp `present` down to 13/14 Degraded.
                let is_healthy_alpha_rebalance = backup.policy
                    == crate::metadata::BackupPolicy::DegradedAlpha
                    && present >= crate::config::TOTAL_SHARDS
                    && evidence_count.is_none_or(|c| c >= crate::config::TOTAL_SHARDS);
                if !is_healthy_alpha_rebalance {
                    any_failed = true;
                    let max_degraded = evidence_count
                        .filter(|&count| count < crate::config::TOTAL_SHARDS)
                        .unwrap_or(crate::config::TOTAL_SHARDS.saturating_sub(1));
                    present = present.min(max_degraded);
                    chunk_independent = chunk_independent.min(max_degraded);
                }
            }
            total_verified_shards += present;
            minimum = minimum.min(present);
            independent = independent.min(chunk_independent);
        }

        if all_hosts_audited || any_failed {
            let min_shards = if chunks == 0 { 0 } else { minimum };
            let min_hosts = if chunks == 0 { 0 } else { independent };
            let status = if chunks == 0 || min_hosts == crate::config::TOTAL_SHARDS {
                crate::metadata::HealthStatus::Healthy
            } else if min_hosts >= crate::config::REPAIR_THRESHOLD {
                crate::metadata::HealthStatus::AtRisk
            } else {
                crate::metadata::HealthStatus::Critical
            };
            let verified_health = crate::metadata::FileHealthCache {
                chunks: chunks as usize,
                total_shards: (chunks as usize) * crate::config::TOTAL_SHARDS,
                healthy_shards: total_verified_shards,
                min_chunk_shards: min_shards as u8,
                status,
                updated_at: now,
                ..Default::default()
            };

            if manifest.storage == FileStorage::PackData {
                if let Ok(Some(pack)) = db.get_pack(*phys_id) {
                    for member_id in pack.live_members {
                        let _ = db.put_file_health(&member_id, &verified_health);
                        if let Some(durability) = durability
                            && let Ok(member) = db.get_file(&member_id)
                        {
                            let member_facts =
                                crate::controller::durability::DurabilityFacts::observed(
                                    member.storage.source_size(member.size),
                                    member.profile,
                                    backup.policy,
                                    total_verified_shards,
                                    min_shards,
                                    min_hosts,
                                    now,
                                );
                            durability.record_verified(db, member_id, member_facts);
                        }
                    }
                }
            } else {
                let _ = db.put_file_health(phys_id, &verified_health);
                if let Some(durability) = durability {
                    let facts = crate::controller::durability::DurabilityFacts::observed(
                        manifest.storage.source_size(manifest.size),
                        manifest.profile,
                        backup.policy,
                        total_verified_shards,
                        min_shards,
                        min_hosts,
                        now,
                    );
                    durability.record_verified(db, *phys_id, facts);
                }
            }
        }
    }
}
