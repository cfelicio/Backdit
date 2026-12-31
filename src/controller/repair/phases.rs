//! Cohesive repair execution phases extracted from `repair_stripe_inner`.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use uuid::Uuid;

use super::execute::{
    RepairOutcome, adjust_asn_counts, adjust_subnet_counts, host_asn_tier, host_subnet_tier,
    is_repair_store_failover_error, select_repair_shard_indices,
};
use super::*;
use crate::controller::distribution::selection::SubnetPrefix;
use crate::network::NetworkError;
use crate::network::protocol::{HostEndpoint, RemoteError};

pub(super) struct StripeRepairCtx<'a> {
    pub(super) key: RepairKey,
    pub(super) manifest: &'a crate::metadata::FileManifest,
    pub(super) backup: &'a crate::metadata::BackupIntent,
    pub(super) config: &'a crate::config::RepairConfig,
    pub(super) admission: Arc<crate::repair_runtime::RepairAdmission>,
    pub(super) claim: &'a RepairClaim,
}

pub(super) struct StripeProbeAssessment {
    pub(super) committed_rows: Vec<PlacementRecord>,
    pub(super) observations: Vec<PlacementObservation>,
    pub(super) draining_indices: HashSet<u16>,
    pub(super) verified_count: usize,
    pub(super) is_open_alpha_rebalance: bool,
    pub(super) has_draining_shards: bool,
    pub(super) at_target: bool,
}

pub(super) struct LocalRecoverySources {
    pub(super) pre_encoded_local_shards: Option<Vec<vault::Shard>>,
    pub(super) local_verified_indices: Vec<u16>,
}

pub(super) struct PreparedRepairBatch {
    pub(super) active_plan: RepairPlan,
    pub(super) failed_indices: HashSet<u16>,
    pub(super) remaining_failed_indices: HashSet<u16>,
    pub(super) current_host_accounts: HashSet<crate::account::AccountId>,
    pub(super) failed_accounts: HashSet<crate::account::AccountId>,
    pub(super) repair_pool: Vec<HostEndpoint>,
}

pub(super) enum PreparePlanStep {
    Ready(Box<PreparedRepairBatch>),
    EarlyReturn(RepairOutcome),
}

struct FailoverPoolState<'a> {
    owner_account_id: crate::account::AccountId,
    failed_accounts: &'a HashSet<crate::account::AccountId>,
    enforce_distinct: bool,
    enforce_asn_hard_cap: bool,
    allow_local_network: bool,
    used_accounts: &'a HashSet<crate::account::AccountId>,
    rejected_peers: &'a HashSet<libp2p::PeerId>,
    stripe_subnet_counts: &'a HashMap<SubnetPrefix, usize>,
    stripe_asn_counts: &'a HashMap<u32, usize>,
    repair_pool: &'a mut Vec<HostEndpoint>,
    refreshed_pool: &'a mut bool,
}

impl Controller {
    /// Phase 1: Audit all committed placements for the stripe concurrently, record observations
    /// and outbound peer audit outcomes, and reconcile immediate durability if degraded/draining.
    pub(super) async fn probe_and_assess_stripe(
        &self,
        ctx: &StripeRepairCtx<'_>,
    ) -> Result<StripeProbeAssessment, ControllerError> {
        let key = ctx.key;
        let file = key.file;
        let version = key.version;
        let chunk = key.stripe as u64;
        let rows = self
            .metadata_work(move |db| db.placements_for_chunk(file, version, chunk))
            .await?;

        let mut committed_rows = Vec::new();
        for (journal, row) in rows {
            if journal.state == JournalState::Committed && row.state == PlacementState::Committed {
                committed_rows.push(row);
            }
        }

        let probe_futures = committed_rows.iter().map(|row| {
            let row = row.clone();
            let transfers = self.owner_transfers.clone();
            let bandwidth = self.bandwidth.clone();
            let bw_cfg = self.config.active().bandwidth;
            async move {
                let observed_at = crate::common::time::unix_timestamp().unwrap_or(0);
                let mut outcome = ProbeOutcome::Unavailable;
                let mut draining = false;
                for attempt in 0..3 {
                    match transfers.client(&row).await {
                        Ok(client) => {
                            if let Some(receipt) = &row.receipt {
                                if let Some(bw) = bandwidth.as_ref() {
                                    let now = crate::common::time::unix_timestamp().unwrap_or(0);
                                    let _ = bw.acquire_audit(64 * 1024, &bw_cfg, now).await;
                                }
                                match client.audit_with_notice(receipt).await {
                                    Ok(draining_deadline) => {
                                        outcome = ProbeOutcome::VerifiedAudit;
                                        if let Some(deadline) = draining_deadline {
                                            let now =
                                                crate::common::time::unix_timestamp().unwrap_or(0);
                                            draining = !matches!(
                                                crate::metadata::classify_draining_deadline(
                                                    deadline, now
                                                ),
                                                crate::metadata::DrainingDeadlineStatus::OutOfBounds
                                            );
                                        }
                                        break;
                                    }
                                    Err(crate::network::NetworkError::CorruptedPlacement) => {
                                        outcome = ProbeOutcome::InvalidData;
                                        break;
                                    }
                                    Err(_) => {
                                        if attempt < 2 {
                                            tokio::time::sleep(std::time::Duration::from_millis(
                                                150,
                                            ))
                                            .await;
                                        }
                                    }
                                }
                            } else {
                                break;
                            }
                        }
                        Err(_) => {
                            if attempt < 2 {
                                tokio::time::sleep(std::time::Duration::from_millis(150)).await;
                            }
                        }
                    }
                }
                (
                    PlacementObservation {
                        placement: row,
                        outcome,
                        observed_at,
                    },
                    draining,
                )
            }
        });
        let observations_with_draining: Vec<(PlacementObservation, bool)> =
            futures::future::join_all(probe_futures).await;
        let draining_indices: HashSet<u16> = observations_with_draining
            .iter()
            .filter(|(_, draining)| *draining)
            .map(|(o, _)| o.placement.shard_index)
            .collect();
        let observations: Vec<PlacementObservation> = observations_with_draining
            .into_iter()
            .map(|(o, _)| o)
            .collect();
        let verified_count = observations
            .iter()
            .filter(|o| matches!(o.outcome, ProbeOutcome::VerifiedAudit))
            .count();
        let mut verified_graph = vec![Vec::new(); TOTAL_SHARDS];
        for o in &observations {
            if matches!(o.outcome, ProbeOutcome::VerifiedAudit)
                && let Some(h) = &o.placement.host
                && let Some(slot) = verified_graph.get_mut(o.placement.shard_index as usize)
            {
                slot.push(h.account_id);
            }
        }
        let independent_verified = crate::metadata::independent_shard_hosts(&verified_graph);
        let is_open_alpha_rebalance = verified_count >= TOTAL_SHARDS
            && independent_verified < TOTAL_SHARDS
            && ctx.backup.policy == BackupPolicy::DegradedAlpha
            && self.config.active().network.mode == crate::config::NetworkMode::Open;
        let has_draining_shards = !draining_indices.is_empty();
        let at_target = verified_count >= TOTAL_SHARDS
            && (ctx.backup.policy != BackupPolicy::IndependentHosts
                || independent_verified >= TOTAL_SHARDS)
            && !is_open_alpha_rebalance
            && !has_draining_shards;

        let policy = ctx.config.policy.clone();
        let obs_clone = observations.clone();
        let draining_for_db = draining_indices.clone();
        let assessment_now = crate::common::time::unix_timestamp()?;
        let _state = self
            .metadata_work(move |db| {
                for obs in &obs_clone {
                    if let Some(host) = &obs.placement.host {
                        let ts = obs.observed_at.max(assessment_now);
                        if draining_for_db.contains(&obs.placement.shard_index) {
                            // Do NOT award +1 reputation score on draining responses; apply cooldown.
                            let _ = db.record_draining_notice(&host.device_peer_id, ts, false, 0);
                            continue;
                        }
                        let outcome = match obs.outcome {
                            ProbeOutcome::VerifiedAudit | ProbeOutcome::VerifiedGet => {
                                Some(crate::metadata::OutboundAuditOutcome::MerklePass)
                            }
                            ProbeOutcome::InvalidData => {
                                Some(crate::metadata::OutboundAuditOutcome::MerkleFail)
                            }
                            ProbeOutcome::Unavailable => {
                                Some(crate::metadata::OutboundAuditOutcome::Unreachable)
                            }
                            ProbeOutcome::Unknown => None,
                        };
                        if let Some(outcome) = outcome {
                            let _ = db.record_outbound_audit(&host.device_peer_id, outcome, ts);
                        }
                    }
                }
                db.record_repair_assessment_with_options(
                    key,
                    &obs_clone,
                    assessment_now,
                    &policy,
                    is_open_alpha_rebalance,
                )
            })
            .await?;

        if !at_target && (verified_count < TOTAL_SHARDS || has_draining_shards) {
            let unverified_ids: HashSet<PlacementId> = observations
                .iter()
                .filter(|o| {
                    !matches!(
                        o.outcome,
                        ProbeOutcome::VerifiedAudit | ProbeOutcome::VerifiedGet
                    )
                })
                .map(|o| o.placement.id)
                .collect();
            self.invalidate_file_durability(key.file);
            let durability = self.durability.clone();
            let touched: HashSet<uuid::Uuid> = std::iter::once(key.file).collect();
            let empty_unreachable: HashSet<PlacementId> = HashSet::new();
            let _ = self
                .metadata_work(move |db| {
                    crate::sentinel::audits::reconcile_verified_file_health_with_db(
                        db,
                        Some(&durability),
                        assessment_now,
                        &touched,
                        &unverified_ids,
                        &empty_unreachable,
                    );
                    Ok(())
                })
                .await;
        }

        Ok(StripeProbeAssessment {
            committed_rows,
            observations,
            draining_indices,
            verified_count,
            is_open_alpha_rebalance,
            has_draining_shards,
            at_target,
        })
    }

    /// Phase 2 (fallback when `< REPAIR_THRESHOLD` remote shards verified): check untouched
    /// local source (`FileStorage::Direct`) or `OwnedShardStore` cache before aborting.
    pub(super) async fn resolve_local_recovery_sources(
        &self,
        ctx: &StripeRepairCtx<'_>,
        assessment: &StripeProbeAssessment,
    ) -> Result<LocalRecoverySources, ControllerError> {
        let mut pre_encoded_local_shards: Option<Vec<vault::Shard>> = None;
        let mut local_verified_indices: Vec<u16> = Vec::new();
        if assessment.verified_count >= REPAIR_THRESHOLD {
            return Ok(LocalRecoverySources {
                pre_encoded_local_shards,
                local_verified_indices,
            });
        }

        let file = ctx.key.file;
        let stripe = ctx.key.stripe;
        // (a) Check hash-verified untouched local source file (`FileStorage::Direct`) before
        // aborting so stripes with < 8 remote shards can still heal locally.
        if ctx.manifest.storage == crate::metadata::FileStorage::Direct
            && let Ok(Some(local_path)) = self
                .metadata_work(move |db| db.get_local_source_path(&file))
                .await
            && let Ok(expected_hashes) = self
                .metadata_work(move |db| db.get_shard_hashes_for_chunk(&file, stripe))
                .await
            && let Some(shards) = self
                .try_encode_stripe_from_local_source(
                    &local_path,
                    ctx.backup,
                    stripe,
                    &expected_hashes,
                )
                .await
        {
            local_verified_indices = (0..TOTAL_SHARDS as u16).collect();
            pre_encoded_local_shards = Some(shards);
        }

        // (b) Otherwise check hash-verified shards cached in `OwnedShardStore` combined with
        // verified remote placements (`remote_verified ∪ cached >= REPAIR_THRESHOLD`).
        if pre_encoded_local_shards.is_none() {
            let mut combined_verified = [false; TOTAL_SHARDS];
            for obs in &assessment.observations {
                if matches!(
                    obs.outcome,
                    ProbeOutcome::VerifiedAudit | ProbeOutcome::VerifiedGet
                ) && let Some(slot) =
                    combined_verified.get_mut(obs.placement.shard_index as usize)
                {
                    *slot = true;
                }
            }
            if let Ok(expected_hashes) = self
                .metadata_work(move |db| db.get_shard_hashes_for_chunk(&file, stripe))
                .await
            {
                for (idx, hash) in expected_hashes.iter().enumerate().take(TOTAL_SHARDS) {
                    if !combined_verified[idx]
                        && self.shard_store.get(hash).await.ok().flatten().is_some()
                    {
                        combined_verified[idx] = true;
                        local_verified_indices.push(idx as u16);
                    }
                }
            }
            let total_available = combined_verified.into_iter().filter(|v| *v).count();
            if total_available < REPAIR_THRESHOLD {
                return Err(ControllerError::DownloadFailed {
                    chunk_index: stripe,
                    fetched: total_available,
                    needed: REPAIR_THRESHOLD,
                });
            }
        }

        Ok(LocalRecoverySources {
            pre_encoded_local_shards,
            local_verified_indices,
        })
    }

    /// Phase 3: Identify target shards, select candidate replacement hosts, and persist the
    /// prepared repair plan in redb metadata.
    pub(super) async fn prepare_stripe_repair_plan(
        &self,
        ctx: &StripeRepairCtx<'_>,
        assessment: &StripeProbeAssessment,
        local_verified_indices: Vec<u16>,
    ) -> Result<PreparePlanStep, ControllerError> {
        let key = ctx.key;
        let mut failed_indices: HashSet<u16> = assessment
            .observations
            .iter()
            .filter(|o| {
                matches!(
                    o.outcome,
                    ProbeOutcome::Unavailable | ProbeOutcome::InvalidData
                )
            })
            .map(|o| o.placement.shard_index)
            .collect();

        if failed_indices.is_empty() && assessment.has_draining_shards {
            failed_indices.extend(assessment.draining_indices.iter().copied());
        } else if failed_indices.is_empty() && assessment.is_open_alpha_rebalance {
            let mut seen_accounts = HashSet::new();
            for row in &assessment.committed_rows {
                if let Some(host) = &row.host
                    && !seen_accounts.insert(host.account_id)
                {
                    failed_indices.insert(row.shard_index);
                }
            }
        }

        if failed_indices.is_empty() {
            return Ok(PreparePlanStep::EarlyReturn(
                RepairOutcome::DeferredLocalPressure,
            ));
        }

        // Discover bounded candidate peers for replacement (zero-RPC pre-filtering, <= 48 probes,
        // reserved unmapped slots, Kademlia fallback, and economic ledger ranking).
        let current_host_accounts: HashSet<_> = assessment
            .committed_rows
            .iter()
            .filter_map(|r| r.host.as_ref().map(|h| h.account_id))
            .collect();
        // Hard-exclude accounts that own any failed shard index even in DegradedAlpha mode
        // (`enforce_distinct == false`), matching `prepare_repair_plan`'s safety binding.
        let failed_accounts: HashSet<_> = assessment
            .committed_rows
            .iter()
            .filter(|r| failed_indices.contains(&r.shard_index))
            .filter_map(|r| r.host.as_ref().map(|h| h.account_id))
            .collect();

        let mut surviving_subnet_counts: HashMap<SubnetPrefix, usize> = HashMap::new();
        let mut surviving_asn_counts: HashMap<u32, usize> = HashMap::new();
        for row in &assessment.committed_rows {
            if !failed_indices.contains(&row.shard_index)
                && let Some(ref h) = row.host
            {
                adjust_subnet_counts(&h.addresses, &mut surviving_subnet_counts, 1);
                adjust_asn_counts(&h.addresses, &mut surviving_asn_counts, 1);
            }
        }

        let mut repair_pool = Vec::new();
        let enforce_distinct = ctx.backup.policy == BackupPolicy::IndependentHosts
            || assessment.is_open_alpha_rebalance;
        let mut candidate_hosts = self
            .select_candidate_hosts_with_subnets_and_exclusions(
                ctx.backup.owner_account_id,
                &current_host_accounts,
                Some(&failed_accounts),
                enforce_distinct,
                failed_indices.len(),
                Some(&surviving_subnet_counts),
                Some(&surviving_asn_counts),
                &mut repair_pool,
            )
            .await?;
        candidate_hosts.retain(|ep| !failed_accounts.contains(&ep.account));
        repair_pool.retain(|ep| !failed_accounts.contains(&ep.account));

        // Pre-flight credit check (#4): skip local disk read & 64 MiB RS encoding when every
        // candidate host is already known to reject us with InsufficientCredit.
        let credit_banned = self.owner_transfers.clients().insufficient_credit_peers();
        let had_candidates = !candidate_hosts.is_empty();
        candidate_hosts.retain(|ep| !credit_banned.contains(&ep.peer));
        if candidate_hosts.is_empty() {
            if had_candidates {
                tracing::debug!(
                    ?key,
                    "Skipping stripe repair read/RS-encode: all candidate hosts are in InsufficientCredit cooldown"
                );
                return Err(ControllerError::Network(NetworkError::PlacementRejected(
                    RemoteError::InsufficientCredit,
                )));
            }
            if assessment.is_open_alpha_rebalance {
                return Ok(PreparePlanStep::EarlyReturn(RepairOutcome::AlreadyHealthy));
            }
            return Err(ControllerError::InsufficientPeers {
                needed: failed_indices.len(),
                have: 0,
            });
        }

        let (planned_indices, remaining_failed_indices) =
            select_repair_shard_indices(&failed_indices, candidate_hosts.len());
        if !remaining_failed_indices.is_empty() {
            tracing::info!(
                ?key,
                repairing = planned_indices.len(),
                missing = failed_indices.len(),
                remaining = remaining_failed_indices.len(),
                "Partial stripe repair: healing available replacement hosts now and keeping remaining missing shards queued"
            );
        }

        let plan_now = crate::common::time::unix_timestamp()?;
        let mut replacements = Vec::new();
        let mut host_iter = candidate_hosts.into_iter();

        for &shard_index in &planned_indices {
            let host_ep = host_iter
                .next()
                .ok_or_else(|| ControllerError::InsufficientPeers {
                    needed: failed_indices.len(),
                    have: replacements.len(),
                })?;
            let addresses = self
                .network
                .placement_addresses(host_ep.peer)
                .await
                .unwrap_or_default();
            let original_rows: Vec<_> = assessment
                .committed_rows
                .iter()
                .filter(|r| r.shard_index == shard_index)
                .cloned()
                .collect();
            let original_row = original_rows.first().ok_or_else(|| {
                ControllerError::Internal("Missing original row for repair".into())
            })?;

            let replacement_placement = PlacementRecord {
                id: PlacementId::random(),
                owner_account_id: ctx.backup.owner_account_id,
                file_id: key.file,
                file_version_id: key.version,
                chunk_index: key.stripe as u64,
                shard_index,
                source_size: original_row.source_size,
                source_hash: original_row.source_hash,
                storage_recipient_public_key: original_row.storage_recipient_public_key,
                host: Some(PlacementHost {
                    account_id: host_ep.account,
                    device_peer_id: host_ep.peer.to_bytes(),
                    addresses,
                }),
                state: PlacementState::Pending,
                receipt: None,
                created_at: plan_now,
                updated_at: plan_now,
            };

            let journal = JournalEntry {
                id: Uuid::new_v4(),
                owner_account_id: ctx.backup.owner_account_id,
                kind: JournalKind::Repair,
                state: JournalState::Prepared,
                revision: 0,
                created_at: plan_now,
                updated_at: plan_now,
                placements: vec![replacement_placement.id],
            };

            replacements.push(RepairReplacement {
                original: original_rows,
                pending: replacement_placement,
                journal,
                outcome: ReplacementOutcome::Pending,
            });
        }

        let plan = RepairPlan {
            id: Uuid::new_v4(),
            key,
            backup: ctx.backup.clone(),
            revision: 0,
            created_at: plan_now,
            updated_at: plan_now,
            replacements,
        };

        let plan_guard = ctx.admission.clone();
        let plan_claim = ctx.claim.clone();
        let repair_cfg = ctx.config.clone();
        let plan_input = plan.clone();
        let active_plan = self
            .metadata_work(move |db| {
                db.prepare_repair_plan_with_local_sources(
                    &plan_claim,
                    &plan_guard,
                    &plan_input,
                    &local_verified_indices,
                    plan_now,
                    &repair_cfg,
                )
            })
            .await?;

        Ok(PreparePlanStep::Ready(Box::new(PreparedRepairBatch {
            active_plan,
            failed_indices,
            remaining_failed_indices,
            current_host_accounts,
            failed_accounts,
            repair_pool,
        })))
    }

    /// Phase 4: Produce the stripe's 14 encoded shards from pre-encoded local source, untouched
    /// local source (`FileStorage::Direct`), or 8-of-14 reconstruction (cache + P2P fallback).
    pub(super) async fn encode_stripe_shards_for_repair(
        &self,
        ctx: &StripeRepairCtx<'_>,
        pre_encoded_local_shards: Option<Vec<vault::Shard>>,
    ) -> Result<Vec<vault::Shard>, ControllerError> {
        let key_bytes = self.encryption_key;
        let nonce = ctx.backup.nonce;
        let stripe_idx = ctx.key.stripe;
        let file_id = ctx.key.file;

        let local_shards = if let Some(shards) = pre_encoded_local_shards {
            Some(shards)
        } else if ctx.manifest.storage == crate::metadata::FileStorage::Direct {
            if let Ok(Some(local_path)) = self
                .metadata_work(move |db| db.get_local_source_path(&file_id))
                .await
            {
                if let Ok(expected_hashes) = self
                    .metadata_work(move |db| db.get_shard_hashes_for_chunk(&file_id, stripe_idx))
                    .await
                {
                    self.try_encode_stripe_from_local_source(
                        &local_path,
                        ctx.backup,
                        stripe_idx,
                        &expected_hashes,
                    )
                    .await
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };

        if let Some(shards) = local_shards {
            crate::metrics::inc_repair_from_local_source();
            self.local_source_repairs
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(shards)
        } else {
            let reconstructed = self
                .fetch_and_reconstruct_chunk(ctx.manifest, stripe_idx)
                .await?;
            let stripe_bytes = reconstructed.len() as u64;
            let cpu = crate::workers::PlacementCpu::with_workers(self.workers.clone());
            let stripe_ctx = vault::StripeContext::new(
                ctx.backup.owner_account_id,
                ctx.backup.file_id,
                ctx.backup.file_version_id,
                stripe_idx,
            );
            let (_chunk_manifest, shards) = cpu
                .run(move || {
                    vault::process_chunk(&reconstructed.data, &key_bytes, &nonce, &stripe_ctx)
                })
                .await??;
            crate::metrics::inc_repair_from_p2p();
            self.p2p_repairs
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.repair_p2p_bytes_fetched
                .fetch_add(stripe_bytes, std::sync::atomic::Ordering::Relaxed);
            Ok(shards)
        }
    }

    async fn select_next_failover_candidate(
        &self,
        pool: &mut FailoverPoolState<'_>,
        pending_remaining: usize,
    ) -> Option<(HostEndpoint, Vec<String>)> {
        let mut next_candidate: Option<(HostEndpoint, Vec<String>)> = None;
        for pass in 0..2 {
            let mut overflow_candidate: Option<((usize, usize), HostEndpoint, Vec<String>)> = None;
            let mut deferred_pool = Vec::new();
            while !pool.repair_pool.is_empty() {
                let cand = pool.repair_pool.remove(0);
                if cand.account == pool.owner_account_id
                    || pool.failed_accounts.contains(&cand.account)
                    || pool.rejected_peers.contains(&cand.peer)
                    || (pool.enforce_distinct && pool.used_accounts.contains(&cand.account))
                {
                    continue;
                }
                let addrs = self
                    .network
                    .placement_addresses(cand.peer)
                    .await
                    .unwrap_or_default();
                let Some(subnet_tier) = host_subnet_tier(
                    &addrs,
                    pool.stripe_subnet_counts,
                    pool.allow_local_network,
                    !pool.enforce_distinct,
                ) else {
                    continue;
                };
                let Some(asn_tier) =
                    host_asn_tier(&addrs, pool.stripe_asn_counts, pool.enforce_asn_hard_cap)
                else {
                    continue;
                };
                let tier = (subnet_tier, asn_tier);
                if tier == (0, 0) {
                    next_candidate = Some((cand, addrs));
                    break;
                }
                match &mut overflow_candidate {
                    Some((best_tier, best_cand, best_addrs)) if tier < *best_tier => {
                        let prev = std::mem::replace(best_cand, cand);
                        *best_tier = tier;
                        *best_addrs = addrs;
                        deferred_pool.push(prev);
                    }
                    Some(_) => deferred_pool.push(cand),
                    None => overflow_candidate = Some((tier, cand, addrs)),
                }
            }
            if next_candidate.is_none() {
                if let Some((_, ov_cand, ov_addrs)) = overflow_candidate {
                    next_candidate = Some((ov_cand, ov_addrs));
                }
            } else if let Some((_, ov_cand, _)) = overflow_candidate {
                deferred_pool.insert(0, ov_cand);
            }
            deferred_pool.append(pool.repair_pool);
            *pool.repair_pool = deferred_pool;
            if next_candidate.is_some() || *pool.refreshed_pool || pass == 1 {
                break;
            }
            *pool.refreshed_pool = true;
            let extra_needed = pending_remaining.max(1);
            if let Ok(mut extra) = self
                .select_candidate_hosts_with_subnets_and_exclusions(
                    pool.owner_account_id,
                    pool.used_accounts,
                    Some(pool.failed_accounts),
                    pool.enforce_distinct,
                    extra_needed,
                    Some(pool.stripe_subnet_counts),
                    Some(pool.stripe_asn_counts),
                    pool.repair_pool,
                )
                .await
            {
                extra.retain(|ep| !pool.failed_accounts.contains(&ep.account));
                pool.repair_pool
                    .retain(|ep| !pool.failed_accounts.contains(&ep.account));
                extra.append(pool.repair_pool);
                *pool.repair_pool = extra;
            }
        }
        next_candidate
    }

    /// Phase 5: Store, verify, failover, and batch-commit replacement placements, then reconcile
    /// durability and asynchronously delete superseded remote placements.
    pub(super) async fn upload_and_commit_repair_replacements(
        &self,
        ctx: &StripeRepairCtx<'_>,
        assessment: &StripeProbeAssessment,
        batch: PreparedRepairBatch,
        shards: &[vault::Shard],
    ) -> Result<RepairOutcome, ControllerError> {
        let key = ctx.key;
        let PreparedRepairBatch {
            mut active_plan,
            failed_indices,
            remaining_failed_indices,
            current_host_accounts,
            failed_accounts,
            mut repair_pool,
        } = batch;

        let allow_local_network = {
            let net_cfg = &self.config.active().network;
            crate::network::address_hygiene::allow_local_network(net_cfg)
                || (net_cfg.allow_local_peers.is_none()
                    && net_cfg.effective_bootnodes().is_empty()
                    && net_cfg.external_addresses.is_empty())
        };
        let mut stripe_subnet_counts: HashMap<SubnetPrefix, usize> = HashMap::new();
        let mut stripe_asn_counts: HashMap<u32, usize> = HashMap::new();
        for row in &assessment.committed_rows {
            if !failed_indices.contains(&row.shard_index)
                && let Some(h) = &row.host
            {
                adjust_subnet_counts(&h.addresses, &mut stripe_subnet_counts, 1);
                adjust_asn_counts(&h.addresses, &mut stripe_asn_counts, 1);
            }
        }
        let mut used_accounts = current_host_accounts;
        for r in &active_plan.replacements {
            if r.outcome == ReplacementOutcome::Pending
                && let Some(h) = &r.pending.host
            {
                used_accounts.insert(h.account_id);
                adjust_subnet_counts(&h.addresses, &mut stripe_subnet_counts, 1);
                adjust_asn_counts(&h.addresses, &mut stripe_asn_counts, 1);
            }
            for orig in &r.original {
                if let Some(h) = &orig.host {
                    used_accounts.insert(h.account_id);
                }
            }
        }
        let mut rejected_peers: HashSet<libp2p::PeerId> = HashSet::new();
        let mut refreshed_pool = false;
        let enforce_distinct = ctx.backup.policy == BackupPolicy::IndependentHosts
            || assessment.is_open_alpha_rebalance;
        let enforce_asn_hard_cap = enforce_distinct
            && self.config.active().network.mode == crate::config::NetworkMode::Open;

        let mut published_count = 0;
        let mut verified_batch = Vec::new();
        let mut fatal_err: Option<ControllerError> = None;
        let mut deferred_local = false;

        'replacements: for rep_idx in 0..active_plan.replacements.len() {
            if active_plan.replacements[rep_idx].outcome != ReplacementOutcome::Pending {
                continue;
            }
            let mut rep = active_plan.replacements[rep_idx].clone();

            loop {
                let shard_data: Arc<[u8]> =
                    Arc::from(shards[rep.pending.shard_index as usize].data.as_slice());

                let mut failover_err: Option<NetworkError> = None;
                let client = match self.owner_transfers.client(&rep.pending).await {
                    Ok(c) => Some(c),
                    Err(ControllerError::Network(err)) if is_repair_store_failover_error(&err) => {
                        failover_err = Some(err);
                        None
                    }
                    Err(e) => {
                        fatal_err = Some(e);
                        break 'replacements;
                    }
                };

                let receipt = if let Some(ref client) = client {
                    if let Some(bw) = self.bandwidth.as_ref() {
                        let now = crate::common::time::unix_timestamp().unwrap_or(0);
                        let bw_cfg = self.config.active().bandwidth;
                        let is_emergency = crate::config::TOTAL_SHARDS
                            .saturating_sub(failed_indices.len())
                            <= crate::config::REPAIR_THRESHOLD + 1;
                        let admitted = bw
                            .acquire_repair(shard_data.len(), &bw_cfg, is_emergency, now)
                            .await;
                        if !admitted {
                            deferred_local = true;
                            break 'replacements;
                        }
                    }

                    let mut store_attempt = 0;
                    let mut receipt_opt = None;
                    loop {
                        store_attempt += 1;
                        match client
                            .store_owned(
                                rep.pending.id,
                                shard_data.clone(),
                                rep.pending.source_hash,
                            )
                            .await
                        {
                            Ok(r) => {
                                receipt_opt = Some(r);
                                break;
                            }
                            Err(NetworkError::ResourceUnavailable)
                            | Err(NetworkError::PlacementRejected(
                                RemoteError::ResourceUnavailable,
                            )) if store_attempt < 5 => {
                                tokio::time::sleep(tokio::time::Duration::from_millis(500)).await;
                                continue;
                            }
                            Err(e) if is_repair_store_failover_error(&e) => {
                                failover_err = Some(e);
                                break;
                            }
                            Err(e) => {
                                fatal_err = Some(e.into());
                                break 'replacements;
                            }
                        }
                    }
                    receipt_opt
                } else {
                    None
                };

                if let Some(err) = failover_err {
                    if let Some(host) = &rep.pending.host {
                        adjust_subnet_counts(&host.addresses, &mut stripe_subnet_counts, -1);
                        adjust_asn_counts(&host.addresses, &mut stripe_asn_counts, -1);
                        if let Ok(peer) = libp2p::PeerId::from_bytes(&host.device_peer_id) {
                            rejected_peers.insert(peer);
                            match err {
                                NetworkError::PlacementRejected(RemoteError::BootstrapOnly) => {
                                    self.owner_transfers.clients().mark_bootstrap_only(peer);
                                }
                                NetworkError::PlacementRejected(
                                    RemoteError::InsufficientCredit,
                                ) => {
                                    self.owner_transfers
                                        .clients()
                                        .mark_insufficient_credit(peer);
                                }
                                NetworkError::PlacementRejected(
                                    RemoteError::QuotaExceeded | RemoteError::DiskFull,
                                ) => {
                                    self.owner_transfers.clients().mark_quota_exceeded(peer);
                                }
                                _ => {}
                            }
                        }
                    }

                    let pending_remaining = active_plan.replacements[rep_idx..]
                        .iter()
                        .filter(|r| r.outcome == ReplacementOutcome::Pending)
                        .count();
                    let mut pool_state = FailoverPoolState {
                        owner_account_id: ctx.backup.owner_account_id,
                        failed_accounts: &failed_accounts,
                        enforce_distinct,
                        enforce_asn_hard_cap,
                        allow_local_network,
                        used_accounts: &used_accounts,
                        rejected_peers: &rejected_peers,
                        stripe_subnet_counts: &stripe_subnet_counts,
                        stripe_asn_counts: &stripe_asn_counts,
                        repair_pool: &mut repair_pool,
                        refreshed_pool: &mut refreshed_pool,
                    };
                    let Some((next_ep, next_addrs)) = self
                        .select_next_failover_candidate(&mut pool_state, pending_remaining)
                        .await
                    else {
                        fatal_err = Some(err.into());
                        break 'replacements;
                    };
                    used_accounts.insert(next_ep.account);
                    adjust_subnet_counts(&next_addrs, &mut stripe_subnet_counts, 1);
                    adjust_asn_counts(&next_addrs, &mut stripe_asn_counts, 1);

                    let retarget_claim = ctx.claim.clone();
                    let retarget_guard = ctx.admission.clone();
                    let plan_id = active_plan.id;
                    let old_id = rep.pending.id;
                    let retarget_now = crate::common::time::unix_timestamp()?;
                    let new_host = PlacementHost {
                        account_id: next_ep.account,
                        device_peer_id: next_ep.peer.to_bytes(),
                        addresses: next_addrs,
                    };
                    active_plan = self
                        .metadata_work(move |db| {
                            db.retarget_repair_replacement(
                                &retarget_claim,
                                &retarget_guard,
                                plan_id,
                                old_id,
                                new_host,
                                retarget_now,
                            )
                        })
                        .await?;
                    rep = active_plan.replacements[rep_idx].clone();
                    tracing::info!(
                        ?key,
                        shard = rep.pending.shard_index,
                        replacement_peer = %next_ep.peer,
                        "Failed over repair shard to next candidate host"
                    );
                    continue;
                }

                let Some(receipt) = receipt else {
                    fatal_err = Some(ControllerError::Internal(
                        "repair store finished without receipt".into(),
                    ));
                    break 'replacements;
                };
                let Some(client) = client else {
                    fatal_err = Some(ControllerError::Internal(
                        "repair client missing after store".into(),
                    ));
                    break 'replacements;
                };

                crate::metrics::add_peer_upload_bytes(shard_data.len() as u64);
                crate::metrics::inc_repaired_shard();
                self.owner_transfers
                    .verify_binding(&rep.pending, &receipt)?;

                // Verify Get
                if let Some(bw) = self.bandwidth.as_ref() {
                    let now = crate::common::time::unix_timestamp().unwrap_or(0);
                    let bw_cfg = self.config.active().bandwidth;
                    let is_emergency = crate::config::TOTAL_SHARDS
                        .saturating_sub(failed_indices.len())
                        <= crate::config::REPAIR_THRESHOLD + 1;
                    let _ = bw
                        .acquire_repair(receipt.sealed_size as usize, &bw_cfg, is_emergency, now)
                        .await;
                }
                let mut verify_attempt = 0;
                loop {
                    verify_attempt += 1;
                    match client.get_verified(&receipt, rep.pending.source_hash).await {
                        Ok(_) => {
                            crate::metrics::add_peer_download_bytes(receipt.sealed_size);
                            self.owner_transfers.db.record_bilateral_traffic(
                                client.endpoint().account,
                                0,
                                receipt.sealed_size,
                            );
                            break;
                        }
                        Err(NetworkError::ResourceUnavailable)
                        | Err(NetworkError::PlacementRejected(RemoteError::ResourceUnavailable))
                            if verify_attempt < 5 =>
                        {
                            tokio::time::sleep(tokio::time::Duration::from_millis(500)).await;
                            continue;
                        }
                        Err(e) => {
                            fatal_err = Some(e.into());
                            break 'replacements;
                        }
                    }
                }

                let mut committed = rep.pending.clone();
                let commit_now = crate::common::time::unix_timestamp()?;
                committed.receipt = Some(receipt);
                committed.state = PlacementState::Committed;
                committed.updated_at = commit_now;
                verified_batch.push(committed);
                published_count += 1;
                break;
            }
        }

        if !verified_batch.is_empty() {
            self.commit_and_reconcile_verified_replacements(
                ctx,
                &assessment.observations,
                active_plan.id,
                &remaining_failed_indices,
                verified_batch,
            )
            .await?;
        }

        if let Some(err) = fatal_err {
            return Err(err);
        }

        if deferred_local {
            return Ok(RepairOutcome::DeferredLocalPressure);
        }

        if published_count > 0 {
            tracing::info!(
                ?key,
                repaired_shards = published_count,
                "Repaired stripe after remote placement and metadata commit"
            );
            Ok(RepairOutcome::Repaired(published_count))
        } else {
            Ok(RepairOutcome::AlreadyHealthy)
        }
    }

    async fn commit_and_reconcile_verified_replacements(
        &self,
        ctx: &StripeRepairCtx<'_>,
        observations: &[PlacementObservation],
        plan_id: Uuid,
        remaining_failed_indices: &HashSet<u16>,
        mut verified_batch: Vec<PlacementRecord>,
    ) -> Result<(), ControllerError> {
        let key = ctx.key;
        let commit_now = crate::common::time::unix_timestamp()?;
        for p in &mut verified_batch {
            p.updated_at = commit_now;
        }
        let commit_claim = ctx.claim.clone();
        let commit_guard = ctx.admission.clone();
        let commit_policy = ctx.config.policy.clone();
        let verified_for_commit = verified_batch.clone();
        let committed_plan = self
            .metadata_work(move |db| {
                db.commit_repair_replacements_batch(
                    &commit_claim,
                    &commit_guard,
                    plan_id,
                    &verified_for_commit,
                    commit_now,
                    &commit_policy,
                )
            })
            .await?;

        // Record the live Merkle audit we just passed on each replacement host, re-enqueue
        // any remaining missing shards from a partial repair, and reconcile file durability
        // immediately so fully healed files flip back to Durable (14/14) right away.
        let published_indices: HashSet<u16> =
            verified_batch.iter().map(|p| p.shard_index).collect();
        let mut still_failed_ids: HashSet<PlacementId> = observations
            .iter()
            .filter(|o| {
                matches!(
                    o.outcome,
                    ProbeOutcome::Unavailable | ProbeOutcome::InvalidData
                ) && !published_indices.contains(&o.placement.shard_index)
            })
            .map(|o| o.placement.id)
            .collect();
        for r in &committed_plan.replacements {
            if r.outcome != ReplacementOutcome::Published {
                for orig in &r.original {
                    still_failed_ids.insert(orig.id);
                }
            }
        }

        let partial_followup_obs =
            if !remaining_failed_indices.is_empty() && !committed_plan.unfinished() {
                let mut updated: Vec<crate::metadata::repair_records::PlacementObservation> =
                    observations
                        .iter()
                        .filter(|o| !published_indices.contains(&o.placement.shard_index))
                        .cloned()
                        .collect();
                for p in &verified_batch {
                    updated.push(crate::metadata::repair_records::PlacementObservation {
                        placement: p.clone(),
                        outcome: ProbeOutcome::VerifiedAudit,
                        observed_at: commit_now,
                    });
                }
                Some(updated)
            } else {
                None
            };

        self.invalidate_file_durability(key.file);
        let durability = self.durability.clone();
        let touched: HashSet<uuid::Uuid> = std::iter::once(key.file).collect();
        let empty_unreachable: HashSet<PlacementId> = HashSet::new();
        let audited_peers: Vec<Vec<u8>> = verified_batch
            .iter()
            .filter_map(|p| p.host.as_ref().map(|h| h.device_peer_id.clone()))
            .collect();
        let followup_policy = ctx.config.policy.clone();
        let _ = self
            .metadata_work(move |db| {
                for peer_id in &audited_peers {
                    let _ = db.record_outbound_audit(
                        peer_id,
                        crate::metadata::OutboundAuditOutcome::MerklePass,
                        commit_now,
                    );
                }
                if let Some(updated_obs) = &partial_followup_obs {
                    let _ =
                        db.record_repair_assessment(key, updated_obs, commit_now, &followup_policy);
                }
                crate::sentinel::audits::reconcile_verified_file_health_with_db(
                    db,
                    Some(&durability),
                    commit_now,
                    &touched,
                    &still_failed_ids,
                    &empty_unreachable,
                );
                Ok(())
            })
            .await;

        // Issue physical deletion of superseded original placements from live hosts
        for r in &committed_plan.replacements {
            if r.outcome == ReplacementOutcome::Published {
                for orig in &r.original {
                    let orig_id = orig.id;
                    let this = self.clone();
                    self.workers.spawn(async move {
                        if let Err(err) = this.delete_placement(orig_id).await {
                            tracing::warn!(
                                placement = %orig_id,
                                error = %err,
                                "Failed deleting superseded placement after repair"
                            );
                        }
                    });
                }
            }
        }

        Ok(())
    }
}
