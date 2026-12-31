use super::phases::{PreparePlanStep, StripeRepairCtx};
use super::*;
use crate::controller::distribution::selection::{
    MAX_SHARDS_PER_ASN, MAX_SHARDS_PER_PUBLIC_SUBNET, SubnetPrefix, extract_subnet_prefixes,
};
use crate::network::NetworkError;
use crate::network::protocol::RemoteError;
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepairOutcome {
    /// Actual missing/corrupt shards replaced and committed (`n > 0`).
    Repaired(usize),
    /// Stripe probed and verified at full target redundancy; nothing left to repair.
    AlreadyHealthy,
    /// Deferred due to local bandwidth budget, concurrency cap, cooldown, or disabled/metered pause.
    DeferredLocalPressure,
}

pub(crate) fn is_remote_repair_failure(err: &ControllerError) -> bool {
    matches!(
        err,
        ControllerError::InsufficientPeers { .. }
            | ControllerError::InsufficientPeersWithBreakdown { .. }
            | ControllerError::DownloadFailed { .. }
            | ControllerError::Network(_)
    )
}

pub(super) fn is_repair_store_failover_error(err: &NetworkError) -> bool {
    matches!(
        err,
        NetworkError::PlacementRejected(
            RemoteError::BootstrapOnly
                | RemoteError::InsufficientCredit
                | RemoteError::QuotaExceeded
                | RemoteError::DiskFull
                | RemoteError::Unauthorized
                | RemoteError::Internal
                | RemoteError::ResourceUnavailable
        ) | NetworkError::Protocol(_)
            | NetworkError::PeerUnreachable(_)
    )
}

pub(super) fn host_subnet_tier(
    addrs: &[String],
    subnet_counts: &HashMap<SubnetPrefix, usize>,
    allow_local_network: bool,
    allow_subnet_overflow: bool,
) -> Option<usize> {
    let mut max_tier = 0usize;
    for prefix in extract_subnet_prefixes(addrs) {
        let enforce = match prefix {
            SubnetPrefix::V4(_) | SubnetPrefix::V6(_) => {
                !allow_local_network || prefix.is_public_subnet()
            }
            SubnetPrefix::Relayed => false,
        };
        if !enforce {
            continue;
        }
        let count = *subnet_counts.get(&prefix).unwrap_or(&0);
        if !allow_subnet_overflow && count >= MAX_SHARDS_PER_PUBLIC_SUBNET {
            return None;
        }
        max_tier = max_tier.max(count);
    }
    Some(max_tier)
}

pub(super) fn select_repair_shard_indices(
    failed_indices: &HashSet<u16>,
    available_candidates: usize,
) -> (Vec<u16>, HashSet<u16>) {
    let mut sorted_failed: Vec<u16> = failed_indices.iter().copied().collect();
    sorted_failed.sort_unstable();
    let target_count = sorted_failed.len().min(available_candidates);
    let planned = sorted_failed[..target_count].to_vec();
    let remaining: HashSet<u16> = sorted_failed[target_count..].iter().copied().collect();
    (planned, remaining)
}

pub(super) fn adjust_asn_counts(
    addrs: &[String],
    asn_counts: &mut HashMap<u32, usize>,
    delta: isize,
) {
    for asn in crate::network::asn::extract_public_asns(addrs) {
        if delta > 0 {
            *asn_counts.entry(asn).or_insert(0) += delta as usize;
        } else if let Some(count) = asn_counts.get_mut(&asn) {
            *count = count.saturating_sub((-delta) as usize);
        }
    }
}

pub(super) fn host_asn_tier(
    addrs: &[String],
    asn_counts: &HashMap<u32, usize>,
    enforce_hard_cap: bool,
) -> Option<usize> {
    let mut max_tier = 0usize;
    for asn in crate::network::asn::extract_public_asns(addrs) {
        let count = *asn_counts.get(&asn).unwrap_or(&0);
        if enforce_hard_cap && count >= MAX_SHARDS_PER_ASN {
            return None;
        }
        max_tier = max_tier.max(count);
    }
    Some(max_tier)
}

pub(super) fn adjust_subnet_counts(
    addrs: &[String],
    subnet_counts: &mut HashMap<SubnetPrefix, usize>,
    delta: isize,
) {
    for prefix in extract_subnet_prefixes(addrs) {
        if delta > 0 {
            *subnet_counts.entry(prefix).or_insert(0) += delta as usize;
        } else if let Some(count) = subnet_counts.get_mut(&prefix) {
            *count = count.saturating_sub((-delta) as usize);
        }
    }
}

impl Controller {
    /// Repair a single stripe (manual caller path: queues/marks `manual_requested = true`).
    pub async fn repair_stripe(&self, key: RepairKey) -> Result<RepairOutcome, ControllerError> {
        self.repair_stripe_with_mode(key, true).await
    }

    /// Background repair worker path (`manual = false`: respects repair hysteresis & cooldowns).
    pub(crate) async fn repair_stripe_for_worker(
        &self,
        key: RepairKey,
    ) -> Result<RepairOutcome, ControllerError> {
        self.repair_stripe_with_mode(key, false).await
    }

    async fn repair_stripe_with_mode(
        &self,
        key: RepairKey,
        manual: bool,
    ) -> Result<RepairOutcome, ControllerError> {
        let manifest = self.metadata_work(move |db| db.get_file(&key.file)).await?;
        let backup = self
            .metadata_work(move |db| {
                db.get_backup_intent(key.file)?.ok_or_else(|| {
                    crate::metadata::MetadataError::InvalidRecord("Backup intent missing".into())
                })
            })
            .await?;
        if backup.file_version_id != key.version {
            return Err(ControllerError::Identity("Backup version mismatch".into()));
        }

        let config = self.config.active().repair;
        if !config.enabled {
            return Ok(RepairOutcome::DeferredLocalPressure);
        }

        let admission = match self
            .db
            .repair_runtime
            .try_admit(key, config.max_concurrent_jobs)
        {
            Some(a) => a,
            None => {
                tracing::debug!(?key, "Repair admission busy or file already repairing");
                return Ok(RepairOutcome::DeferredLocalPressure);
            }
        };

        let now = crate::common::time::unix_timestamp()?;
        let policy = config.policy.clone();
        let job = if manual {
            self.metadata_work(move |db| db.request_manual_repair(key, now, &policy))
                .await?
        } else {
            let Some(existing_job) = self.metadata_work(move |db| db.repair_job(key)).await? else {
                return Ok(RepairOutcome::AlreadyHealthy);
            };
            existing_job
        };

        let repair_cfg = config.clone();
        let claim_guard = admission.clone();
        let Some(claim) = self
            .metadata_work(move |db| db.claim_repair(&job, &claim_guard, now, &repair_cfg))
            .await?
        else {
            return Ok(RepairOutcome::DeferredLocalPressure);
        };

        let ctx = StripeRepairCtx {
            key,
            manifest: &manifest,
            backup: &backup,
            config: &config,
            admission: admission.clone(),
            claim: &claim,
        };
        let res = self.repair_stripe_inner(&ctx).await;
        match &res {
            Ok(RepairOutcome::Repaired(_)) => {}
            Ok(RepairOutcome::AlreadyHealthy) => {
                let policy = config.policy.clone();
                let c = claim.clone();
                let cg = admission.clone();
                let done_now = crate::common::time::unix_timestamp().unwrap_or(now);
                self.invalidate_file_durability(key.file);
                let durability = self.durability.clone();
                let touched: HashSet<uuid::Uuid> = std::iter::once(key.file).collect();
                let _ = self
                    .metadata_work(move |db| {
                        let _ = db.complete_healthy_repair_claim(&c, &cg, done_now, &policy);
                        let empty: HashSet<PlacementId> = HashSet::new();
                        crate::sentinel::audits::reconcile_verified_file_health_with_db(
                            db,
                            Some(&durability),
                            done_now,
                            &touched,
                            &empty,
                            &empty,
                        );
                        Ok(())
                    })
                    .await;
            }
            Ok(RepairOutcome::DeferredLocalPressure) => {
                let policy = config.policy.clone();
                let c = claim.clone();
                let cg = admission.clone();
                let fail_now = crate::common::time::unix_timestamp().unwrap_or(now);
                let _ = self
                    .metadata_work(move |db| {
                        db.retry_repair_claim(&c, &cg, fail_now, false, &policy)
                    })
                    .await;
            }
            Err(err) => {
                let policy = config.policy.clone();
                let c = claim.clone();
                let cg = admission.clone();
                let remote_failure = is_remote_repair_failure(err);
                let insufficient_credit = matches!(
                    err,
                    ControllerError::Network(NetworkError::PlacementRejected(
                        RemoteError::InsufficientCredit
                    ))
                );
                let fail_now = crate::common::time::unix_timestamp().unwrap_or(now);
                let _ = self
                    .metadata_work(move |db| {
                        db.retry_repair_claim_with_credit_backoff(
                            &c,
                            &cg,
                            fail_now,
                            remote_failure,
                            insufficient_credit,
                            &policy,
                        )
                    })
                    .await;
            }
        }
        res
    }

    async fn repair_stripe_inner(
        &self,
        ctx: &StripeRepairCtx<'_>,
    ) -> Result<RepairOutcome, ControllerError> {
        let assessment = self.probe_and_assess_stripe(ctx).await?;
        if assessment.at_target {
            return Ok(RepairOutcome::AlreadyHealthy);
        }

        let local_sources = self
            .resolve_local_recovery_sources(ctx, &assessment)
            .await?;

        let batch = match self
            .prepare_stripe_repair_plan(ctx, &assessment, local_sources.local_verified_indices)
            .await?
        {
            PreparePlanStep::Ready(batch) => *batch,
            PreparePlanStep::EarlyReturn(outcome) => return Ok(outcome),
        };

        let shards = self
            .encode_stripe_shards_for_repair(ctx, local_sources.pre_encoded_local_shards)
            .await?;

        self.upload_and_commit_repair_replacements(ctx, &assessment, batch, &shards)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_SHARDS_PER_PUBLIC_SUBNET, NetworkError, RemoteError, SubnetPrefix, host_subnet_tier,
        is_repair_store_failover_error, select_repair_shard_indices,
    };
    use std::collections::{HashMap, HashSet};

    #[test]
    fn repair_store_failover_covers_per_host_rejections_but_keeps_local_contention_fatal() {
        for code in [
            RemoteError::BootstrapOnly,
            RemoteError::InsufficientCredit,
            RemoteError::QuotaExceeded,
            RemoteError::DiskFull,
            RemoteError::Unauthorized,
            RemoteError::Internal,
            RemoteError::ResourceUnavailable,
        ] {
            assert!(
                is_repair_store_failover_error(&NetworkError::PlacementRejected(code)),
                "remote {code:?} must trigger per-peer repair failover"
            );
        }

        for fatal in [
            NetworkError::ResourceUnavailable,
            NetworkError::PlacementAuthenticationFailed,
            NetworkError::CorruptedPlacement,
            NetworkError::ChannelClosed,
            NetworkError::Shutdown(crate::workers::ShutdownError { pending: 1 }),
        ] {
            assert!(
                !is_repair_store_failover_error(&fatal),
                "local/auth/corruption error must remain fatal during repair store"
            );
        }
    }

    #[test]
    fn host_subnet_tier_allows_overflow_in_degraded_alpha_and_enforces_hard_cap_in_strict_mode() {
        let public_addr = vec!["/ip4/203.0.113.10/udp/9010/quic-v1".to_string()];
        let prefix = SubnetPrefix::V4([203, 0, 113]);
        let mut counts = HashMap::new();
        counts.insert(prefix, MAX_SHARDS_PER_PUBLIC_SUBNET);

        // Strict IndependentHosts (`allow_subnet_overflow = false`) rejects saturated /24.
        assert_eq!(host_subnet_tier(&public_addr, &counts, false, false), None);

        // DegradedAlpha (`allow_subnet_overflow = true`) ranks saturated /24 as overflow tier
        // instead of dropping surviving healthy hosts.
        assert_eq!(
            host_subnet_tier(&public_addr, &counts, false, true),
            Some(MAX_SHARDS_PER_PUBLIC_SUBNET)
        );
        counts.insert(prefix, MAX_SHARDS_PER_PUBLIC_SUBNET + 2);
        assert_eq!(
            host_subnet_tier(&public_addr, &counts, false, true),
            Some(MAX_SHARDS_PER_PUBLIC_SUBNET + 2)
        );
    }

    #[test]
    fn partial_repair_selects_min_of_missing_and_available_candidates() {
        let failed: HashSet<u16> = [11, 2, 7, 13, 0, 5].into_iter().collect();

        // 5 available hosts for 6 missing shards -> heals 5 deterministically, leaves 1 queued.
        let (planned, remaining) = select_repair_shard_indices(&failed, 5);
        assert_eq!(planned, vec![0, 2, 5, 7, 11]);
        assert_eq!(remaining, HashSet::from([13]));

        // Full candidate availability -> heals all 6, leaves none.
        let (planned_full, remaining_full) = select_repair_shard_indices(&failed, 6);
        assert_eq!(planned_full, vec![0, 2, 5, 7, 11, 13]);
        assert!(remaining_full.is_empty());

        // Zero candidates -> plans none, leaves all 6.
        let (planned_none, remaining_none) = select_repair_shard_indices(&failed, 0);
        assert!(planned_none.is_empty());
        assert_eq!(remaining_none, failed);
    }
}
