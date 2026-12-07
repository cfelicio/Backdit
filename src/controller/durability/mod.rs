//! Live owner verification, distinct from historical receipts and peer liveness.
//! The bounded cache is process-local: restart, expiry and incomplete observations
//! report unknown. Full Get/hash verification is the baseline until Merkle audits.
use crate::controller::{Controller, ControllerError};
use crate::metadata::{BackupPolicy, JournalState, PlacementState, independent_shard_hosts};
use futures::{StreamExt, stream};
use serde::Serialize;
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};
use uuid::Uuid;

const MAX_VERIFIED_FILES: usize = 16_384;
const MAX_OBSERVATIONS: usize = 2;
pub(super) const FRESH_FOR: Duration =
    Duration::from_secs(crate::sentinel::HEALTH_CHECK_INTERVAL_SECS);
pub(super) const RETRY_AFTER: Duration = Duration::from_secs(5);
pub(super) const OBSERVATION_DEADLINE: Duration = Duration::from_secs(180);

mod probe;
#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DurabilityState {
    Unknown,
    Durable,
    Degraded,
    Unavailable,
}

#[derive(Clone, Debug, Serialize)]
pub struct DurabilityFacts {
    pub state: DurabilityState,
    pub reconstructable: Option<bool>,
    pub durable: Option<bool>,
    pub degraded: Option<bool>,
    pub min_reachable_shards: Option<u8>,
    pub min_independent_hosts: Option<u8>,
    pub reachable_shards: Option<usize>,
    pub total_chunks: u64,
    pub total_shards: u64,
    pub observed_at: Option<u64>,
    pub valid_for_secs: u64,
    pub policy: Option<&'static str>,
    pub reason: String,
}
impl DurabilityFacts {
    pub(crate) fn unknown(
        size: u64,
        profile: crate::metadata::StripeProfile,
        observed_at: Option<u64>,
    ) -> Self {
        let total_chunks = profile.stripe_count(size).map(u64::from).unwrap_or(0);
        Self {
            state: DurabilityState::Unknown,
            reconstructable: None, durable: None, degraded: None,
            min_reachable_shards: None, min_independent_hosts: None,
            reachable_shards: None,
            total_chunks, total_shards: total_chunks * crate::config::TOTAL_SHARDS as u64,
            observed_at, valid_for_secs: FRESH_FOR.as_secs(), policy: None,
            reason: "Current restore availability has not been verified; historical receipts are not a live check".into(),
        }
    }
    pub(crate) fn observed(
        size: u64,
        profile: crate::metadata::StripeProfile,
        policy: BackupPolicy,
        shards: usize,
        minimum: usize,
        domains: usize,
        at: u64,
    ) -> Self {
        let mut facts = Self::unknown(size, profile, Some(at));
        let empty = facts.total_chunks == 0;
        let reconstructable = empty || minimum >= crate::config::REPAIR_THRESHOLD;
        let durable = empty || domains == crate::config::TOTAL_SHARDS;
        facts.state = if durable {
            DurabilityState::Durable
        } else if reconstructable {
            DurabilityState::Degraded
        } else {
            DurabilityState::Unavailable
        };
        facts.reconstructable = Some(reconstructable);
        facts.durable = Some(durable);
        facts.degraded = Some(reconstructable && !durable);
        facts.min_reachable_shards = Some(if empty { 0 } else { minimum as u8 });
        facts.min_independent_hosts = Some(if empty { 0 } else { domains as u8 });
        facts.reachable_shards = Some(shards);
        facts.policy = Some(match policy {
            BackupPolicy::IndependentHosts => "independent_hosts",
            BackupPolicy::DegradedPrivate => "degraded_private",
            BackupPolicy::DegradedAlpha => "degraded_alpha",
        });
        facts.reason = if empty {
            "Empty file: no remote data shards are required".into()
        } else if durable {
            "All stripes were verified on 14 independent host accounts; account diversity does not prove physical topology diversity".into()
        } else if minimum >= crate::config::TOTAL_SHARDS && policy == BackupPolicy::DegradedPrivate
        {
            format!(
                "All {minimum}/14 pieces verified across {domains} private hosts (fewer than 14 distinct hosts configured)."
            )
        } else if minimum >= crate::config::TOTAL_SHARDS && policy == BackupPolicy::DegradedAlpha {
            format!(
                "All {minimum}/14 pieces verified across {domains} hosts (alpha small-swarm mode). Background diversity rebalance will spread shards as more peers join."
            )
        } else if reconstructable {
            format!(
                "Safe to restore: {minimum}/14 pieces verified across {domains} hosts (requires 8). Sentinel repair is queued to restore full 14/14 redundancy."
            )
        } else {
            format!(
                "Only {minimum}/14 pieces per weakest stripe could be verified now; restore needs 8. This does not prove permanent data loss"
            )
        };
        facts
    }

    /// Returns `true` when all 14/14 shards are intact under an intentional small-swarm policy
    /// (`DegradedPrivate` or `DegradedAlpha`), so UI alarm badges and integrity error counters do
    /// not treat it as an active repair failure.
    pub(crate) fn is_intentional_small_swarm(&self) -> bool {
        self.state == DurabilityState::Degraded
            && self.min_reachable_shards.unwrap_or(0) as usize >= crate::config::TOTAL_SHARDS
            && (self.min_independent_hosts.unwrap_or(0) as usize) < crate::config::TOTAL_SHARDS
            && matches!(self.policy, Some("degraded_private" | "degraded_alpha"))
    }

    pub(crate) fn committed_unverified(
        size: u64,
        profile: crate::metadata::StripeProfile,
        policy: Option<BackupPolicy>,
        observed_at: Option<u64>,
        min_committed_shards: usize,
        min_committed_hosts: usize,
    ) -> Self {
        let mut facts = Self::unknown(size, profile, observed_at);
        facts.policy = policy.map(|p| match p {
            BackupPolicy::IndependentHosts => "independent_hosts",
            BackupPolicy::DegradedPrivate => "degraded_private",
            BackupPolicy::DegradedAlpha => "degraded_alpha",
        });
        facts.reason = if min_committed_hosts >= crate::config::TOTAL_SHARDS {
            format!(
                "Committed placements recorded ({min_committed_shards}/14 shards across {min_committed_hosts} unbanned hosts); unverified until Sentinel or manual Merkle audit"
            )
        } else if min_committed_shards >= crate::config::REPAIR_THRESHOLD {
            format!(
                "Committed placements recorded ({min_committed_shards}/14 shards across {min_committed_hosts} unbanned hosts; requires 8); unverified until Sentinel or manual Merkle audit"
            )
        } else {
            format!(
                "Locally unbanned committed placements ({min_committed_shards}/14 shards across {min_committed_hosts} hosts); manual Merkle audit or repair required"
            )
        };
        facts
    }
}
pub(super) struct Entry {
    pub(super) token: Uuid,
    pub(super) facts: DurabilityFacts,
    pub(super) expires: Instant,
    pub(super) retry_at: Instant,
    pub(super) refreshing: bool,
}
#[derive(Default)]
pub(super) struct Cache {
    pub(super) entries: HashMap<Uuid, Entry>,
    pub(super) active: usize,
}
pub(super) struct ObservationGuard {
    pub(super) monitor: std::sync::Arc<DurabilityMonitor>,
    pub(super) file: Uuid,
    pub(super) token: Uuid,
}
impl Drop for ObservationGuard {
    fn drop(&mut self) {
        let mut cache = self.monitor.cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.active = cache.active.saturating_sub(1);
        if let Some(entry) = cache.entries.get_mut(&self.file)
            && entry.token == self.token
        {
            entry.refreshing = false;
            entry.retry_at = Instant::now() + RETRY_AFTER;
        }
    }
}
#[derive(Default)]
pub struct DurabilityMonitor {
    pub(super) cache: Mutex<Cache>,
}

impl DurabilityMonitor {
    pub(crate) fn record_verified(
        &self,
        db: &crate::metadata::MetadataDb,
        file: Uuid,
        facts: DurabilityFacts,
    ) {
        let now = Instant::now();
        {
            let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            if !cache.entries.contains_key(&file) && cache.entries.len() >= MAX_VERIFIED_FILES {
                let oldest = cache
                    .entries
                    .iter()
                    .filter(|(_, e)| !e.refreshing)
                    .min_by_key(|(_, e)| e.expires)
                    .map(|(id, _)| *id);
                if let Some(id) = oldest {
                    cache.entries.remove(&id);
                }
            }
            let expires = if facts.state == DurabilityState::Unknown {
                now
            } else {
                now + FRESH_FOR
            };
            cache.entries.insert(
                file,
                Entry {
                    token: Uuid::new_v4(),
                    facts,
                    expires,
                    retry_at: now + RETRY_AFTER,
                    refreshing: false,
                },
            );
        }
        db.bump_summary_epoch();
    }

    pub(crate) fn has_fresh_verified(&self, file: &Uuid) -> bool {
        let now = Instant::now();
        let cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        cache
            .entries
            .get(file)
            .is_some_and(|e| e.expires > now && e.facts.state != DurabilityState::Unknown)
    }

    #[cfg(test)]
    pub(crate) fn cached_facts_for_test(&self, file: &Uuid) -> Option<DurabilityFacts> {
        let cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.entries.get(file).map(|e| e.facts.clone())
    }
}
impl Controller {
    pub(crate) fn routine_audits_allowed(&self) -> bool {
        let bw_cfg = self.config.active().bandwidth;
        if bw_cfg.metered_mode {
            return false;
        }
        match &self.bandwidth {
            Some(bw) => bw.tracker().is_transfer_admissible(
                crate::bandwidth::TrafficClass::RoutineMaintenance,
                &bw_cfg,
                0,
            ),
            None => true,
        }
    }

    /// Passive durability state projection for API polling (`/status`, `/files`, `/files/{id}`).
    /// Never triggers outbound P2P Merkle audits and never uses peer `last_seen` alone to claim `Durable`.
    pub fn file_durability_passive(
        &self,
        manifest: &crate::metadata::FileManifest,
    ) -> DurabilityFacts {
        self.file_durability_passive_cached(manifest, None)
    }

    /// File IDs with a live durability observation within `[now - window_secs, now]`.
    pub fn recently_audited_file_ids(
        &self,
        now: u64,
        window_secs: u64,
    ) -> std::collections::HashSet<Uuid> {
        let cutoff = now.saturating_sub(window_secs);
        let cache = self
            .durability
            .cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        cache
            .entries
            .iter()
            .filter_map(|(&id, entry)| {
                entry
                    .facts
                    .observed_at
                    .filter(|&ts| ts >= cutoff)
                    .map(|_| id)
            })
            .collect()
    }

    /// Passive durability projection with an optional per-batch `(pack_id, pack_version)` cache
    /// to avoid repeating DB lookups across many files sharing the same physical pack.
    pub fn file_durability_passive_cached(
        &self,
        manifest: &crate::metadata::FileManifest,
        pack_cache: Option<&mut HashMap<(Uuid, Uuid), (usize, usize, Option<BackupPolicy>)>>,
    ) -> DurabilityFacts {
        let file = manifest.id;
        let size = manifest.storage.source_size(manifest.size);
        let now_inst = Instant::now();

        let Ok(chunks) = manifest.profile.stripe_count(size) else {
            return DurabilityFacts::unknown(size, manifest.profile, None);
        };
        if chunks == 0 {
            let now_ts = crate::common::time::unix_timestamp().unwrap_or(0);
            return DurabilityFacts::observed(
                size,
                manifest.profile,
                BackupPolicy::IndependentHosts,
                0,
                0,
                0,
                now_ts,
            );
        }

        let prior_observed = {
            let cache = self
                .durability
                .cache
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = cache.entries.get(&file) {
                if entry.expires > now_inst && entry.facts.state != DurabilityState::Unknown {
                    return entry.facts.clone();
                }
                entry.facts.observed_at
            } else {
                None
            }
        };

        let pack_key = match manifest.storage {
            crate::metadata::FileStorage::Packed {
                pack_id,
                pack_version,
                ..
            } => Some((pack_id, pack_version)),
            _ => None,
        };
        if let (Some(key), Some(cache)) = (pack_key, pack_cache.as_deref())
            && let Some(&(min_shards, min_hosts, policy)) = cache.get(&key)
        {
            return DurabilityFacts::committed_unverified(
                size,
                manifest.profile,
                policy,
                prior_observed,
                min_shards,
                min_hosts,
            );
        }

        let now_ts = crate::common::time::unix_timestamp().unwrap_or(0);
        if let Ok((min_shards, min_hosts, policy)) =
            self.db.passive_committed_summary(manifest, now_ts)
        {
            if let (Some(key), Some(cache)) = (pack_key, pack_cache) {
                cache.insert(key, (min_shards, min_hosts, policy));
            }
            return DurabilityFacts::committed_unverified(
                size,
                manifest.profile,
                policy,
                prior_observed,
                min_shards,
                min_hosts,
            );
        }

        DurabilityFacts::unknown(size, manifest.profile, prior_observed)
    }

    /// Summarizes file durability counts in O(|observed_cache|) without scanning `TABLE_FILES`
    /// or opening per-file placement tables for uncached files.
    pub(crate) fn durability_summary_from_cache(
        &self,
        total_files: usize,
        zero_chunk_files: usize,
    ) -> (usize, usize, usize, usize, Option<String>, Option<u8>) {
        let now_inst = Instant::now();
        let mut durable_files = zero_chunk_files.min(total_files);
        let mut degraded_files = 0usize;
        let mut unavailable_files = 0usize;
        let mut weakest_file_id: Option<String> = None;
        let mut weakest_chunk_shards: Option<u8> = None;

        let mut live_observed: Vec<(Uuid, u8, DurabilityState, bool)> = Vec::new();
        {
            let cache = self
                .durability
                .cache
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for (&file_id, entry) in &cache.entries {
                if entry.expires > now_inst
                    && entry.facts.state != DurabilityState::Unknown
                    && entry.facts.total_chunks > 0
                {
                    let min_s = entry
                        .facts
                        .min_reachable_shards
                        .unwrap_or(crate::config::TOTAL_SHARDS as u8);
                    live_observed.push((
                        file_id,
                        min_s,
                        entry.facts.state,
                        entry.facts.is_intentional_small_swarm(),
                    ));
                }
            }
        }

        if !live_observed.is_empty() {
            live_observed.sort_by_key(|(id, _, _, _)| *id);
            let ids: Vec<Uuid> = live_observed.iter().map(|(id, _, _, _)| *id).collect();
            let existing = self.db.existing_file_ids(&ids).unwrap_or_default();
            for (file_id, min_s, state, intentional_small_swarm) in live_observed {
                if !existing.contains(&file_id) {
                    continue;
                }
                match state {
                    DurabilityState::Durable => durable_files += 1,
                    DurabilityState::Degraded if intentional_small_swarm => durable_files += 1,
                    DurabilityState::Degraded => degraded_files += 1,
                    DurabilityState::Unavailable => unavailable_files += 1,
                    DurabilityState::Unknown => {}
                }
                if weakest_chunk_shards.is_none_or(|prev| min_s < prev) {
                    weakest_chunk_shards = Some(min_s);
                    weakest_file_id = Some(file_id.to_string());
                }
            }
        }

        durable_files = durable_files.min(total_files);
        let classified = (durable_files + degraded_files + unavailable_files).min(total_files);
        let unknown_files = total_files.saturating_sub(classified);
        (
            durable_files,
            degraded_files,
            unavailable_files,
            unknown_files,
            weakest_file_id,
            weakest_chunk_shards,
        )
    }
}
