//! Placement-based repair engine.
//!
//! Restores degraded stripes using 8 verified surviving pieces, re-encodes
//! missing shards on Rayon CPU, stores them to fresh receiver-sealed hosts,
//! and atomically supersedes old placements in redb metadata schema 10.

use std::collections::HashSet;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::config::{REPAIR_THRESHOLD, TOTAL_SHARDS};
use crate::controller::{Controller, error::ControllerError};
use crate::metadata::repair_plans::{RepairPlan, RepairReplacement, ReplacementOutcome};
use crate::metadata::repair_policy::RepairKey;
use crate::metadata::repair_records::{PlacementObservation, ProbeOutcome, RepairClaim};
use crate::metadata::{
    BackupPolicy, JournalEntry, JournalKind, JournalState, PlacementHost, PlacementId,
    PlacementRecord, PlacementState,
};
use crate::vault;

pub(crate) mod execute;
mod phases;
mod worker;

pub use execute::RepairOutcome;

#[derive(Debug, Clone, Default)]
pub struct RepairResult {
    pub file_id: Uuid,
    pub chunks_repaired: usize,
    pub shards_regenerated: usize,
    pub new_peer_assignments: usize,
    pub excluded_peers: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditFileResult {
    pub file_id: Uuid,
    pub placements_audited: usize,
    pub placements_passed: usize,
    pub placements_failed: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileHealth {
    Healthy,
    Degraded {
        min_shards: usize,
        degraded_chunks: usize,
    },
    Critical {
        min_shards: usize,
        worst_chunk: u32,
    },
}

impl Controller {
    /// Repair a file by reconstructing missing shards for all degraded stripes.
    pub async fn repair_file(&self, file_id: Uuid) -> Result<RepairResult, ControllerError> {
        let manifest = self
            .metadata_work(move |db| db.get_storage_manifest(file_id))
            .await?;
        let storage_id = manifest.id;
        let backup = self
            .metadata_work(move |db| {
                db.get_backup_intent(storage_id)?.ok_or_else(|| {
                    crate::metadata::MetadataError::InvalidRecord("Backup intent missing".into())
                })
            })
            .await?;
        let stripe_count = manifest.profile.stripe_count(manifest.size)?;
        let mut repair_keys = Vec::with_capacity(stripe_count as usize);
        for stripe in 0..stripe_count {
            repair_keys.push(RepairKey {
                file: storage_id,
                version: backup.file_version_id,
                stripe,
            });
        }

        let mut result = RepairResult {
            file_id,
            chunks_repaired: 0,
            shards_regenerated: 0,
            new_peer_assignments: 0,
            excluded_peers: Vec::new(),
        };

        let mut any_already_healthy = false;
        for key in repair_keys {
            match self.repair_stripe(key).await {
                Ok(RepairOutcome::Repaired(published)) => {
                    result.chunks_repaired += 1;
                    result.shards_regenerated += published;
                    result.new_peer_assignments += published;
                }
                Ok(RepairOutcome::AlreadyHealthy) => {
                    any_already_healthy = true;
                }
                Ok(RepairOutcome::DeferredLocalPressure) => {}
                Err(
                    ControllerError::InsufficientPeers { .. }
                    | ControllerError::InsufficientPeersWithBreakdown { .. },
                ) => {
                    tracing::warn!(?key, "Insufficient peers to repair stripe");
                }
                Err(e) => return Err(e),
            }
        }

        if result.shards_regenerated > 0 {
            self.invalidate_file_durability(file_id);
            self.mark_capsule_dirty();
            self.trigger_post_repair_verification(
                file_id,
                manifest.storage.source_size(manifest.size),
            );
        } else if any_already_healthy {
            self.invalidate_file_durability(file_id);
            let durability = self.durability.clone();
            let now = crate::common::time::unix_timestamp().unwrap_or(0);
            let touched: HashSet<Uuid> = std::iter::once(file_id).collect();
            let _ = self
                .metadata_work(move |db| {
                    let empty: HashSet<PlacementId> = HashSet::new();
                    crate::sentinel::audits::reconcile_verified_file_health_with_db(
                        db,
                        Some(&durability),
                        now,
                        &touched,
                        &empty,
                        &empty,
                    );
                    Ok(())
                })
                .await;
        }
        Ok(result)
    }

    /// Get the health status of a file.
    pub async fn get_file_health(&self, file_id: &Uuid) -> Result<FileHealth, ControllerError> {
        let id = *file_id;
        let manifest = self.metadata_work(move |db| db.get_file(&id)).await?;
        let durability = self.file_durability(&manifest);
        match durability.state {
            crate::controller::durability::DurabilityState::Durable => Ok(FileHealth::Healthy),
            crate::controller::durability::DurabilityState::Degraded => Ok(FileHealth::Degraded {
                min_shards: durability.min_reachable_shards.unwrap_or(8) as usize,
                degraded_chunks: 1,
            }),
            crate::controller::durability::DurabilityState::Unavailable => {
                Ok(FileHealth::Critical {
                    min_shards: durability.min_reachable_shards.unwrap_or(0) as usize,
                    worst_chunk: 0,
                })
            }
            crate::controller::durability::DurabilityState::Unknown => Ok(FileHealth::Degraded {
                min_shards: durability.min_reachable_shards.unwrap_or(8) as usize,
                degraded_chunks: 1,
            }),
        }
    }

    /// Audit all committed placements of a file by sending Merkle block challenges.
    pub async fn audit_file(&self, file_id: Uuid) -> Result<AuditFileResult, ControllerError> {
        let manifest = self
            .metadata_work(move |db| db.get_storage_manifest(file_id))
            .await?;
        let storage_id = manifest.id;
        let backup = self
            .metadata_work(move |db| {
                db.get_backup_intent(storage_id)?.ok_or_else(|| {
                    crate::metadata::MetadataError::InvalidRecord("Backup intent missing".into())
                })
            })
            .await?;
        let stripe_count = manifest.profile.stripe_count(manifest.size)?;
        let mut total_audited = 0;
        let mut total_passed = 0;
        let mut total_failed = 0;
        let mut minimum = crate::config::TOTAL_SHARDS;
        let mut independent = crate::config::TOTAL_SHARDS;
        let mut present_shards = 0usize;
        let mut peer_tallies: std::collections::HashMap<Vec<u8>, (u64, u64, u64)> =
            std::collections::HashMap::new();
        let mut healthy_stripes: Vec<(RepairKey, Vec<PlacementObservation>)> = Vec::new();

        for chunk in 0..stripe_count {
            let version = backup.file_version_id;
            let rows = self
                .metadata_work(move |db| db.placements_for_chunk(storage_id, version, chunk as u64))
                .await?;
            let mut graph = vec![Vec::new(); crate::config::TOTAL_SHARDS];
            let mut chunk_committed = 0usize;
            let mut chunk_observations = Vec::new();
            for (journal, row) in rows {
                if journal.state != crate::metadata::JournalState::Committed
                    || row.state != crate::metadata::PlacementState::Committed
                {
                    continue;
                }
                chunk_committed += 1;
                let Some(receipt) = &row.receipt else {
                    continue;
                };
                total_audited += 1;
                let mut passed = false;
                let mut unreachable_only = false;
                for attempt in 0..3 {
                    let client = match self.owner_transfers.client(&row).await {
                        Ok(c) => c,
                        Err(err) => {
                            unreachable_only = matches!(
                                err,
                                ControllerError::Network(
                                    crate::network::NetworkError::PeerUnreachable(_)
                                        | crate::network::NetworkError::ResourceUnavailable
                                        | crate::network::NetworkError::ChannelClosed
                                )
                            );
                            if attempt < 2 {
                                tokio::time::sleep(std::time::Duration::from_millis(150)).await;
                            }
                            continue;
                        }
                    };
                    match client.audit(receipt).await {
                        Ok(()) => {
                            passed = true;
                            unreachable_only = false;
                            break;
                        }
                        Err(crate::network::NetworkError::CorruptedPlacement)
                        | Err(crate::network::NetworkError::PlacementAuthenticationFailed) => {
                            unreachable_only = false;
                            break;
                        }
                        Err(err) => {
                            unreachable_only = matches!(
                                err,
                                crate::network::NetworkError::PeerUnreachable(_)
                                    | crate::network::NetworkError::ResourceUnavailable
                                    | crate::network::NetworkError::ChannelClosed
                                    | crate::network::NetworkError::PlacementRejected(
                                        crate::network::protocol::RemoteError::ResourceUnavailable
                                            | crate::network::protocol::RemoteError::Internal
                                    )
                            );
                            if attempt < 2 {
                                tokio::time::sleep(std::time::Duration::from_millis(150)).await;
                            }
                        }
                    }
                }
                if passed {
                    total_passed += 1;
                    chunk_observations.push(PlacementObservation {
                        placement: row.clone(),
                        outcome: ProbeOutcome::VerifiedAudit,
                        observed_at: crate::common::time::unix_timestamp().unwrap_or(0),
                    });
                    if let Some(host) = &row.host {
                        if let Some(slot) = graph.get_mut(row.shard_index as usize) {
                            slot.push(host.account_id);
                        }
                        peer_tallies
                            .entry(host.device_peer_id.clone())
                            .or_insert((0, 0, 0))
                            .0 += 1;
                    }
                } else {
                    total_failed += 1;
                    if let Some(host) = &row.host {
                        let entry = peer_tallies
                            .entry(host.device_peer_id.clone())
                            .or_insert((0, 0, 0));
                        if unreachable_only {
                            entry.2 += 1;
                        } else {
                            entry.1 += 1;
                        }
                    }
                }
            }
            let chunk_present = graph.iter().filter(|hosts| !hosts.is_empty()).count();
            let chunk_independent = crate::metadata::independent_shard_hosts(&graph);
            present_shards += chunk_present;
            minimum = minimum.min(chunk_present);
            independent = independent.min(chunk_independent);
            if chunk_committed > 0
                && chunk_observations.len() == chunk_committed
                && chunk_present >= crate::config::TOTAL_SHARDS
                && (backup.policy != BackupPolicy::IndependentHosts
                    || chunk_independent >= crate::config::TOTAL_SHARDS)
            {
                healthy_stripes.push((
                    RepairKey {
                        file: storage_id,
                        version,
                        stripe: chunk,
                    },
                    chunk_observations,
                ));
            }
        }
        let observed_at = crate::common::time::unix_timestamp().unwrap_or(0);
        let repair_policy = self.config.active().repair.policy.clone();
        if !peer_tallies.is_empty() || !healthy_stripes.is_empty() {
            let _ = self
                .metadata_work(move |db| {
                    for (peer_bytes, (pass, fail, unreach)) in peer_tallies {
                        db.record_outbound_audit_batch(
                            &peer_bytes,
                            pass,
                            fail,
                            0,
                            0,
                            unreach,
                            observed_at,
                        )?;
                    }
                    for (key, observations) in healthy_stripes {
                        if let Err(err) = db.reconcile_healthy_stripe_from_audit(
                            key,
                            &observations,
                            observed_at,
                            &repair_policy,
                        ) {
                            tracing::warn!(
                                file_id = %key.file,
                                stripe = key.stripe,
                                error = %err,
                                "failed to reconcile verified healthy stripe from manual audit"
                            );
                        }
                    }
                    Ok(())
                })
                .await;
        }

        let facts = crate::controller::durability::DurabilityFacts::observed(
            manifest.storage.source_size(manifest.size),
            manifest.profile,
            backup.policy,
            present_shards,
            if stripe_count == 0 { 0 } else { minimum },
            if stripe_count == 0 { 0 } else { independent },
            observed_at,
        );
        self.record_verified_durability(file_id, facts.clone());
        let _ = self
            .metadata_work(move |db| {
                if let Ok(health) = db.compute_file_health(&file_id) {
                    let _ = db.put_file_health(&file_id, &health);
                }
                Ok(())
            })
            .await;
        Ok(AuditFileResult {
            file_id,
            placements_audited: total_audited,
            placements_passed: total_passed,
            placements_failed: total_failed,
        })
    }
}
