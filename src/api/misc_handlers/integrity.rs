//! Integrity & auto-heal visibility API handlers (`GET /api/v1/integrity`).

use std::collections::HashMap;
use std::sync::Arc;

use axum::{extract::State, http::StatusCode, response::Json};
use libp2p::PeerId;
use uuid::Uuid;

use crate::api::error::ApiError;
use crate::api::state::ApiState;
use crate::api::types::{
    ActiveRepairEntry, DegradedFileEntry, ExpiringHostEntry, IntegrityResponse, ProblemPeerEntry,
    RepairHistoryEntry,
};
use crate::controller::durability::DurabilityState;
use crate::metadata::repair_plans::ReplacementOutcome;
use crate::metadata::repair_policy::RepairCondition;
use crate::metadata::{BanReason, FileStorage, RiskLevel};

const MAX_ACTIVE_REPAIRS: usize = 100;
const MAX_RECENT_REPAIRS: usize = 50;
/// Warn about hosts expected to delete our starter pieces within this many days.
const STARTER_EXPIRY_WARNING_DAYS: u64 = 30;

fn format_condition(condition: RepairCondition) -> &'static str {
    match condition {
        RepairCondition::Healthy => "healthy",
        RepairCondition::Watch => "watch",
        RepairCondition::Urgent => "urgent",
        RepairCondition::Critical => "critical",
    }
}

fn format_ban_reason(ban: BanReason, now: u64) -> Option<String> {
    match ban {
        BanReason::None => None,
        BanReason::SoftBan { score } => Some(format!("Soft-banned (score: {})", score)),
        BanReason::HardBan { until } => {
            let remaining = until.saturating_sub(now) / 3600;
            Some(format!("Hard-banned ({}h remaining)", remaining))
        }
        BanReason::OfflineFresh {
            hours_offline,
            is_hard,
        } => Some(format!(
            "Offline {} ban (fresh peer, {}h offline)",
            if is_hard { "HARD" } else { "soft" },
            hours_offline
        )),
        BanReason::OfflineMature {
            hours_offline,
            is_hard,
        } => Some(format!(
            "Offline {} ban (mature peer, {}h offline)",
            if is_hard { "HARD" } else { "soft" },
            hours_offline
        )),
    }
}

/// GET /api/v1/integrity - Active degraded files, repair queue, persisted repair history,
/// peers with audit failures or bans, and bounded in-memory daemon integrity events.
pub async fn get_integrity(
    State(state): State<Arc<ApiState>>,
) -> Result<Json<IntegrityResponse>, ApiError> {
    let db = state.db.clone();
    let controller = state.controller.read().await.clone();

    let response = state
        .workers
        .spawn_blocking(
            move || -> Result<IntegrityResponse, crate::metadata::MetadataError> {
                let now = crate::common::time::unix_timestamp().unwrap_or(0);
                let files = db.list_files()?;
                let mut file_names: HashMap<Uuid, String> = HashMap::with_capacity(files.len());
                let mut degraded_files = Vec::new();
                let mut pack_cache = HashMap::new();

                for manifest in files {
                    if manifest.storage == FileStorage::PackData {
                        continue;
                    }
                    file_names.insert(manifest.id, manifest.name.clone());
                    if let Some(ctrl) = controller.as_ref() {
                        let facts =
                            ctrl.file_durability_passive_cached(&manifest, Some(&mut pack_cache));
                        if matches!(
                            facts.state,
                            DurabilityState::Degraded | DurabilityState::Unavailable
                        ) && !facts.is_intentional_small_swarm()
                        {
                            let health_status = match facts.state {
                                DurabilityState::Unavailable => "critical",
                                DurabilityState::Degraded => "at_risk",
                                DurabilityState::Durable => "healthy",
                                DurabilityState::Unknown => "unknown",
                            };
                            degraded_files.push(DegradedFileEntry {
                                file_id: manifest.id.to_string(),
                                file_name: manifest.name,
                                size_bytes: manifest.size,
                                health_status: health_status.to_string(),
                                healthy_shards: facts.reachable_shards.unwrap_or(0),
                                total_shards: facts.total_shards as usize,
                                reason: Some(facts.reason),
                            });
                        }
                    }
                }
                degraded_files.sort_by(|a, b| {
                    a.healthy_shards
                        .cmp(&b.healthy_shards)
                        .then_with(|| a.file_name.cmp(&b.file_name))
                });

                let active_repairs: Vec<ActiveRepairEntry> = db
                    .list_repair_jobs(MAX_ACTIVE_REPAIRS)?
                    .into_iter()
                    .map(|(job, stripe_state)| {
                        let condition = if job.manual_requested
                            && stripe_state.as_ref().and_then(|s| s.condition).is_none()
                        {
                            "queued"
                        } else {
                            format_condition(job.condition)
                        };
                        ActiveRepairEntry {
                            file_id: job.key.file.to_string(),
                            file_name: file_names.get(&job.key.file).cloned(),
                            stripe: job.key.stripe,
                            condition: condition.to_string(),
                            manual_requested: job.manual_requested,
                            due_at: job.due_at,
                            failed_attempts: stripe_state.as_ref().map_or(0, |s| s.failed_attempts),
                            retry_at: stripe_state.as_ref().map_or(0, |s| s.retry_at),
                        }
                    })
                    .collect();

                let recent_repairs: Vec<RepairHistoryEntry> = db
                    .list_recent_repair_plans(MAX_RECENT_REPAIRS)?
                    .into_iter()
                    .map(|plan| {
                        let published_shards = plan
                            .replacements
                            .iter()
                            .filter(|r| r.outcome == ReplacementOutcome::Published)
                            .count();
                        let abandoned_shards = plan
                            .replacements
                            .iter()
                            .filter(|r| r.outcome == ReplacementOutcome::Abandoned)
                            .count();
                        RepairHistoryEntry {
                            plan_id: plan.id.to_string(),
                            file_id: plan.key.file.to_string(),
                            file_name: file_names.get(&plan.key.file).cloned(),
                            stripe: plan.key.stripe,
                            published_shards,
                            abandoned_shards,
                            total_shards: plan.replacements.len(),
                            created_at: plan.created_at,
                            updated_at: plan.updated_at,
                        }
                    })
                    .collect();

                let per_peer = db.list_remote_hosts_placement_summary()?;
                let mut problem_peers = Vec::new();
                for (peer_id_bytes, (shards_hosted, _bytes_hosted)) in per_peer {
                    let stats = db.get_peer(&peer_id_bytes)?.unwrap_or_default();
                    let ban_reason = format_ban_reason(stats.ban_state(now), now);
                    let total_audit_failures = stats
                        .merkle_audits_fail
                        .saturating_add(stats.full_fetch_audits_fail);
                    if total_audit_failures == 0 && ban_reason.is_none() && stats.score >= 0 {
                        continue;
                    }
                    let peer_id = match PeerId::from_bytes(&peer_id_bytes) {
                        Ok(id) => id.to_string(),
                        Err(_) => format!("hex:{}", hex::encode(&peer_id_bytes)),
                    };
                    let risk_level = match stats.risk_level() {
                        RiskLevel::Intern => "Intern",
                        RiskLevel::Tenured => "Tenured",
                        RiskLevel::Suspect => "Suspect",
                    };
                    problem_peers.push(ProblemPeerEntry {
                        peer_id,
                        shards_hosted,
                        score: stats.score,
                        risk_level: risk_level.to_string(),
                        merkle_audits_fail: stats.merkle_audits_fail,
                        full_fetch_audits_fail: stats.full_fetch_audits_fail,
                        last_seen: stats.last_seen,
                        ban_reason,
                    });
                }
                problem_peers.sort_by(|a, b| {
                    a.score.cmp(&b.score).then_with(|| {
                        (b.merkle_audits_fail + b.full_fetch_audits_fail)
                            .cmp(&(a.merkle_audits_fail + a.full_fetch_audits_fail))
                    })
                });

                let mut expiring_hosts: Vec<ExpiringHostEntry> = db
                    .list_bilateral_ledgers()?
                    .into_iter()
                    .filter_map(|ledger| {
                        let days_left = ledger
                            .starter_expiry_estimate_secs(now)?
                            .div_ceil(crate::common::time::SECONDS_PER_DAY);
                        (days_left <= STARTER_EXPIRY_WARNING_DAYS).then(|| ExpiringHostEntry {
                            account_id: ledger.remote_account.to_string(),
                            bytes_stored: ledger.bytes_stored_by_peer,
                            days_left,
                        })
                    })
                    .collect();
                expiring_hosts.sort_by_key(|host| host.days_left);

                let recent_events =
                    crate::metrics::recent_incidents(crate::metrics::MAX_DAEMON_INCIDENTS);

                Ok(IntegrityResponse {
                    degraded_files,
                    active_repairs,
                    recent_repairs,
                    problem_peers,
                    expiring_hosts,
                    recent_events,
                })
            },
        )
        .await
        .map_err(|e| {
            ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "integrity_worker")
        })?
        .map_err(|e| ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "integrity"))?;

    Ok(Json(response))
}

/// POST /api/v1/integrity/clear-events - Clears the in-memory recent integrity event ring buffer.
pub async fn clear_integrity_events() -> Json<serde_json::Value> {
    crate::metrics::clear_incidents();
    Json(serde_json::json!({ "status": "cleared" }))
}
