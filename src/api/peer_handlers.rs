//! Peer/hosting introspection API handlers.

use std::sync::Arc;

use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
};
use libp2p::PeerId;

use super::error::ApiError;
use super::state::ApiState;
use super::types::{
    BanPeerRequest, BanPeerResponse, HostedPeerInfo, HostedPeersResponse, ListPeersQuery,
    MyDataHostsResponse, RemoteHostPeerInfo,
};

/// GET /api/v1/peers/hosting
///
/// Returns peers we are currently hosting shards for.
///
/// Notes:
/// - This is *host-centric*: it shows owners of shards stored on this node.
/// - It is not possible to reliably show "your score" on other nodes without them exposing it.
pub async fn list_hosted_peers(
    State(state): State<Arc<ApiState>>,
    Query(params): Query<ListPeersQuery>,
) -> Result<Json<HostedPeersResponse>, ApiError> {
    let page = params.page.unwrap_or(1).max(1);
    let limit = params.limit.unwrap_or(50).clamp(1, 100);
    let search = params
        .search
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_lowercase());

    let sort = params
        .sort
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_lowercase());

    let filter = params
        .filter
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_lowercase())
        .unwrap_or_else(|| "all".to_string());

    let db_epoch = state.db.summary_epoch();
    let mut result = if let Some(cached) = state.summary_cache.get_hosted_peers(db_epoch) {
        (*cached).clone()
    } else {
        let epoch_token = state.summary_cache.current_epoch_token(db_epoch);
        let state_bg = state.clone();
        let built = state
            .workers
            .spawn_blocking(move || -> Result<Vec<HostedPeerInfo>, ApiError> {
                let state = state_bg;
                let now = crate::common::time::unix_timestamp().map_err(|e| {
                    ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "peer_handlers")
                })?;

                let per_owner = state.db.list_hosted_peers_summary(now).map_err(|e| {
                    ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "peer_handlers")
                })?;

                let mut result = Vec::with_capacity(per_owner.len());

                for (owner_peer_bytes, agg) in per_owner {
                    let owner_account = if owner_peer_bytes.len() == 32
                        && let Ok(acc_bytes) = <[u8; 32]>::try_from(owner_peer_bytes.as_slice())
                        && let Ok(acc) = crate::account::AccountId::from_public_key(acc_bytes)
                    {
                        Some(acc)
                    } else {
                        None
                    };
                    let account_id_str = owner_account.map(|acc| acc.to_string());
                    let bytes_stored_by_peer = owner_account
                        .and_then(|acc| state.db.get_bilateral_ledger(acc).ok().flatten())
                        .map(|l| l.bytes_stored_by_peer)
                        .unwrap_or(0);
                    let lookup_peer_bytes = if let Some(acc) = owner_account
                        && let Ok(Some(hint)) = state.db.get_partner_route_hint(acc)
                    {
                        hint.peer_id
                    } else {
                        owner_peer_bytes.clone()
                    };

                    let stats_opt = match state.db.get_peer(&lookup_peer_bytes).map_err(|e| {
                        ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "peer_handlers")
                    })? {
                        Some(s) => Some(s),
                        None if lookup_peer_bytes != owner_peer_bytes => {
                            state.db.get_peer(&owner_peer_bytes).map_err(|e| {
                                ApiError::from_source(
                                    StatusCode::INTERNAL_SERVER_ERROR,
                                    e,
                                    "peer_handlers",
                                )
                            })?
                        }
                        None => None,
                    };

                    let (has_stats, stats) = match stats_opt {
                        Some(s) => (true, s),
                        None => (false, crate::metadata::PeerStats::default()),
                    };

                    // Interaction counters are maintained directly on PeerStats.
                    let peer_id_str = match PeerId::from_bytes(&lookup_peer_bytes) {
                        Ok(id) => id.to_string(),
                        Err(_) => format!("hex:{}", hex::encode(&owner_peer_bytes)),
                    };

                    let soft_banned = stats.score < -20;
                    let hard_banned_until = stats.hard_banned_until;
                    let hard_banned_remaining_secs = hard_banned_until
                        .and_then(|until| if until > now { Some(until - now) } else { None });

                    // P3: Generate human-readable ban reason summary
                    use crate::metadata::BanReason;
                    let ban_reason = match stats.ban_state(now) {
                        BanReason::None => None,
                        BanReason::SoftBan { score } => {
                            Some(format!("Soft-banned (score: {})", score))
                        }
                        BanReason::HardBan { until } => {
                            let remaining = until.saturating_sub(now) / 3600;
                            Some(format!("Hard-banned ({} hours remaining)", remaining))
                        }
                        BanReason::OfflineFresh {
                            hours_offline,
                            is_hard,
                        } => {
                            let severity = if is_hard { "HARD" } else { "soft" };
                            Some(format!(
                                "Offline {} ban (fresh peer, {}h offline)",
                                severity, hours_offline
                            ))
                        }
                        BanReason::OfflineMature {
                            hours_offline,
                            is_hard,
                        } => {
                            let severity = if is_hard { "HARD" } else { "soft" };
                            Some(format!(
                                "Offline {} ban (mature peer, {}h offline)",
                                severity, hours_offline
                            ))
                        }
                    };

                    // Pure clients (bytes_stored_by_peer == 0) never receive outbound Sentinel audits.
                    let risk_level = if bytes_stored_by_peer == 0 {
                        "Client"
                    } else {
                        match stats.risk_level() {
                            crate::metadata::RiskLevel::Intern => "Intern",
                            crate::metadata::RiskLevel::Tenured => "Tenured",
                            crate::metadata::RiskLevel::Suspect => "Suspect",
                        }
                    };

                    result.push(HostedPeerInfo {
                        peer_id: peer_id_str,
                        account_id: account_id_str,
                        has_stats,

                        hosted_shards: agg.shards,
                        hosted_bytes: agg.bytes,
                        bytes_stored_by_peer,
                        verified_shards: agg.verified_shards,
                        verified_bytes: agg.verified_bytes,

                        // Inbound activity only (their audits of us, shards we serve to them)
                        inbound_audit_challenges_pass: stats.inbound_audit_challenges_pass,
                        inbound_audit_challenges_fail: stats.inbound_audit_challenges_fail,
                        last_inbound_audit_challenge: stats.last_inbound_audit_challenge,

                        get_served_found: stats.get_served_found,
                        get_served_not_found: stats.get_served_not_found,

                        last_shard_served: stats.last_shard_served,

                        score: stats.score,
                        successful_audits: stats.successful_audits,
                        last_seen: stats.last_seen,

                        // Issue #5: New economic/status fields
                        retention_credit_hours: stats.retention_credit,
                        is_mature: stats.is_mature(),
                        risk_level: risk_level.to_string(),

                        soft_banned,
                        hard_banned_until,
                        hard_banned_remaining_secs,
                        ban_reason,
                    });
                }
                Ok(result)
            })
            .await
            .map_err(|e| {
                ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "peer_handlers_worker")
            })??;
        state
            .summary_cache
            .put_hosted_peers(epoch_token, &state.db, built.clone());
        built
    };

    // Sort: most bytes hosted first
    match sort.as_deref() {
        Some("hosted_shards_desc") => result.sort_by_key(|a| std::cmp::Reverse(a.hosted_shards)),
        Some("last_seen_desc") => result.sort_by_key(|a| std::cmp::Reverse(a.last_seen)),
        Some("score_desc") => result.sort_by_key(|a| std::cmp::Reverse(a.score)),
        Some("peer_id_asc") => result.sort_by(|a, b| a.peer_id.cmp(&b.peer_id)),
        Some("hosted_bytes_desc") | None | Some(_) => {
            result.sort_by_key(|a| std::cmp::Reverse(a.hosted_bytes));
        }
    }

    // Optional search filter (matches PeerId or AccountId).
    if let Some(ref q) = search {
        result.retain(|p| {
            p.peer_id.to_lowercase().contains(q)
                || p.account_id
                    .as_deref()
                    .is_some_and(|a| a.to_lowercase().contains(q))
        });
    }

    // Optional filter.
    let now_secs = crate::common::time::unix_timestamp().unwrap_or(0);
    match filter.as_str() {
        "all" => {}
        "banned" => result
            .retain(|p| p.soft_banned || p.hard_banned_until.is_some_and(|until| until > now_secs)),
        "client" => result.retain(|p| p.risk_level == "Client"),
        "suspect" => result.retain(|p| p.risk_level == "Suspect"),
        "intern" => result.retain(|p| p.risk_level == "Intern"),
        "tenured" => result.retain(|p| p.risk_level == "Tenured"),
        _ => {}
    }

    let total = result.len();
    let total_pages = if total == 0 { 1 } else { total.div_ceil(limit) };

    let start = (page - 1).saturating_mul(limit);
    let peers = result.into_iter().skip(start).take(limit).collect();

    Ok(Json(HostedPeersResponse {
        peers,
        total,
        page,
        limit,
        total_pages,
    }))
}

/// GET /api/v1/peers/hosting-my-data
///
/// Returns peers that are currently hosting shards for our files.
///
/// Notes:
/// - This is *client-centric*: it shows peers storing shards we uploaded.
/// - Aggregates by peer ID from local shard location mappings.
/// - Audit stats come from our Sentinel's periodic checks of these peers.
pub async fn list_my_data_hosts(
    State(state): State<Arc<ApiState>>,
    Query(params): Query<ListPeersQuery>,
) -> Result<Json<MyDataHostsResponse>, ApiError> {
    let page = params.page.unwrap_or(1).max(1);
    let limit = params.limit.unwrap_or(50).clamp(1, 100);
    let search = params
        .search
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_lowercase());

    let sort = params
        .sort
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_lowercase());

    let filter = params
        .filter
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_lowercase())
        .unwrap_or_else(|| "all".to_string());

    let db_epoch = state.db.summary_epoch();
    let mut result = if let Some(cached) = state.summary_cache.get_my_data_hosts(db_epoch) {
        (*cached).clone()
    } else {
        let epoch_token = state.summary_cache.current_epoch_token(db_epoch);
        let state_bg = state.clone();
        let built = state
            .workers
            .spawn_blocking(move || -> Result<Vec<RemoteHostPeerInfo>, ApiError> {
                let state = state_bg;
                let now = crate::common::time::unix_timestamp().map_err(|e| {
                    ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "peer_handlers")
                })?;

                let per_peer = state
                    .db
                    .list_remote_hosts_placement_summary()
                    .map_err(|e| {
                        ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "peer_handlers")
                    })?;

                let mut result = Vec::with_capacity(per_peer.len());

                for (peer_id_bytes, (shard_count, bytes_hosted)) in per_peer {
                    let stats = state
                        .db
                        .get_peer(&peer_id_bytes)
                        .ok()
                        .flatten()
                        .unwrap_or_default();

                    let peer_id_str = match PeerId::from_bytes(&peer_id_bytes) {
                        Ok(id) => id.to_string(),
                        Err(_) => format!("hex:{}", hex::encode(&peer_id_bytes)),
                    };

                    let soft_banned = stats.score < -20;
                    let hard_banned_until = stats.hard_banned_until;

                    // Generate ban reason
                    use crate::metadata::BanReason;
                    let ban_reason = match stats.ban_state(now) {
                        BanReason::None => None,
                        BanReason::SoftBan { score } => {
                            Some(format!("Soft-banned (score: {})", score))
                        }
                        BanReason::HardBan { until } => {
                            let remaining = until.saturating_sub(now) / 3600;
                            Some(format!("Hard-banned ({} hours remaining)", remaining))
                        }
                        BanReason::OfflineFresh {
                            hours_offline,
                            is_hard,
                        } => {
                            let severity = if is_hard { "HARD" } else { "soft" };
                            Some(format!(
                                "Offline {} ban (fresh peer, {}h offline)",
                                severity, hours_offline
                            ))
                        }
                        BanReason::OfflineMature {
                            hours_offline,
                            is_hard,
                        } => {
                            let severity = if is_hard { "HARD" } else { "soft" };
                            Some(format!(
                                "Offline {} ban (mature peer, {}h offline)",
                                severity, hours_offline
                            ))
                        }
                    };

                    // Issue #79: Risk level for consistent UI.
                    let risk_level = match stats.risk_level() {
                        crate::metadata::RiskLevel::Intern => "Intern",
                        crate::metadata::RiskLevel::Tenured => "Tenured",
                        crate::metadata::RiskLevel::Suspect => "Suspect",
                    };

                    result.push(RemoteHostPeerInfo {
                        peer_id: peer_id_str,
                        shards_hosted: shard_count,
                        bytes_hosted,

                        merkle_audits_pass: stats.merkle_audits_pass,
                        merkle_audits_fail: stats.merkle_audits_fail,
                        full_fetch_audits_pass: stats.full_fetch_audits_pass,
                        full_fetch_audits_fail: stats.full_fetch_audits_fail,

                        // Issue #5: New fields for CLIENT perspective
                        last_audit_timestamp: stats.last_audit_timestamp,
                        is_mature: stats.is_mature(),

                        risk_level: risk_level.to_string(),

                        score: stats.score,
                        last_seen: stats.last_seen,

                        soft_banned,
                        hard_banned_until,
                        ban_reason,
                    });
                }
                Ok(result)
            })
            .await
            .map_err(|e| {
                ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "peer_handlers_worker")
            })??;
        state
            .summary_cache
            .put_my_data_hosts(epoch_token, &state.db, built.clone());
        built
    };

    // Sort: most shards hosted first
    match sort.as_deref() {
        Some("bytes_hosted_desc") => result.sort_by_key(|a| std::cmp::Reverse(a.bytes_hosted)),
        Some("last_seen_desc") => result.sort_by_key(|a| std::cmp::Reverse(a.last_seen)),
        Some("score_desc") => result.sort_by_key(|a| std::cmp::Reverse(a.score)),
        Some("peer_id_asc") => result.sort_by(|a, b| a.peer_id.cmp(&b.peer_id)),
        Some("shards_hosted_desc") | None | Some(_) => {
            result.sort_by_key(|a| std::cmp::Reverse(a.shards_hosted));
        }
    }

    // Optional search filter.
    if let Some(ref q) = search {
        result.retain(|p| p.peer_id.to_lowercase().contains(q));
    }

    // Optional filter.
    let now_secs = crate::common::time::unix_timestamp().unwrap_or(0);
    match filter.as_str() {
        "all" => {}
        "banned" => result
            .retain(|p| p.soft_banned || p.hard_banned_until.is_some_and(|until| until > now_secs)),
        "client" => result.retain(|p| p.risk_level == "Client"),
        "suspect" => result.retain(|p| p.risk_level == "Suspect"),
        "intern" => result.retain(|p| p.risk_level == "Intern"),
        "tenured" => result.retain(|p| p.risk_level == "Tenured"),
        _ => {}
    }

    let total = result.len();
    let total_pages = if total == 0 { 1 } else { total.div_ceil(limit) };

    let start = (page - 1).saturating_mul(limit);
    let peers = result.into_iter().skip(start).take(limit).collect();

    Ok(Json(MyDataHostsResponse {
        peers,
        total,
        page,
        limit,
        total_pages,
    }))
}

/// POST /api/v1/peers/:peer_id/ban
///
/// Operator action: permanently ban a peer.
///
/// Semantics (operator UX):
/// - hard-ban the peer immediately
/// - disconnect them if connected
/// - remove them from the config friends list
/// - add them to the config banned_peers list
/// - retain hosted account data (device ban is not account deletion)
pub async fn ban_peer(
    State(state): State<Arc<ApiState>>,
    Path(peer_id_str): Path<String>,
    Json(_req): Json<BanPeerRequest>,
) -> Result<Json<BanPeerResponse>, ApiError> {
    use std::str::FromStr;

    let peer_id = PeerId::from_str(&peer_id_str)
        .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "Invalid peer_id".to_string()))?;

    let peer_bytes = peer_id.to_bytes();
    let now = crate::common::time::unix_timestamp().map_err(|e| {
        ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "peer_handlers")
    })?;

    // Force hard-ban state in peer stats.
    let mut stats = state
        .db
        .get_peer(&peer_bytes)
        .map_err(|e| ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "peer_handlers"))?
        .unwrap_or_default();
    // Keep within the same range peer_ops uses (clamps to >= HARD_BAN_THRESHOLD).
    stats.score = crate::metadata::HARD_BAN_THRESHOLD;
    stats.apply_hard_ban(now);

    state.db.put_peer(&peer_bytes, &stats).map_err(|e| {
        ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "peer_handlers")
    })?;

    // Disconnect peer if connected (best-effort).
    if let Some(net) = state.network.read().await.clone() {
        let _ = net.disconnect_peer(peer_id).await;
    }

    // Persist network membership as one validated owner transaction. The running
    // network snapshot stays unchanged until restart; peer policy stats above
    // record the immediate operator ban independently.
    let peer_id_for_config = peer_id_str.clone();
    state
        .config
        .update_async(&state.workers, move |cfg| {
            cfg.network
                .friends
                .retain(|p| p.trim() != peer_id_for_config);
            if !cfg
                .network
                .banned_peers
                .iter()
                .any(|p| p.trim() == peer_id_for_config)
            {
                cfg.network.banned_peers.push(peer_id_for_config.clone());
            }
            cfg.network.banned_peers.sort();
            cfg.network.banned_peers.dedup();
            Ok(())
        })
        .await
        .map_err(|e| ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "peer_config"))?;

    // A device ban is not account deletion authorization. In particular the
    // owned cache is never reachable through this operator action.
    if let Ok(affected) = state.db.list_files_with_peer(&peer_bytes)
        && let Some(ctrl) = state.controller.read().await.as_ref()
    {
        for fid in affected {
            ctrl.invalidate_file_durability(fid);
        }
    }
    state.invalidate_summary_cache();
    let deleted_shards = 0;

    Ok(Json(BanPeerResponse {
        success: true,
        message: format!(
            "Peer {peer_id_str} banned (hard), disconnected, removed from friends, added to the persisted banned list (network restart required), and account data retained"
        ),
        deleted_shards,
    }))
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct BilateralLedgerResponse {
    #[serde(flatten)]
    pub ledger: crate::metadata::BilateralAccountLedger,
    pub availability: f64,
    pub availability_samples: u8,
    pub elastic_multiplier: f64,
    pub draining_shards: usize,
}

/// GET /api/v1/ledgers - Return all bilateral account ledgers enriched with v0.1.3 telemetry
pub async fn list_bilateral_ledgers_handler(
    State(state): State<Arc<ApiState>>,
) -> Result<Json<Vec<BilateralLedgerResponse>>, ApiError> {
    let ledgers = state.db.list_bilateral_ledgers().map_err(|e| {
        ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "peer_handlers")
    })?;
    let draining_counts = state.db.draining_hosted_counts_by_owner().map_err(|e| {
        ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "peer_handlers")
    })?;
    let active_cfg = state.config.active();
    let usable_bytes = active_cfg
        .storage
        .usable_capacity_bytes_for(active_cfg.network.profile);
    let committed_bytes: u64 = ledgers
        .iter()
        .fold(0u64, |acc, l| acc.saturating_add(l.bytes_hosted_for_peer));
    let host_disk_utilization = if usable_bytes == 0 {
        1.0
    } else {
        (committed_bytes as f64) / (usable_bytes as f64)
    };

    let mut out = Vec::with_capacity(ledgers.len());
    for ledger in ledgers {
        let stats = state
            .db
            .get_peer_stats_for_account(ledger.remote_account)
            .ok()
            .flatten();
        let (availability, availability_samples, elastic_multiplier) = match stats {
            Some(s) => (
                s.rolling_availability(),
                s.audit_availability_samples,
                s.elastic_multiplier(ledger.bytes_stored_by_peer, host_disk_utilization),
            ),
            None => (1.0, 0, 1.0),
        };
        let draining_shards = draining_counts
            .get(&ledger.remote_account)
            .copied()
            .unwrap_or(0);
        out.push(BilateralLedgerResponse {
            ledger,
            availability,
            availability_samples,
            elastic_multiplier,
            draining_shards,
        });
    }
    Ok(Json(out))
}
