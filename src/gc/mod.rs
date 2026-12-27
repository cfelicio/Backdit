//! Garbage Collection module: Background task for cleaning up abandoned data.
//!
//! The GC is responsible for:
//! - Periodically scanning the peers table (daily by default)
//! - Identifying peers that have gone silent (last_seen > retention_credit)
//! - Retaining account data when only device availability is known
//! - Optionally removing the peer entry itself

mod policy;
mod reclaim;
#[cfg(test)]
mod tests;

use crate::common::time::unix_timestamp;
use crate::metadata::{HostedPlacementState, MetadataDb, MetadataError};
use crate::storage::HostedObjectStore;
use policy::{DefaultGcPolicy, GcPolicy, PeerDeletionReason, PeerPolicyAction, PeerPolicyUpdate};
use serde::Serialize;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use thiserror::Error;
use tracing::{debug, info, warn};

// ============================================================================
// GC Metrics (Prometheus-compatible pattern)
// ============================================================================

/// Total number of GC cycles completed.
pub static GC_CYCLES_TOTAL: AtomicU64 = AtomicU64::new(0);

/// Total number of shards deleted by GC.
pub static GC_SHARDS_DELETED_TOTAL: AtomicU64 = AtomicU64::new(0);

/// Unix timestamp of the last GC run.
pub static GC_LAST_RUN_TIMESTAMP: AtomicU64 = AtomicU64::new(0);

/// Metrics snapshot for API exposure.
#[derive(Debug, Clone, Serialize)]
pub struct GcMetrics {
    /// Total number of GC cycles completed.
    pub cycles_total: u64,
    /// Total number of shards deleted by GC.
    pub shards_deleted_total: u64,
    /// Unix timestamp of the last GC run.
    pub last_run_timestamp: u64,
}

impl GcMetrics {
    /// Create a snapshot of the current GC metrics.
    pub fn snapshot() -> Self {
        Self {
            cycles_total: GC_CYCLES_TOTAL.load(Ordering::Relaxed),
            shards_deleted_total: GC_SHARDS_DELETED_TOTAL.load(Ordering::Relaxed),
            last_run_timestamp: GC_LAST_RUN_TIMESTAMP.load(Ordering::Relaxed),
        }
    }
}

// ============================================================================
// Constants
// ============================================================================

/// Initial delay before tick #1 so nodes that reboot or sleep daily still run GC (15 minutes).
pub const GC_INITIAL_DELAY: Duration = Duration::from_secs(15 * 60);

/// Interval between GC scans (1 day).
pub const GC_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

/// Hosted disk utilization threshold (percent of usable quota) that enables the stale-partner release valve.
pub const STALE_PARTNER_PRESSURE_THRESHOLD_PCT: u64 = 90;

/// Hosted disk utilization target (percent of usable quota) reclaimed down to under disk pressure.
pub const STALE_PARTNER_PRESSURE_TARGET_PCT: u64 = 80;

/// Minimum continuous peer inactivity age (`60 days`) before a reciprocating partner is eligible under disk pressure.
pub const STALE_PARTNER_INACTIVE_DAYS: u64 = 60;

// ============================================================================
// Error Types
// ============================================================================

#[derive(Error, Debug)]
#[non_exhaustive]
pub enum GcError {
    #[error("Database error: {0}")]
    Database(#[from] MetadataError),

    #[error("Storage error: {0}")]
    Storage(#[from] std::io::Error),

    #[error("Hosted storage error: {0}")]
    HostedStorage(#[from] crate::storage::HostedStorageError),

    #[error("Time error: {0}")]
    Time(#[from] crate::common::time::TimeError),
}

// ============================================================================
// GC Result
// ============================================================================

/// Result of a single GC cycle.
#[derive(Debug, Clone)]
pub struct GcResult {
    /// Number of peers scanned.
    pub peers_scanned: usize,
    /// Number of peers identified as abandoned.
    pub peers_abandoned: usize,
    /// Total number of shards deleted.
    pub shards_deleted: usize,
}

// ============================================================================
// GarbageCollector
// ============================================================================

/// The GarbageCollector background task for cleaning up abandoned data.
pub struct GarbageCollector {
    /// Handle to the metadata database.
    db: Arc<MetadataDb>,
    /// File-based shard storage.
    hosted_store: Arc<HostedObjectStore>,
    /// Delay before the first GC scan after startup.
    initial_delay: Duration,
    /// Interval between subsequent GC scans.
    gc_interval: Duration,

    /// Policy for GC decision making (Issue #20).
    policy: DefaultGcPolicy,
    /// Disk-pressure draining hysteresis latch (enters at >= 85% usable disk, exits below 78%).
    draining_mode_active: std::sync::atomic::AtomicBool,
}

impl GarbageCollector {
    /// Create a new GarbageCollector with default settings.
    pub fn new(db: Arc<MetadataDb>, hosted_store: Arc<HostedObjectStore>) -> Self {
        Self {
            db,
            hosted_store,
            initial_delay: GC_INITIAL_DELAY,
            gc_interval: GC_INTERVAL,
            policy: DefaultGcPolicy,
            draining_mode_active: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Create a new GarbageCollector with custom interval (and same initial delay for fast scheduling).
    pub fn with_config(
        db: Arc<MetadataDb>,
        hosted_store: Arc<HostedObjectStore>,
        gc_interval: Duration,
    ) -> Self {
        Self {
            db,
            hosted_store,
            initial_delay: gc_interval.min(GC_INITIAL_DELAY),
            gc_interval,
            policy: DefaultGcPolicy,
            draining_mode_active: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Create a new GarbageCollector with explicit startup delay and steady-state interval.
    pub fn with_schedule(
        db: Arc<MetadataDb>,
        hosted_store: Arc<HostedObjectStore>,
        initial_delay: Duration,
        gc_interval: Duration,
    ) -> Self {
        Self {
            db,
            hosted_store,
            initial_delay,
            gc_interval,
            policy: DefaultGcPolicy,
            draining_mode_active: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Run the GarbageCollector background task.
    ///
    /// This function runs indefinitely, waiting `initial_delay` before the first scan and
    /// `gc_interval` between subsequent scans.
    pub async fn run(self) {
        self.run_with_cancellation(tokio_util::sync::CancellationToken::new())
            .await
    }

    /// Run the GarbageCollector with cancellation support.
    ///
    /// Stops gracefully when the token is cancelled.
    pub async fn run_with_cancellation(self, cancel: tokio_util::sync::CancellationToken) {
        info!(
            "GarbageCollector started. Initial delay: {:?}, interval: {:?}",
            self.initial_delay, self.gc_interval
        );

        tokio::select! {
            _ = cancel.cancelled() => {
                info!("GarbageCollector shutting down");
                return;
            }
            _ = tokio::time::sleep(self.initial_delay) => {}
        }

        loop {
            // Perform a GC cycle
            match self.gc_cycle().await {
                Ok(result) => {
                    // Update metrics
                    GC_CYCLES_TOTAL.fetch_add(1, Ordering::Relaxed);
                    GC_SHARDS_DELETED_TOTAL
                        .fetch_add(result.shards_deleted as u64, Ordering::Relaxed);
                    match unix_timestamp() {
                        Ok(ts) => GC_LAST_RUN_TIMESTAMP.store(ts, Ordering::Relaxed),
                        Err(e) => {
                            warn!(error = %e, "Failed to record GC last_run_timestamp due to system clock error")
                        }
                    }

                    if result.shards_deleted > 0 {
                        info!(
                            "GC cycle complete: scanned {} peers, {} abandoned, {} shards deleted",
                            result.peers_scanned, result.peers_abandoned, result.shards_deleted
                        );
                    } else {
                        debug!(
                            "GC cycle complete: scanned {} peers, no abandoned data found",
                            result.peers_scanned
                        );
                    }
                }
                Err(e) => {
                    warn!("GC cycle failed: {}", e);
                }
            }
            // Sleep for the next GC cycle interval after tick #1.
            tokio::select! {
                _ = cancel.cancelled() => {
                    info!("GarbageCollector shutting down");
                    return;
                }
                _ = tokio::time::sleep(self.gc_interval) => {}
            }
        }
    }

    /// Execute a single GC cycle.
    ///
    /// # Process
    /// 1. Get current timestamp
    /// 2. List all peers from the database
    /// 3. For each peer with last_seen > threshold:
    ///    - Delete all shards owned by that peer (from both file system and DB)
    ///    - Optionally delete the peer record itself
    async fn gc_cycle(&self) -> Result<GcResult, GcError> {
        let now = unix_timestamp()?;

        // F5/F6: Retention is now computed per-peer in is_peer_abandoned()
        // so threshold_secs is no longer needed here.

        // List all peers
        let peers = self.db.list_all_peers()?;
        let peers_scanned = peers.len();

        let peers_abandoned = 0;
        let mut shards_deleted = 0;

        for (peer_id, mut stats) in peers {
            // Apply score decay + retention credit updates.
            let stats_modified = self.policy.apply_peer_maintenance(&mut stats, now);

            match self.policy.peer_action(&mut stats, now) {
                PeerPolicyAction::None => {}
                PeerPolicyAction::PersistOnly(update) => {
                    match update {
                        PeerPolicyUpdate::HardBanCooldownStarted { score } => {
                            info!(
                                "Peer {:?} entered 10-day hard ban cooldown (score: {})",
                                hex::encode(&peer_id),
                                score
                            );
                        }
                    }

                    if let Err(e) = self.db.put_peer(&peer_id, &stats) {
                        warn!(
                            "Failed to save updated stats for peer {:?}: {}",
                            hex::encode(&peer_id),
                            e
                        );
                    }
                    continue;
                }
                PeerPolicyAction::DeleteShards(reason) => {
                    // Persist maintenance updates before taking destructive action.
                    if stats_modified && let Err(e) = self.db.put_peer(&peer_id, &stats) {
                        warn!(
                            "Failed to save updated stats for peer {:?}: {}",
                            hex::encode(&peer_id),
                            e
                        );
                    }

                    let peer_display = libp2p::PeerId::from_bytes(&peer_id)
                        .map(|p| p.to_string())
                        .unwrap_or_else(|_| hex::encode(&peer_id));
                    match reason {
                        PeerDeletionReason::HardBanned { score } => {
                            debug!(
                                "Peer {} hard banned (score: {}), retaining shards",
                                peer_display, score
                            );
                        }
                        PeerDeletionReason::Abandoned {
                            retention_days,
                            days_since_last_seen,
                        } => {
                            debug!(
                                "Peer {} abandoned (retention: {} days, last_seen: {} days ago)",
                                peer_display, retention_days, days_since_last_seen
                            );
                        }
                    }

                    // A device's absence or ban does not authorize destruction
                    // of its account's backup. Await authenticated placement
                    // lifecycle policy rather than infer account abandonment.
                    debug!(
                        "Retaining hosted data until account lifecycle authorization is available"
                    );
                    continue;
                }
            }

            // Persist maintenance updates for peers that weren't deleted.
            if stats_modified && let Err(e) = self.db.put_peer(&peer_id, &stats) {
                warn!(
                    "Failed to save updated stats for peer {:?}: {}",
                    hex::encode(&peer_id),
                    e
                );
            }

            // RETENTION POLICY: Reciprocity imbalance is handled at store admission, not GC deletion.
            //
            // Bilateral debt caps (StorageHeadroomSnapshot + bilateral GiB-hour ledgers) restrict
            // over-quota uploads from imbalanced peers at admission time, while GC only reclaims
            // idle bootstrap-pool debt or stale debtors under disk pressure (below). Verified shards
            // are retained during normal operation so honest-but-offline peers do not suffer
            // surprise data loss.
        }

        // Account-authorized lifecycle is installed with Recovery Capsules.
        let orphan_deleted = self.gc_hosted_placements().await?;
        let banned_reclaimed = self.reclaim_banned_peers_at(now).await?;
        let bootstrap_reclaimed = self.reclaim_bootstrap_debt_at(now).await?;
        let surplus_draining_reclaimed = self.reclaim_surplus_draining_at(now).await?;
        let stale_partner_reclaimed = self.reclaim_stale_partners_on_disk_pressure(now).await?;
        shards_deleted += orphan_deleted
            + banned_reclaimed
            + bootstrap_reclaimed
            + surplus_draining_reclaimed
            + stale_partner_reclaimed;

        Ok(GcResult {
            peers_scanned,
            peers_abandoned,
            shards_deleted,
        })
    }

    /// Cleans up expired upload reservations (Prepared > 2h) and completes
    /// owner-authenticated deletions (DeletePending -> Deleted).
    ///
    /// Committed placements are NEVER deleted based on peer/transport absence.
    async fn gc_hosted_placements(&self) -> Result<usize, GcError> {
        let now = unix_timestamp()?;
        let records = self.db.list_hosted_placements()?;
        let mut cleaned = 0;

        for record in records {
            let id = record.receipt.placement_id;
            match record.state {
                // Upload reservations timeout after 2 hours (7200s) if never committed
                HostedPlacementState::Prepared => {
                    if now.saturating_sub(record.receipt.stored_at) > 7200 {
                        debug!(
                            "Cleaning up expired uncommitted upload reservation for placement {}",
                            id
                        );
                        let _ = self
                            .hosted_store
                            .delete_for_owner(id, record.receipt.owner_account_id)
                            .await;
                        if let Err(err) = self.hosted_store.confirm_absent_durable(id).await {
                            warn!(
                                placement = %id,
                                error = %err,
                                "GC leaving Prepared placement unfinished because object absence was not confirmed"
                            );
                            continue;
                        }
                        self.db.delete_hosted_placement_record(id)?;
                        cleaned += 1;
                    }
                }
                // Complete interrupted or confirmed deletions
                HostedPlacementState::DeletePending => {
                    debug!("Completing deletion for placement {}", id);
                    let _ = self
                        .hosted_store
                        .delete_for_owner(id, record.receipt.owner_account_id)
                        .await;
                    if let Err(err) = self.hosted_store.confirm_absent_durable(id).await {
                        warn!(
                            placement = %id,
                            error = %err,
                            "GC leaving DeletePending placement unfinished because object absence was not confirmed"
                        );
                        continue;
                    }
                    if record.evicted_at > 0 {
                        self.db.finish_hosted_eviction(&record, now)?;
                    } else {
                        self.db.finish_hosted_delete(&record)?;
                    }
                    cleaned += 1;
                }
                HostedPlacementState::Committed => {
                    // Committed placements require owner-authenticated DELETE requests.
                    // Absence of a peer/device never triggers deletion of its account's committed data.
                }
                HostedPlacementState::Deleted | HostedPlacementState::Evicted => {}
            }
        }

        Ok(cleaned)
    }
}
