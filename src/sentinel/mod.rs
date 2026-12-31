//! Sentinel module: Background task for auditing peers.
//!
//! The Sentinel is responsible for:
//! - Periodically waking up (every 10 minutes by default)
//! - Selecting a random file and shard from our database
//! - Challenging a peer that claims to have that shard
//! - Updating peer scores based on correct/incorrect responses
//! - Automatically banning peers that fall below the score threshold
//! - Verifying Merkle proofs to ensure data integrity

use crate::config::{BackditConfig, NetworkMode};
use crate::identity;
use crate::metadata::{MetadataDb, MetadataError};
use crate::metrics;
use crate::network::NetworkHandle;
use crate::runtime_config::RuntimeConfig;

use rand::RngExt;
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tracing::{debug, info, warn};

use libp2p::PeerId;

pub(crate) mod audits;
mod maintenance;
#[cfg(test)]
mod tests;

/// Format raw PeerId bytes as canonical base58 for operator logs and incident records,
/// falling back to `hex:<bytes>` only if the stored bytes are not a valid multihash PeerId.
pub(super) fn format_peer_id(peer_bytes: &[u8]) -> String {
    PeerId::from_bytes(peer_bytes)
        .map(|p| p.to_string())
        .unwrap_or_else(|_| format!("hex:{}", hex::encode(peer_bytes)))
}

// ============================================================================
// Constants
// ============================================================================

/// Default interval between audit cycles (10 minutes).
pub const DEFAULT_AUDIT_INTERVAL: Duration = Duration::from_secs(10 * 60);

/// Score bonus for a successful audit (+1).
pub const AUDIT_SUCCESS_BONUS: i32 = 1;

/// Score penalty for a failed audit (-10).
pub const AUDIT_FAILURE_PENALTY: i32 = -10;

// NOTE: Ban thresholds moved to metadata::types.rs (single source of truth)
// Use crate::metadata::{BAN_THRESHOLD, HARD_BAN_THRESHOLD}

/// Maximum age for audit challenges in seconds (5 minutes).
/// Challenges older than this are rejected to prevent replay attacks.
pub const MAX_CHALLENGE_AGE_SECS: u64 = 300;

/// Sample rate for daily file health checks (1% of chunks).
pub const HEALTH_SAMPLE_RATE: f32 = 0.01;

/// Interval between sampled health checks (24 hours in seconds).
pub const HEALTH_CHECK_INTERVAL_SECS: u64 = 24 * 60 * 60;

/// Maximum full-fetch audits per cycle to prevent self-DoS.
/// Full fetches download the entire shard (~64KB) to verify possession.
pub const MAX_FULL_FETCHES_PER_CYCLE: usize = 10;

/// P1-7: Maximum full-fetch audits per peer per cycle.
/// Prevents a single suspect peer from consuming the entire bandwidth budget.
pub const MAX_FULL_FETCHES_PER_PEER_PER_CYCLE: usize = 2;

/// Maximum due peers audited per Sentinel cycle (prioritized Suspect -> Intern -> Tenured).
pub const MAX_AUDITS_PER_CYCLE: usize = 256;

/// Consecutive "busy" replies for one piece before Sentinel queues its replacement.
pub const MAX_CONSECUTIVE_BUSY_AUDITS: u8 = 3;

/// Bounded concurrency for per-peer risk audits inside Sentinel.
pub const RISK_AUDIT_CONCURRENCY: usize = 4;

/// Maximum due peers evaluated per offline-ban check cycle.
pub const MAX_OFFLINE_CHECKS_PER_CYCLE: usize = 1_024;

/// Conservative safety-net refresh interval for clean, idle Recovery Capsules (24h).
///
/// Normal capsule publishing is event-driven (after uploads, deletes, pack changes, or
/// shard relocation) or triggered immediately when Sentinel repairs a degraded segment shard.
const RECOVERY_CAPSULE_SAFETY_REFRESH_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

/// Maximum age (`60 days`, matching Tier 2 host GC) for a `DeletePending` journal before
/// Sentinel retires it locally for permanently unreachable hosts.
pub const DELETE_JOURNAL_TTL_SECS: u64 = 60 * 86_400;

/// Maximum deferred delete journals reaped per Sentinel cycle.
pub const MAX_REAPED_DELETES_PER_CYCLE: usize = 64;

/// Pure decision helper determining whether the local Recovery Capsule needs republishing.
pub(crate) fn should_republish_recovery_capsule(
    dirty: bool,
    segment_repaired: usize,
    has_catalog_or_root: bool,
    last_publish_ts: u64,
    now: u64,
    safety_refresh_secs: u64,
) -> bool {
    if dirty || segment_repaired > 0 {
        return true;
    }
    if !has_catalog_or_root {
        return false;
    }
    if last_publish_ts == 0 {
        return true;
    }
    safety_refresh_secs > 0 && now.saturating_sub(last_publish_ts) >= safety_refresh_secs
}

// ============================================================================
// Audit Verification Types
// ============================================================================

/// Type of audit verification to perform.
///
/// Merkle-only audits verify that the peer knows the shard's position in the tree,
/// but not that they actually possess the bytes. Full-fetch audits download the
/// entire shard and verify its hash, proving actual possession.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditVerification {
    /// Verify Merkle proof only (current behavior).
    MerkleOnly,
    /// Download entire shard and verify hash matches.
    FullFetch,
}

// ============================================================================
// Error Types
// ============================================================================

#[derive(Error, Debug)]
#[non_exhaustive]
pub enum SentinelError {
    #[error("Database error: {0}")]
    Database(#[from] MetadataError),

    #[error("Storage error: {0}")]
    Storage(#[from] std::io::Error),

    #[error("No files to audit")]
    NoFiles,

    #[error("No shard locations found")]
    NoShardLocations,

    #[error("Network error: {0}")]
    Network(String),

    #[error("Internal error: {0}")]
    Internal(String),

    #[error("Audit failed: peer did not respond correctly")]
    AuditFailed,
}

// ============================================================================
// Sentinel
// ============================================================================

/// The Sentinel background task for auditing peers.
pub struct Sentinel {
    /// Handle to the metadata database.
    db: Arc<MetadataDb>,
    /// Handle to the network for sending audit challenges.
    network: NetworkHandle,
    /// Identity fixed to this runtime; never reload account keys from mutable paths.
    identity: Option<Arc<identity::IdentityBundle>>,
    /// Interval between audit cycles.
    audit_interval: Duration,
    /// Last day number when daily health sampling was run.
    last_health_sample_day: u64,

    /// Last time (unix seconds) we attempted to republish our Cloud Header.
    /// Updated even on failures to avoid log spam.
    last_cloud_header_publish: u64,
    /// Last sequence number published for our Recovery Capsule.
    last_capsule_sequence: u64,

    /// Authoritative active configuration shared with API/controller/network.
    config: Arc<RuntimeConfig>,
    /// Shared placement client pool so capsule republishes never clobber pooled host sessions.
    placement_pool: Option<Arc<crate::network::protocol::PlacementClientPool>>,
    /// Optional transfer volume tracker for operational gating (Phase 12).
    pub bandwidth_tracker: Option<Arc<crate::bandwidth::TransferVolumeTracker>>,
    /// Optional bandwidth manager for rate-limited audits and volume quotas (Phase 12).
    pub bandwidth_manager: Option<Arc<crate::bandwidth::BandwidthManager>>,
    /// Shared durability monitor so Sentinel audits update live file health status.
    durability: Option<Arc<crate::controller::durability::DurabilityMonitor>>,
    /// Shared mutex serializing Recovery Capsule publish and segment repair with Controller.
    capsule_publish_lock: Arc<tokio::sync::Mutex<()>>,
    /// In-memory per-placement last-audited Unix timestamp for LRA + 1 random audit sweeps
    /// (pruned each cycle to active committed placements; no `metadata.redb` schema change).
    last_audited_placements:
        Arc<std::sync::Mutex<std::collections::HashMap<crate::metadata::PlacementId, u64>>>,
    /// In-memory count of consecutive "busy" audit replies per placement (pruned each cycle).
    busy_audits: Arc<std::sync::Mutex<std::collections::HashMap<crate::metadata::PlacementId, u8>>>,
    /// In-memory per-delete-journal last-attempted sequence so failed offline-host retries
    /// rotate behind untried or newer delete journals (pruned each cycle; no schema change).
    last_delete_reap_attempts: Arc<std::sync::Mutex<std::collections::HashMap<uuid::Uuid, u64>>>,
    delete_reap_attempt_seq: std::sync::atomic::AtomicU64,
}

impl Sentinel {
    fn build_trusted_peers(config: &BackditConfig) -> HashSet<Vec<u8>> {
        use std::str::FromStr;

        if config.network.mode != NetworkMode::FriendsOnly {
            return HashSet::new();
        }

        let mut set = HashSet::new();
        for friend in &config.network.friends {
            match PeerId::from_str(friend) {
                Ok(peer_id) => {
                    set.insert(peer_id.to_bytes());
                }
                Err(e) => {
                    warn!(friend = %friend, error = %e, "Invalid peer id in network.friends; ignoring");
                }
            }
        }
        set
    }

    fn peer_allowed_bytes(&self, peer_id_bytes: &[u8]) -> bool {
        let config = self.config.active();
        if config.network.mode != NetworkMode::FriendsOnly {
            return true;
        }

        Self::build_trusted_peers(&config).contains(peer_id_bytes)
    }

    /// Create a new Sentinel with default audit interval.
    pub fn new(db: Arc<MetadataDb>, network: NetworkHandle, config: Arc<RuntimeConfig>) -> Self {
        Self {
            db,
            network,
            identity: None,
            audit_interval: DEFAULT_AUDIT_INTERVAL,
            last_health_sample_day: 0,
            last_cloud_header_publish: 0,
            last_capsule_sequence: 0,
            config,
            placement_pool: None,
            bandwidth_tracker: None,
            bandwidth_manager: None,
            durability: None,
            capsule_publish_lock: Arc::new(tokio::sync::Mutex::new(())),
            last_audited_placements: Arc::new(std::sync::Mutex::new(
                std::collections::HashMap::new(),
            )),
            busy_audits: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            last_delete_reap_attempts: Arc::new(std::sync::Mutex::new(
                std::collections::HashMap::new(),
            )),
            delete_reap_attempt_seq: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// Bind recovery publication to the same coherent identity as the daemon.
    pub fn with_identity_bundle(mut self, bundle: Arc<identity::IdentityBundle>) -> Self {
        self.identity = Some(bundle);
        self
    }

    /// Reuse the controller's pooled host sessions for recovery capsule republishing.
    pub fn with_placement_pool(
        mut self,
        pool: Arc<crate::network::protocol::PlacementClientPool>,
    ) -> Self {
        self.placement_pool = Some(pool);
        self
    }

    /// Share the controller's durability monitor so Sentinel audits update live file health.
    pub fn with_durability_monitor(
        mut self,
        durability: Arc<crate::controller::durability::DurabilityMonitor>,
    ) -> Self {
        self.durability = Some(durability);
        self
    }

    /// Share the controller's Recovery Capsule mutex to prevent concurrent publish/repair races.
    pub fn with_capsule_publish_lock(mut self, lock: Arc<tokio::sync::Mutex<()>>) -> Self {
        self.capsule_publish_lock = lock;
        self
    }

    /// Attach transfer volume tracker for operational schedule and volume caps (Phase 12).
    pub fn with_bandwidth_tracker(
        mut self,
        tracker: Arc<crate::bandwidth::TransferVolumeTracker>,
    ) -> Self {
        self.bandwidth_tracker = Some(tracker);
        self
    }

    /// Attach bandwidth manager for rate-limited audits and volume accounting (Phase 12).
    pub fn with_bandwidth_manager(mut self, mgr: Arc<crate::bandwidth::BandwidthManager>) -> Self {
        self.bandwidth_tracker = Some(mgr.tracker().clone());
        self.bandwidth_manager = Some(mgr);
        self
    }

    /// Run the Sentinel background task.
    ///
    /// This function runs indefinitely, waking up at the configured interval
    /// to perform audit cycles.
    pub async fn run(self) {
        self.run_with_cancellation(tokio_util::sync::CancellationToken::new())
            .await
    }

    /// Run the Sentinel with cancellation support.
    ///
    /// Stops gracefully when the token is cancelled.
    pub async fn run_with_cancellation(mut self, cancel: tokio_util::sync::CancellationToken) {
        info!(
            "Sentinel started. Audit interval: {:?}",
            self.audit_interval
        );

        // Owner input cleanup is coordinated by the source staging leases;
        // Sentinel must not unlink sources that prepared backups need for resume.

        let mut cycle_count = 0u32;

        if let Ok(now) = crate::common::time::unix_timestamp() {
            self.reconcile_verified_file_health(
                now,
                &HashSet::new(),
                &HashSet::new(),
                &HashSet::new(),
            );
        }

        loop {
            // P2-1: Add ±10% jitter to reduce synchronized wakeups across nodes
            let jitter_factor = 0.9 + (rand::random::<f64>() * 0.2); // 0.9 to 1.1
            let jittered_interval = std::time::Duration::from_secs_f64(
                self.audit_interval.as_secs_f64() * jitter_factor,
            );

            // Sleep for the jittered audit interval, but wake up early if cancelled
            tokio::select! {
                _ = cancel.cancelled() => {
                    info!("Sentinel shutting down");
                    return;
                }
                _ = tokio::time::sleep(jittered_interval) => {}
            }

            cycle_count = cycle_count.wrapping_add(1);

            let now = match crate::common::time::unix_timestamp() {
                Ok(now) => now,
                Err(e) => {
                    warn!("Sentinel skipping audit cycle due to clock error: {e}");
                    continue;
                }
            };
            let current_day = now / 86400;

            // Bilateral GiB-hour economy accrual tick (Phase 11)
            if let Err(e) = self.db.tick_bilateral_accrual(now) {
                warn!("Sentinel bilateral accrual tick failed: {e}");
            }

            // Transfer volume periodic persistence (Phase 12, Guardrail 3)
            if let Some(tracker) = self.bandwidth_tracker.as_ref().filter(|t| t.needs_flush()) {
                let _ = tracker.flush_to_db(&self.db, now);
            }

            // Check if routine background audits are allowed under bandwidth volume caps & metered mode
            let bw_cfg = self.config.active().bandwidth;
            let routine_audits_allowed = match &self.bandwidth_tracker {
                Some(tracker) => tracker.is_transfer_admissible(
                    crate::bandwidth::TrafficClass::RoutineMaintenance,
                    &bw_cfg,
                    0,
                ),
                None => !bw_cfg.metered_mode,
            };

            // Audit/repair any degraded active Recovery Capsule segment shards before republish check.
            let repaired_segments = if routine_audits_allowed {
                self.repair_recovery_capsule_segments(now).await
            } else {
                0
            };

            // Event-driven / segment-repair / 24h safety refresh for our Recovery Capsule.
            // Best-effort: failures are logged but do not interrupt audits.
            self.maybe_republish_cloud_header(now, repaired_segments)
                .await;

            // Retry any deferred remote shard deletions (`DeletePending`) and retire expired ones.
            self.reap_pending_deletes(now, cancel.clone()).await;

            // P1-4: Per-cycle dedup set to prevent queuing the same file multiple times
            let mut repairs_queued_this_cycle: HashSet<uuid::Uuid> = HashSet::new();

            // Daily: Run 1% sampled health check on all files + bounded optimistic seeding
            if current_day > self.last_health_sample_day && routine_audits_allowed {
                self.last_health_sample_day = current_day;
                self.run_sampled_health_check(&mut repairs_queued_this_cycle, now)
                    .await;
                self.run_optimistic_seeding(now).await;
            }

            // Run risk-based audits (Internship Program Phase 1)
            if routine_audits_allowed {
                self.run_risk_based_audits(now).await;
                self.run_open_mesh_diversity_rebalance(now).await;
            }

            // Check all peers for time-based offline bans
            // This triggers repairs for peers that have been offline too long
            self.check_offline_bans(now, &mut repairs_queued_this_cycle)
                .await;
        }
    }
}
