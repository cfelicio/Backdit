use super::*;

// ============================================================================
// Peer Stats
// ============================================================================

/// Statistics and reputation data for a peer.
///
/// Tracks a peer's Sentinel audit history, liveness, and serving metrics.
/// Stored in `TABLE_PEERS` with the peer's libp2p PeerId as the key.
///
/// # Reputation System
///
/// The `score` field is managed by the Sentinel audit system:
/// - **+1** for passing an audit (correctly returning data with valid Merkle proof)
/// - **-10** for failing an audit (missing data, wrong data, or timeout)
/// - **-5** for refusing a shard despite having quota
/// - **Auto-ban** when score drops below **-20**
///
/// Reciprocity accounting is handled separately by the zero-sum `GiB-hour`
/// bilateral ledger (`TABLE_BILATERAL`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerStats {
    /// Trust score (0.0 to 1.0). Starts at 0.5 (neutral).
    /// Updated based on successful/failed retrievals.
    pub trust_score: f64,

    /// Last time we saw this peer online (Unix epoch seconds).
    /// Updated on any successful interaction.
    pub last_seen: u64,

    /// Debt ratio: bytes_served / bytes_received.
    /// Measures reciprocity in the storage relationship.
    pub debt_ratio: f64,

    /// Last time the storage contract was renewed (Unix epoch seconds).
    pub last_contract_renewal: u64,

    /// Number of successful chunk retrievals from this peer.
    pub successful_retrievals: u64,

    /// Number of failed chunk retrievals from this peer.
    pub failed_retrievals: u64,

    /// Sentinel audit score. Starts at 0.
    /// Modified by audit results: +1 success, -10 failure, -5 rejection.
    pub score: i32,

    // ========================================================================
    // Host Storage Tracking
    // ========================================================================
    /// Total bytes we are storing for this peer.
    pub bytes_stored_for_peer: u64,

    /// First time we saw this peer (Unix epoch seconds).
    /// Used for peer tenure tracking.
    pub first_seen: u64,

    /// Peer's claimed storage quota in bytes.
    pub claimed_quota_bytes: u64,

    // ========================================================================
    // Deferred Liveness Tracking
    // ========================================================================
    /// Consecutive audit timeouts. Used for asymmetric penalty calculation.
    /// Resets on any successful audit or failure (only timeouts increment).
    pub consecutive_timeouts: u8,

    // ========================================================================
    // Graduated Ban System
    // ========================================================================
    /// Unix timestamp when hard ban expires (None = not hard banned).
    /// Hard ban lasts 10 days; during this time, GC will delete shards.
    #[serde(default)]
    pub hard_banned_until: Option<u64>,

    /// Last day number when score decay was applied.
    /// Score decays +1/day toward 0 for negative scores.
    pub last_score_decay_day: u64,

    // ========================================================================
    // Peer Maturity
    // ========================================================================
    /// Count of passed audits (used for Intern -> Tenured maturity & offline thresholds).
    /// Incremented by Sentinel when peer passes an audit:
    /// 0-19 audits = Intern, 20+ audits = Tenured.
    pub successful_audits: u32,

    /// Last time this peer was audited by Sentinel (Unix seconds).
    /// Used for risk-based audit frequency scheduling.
    pub last_audit_timestamp: u64,

    // ========================================================================
    // Offline Detection & Ban System
    // ========================================================================
    /// Last time this peer PASSED an audit (Unix seconds).
    /// Used for time-based offline detection.
    pub last_successful_audit: u64,

    /// Consecutive audit passes. Required to reach 3 to exit soft-ban.
    /// Reset on any audit failure.
    pub consecutive_audit_passes: u8,

    /// True if repairs have been queued for this peer's offline state.
    /// Reset when peer comes back online (passes an audit).
    pub offline_repairs_queued: bool,

    // ========================================================================
    // Liveness Metrics
    // ========================================================================
    /// Last time we successfully served a shard to this peer (Unix seconds).
    /// M3/B6: Used for health dashboards to track shard hosting activity.
    pub last_shard_served: u64,

    // ========================================================================
    // Retention Credit (Phased Fast-Start / Soft-Taper)
    // ========================================================================
    /// Retention credit in HOURS (0-1440). 24 hours = 1 day retention.
    /// Phased: Welcome (1:1 gain, 0.5x decay), Tenure (0.2x gain, 0.1x decay).
    #[serde(default)]
    pub retention_credit: u32,

    /// Last day number when retention credit was updated.
    pub last_retention_update_day: u64,

    // ========================================================================
    // Online Hours Tracking (Issue 11)
    // ========================================================================
    /// Hours peer was observed online today (0-24). Reset daily by GC.
    pub online_hours_today: u8,

    /// Last hour number when online was recorded (prevents double-counting).
    pub last_online_hour: u64,

    // ========================================================================
    // Audit & Serving Counters
    // ========================================================================
    #[serde(default)]
    pub merkle_audits_pass: u64,
    #[serde(default)]
    pub merkle_audits_fail: u64,
    #[serde(default)]
    pub full_fetch_audits_pass: u64,
    #[serde(default)]
    pub full_fetch_audits_fail: u64,
    #[serde(default)]
    pub inbound_audit_challenges_pass: u64,
    #[serde(default)]
    pub inbound_audit_challenges_fail: u64,
    #[serde(default)]
    pub last_inbound_audit_challenge: u64,
    #[serde(default)]
    pub get_served_found: u64,
    #[serde(default)]
    pub get_served_not_found: u64,

    // ========================================================================
    // Rolling Audit Availability & Reachability (v0.1.3)
    // ========================================================================
    /// 30-bit sliding window of the last `audit_availability_samples` audit attempts
    /// (bit 0 = most recent; 1 = reachable/responded, 0 = unreachable timeout).
    pub audit_availability_window: u32,
    /// Number of valid samples recorded in `audit_availability_window` (`0..=30`).
    pub audit_availability_samples: u8,
    /// True while the peer's latest audit attempt timed out unreachable (freezes positive
    /// prepaid credit accrual until the peer responds again).
    pub is_currently_unreachable: bool,

    // ========================================================================
    // Draining Cooldown & Anti-Churn Rate Limiting (v0.1.6)
    // ========================================================================
    /// Unix timestamp until which new upload/repair placements should skip this host
    /// because it recently advertised graceful draining notices.
    pub draining_cooldown_until: u64,
    /// Number of client-side draining migrations triggered by this host on `last_draining_migration_day`.
    pub draining_migrations_today: u32,
    /// UTC epoch day (`now / 86400`) corresponding to `draining_migrations_today`.
    pub last_draining_migration_day: u64,
}

impl Default for PeerStats {
    fn default() -> Self {
        let now = crate::common::time::unix_timestamp().unwrap_or_else(|e| {
            tracing::warn!(error = %e, "System time unavailable; using 0 for PeerStats::default() timestamps");
            0
        });

        Self {
            trust_score: 0.5, // Neutral starting point
            last_seen: now,
            debt_ratio: 1.0, // Balanced
            last_contract_renewal: 0,
            successful_retrievals: 0,
            failed_retrievals: 0,
            score: 0, // Neutral audit score
            // Host storage tracking
            bytes_stored_for_peer: 0,
            first_seen: now,
            claimed_quota_bytes: 0,
            // Timeout counter
            consecutive_timeouts: 0,
            // Graduated ban fields
            hard_banned_until: None,
            last_score_decay_day: now / 86400,
            // Peer maturity fields
            successful_audits: 0,
            last_audit_timestamp: 0,
            // Offline detection fields
            last_successful_audit: 0,
            consecutive_audit_passes: 0,
            offline_repairs_queued: false,
            // Liveness metrics (M3/B6)
            last_shard_served: 0,
            // Retention credit (Phased Fast-Start / Soft-Taper)
            retention_credit: 0,
            // Start at 0 so the first GC/day-boundary update isn't accidentally skipped
            // just because this struct was created on a later epoch day.
            last_retention_update_day: 0,
            // Online hours tracking (Issue 11)
            online_hours_today: 0,
            last_online_hour: 0,
            // Audit & serving counters
            merkle_audits_pass: 0,
            merkle_audits_fail: 0,
            full_fetch_audits_pass: 0,
            full_fetch_audits_fail: 0,
            inbound_audit_challenges_pass: 0,
            inbound_audit_challenges_fail: 0,
            last_inbound_audit_challenge: 0,
            get_served_found: 0,
            get_served_not_found: 0,
            audit_availability_window: 0,
            audit_availability_samples: 0,
            is_currently_unreachable: false,
            draining_cooldown_until: 0,
            draining_migrations_today: 0,
            last_draining_migration_day: 0,
        }
    }
}

impl PeerStats {
    /// Returns true while this host is on a draining placement cooldown.
    pub fn is_draining_cooldown(&self, now: u64) -> bool {
        self.draining_cooldown_until > now
    }
}

// ============================================================================
// Score & Ban Constants
// ============================================================================

/// Maximum score a peer can reach. Prevents infinite accumulation.
pub const MAX_SCORE: i32 = 50;

/// Baseline score for mature peers. Positive scores decay toward this.
pub const MATURITY_BASELINE: i32 = 20;

/// Soft ban threshold. Peer loses upload privileges.
pub const BAN_THRESHOLD: i32 = -20;

/// Hard ban threshold. 10-day cooldown before shard deletion by GC.
pub const HARD_BAN_THRESHOLD: i32 = -50;

/// Consecutive audit passes required to exit soft-ban.
pub const CONSECUTIVE_PASSES_TO_UNBAN: u8 = 3;

/// Offline thresholds for fresh peers (< MATURITY_THRESHOLD audits).
pub const FRESH_SOFT_BAN_HOURS: u64 = 12;
pub const FRESH_HARD_BAN_HOURS: u64 = 24;

/// Offline thresholds for mature peers (>= MATURITY_THRESHOLD audits).
pub const MATURE_SOFT_BAN_HOURS: u64 = 24;
pub const MATURE_HARD_BAN_DAYS: u64 = 7;
