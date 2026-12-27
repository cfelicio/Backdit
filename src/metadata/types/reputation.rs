use super::peers::*;
use super::*;

// ============================================================================
// Retention Credit System (Phased Fast-Start / Soft-Taper)
// ============================================================================

/// Welcome Phase threshold in hours of credit (336 hours = 14 days).
pub const WELCOME_PHASE_HOURS: u32 = 336;

/// Maximum retention credit in hours (1440 hours = 60 days).
pub const MAX_RETENTION_HOURS: u32 = 1440;

// Welcome Phase (0-14 days credit): 1:1 accrual, 0.5x decay
// → 8 hours online + 16 hours offline = net zero ("8h Wall")
const WELCOME_DECAY_RATIO: u64 = 2; // 2 hours offline = -1 hour credit

// Tenure Phase (14-60 days credit): 0.2x accrual, 0.1x decay
// → Still 8h breakeven (0.2 gain vs 0.1 loss = 2:1 ratio)
const TENURE_ACCRUAL_RATIO: u64 = 5; // 5 hours online = +1 hour credit
const TENURE_DECAY_RATIO: u64 = 10; // 10 hours offline = -1 hour credit

// ============================================================================
// Ban State (Unified API)
// ============================================================================

/// Why a peer is in a banned or restricted state.
///
/// Provides a unified view of ban/liveness state for sentinel, gc, and request handlers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BanReason {
    /// Peer is in good standing.
    None,
    /// Score-based soft ban (score < -20). Can recover with successful audits.
    SoftBan { score: i32 },
    /// Score-based hard ban (score < -50). Data will be deleted after cooldown.
    HardBan { until: u64 },
    /// Fresh peer offline for >12h (soft) or >24h (hard).
    OfflineFresh { hours_offline: u64, is_hard: bool },
    /// Mature peer offline for >24h (soft) or >7d (hard).
    OfflineMature { hours_offline: u64, is_hard: bool },
}

impl BanReason {
    /// Returns true if this represents a hard ban state.
    ///
    /// **IMPORTANT**: This is for ELIGIBILITY decisions (uploads, serving), NOT for deletion.
    /// Per GC_RETENTION_AND_ECONOMICS_RISKS.md §11, offline hard-bans should restrict service
    /// but NOT trigger shard deletion. Deletion only happens via:
    /// - Retention window expiry (dynamic credit system)
    /// - Verified Cloud Header state (VerifiedAbsent, VerifiedStale)
    /// - Score-based hard ban (BanReason::HardBan from score < -50)
    pub fn is_hard_ban(&self) -> bool {
        matches!(
            self,
            BanReason::HardBan { .. }
                | BanReason::OfflineFresh { is_hard: true, .. }
                | BanReason::OfflineMature { is_hard: true, .. }
        )
    }

    /// Returns true if this represents any banned state (soft or hard).
    pub fn is_banned(&self) -> bool {
        !matches!(self, BanReason::None)
    }
}

// ============================================================================
// Risk Level (Internship Program)
// ============================================================================

/// Risk level classification for risk-based audit frequency.
///
/// Peers are classified based on their audit history and score.
/// Higher-risk peers are audited more frequently.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RiskLevel {
    /// New peer with < 20 audits. Audit every 4 hours.
    Intern,
    /// Proven peer with 20+ audits and positive score. Audit every 12 hours.
    Tenured,
    /// Peer with negative score. Audit every 30 minutes.
    Suspect,
}

// ============================================================================
// Risk-Based Audit Scheduling
// ============================================================================

/// Audit interval for Intern peers (in seconds).
pub const AUDIT_INTERVAL_INTERN_SECS: u64 = 4 * 3600;

/// Audit interval for Tenured peers (in seconds).
///
/// Issue #77: Reduced from 48h to 12h to improve drift detection and liveness
/// confidence without hammering the network.
pub const AUDIT_INTERVAL_TENURED_SECS: u64 = 12 * 3600;
/// Maximum shards audited per cycle for a Tenured peer (leaves 6 slots of headroom below
/// `PeerRpcRateLimiter`'s 30-burst limit for concurrent Store/Fetch/Capsule RPCs).
pub const MAX_TENURED_AUDIT_INTENSITY: usize = 24;
/// Minimum adaptive audit interval for very large Tenured peers (2-hour floor).
pub const MIN_TENURED_AUDIT_INTERVAL_SECS: u64 = 7_200;
/// Target number of base 12h audit rounds per year (`365 * 2 = 730`) for a <= 1-year LRA sweep.
pub const TENURED_TARGET_ANNUAL_ROUNDS: usize = 730;

/// Computes the adaptive `(intensity, interval_secs)` audit plan for a `Tenured` host holding
/// `active_shards_on_host` committed shards, targeting a `<= 1 year` full LRA sweep while
/// keeping per-cycle burst strictly `<= MAX_TENURED_AUDIT_INTENSITY` (`24`) and interval
/// `>= MIN_TENURED_AUDIT_INTERVAL_SECS` (`7_200s`).
pub fn adaptive_tenured_audit_plan(active_shards_on_host: usize) -> (usize, u64) {
    let needed_per_12h = active_shards_on_host
        .div_ceil(TENURED_TARGET_ANNUAL_ROUNDS)
        .max(3);
    if needed_per_12h <= MAX_TENURED_AUDIT_INTENSITY {
        (needed_per_12h, AUDIT_INTERVAL_TENURED_SECS)
    } else {
        let interval = ((AUDIT_INTERVAL_TENURED_SECS * MAX_TENURED_AUDIT_INTENSITY as u64)
            / needed_per_12h as u64)
            .max(MIN_TENURED_AUDIT_INTERVAL_SECS);
        (MAX_TENURED_AUDIT_INTENSITY, interval)
    }
}

/// Audit interval for Suspect peers (in seconds).
pub const AUDIT_INTERVAL_SUSPECT_SECS: u64 = 30 * 60;

/// Single source of truth for audit interval seconds per risk level.
pub fn audit_interval_secs_for_risk_level(risk: RiskLevel) -> u64 {
    match risk {
        RiskLevel::Intern => AUDIT_INTERVAL_INTERN_SECS,
        RiskLevel::Tenured => AUDIT_INTERVAL_TENURED_SECS,
        RiskLevel::Suspect => AUDIT_INTERVAL_SUSPECT_SECS,
    }
}

impl PeerStats {
    // ========================================================================
    // Unified Ban State API
    // ========================================================================

    /// Returns true if this peer has completed maturity (20+ successful audits).
    pub fn is_mature(&self) -> bool {
        self.successful_audits >= MATURITY_THRESHOLD
    }

    // ========================================================================
    // Retention Credit (Phased Fast-Start / Soft-Taper)
    // ========================================================================

    /// Record peer as online for current hour (idempotent within same hour).
    /// Called on connection events, successful requests, audit passes, etc.
    pub fn record_online_hour(&mut self, now: u64) {
        let current_hour = now / 3600;
        if current_hour > self.last_online_hour {
            self.online_hours_today = self.online_hours_today.saturating_add(1).min(24);
            self.last_online_hour = current_hour;
        }
    }

    /// Update retention credit using proportional online hours tracking.
    ///
    /// Uses `online_hours_today` counter for accurate uptime measurement.
    /// - **Welcome Phase (≤336h credit)**: 1:1 accrual, 0.5x decay
    /// - **Tenure Phase (>336h credit)**: 0.2x accrual, 0.1x decay
    /// - **8h Breakeven**: In both phases, 8h online + 16h offline = net zero
    ///
    /// Call this in GC cycle (daily). Resets `online_hours_today` after processing.
    pub fn update_retention_credit(&mut self, now: u64) {
        let current_day = now / 86400;
        if current_day <= self.last_retention_update_day {
            return; // Already updated today
        }

        let online = self.online_hours_today as u64;
        let offline = 24u64.saturating_sub(online);

        // Determine phase based on current credit
        let in_welcome = self.retention_credit < WELCOME_PHASE_HOURS;

        // Calculate gain and loss based on phase
        let gain = if in_welcome {
            online
        } else {
            online / TENURE_ACCRUAL_RATIO
        };
        let loss = if in_welcome {
            offline / WELCOME_DECAY_RATIO
        } else {
            offline / TENURE_DECAY_RATIO
        };

        // Apply gain then loss, clamping to valid range
        self.retention_credit = (self.retention_credit as u64 + gain)
            .saturating_sub(loss)
            .min(MAX_RETENTION_HOURS as u64) as u32;

        // Reset for next day
        self.online_hours_today = 0;
        self.last_retention_update_day = current_day;
    }

    /// Compute retention window in days.
    ///
    /// Converts hours to days (24h = 1 day).
    /// Proven malicious actors (score < HARD_BAN_THRESHOLD) get 0 days.
    pub fn compute_retention_days(&self) -> u64 {
        // Tier 0: proven malicious → immediate deletion
        if self.score < HARD_BAN_THRESHOLD {
            return 0;
        }
        (self.retention_credit as u64) / 24 // Convert hours → days
    }

    /// Calculate peer's weight for shared growth pool allocation.
    ///
    /// - Peers with negative score are excluded (weight = 0).
    /// - Base weight: `1.0 + (retention_credit / 240.0)`
    ///   - 0h credit => 1.0
    ///   - 1440h credit => 7.0
    /// - Maturity tiers:
    ///   - 20+ successful audits => 2x
    ///   - 50+ successful audits => 4x
    pub fn growth_pool_weight(&self) -> f64 {
        // Issue #78: Suspects (score < 0) do not participate in the pool.
        if self.score < 0 {
            return 0.0;
        }

        let base = 1.0 + (self.retention_credit as f64 / 240.0);
        let multiplier = if self.successful_audits >= 50 {
            GROWTH_POOL_MATURE_MULTIPLIER_50
        } else if self.successful_audits >= MATURITY_THRESHOLD {
            GROWTH_POOL_MATURE_MULTIPLIER_20
        } else {
            1.0
        };

        base * multiplier
    }

    /// Returns the current ban/liveness state for this peer.
    /// This is the single source of truth for sentinel, gc, and request handlers.
    pub fn ban_state(&self, now: u64) -> BanReason {
        // Priority 1: Hard ban from score (< -50)
        if self.score < HARD_BAN_THRESHOLD
            && let Some(until) = self.hard_banned_until
        {
            return BanReason::HardBan { until };
        }

        // Priority 2: Soft ban from score (< -20)
        if self.score < BAN_THRESHOLD {
            return BanReason::SoftBan { score: self.score };
        }

        // Priority 3: Offline detection based on liveness signals
        let Some(liveness) = self.offline_baseline() else {
            return BanReason::None;
        };

        let hours_offline = now.saturating_sub(liveness) / 3600;

        if self.is_mature() {
            // Mature peer thresholds
            if hours_offline >= MATURE_HARD_BAN_DAYS * 24 {
                return BanReason::OfflineMature {
                    hours_offline,
                    is_hard: true,
                };
            } else if hours_offline >= MATURE_SOFT_BAN_HOURS {
                return BanReason::OfflineMature {
                    hours_offline,
                    is_hard: false,
                };
            }
        } else {
            // Fresh peer thresholds
            if hours_offline >= FRESH_HARD_BAN_HOURS {
                return BanReason::OfflineFresh {
                    hours_offline,
                    is_hard: true,
                };
            } else if hours_offline >= FRESH_SOFT_BAN_HOURS {
                return BanReason::OfflineFresh {
                    hours_offline,
                    is_hard: false,
                };
            }
        }

        BanReason::None
    }

    /// Timestamp from which offline time is counted, or `None` when offline detection does not
    /// apply to this peer yet.
    ///
    /// The last passed audit is canonical. A host that took our pieces but vanished before
    /// passing its first audit has none, so its last contact counts once an audit has failed to
    /// reach it. Peers we never audited (e.g. only discovered via the DHT) stay exempt.
    pub fn offline_baseline(&self) -> Option<u64> {
        if self.last_successful_audit > 0 {
            Some(self.last_successful_audit)
        } else if self.is_currently_unreachable && self.last_seen > 0 {
            Some(self.last_seen)
        } else {
            None
        }
    }

    /// Returns true if peer is offline based on liveness signals.
    /// Uses the [`Self::offline_baseline`] timestamp.
    pub fn is_offline(&self, now: u64) -> bool {
        matches!(
            self.ban_state(now),
            BanReason::OfflineFresh { .. } | BanReason::OfflineMature { .. }
        )
    }

    /// Update score with capping at MAX_SCORE.
    pub fn update_score(&mut self, delta: i32) {
        self.score = (self.score.saturating_add(delta)).min(MAX_SCORE);
    }

    /// Record a successful audit pass.
    /// P1-5: Uses monotonic clamping to handle clock rollback.
    pub fn record_audit_pass(&mut self, now: u64) {
        // Monotonic clamp: never regress liveness timestamps (handles clock rollback)
        self.last_successful_audit = self.last_successful_audit.max(now);
        self.last_audit_timestamp = self.last_audit_timestamp.max(now);
        self.consecutive_audit_passes = self.consecutive_audit_passes.saturating_add(1);
        self.consecutive_timeouts = 0; // Reset timeout counter
        self.offline_repairs_queued = false; // Reset dedup flag - peer is back online
    }

    /// Record an audit failure.
    /// P1-5: Uses monotonic clamping to handle clock rollback.
    pub fn record_audit_failure(&mut self, now: u64) {
        // Monotonic clamp: never regress timestamps (handles clock rollback)
        self.last_audit_timestamp = self.last_audit_timestamp.max(now);
        self.consecutive_audit_passes = 0; // Reset pass counter
    }

    /// Check if peer can be unbanned (has 3+ consecutive passes).
    pub fn can_unban(&self) -> bool {
        self.consecutive_audit_passes >= CONSECUTIVE_PASSES_TO_UNBAN
    }

    // ========================================================================
    // Risk-Based Audit Frequency (Internship Program)
    // ========================================================================

    /// Classify peer into risk level for audit scheduling.
    pub fn risk_level(&self) -> RiskLevel {
        if self.score < 0 {
            RiskLevel::Suspect
        } else if self.successful_audits < MATURITY_THRESHOLD {
            RiskLevel::Intern
        } else {
            RiskLevel::Tenured
        }
    }

    /// Check if this peer should be audited based on time since last audit.
    ///
    /// - **Intern**: Audit every 4 hours (fast-track to maturity)
    /// - **Tenured**: Audit every 12 hours (save bandwidth while keeping liveness fresh)
    /// - **Suspect**: Audit every 30 minutes (catch problems fast)
    pub fn should_audit(&self, now: u64) -> bool {
        let elapsed = now.saturating_sub(self.last_audit_timestamp);
        elapsed >= self.audit_interval_secs()
    }

    /// Adaptive `(intensity, interval_secs)` plan for this peer given its active shard count.
    /// Tenured peers scale adaptively toward a `<= 1 year` full LRA sweep; Intern and Suspect
    /// peers retain their fixed onboarding/remediation schedules.
    pub fn audit_plan_for_host(&self, active_shards_on_host: usize) -> (usize, u64) {
        match self.risk_level() {
            RiskLevel::Tenured => adaptive_tenured_audit_plan(active_shards_on_host),
            RiskLevel::Intern | RiskLevel::Suspect => {
                (self.audit_intensity(), self.audit_interval_secs())
            }
        }
    }

    /// Returns `true` if this peer is due for an audit under its adaptive host schedule.
    pub fn should_audit_for_host(&self, now: u64, active_shards_on_host: usize) -> bool {
        let (_, interval_secs) = self.audit_plan_for_host(active_shards_on_host);
        now.saturating_sub(self.last_audit_timestamp) >= interval_secs
    }

    /// Audit interval in seconds for this peer (derived from current risk level).
    pub fn audit_interval_secs(&self) -> u64 {
        audit_interval_secs_for_risk_level(self.risk_level())
    }

    /// Number of shards to audit based on risk level.
    ///
    /// - **Intern**: 5 shards (thorough check)
    /// - **Tenured**: 3 shards (balanced liveness & bandwidth check)
    /// - **Suspect**: 10 shards (aggressive verification)
    pub fn audit_intensity(&self) -> usize {
        match self.risk_level() {
            RiskLevel::Intern => 5,
            RiskLevel::Tenured => 3,
            RiskLevel::Suspect => 10,
        }
    }

    // ========================================================================
    // Graduated Ban System Methods
    // ========================================================================

    /// Check if peer is currently in hard ban period.
    /// Hard bans last 10 days and result in shard deletion by GC.
    pub fn is_hard_banned(&self, now: u64) -> bool {
        self.hard_banned_until.is_some_and(|until| now < until)
    }

    /// Apply a 10-day hard ban starting from now.
    /// Called when score drops below hard ban threshold (-50).
    pub fn apply_hard_ban(&mut self, now: u64) {
        const HARD_BAN_DAYS: u64 = 10;
        self.hard_banned_until = Some(now + HARD_BAN_DAYS * 86400);
    }

    /// Decay score toward zero by +1 for each day elapsed.
    /// Call this daily or when checking peer status.
    /// Returns true if score was modified.
    pub fn decay_score_toward_zero(&mut self, now: u64) -> bool {
        let current_day = now / 86400;
        let days_since_decay = current_day.saturating_sub(self.last_score_decay_day);

        if days_since_decay == 0 || self.score >= 0 {
            return false; // No decay needed
        }

        // Increase score by 1 per day, capped at 0
        let decay_amount = days_since_decay.min(self.score.unsigned_abs() as u64) as i32;
        self.score += decay_amount;
        self.last_score_decay_day = current_day;

        true
    }

    /// Decay positive score toward MATURITY_BASELINE by -1 for each day elapsed.
    /// Prevents infinite reputation accumulation that delays banning.
    /// Returns true if score was modified.
    pub fn decay_score_toward_baseline(&mut self, now: u64) -> bool {
        let current_day = now / 86400;
        let days_since_decay = current_day.saturating_sub(self.last_score_decay_day);

        if days_since_decay == 0 || self.score <= MATURITY_BASELINE {
            return false; // Already at or below baseline
        }

        // Decrease score by 1 per day toward MATURITY_BASELINE
        let excess = (self.score - MATURITY_BASELINE) as u64;
        let decay_amount = days_since_decay.min(excess);
        self.score -= decay_amount as i32;
        self.last_score_decay_day = current_day;

        true
    }

    // ========================================================================
    // Rolling Audit Availability & Elastic Surplus Multiplier (v0.1.3)
    // ========================================================================

    /// Maximum sliding window size for rolling audit availability.
    pub const AVAILABILITY_WINDOW_SIZE: u8 = 30;

    /// Record a single audit reachability sample into the 30-attempt sliding window.
    pub fn record_availability_sample(&mut self, reachable: bool) {
        const MASK_30: u32 = (1u32 << 30) - 1;
        self.audit_availability_window =
            ((self.audit_availability_window << 1) | u32::from(reachable)) & MASK_30;
        self.audit_availability_samples = self
            .audit_availability_samples
            .saturating_add(1)
            .min(Self::AVAILABILITY_WINDOW_SIZE);
        self.is_currently_unreachable = !reachable;
    }

    /// Rolling audit availability in `[0.0, 1.0]` over up to the last 30 audit attempts.
    /// Returns `1.0` when no audit attempts have been recorded yet.
    pub fn rolling_availability(&self) -> f64 {
        let samples = self
            .audit_availability_samples
            .min(Self::AVAILABILITY_WINDOW_SIZE);
        if samples == 0 {
            return 1.0;
        }
        let mask: u32 = if samples >= 30 {
            (1u32 << 30) - 1
        } else {
            (1u32 << samples) - 1
        };
        let reachable = (self.audit_availability_window & mask).count_ones();
        f64::from(reachable) / f64::from(samples)
    }

    /// Total cryptographic audit proof failures (Merkle + full-fetch).
    pub fn total_crypto_failures(&self) -> u64 {
        self.merkle_audits_fail
            .saturating_add(self.full_fetch_audits_fail)
    }

    /// True if the peer is currently under a cryptographic `SoftBan` or `HardBan`
    /// (never true solely for transient offline/unreachable status).
    pub fn is_cryptographically_banned(&self, now: u64) -> bool {
        matches!(
            self.ban_state(now),
            BanReason::SoftBan { .. } | BanReason::HardBan { .. }
        )
    }

    /// Compute the uptime-gated elastic surplus multiplier on `bytes_stored_by_peer`.
    ///
    /// Unlocks ONLY when ALL hold:
    /// - `bytes_stored_by_peer > 0`
    /// - `score >= 0`
    /// - `total_crypto_failures() == 0`
    /// - `full_fetch_audits_pass >= 1`
    /// - `rolling_availability() >= 0.80`
    ///
    /// Stepped trust ramp by `successful_audits`:
    /// `< 5 -> 1.0x`, `5..=14 -> 1.5x`, `15..=24 -> 2.5x`, `25+ -> 3.5x`.
    ///
    /// Smooth host disk taper:
    /// full multiplier up to `40%`, linearly tapering to `1.0x` from `40%` to `75%`,
    /// fixed at `1.0x` above `75%`.
    pub fn elastic_multiplier(&self, bytes_stored_by_peer: u64, host_disk_utilization: f64) -> f64 {
        if bytes_stored_by_peer == 0
            || self.score < 0
            || self.total_crypto_failures() > 0
            || self.full_fetch_audits_pass == 0
            || self.rolling_availability() < 0.80
        {
            return 1.0;
        }
        let base = match self.successful_audits {
            0..=4 => 1.0,
            5..=14 => 1.5,
            15..=24 => 2.5,
            _ => 3.5,
        };
        if base <= 1.0 {
            return 1.0;
        }
        let util = host_disk_utilization.clamp(0.0, 1.0);
        if util <= 0.40 {
            base
        } else if util >= 0.75 {
            1.0
        } else {
            1.0 + (base - 1.0) * ((0.75 - util) / 0.35)
        }
    }
}
