use crate::common::time::SECONDS_PER_DAY;
use crate::metadata::{HARD_BAN_THRESHOLD, PeerStats};

// ============================================================================
// GC Policy (Issue #20)
// ============================================================================

/// A GC policy encapsulates *decisions* (score/retention/ban/abandonment) so the
/// main GC loop can focus on orchestration (DB reads/writes + shard I/O).
pub(super) trait GcPolicy {
    /// Apply per-peer daily maintenance (score decay, retention credit updates, etc).
    ///
    /// Returns `true` if `stats` was modified and should be persisted.
    fn apply_peer_maintenance(&self, stats: &mut PeerStats, now: u64) -> bool;

    /// Decide what action (if any) the GC should take for this peer this cycle.
    fn peer_action(&self, stats: &mut PeerStats, now: u64) -> PeerPolicyAction;
}

#[derive(Debug, Clone, Copy, Default)]
pub(super) struct DefaultGcPolicy;

#[derive(Debug, Clone, Copy)]
pub(super) enum PeerDeletionReason {
    HardBanned {
        score: i32,
    },
    Abandoned {
        retention_days: u64,
        days_since_last_seen: u64,
    },
}

#[derive(Debug, Clone, Copy)]
pub(super) enum PeerPolicyUpdate {
    HardBanCooldownStarted { score: i32 },
}

#[derive(Debug, Clone, Copy)]
pub(super) enum PeerPolicyAction {
    None,
    PersistOnly(PeerPolicyUpdate),
    DeleteShards(PeerDeletionReason),
}

impl DefaultGcPolicy {
    fn is_peer_abandoned(&self, stats: &PeerStats, now: u64) -> bool {
        // If last_seen is 0, this peer was never properly tracked.
        // For safety, we avoid deleting data from peers we've never seen.
        if stats.last_seen == 0 {
            return false;
        }

        // Dynamic retention based on owner trust.
        let retention_days = stats.compute_retention_days();
        let threshold_secs = retention_days * SECONDS_PER_DAY;

        // Check if last_seen is older than their retention window.
        let age = now.saturating_sub(stats.last_seen);
        age > threshold_secs
    }
}

impl GcPolicy for DefaultGcPolicy {
    fn apply_peer_maintenance(&self, stats: &mut PeerStats, now: u64) -> bool {
        let mut modified = false;

        // Apply daily score decay toward zero.
        if stats.decay_score_toward_zero(now) {
            modified = true;
        }

        // Also apply positive score decay toward baseline.
        if stats.decay_score_toward_baseline(now) {
            modified = true;
        }

        // Update retention credit using proportional online hours tracking (Issue #11).
        // `update_retention_credit` is idempotent within a day, so we detect changes by
        // comparing the relevant fields.
        let before_credit = stats.retention_credit;
        let before_online_hours = stats.online_hours_today;
        let before_update_day = stats.last_retention_update_day;
        stats.update_retention_credit(now);
        if stats.retention_credit != before_credit
            || stats.online_hours_today != before_online_hours
            || stats.last_retention_update_day != before_update_day
        {
            modified = true;
        }

        modified
    }

    fn peer_action(&self, stats: &mut PeerStats, now: u64) -> PeerPolicyAction {
        // Use unified ban_state() API for all ban decisions.
        use crate::metadata::BanReason;

        match stats.ban_state(now) {
            BanReason::HardBan { .. } => {
                return PeerPolicyAction::DeleteShards(PeerDeletionReason::HardBanned {
                    score: stats.score,
                });
            }
            BanReason::SoftBan { .. }
            | BanReason::OfflineFresh { .. }
            | BanReason::OfflineMature { .. } => {
                // RETENTION POLICY: Offline/soft-ban is a service restriction, not deletion.
                return PeerPolicyAction::None;
            }
            BanReason::None => {
                // Preserve existing behavior: only initiate hard-ban cooldown when in BanReason::None.
                if stats.score < HARD_BAN_THRESHOLD && stats.hard_banned_until.is_none() {
                    stats.apply_hard_ban(now);
                    return PeerPolicyAction::PersistOnly(
                        PeerPolicyUpdate::HardBanCooldownStarted { score: stats.score },
                    );
                }
            }
        }

        if self.is_peer_abandoned(stats, now) {
            let retention_days = stats.compute_retention_days();
            let days_since_last_seen = now.saturating_sub(stats.last_seen) / SECONDS_PER_DAY;
            return PeerPolicyAction::DeleteShards(PeerDeletionReason::Abandoned {
                retention_days,
                days_since_last_seen,
            });
        }

        PeerPolicyAction::None
    }
}
