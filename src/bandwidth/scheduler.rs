//! Resource scheduler and quiet-hour maintenance coordinator (Phase 12).
//!
//! Implements:
//! - Guardrail 2: Midnight wrap-around in `BackgroundSchedule`.
//! - Decision 3: Metered mode priority arbitration (emergency repairs vs routine maintenance).
//! - Subsystem throttling outside maintenance windows.

use super::tracker::{TrafficClass, TransferVolumeTracker};
use crate::config::BandwidthConfig;
use std::sync::Arc;

/// Operational resource and maintenance scheduler.
pub struct ResourceScheduler {
    tracker: Arc<TransferVolumeTracker>,
}

impl ResourceScheduler {
    pub fn new(tracker: Arc<TransferVolumeTracker>) -> Self {
        Self { tracker }
    }

    pub fn tracker(&self) -> &Arc<TransferVolumeTracker> {
        &self.tracker
    }

    /// Returns current UTC hour of the day (0..=23).
    pub fn current_utc_hour(now_ts: u64) -> u8 {
        ((now_ts % 86400) / 3600) as u8
    }

    /// Evaluates whether the node is currently inside its configured maintenance window (quiet hours).
    ///
    /// Implements Guardrail 2:
    /// - Returns true if no schedule is set (24/7 unthrottled).
    /// - Correctly resolves overnight wrap-around schedules (e.g. 22:00 to 06:00).
    pub fn is_in_maintenance_window(&self, config: &BandwidthConfig, now_ts: u64) -> bool {
        match &config.background_schedule {
            Some(schedule) => {
                let hour = Self::current_utc_hour(now_ts);
                schedule.is_in_maintenance_window(hour)
            }
            None => true,
        }
    }

    /// Returns the active throttling multiplier in basis points (10,000 = 100% full speed).
    pub fn throttle_basis_points(&self, config: &BandwidthConfig, now_ts: u64) -> u16 {
        if self.is_in_maintenance_window(config, now_ts) {
            10_000 // 100%
        } else {
            config
                .background_schedule
                .as_ref()
                .map(|s| s.off_window_throttle_basis_points)
                .unwrap_or(10_000)
        }
    }

    /// Evaluates whether routine background audits should proceed.
    pub fn should_run_routine_audit(&self, config: &BandwidthConfig, now_ts: u64) -> bool {
        self.should_run_routine_audit_bytes(0, config, now_ts)
    }

    pub fn should_run_routine_audit_bytes(
        &self,
        bytes: u64,
        config: &BandwidthConfig,
        now_ts: u64,
    ) -> bool {
        self.tracker.is_transfer_admissible_at(
            TrafficClass::RoutineMaintenance,
            config,
            bytes,
            now_ts,
        )
    }

    /// Evaluates whether a repair job should be admitted.
    ///
    /// Decision 3:
    /// - If `is_emergency` is true (stripe degraded to <= K + 1 surviving shards), admitted even in metered mode.
    /// - Routine repairs are suspended in metered mode or when transfer volume caps are exceeded.
    pub fn should_admit_repair(
        &self,
        config: &BandwidthConfig,
        is_emergency: bool,
        estimated_bytes: u64,
    ) -> bool {
        let now_ts = crate::common::time::unix_timestamp().unwrap_or(0);
        self.should_admit_repair_at(config, is_emergency, estimated_bytes, now_ts)
    }

    pub fn should_admit_repair_at(
        &self,
        config: &BandwidthConfig,
        is_emergency: bool,
        estimated_bytes: u64,
        now_ts: u64,
    ) -> bool {
        let class = if is_emergency {
            TrafficClass::EmergencyRepair
        } else {
            TrafficClass::RoutineMaintenance
        };
        self.tracker
            .is_transfer_admissible_at(class, config, estimated_bytes, now_ts)
    }

    /// Calculates effective repair bandwidth in bytes per second considering off-window throttling.
    pub fn effective_repair_bandwidth(&self, config: &BandwidthConfig, now_ts: u64) -> u64 {
        let base = config.repair_bandwidth_bytes_per_sec;
        let bps = self.throttle_basis_points(config, now_ts) as u64;
        (base.saturating_mul(bps) / 10_000).max(1024)
    }

    /// Calculates effective audit bandwidth in bytes per second considering off-window throttling.
    pub fn effective_audit_bandwidth(&self, config: &BandwidthConfig, now_ts: u64) -> u64 {
        let base = config.audit_bandwidth_bytes_per_sec;
        let bps = self.throttle_basis_points(config, now_ts) as u64;
        (base.saturating_mul(bps) / 10_000).max(1024)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::BackgroundSchedule;

    #[test]
    fn test_guardrail_2_midnight_wrap_around_schedule() {
        let tracker = Arc::new(TransferVolumeTracker::new(0));
        let scheduler = ResourceScheduler::new(tracker);

        // Overnight maintenance window: 22:00 to 06:00
        let schedule = BackgroundSchedule {
            window_start_hour: 22,
            window_end_hour: 6,
            off_window_throttle_basis_points: 2000, // 20%
        };
        let config = BandwidthConfig {
            background_schedule: Some(schedule),
            ..Default::default()
        };

        // 23:00 UTC -> in window (100% speed)
        let t_23 = 23 * 3600;
        assert!(scheduler.is_in_maintenance_window(&config, t_23));
        assert_eq!(scheduler.throttle_basis_points(&config, t_23), 10_000);

        // 03:00 UTC -> in window (100% speed)
        let t_03 = 3 * 3600;
        assert!(scheduler.is_in_maintenance_window(&config, t_03));
        assert_eq!(scheduler.throttle_basis_points(&config, t_03), 10_000);

        // 14:00 UTC -> daytime outside window (20% speed)
        let t_14 = 14 * 3600;
        assert!(!scheduler.is_in_maintenance_window(&config, t_14));
        assert_eq!(scheduler.throttle_basis_points(&config, t_14), 2000);

        // Throttled bandwidth calculation
        assert_eq!(
            scheduler.effective_repair_bandwidth(&config, t_14),
            (config.repair_bandwidth_bytes_per_sec * 2000) / 10_000
        );
    }

    #[test]
    fn test_standard_intraday_schedule() {
        let tracker = Arc::new(TransferVolumeTracker::new(0));
        let scheduler = ResourceScheduler::new(tracker);

        // Standard maintenance window: 02:00 to 05:00
        let schedule = BackgroundSchedule {
            window_start_hour: 2,
            window_end_hour: 5,
            off_window_throttle_basis_points: 1000, // 10%
        };
        let config = BandwidthConfig {
            background_schedule: Some(schedule),
            ..Default::default()
        };

        assert!(scheduler.is_in_maintenance_window(&config, 3 * 3600));
        assert!(!scheduler.is_in_maintenance_window(&config, 3600));
        assert!(!scheduler.is_in_maintenance_window(&config, 6 * 3600));
    }
}
