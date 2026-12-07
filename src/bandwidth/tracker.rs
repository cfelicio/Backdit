//! Transfer volume accounting and operational gating (Phase 12).
//!
//! Implements:
//! - Guardrail 3: In-memory atomic volume accounting on the hot path (zero Redb writes per chunk).
//! - Guardrail 4: Inbound audit challenges and recovery lookups are NEVER blocked on volume caps.
//! - Decision 2: Rolling daily/monthly volume reset at UTC midnight.
//! - Decision 3: Metered mode selectively pauses routine maintenance while admitting emergency repairs.

use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::config::BandwidthConfig;
use crate::metadata::MetadataDb;
use crate::metadata::MetadataError;

/// Threshold of accumulated transfer bytes before marking database flush needed (16 MiB).
pub const FLUSH_THRESHOLD_BYTES: u64 = 16 * 1024 * 1024;

/// Key in TABLE_BANDWIDTH_USAGE storing the active volume counters.
pub const BANDWIDTH_USAGE_KEY: &[u8] = b"backdit/bandwidth-usage/current";

/// Categories of network transfer with differing priority and admission guarantees.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficClass {
    /// Inbound Merkle audit challenges (`Audit`) and disaster recovery capsule fetches (`GetCapsule`).
    /// Adheres to Guardrail 4: NEVER blocked on daily or monthly volume caps.
    CriticalInbound,

    /// Emergency stripe repair when stripes are critically degraded (<= K + 1 surviving shards).
    /// Admitted even in metered network mode.
    EmergencyRepair,

    /// Routine background audits, standard repairs, and sync sweeps.
    /// Paused when volume caps are exceeded or when metered mode is active.
    RoutineMaintenance,

    /// User-initiated foreground transfers (uploads, downloads).
    UserTransfer,
}

/// Persisted bandwidth accounting record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BandwidthUsageRecord {
    pub day_epoch: u64,
    pub daily_bytes: u64,
    pub month_epoch: u32,
    pub monthly_bytes: u64,
    pub updated_at: u64,
}

/// In-memory lock-free transfer volume tracker (Guardrail 3).
pub struct TransferVolumeTracker {
    daily_bytes: AtomicU64,
    monthly_bytes: AtomicU64,
    current_day_epoch: AtomicU64,
    current_month_epoch: AtomicU32,
    unflushed_bytes: AtomicU64,
}

impl Default for TransferVolumeTracker {
    fn default() -> Self {
        Self::new(0)
    }
}

impl TransferVolumeTracker {
    /// Initializes a new tracker anchored to `now_ts` (Unix epoch seconds).
    pub fn new(now_ts: u64) -> Self {
        let day_epoch = now_ts / 86400;
        let (year, month) = unix_to_utc_year_month(now_ts);
        let month_epoch = year * 100 + (month as u32);

        Self {
            daily_bytes: AtomicU64::new(0),
            monthly_bytes: AtomicU64::new(0),
            current_day_epoch: AtomicU64::new(day_epoch),
            current_month_epoch: AtomicU32::new(month_epoch),
            unflushed_bytes: AtomicU64::new(0),
        }
    }

    /// Loads active counters from Redb, or initializes fresh if database is empty or epochs have elapsed.
    pub fn load_from_db(db: &MetadataDb, now_ts: u64) -> Result<Self, MetadataError> {
        let tracker = Self::new(now_ts);
        if let Some(record) = db.get_bandwidth_usage()? {
            let current_day = now_ts / 86400;
            let (year, month) = unix_to_utc_year_month(now_ts);
            let current_month = year * 100 + (month as u32);

            // Restore daily count only if within the same UTC day
            if record.day_epoch == current_day {
                tracker
                    .daily_bytes
                    .store(record.daily_bytes, Ordering::Relaxed);
                tracker
                    .current_day_epoch
                    .store(current_day, Ordering::Relaxed);
            }
            // Restore monthly count only if within the same UTC month
            if record.month_epoch == current_month {
                tracker
                    .monthly_bytes
                    .store(record.monthly_bytes, Ordering::Relaxed);
                tracker
                    .current_month_epoch
                    .store(current_month, Ordering::Relaxed);
            }
        }
        Ok(tracker)
    }

    /// Evaluates transfer admission adhering to Guardrail 4 and Decision 3.
    pub fn is_transfer_admissible(
        &self,
        class: TrafficClass,
        config: &BandwidthConfig,
        incoming_bytes: u64,
    ) -> bool {
        let now_ts = crate::common::time::unix_timestamp().unwrap_or(0);
        self.is_transfer_admissible_at(class, config, incoming_bytes, now_ts)
    }

    /// Evaluates transfer admission at an explicit Unix timestamp, rolling over daily/monthly
    /// counters across UTC midnight and month boundaries before checking caps.
    pub fn is_transfer_admissible_at(
        &self,
        class: TrafficClass,
        config: &BandwidthConfig,
        incoming_bytes: u64,
        now_ts: u64,
    ) -> bool {
        // Guardrail 4: Inbound audit challenges and recovery lookups are NEVER blocked on volume caps
        if class == TrafficClass::CriticalInbound {
            return true;
        }

        // Decision 3: Metered mode suspends routine background maintenance
        if config.metered_mode && class == TrafficClass::RoutineMaintenance {
            return false;
        }

        if now_ts > 0 {
            self.check_rollover(now_ts);
        }

        // Check daily volume cap
        if let Some(daily_cap_gib) = config.max_daily_transfer_gib {
            let daily_cap_bytes = (daily_cap_gib as u64).saturating_mul(1024 * 1024 * 1024);
            if self.daily_bytes().saturating_add(incoming_bytes) > daily_cap_bytes {
                return false;
            }
        }

        // Check monthly volume cap
        if let Some(monthly_cap_gib) = config.max_monthly_transfer_gib {
            let monthly_cap_bytes = (monthly_cap_gib as u64).saturating_mul(1024 * 1024 * 1024);
            if self.monthly_bytes().saturating_add(incoming_bytes) > monthly_cap_bytes {
                return false;
            }
        }

        true
    }

    /// Checks and applies UTC midnight and month rollover using atomic compare_exchange (Item 2).
    /// Only the winning thread that transitions from cur_epoch to new_epoch zeroes out the byte counters,
    /// preventing concurrent transfers from being clobbered.
    pub fn check_rollover(&self, now_ts: u64) {
        let day_epoch = now_ts / 86400;
        let (year, month) = unix_to_utc_year_month(now_ts);
        let month_epoch = year * 100 + (month as u32);

        let cur_day = self.current_day_epoch.load(Ordering::Acquire);
        if day_epoch > cur_day
            && self
                .current_day_epoch
                .compare_exchange(cur_day, day_epoch, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            self.daily_bytes.store(0, Ordering::Release);
        }

        let cur_month = self.current_month_epoch.load(Ordering::Acquire);
        if month_epoch > cur_month
            && self
                .current_month_epoch
                .compare_exchange(cur_month, month_epoch, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            self.monthly_bytes.store(0, Ordering::Release);
        }
    }

    /// Records transferred bytes on the hot path in lock-free atomic counters (Guardrail 3).
    pub fn record_transfer(&self, bytes: u64, now_ts: u64) {
        if bytes == 0 {
            return;
        }

        // Apply atomic CAS midnight / month rollover before accumulating
        self.check_rollover(now_ts);

        self.daily_bytes.fetch_add(bytes, Ordering::Relaxed);
        self.monthly_bytes.fetch_add(bytes, Ordering::Relaxed);
        self.unflushed_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Returns true if accumulated in-memory transfers exceed the persistence threshold.
    pub fn needs_flush(&self) -> bool {
        self.unflushed_bytes.load(Ordering::Relaxed) >= FLUSH_THRESHOLD_BYTES
    }

    /// Flushes in-memory atomic counters to Redb (e.g. on Sentinel tick or daemon shutdown).
    pub fn flush_to_db(&self, db: &MetadataDb, now_ts: u64) -> Result<(), MetadataError> {
        let record = BandwidthUsageRecord {
            day_epoch: self.current_day_epoch.load(Ordering::Relaxed),
            daily_bytes: self.daily_bytes.load(Ordering::Relaxed),
            month_epoch: self.current_month_epoch.load(Ordering::Relaxed),
            monthly_bytes: self.monthly_bytes.load(Ordering::Relaxed),
            updated_at: now_ts,
        };

        db.set_bandwidth_usage(&record)?;
        self.unflushed_bytes.store(0, Ordering::Relaxed);
        Ok(())
    }

    pub fn daily_bytes(&self) -> u64 {
        self.daily_bytes.load(Ordering::Relaxed)
    }

    pub fn monthly_bytes(&self) -> u64 {
        self.monthly_bytes.load(Ordering::Relaxed)
    }
}

/// Converts Unix timestamp in seconds to (UTC Year, UTC Month 1..=12).
/// Howard Hinnant's Euclidean Gregorian algorithm: O(1), no heap allocations, no dependencies.
pub fn unix_to_utc_year_month(ts: u64) -> (u32, u8) {
    let days = (ts / 86400) as i64;
    let z = days + 719468;
    let era = (if z >= 0 { z } else { z - 146096 }) / 146097;
    let doe = (z - era * 146097) as u32;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y as u32, m as u8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_unix_to_utc_year_month() {
        assert_eq!(unix_to_utc_year_month(0), (1970, 1)); // 1970-01-01
        // 2026-11-14 approx 1,794,700,000s
        assert_eq!(unix_to_utc_year_month(1_794_700_000), (2026, 11));
    }

    #[test]
    fn test_atomic_volume_accounting_and_utc_midnight_reset() {
        let t0 = 100_000 * 86400 + 3600; // Day 100,000 at 01:00 UTC
        let tracker = TransferVolumeTracker::new(t0);

        tracker.record_transfer(10 * 1024 * 1024, t0);
        tracker.record_transfer(15 * 1024 * 1024, t0 + 100);
        assert_eq!(tracker.daily_bytes(), 25 * 1024 * 1024);
        assert_eq!(tracker.monthly_bytes(), 25 * 1024 * 1024);

        // Advance to next UTC day (Day 100,001 at 00:01 UTC)
        let t1 = (100_000 + 1) * 86400 + 60;
        tracker.record_transfer(5 * 1024 * 1024, t1);

        // Daily bytes reset to 5 MiB
        assert_eq!(tracker.daily_bytes(), 5 * 1024 * 1024);
        // Monthly bytes accumulated to 30 MiB
        assert_eq!(tracker.monthly_bytes(), 30 * 1024 * 1024);
    }

    #[test]
    fn test_guardrail_4_critical_inbound_never_blocked() {
        let tracker = TransferVolumeTracker::new(1000);
        // Exceed daily cap
        tracker
            .daily_bytes
            .store(100 * 1024 * 1024 * 1024, Ordering::Relaxed);

        let config = BandwidthConfig {
            max_daily_transfer_gib: Some(10), // 10 GiB cap
            ..Default::default()
        };

        // Routine maintenance is rejected
        assert!(!tracker.is_transfer_admissible_at(
            TrafficClass::RoutineMaintenance,
            &config,
            1024,
            1000
        ));

        // Critical inbound (Audit / Recovery fetch) IS ADMITTED (Guardrail 4)
        assert!(tracker.is_transfer_admissible_at(
            TrafficClass::CriticalInbound,
            &config,
            1024,
            1000
        ));
    }

    #[test]
    fn test_metered_mode_behavior_decision_3() {
        let tracker = TransferVolumeTracker::new(1000);
        let config = BandwidthConfig {
            metered_mode: true,
            ..Default::default()
        };

        // Routine maintenance suspended in metered mode
        assert!(!tracker.is_transfer_admissible(TrafficClass::RoutineMaintenance, &config, 1024));

        // Emergency repair permitted
        assert!(tracker.is_transfer_admissible(TrafficClass::EmergencyRepair, &config, 1024));

        // User transfers permitted
        assert!(tracker.is_transfer_admissible(TrafficClass::UserTransfer, &config, 1024));
    }

    #[test]
    fn test_concurrent_midnight_rollover_atomic_cas() {
        use std::sync::Arc;

        // Start at t = 1000 (day 0)
        let tracker = Arc::new(TransferVolumeTracker::new(1000));
        tracker.record_transfer(50_000, 1000);
        assert_eq!(tracker.daily_bytes(), 50_000);

        // Advance to next day at UTC midnight (day 1, t = 86_400)
        // Spawn 20 threads simultaneously recording 1,000 bytes at t = 86_400
        let mut handles = Vec::new();
        for _ in 0..20 {
            let t = tracker.clone();
            handles.push(std::thread::spawn(move || {
                t.record_transfer(1_000, 86_400);
            }));
        }

        for h in handles {
            h.join().unwrap();
        }

        // The day must be 1
        assert_eq!(tracker.current_day_epoch.load(Ordering::Relaxed), 1);
        // All 20 threads' transfers (20 * 1,000 = 20,000 bytes) must be preserved in the new day,
        // without clobbering from redundant zeroing.
        assert_eq!(tracker.daily_bytes(), 20_000);
    }

    #[test]
    fn unix_to_utc_year_month_late_february_non_leap_and_leap_years() {
        // 2026-02-25 00:00:00 UTC = 1_771_977_600
        // Cover every day through 2028-03-02 (including 2026-02-28, 2027-02-28, 2028-02-29).
        let start_day: u64 = 1_771_977_600 / 86_400;
        let expected_month_lengths = |y: u32, m: u8| -> u8 {
            match m {
                1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
                4 | 6 | 9 | 11 => 30,
                2 => {
                    if (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400) {
                        29
                    } else {
                        28
                    }
                }
                _ => unreachable!(),
            }
        };
        let (mut y, mut m, mut d) = (2026u32, 2u8, 25u8);
        for offset in 0..740u64 {
            let ts = (start_day + offset) * 86_400;
            assert_eq!(
                unix_to_utc_year_month(ts),
                (y, m),
                "mismatch at {y:04}-{m:02}-{d:02}"
            );
            d += 1;
            if d > expected_month_lengths(y, m) {
                d = 1;
                m += 1;
                if m > 12 {
                    m = 1;
                    y += 1;
                }
            }
        }
    }

    #[test]
    fn capped_transfer_admissibility_unlocks_across_utc_midnight_and_month_rollover() {
        // 2026-01-31 23:00:00 UTC = 1_769_900_400
        let jan31 = 1_769_900_400u64;
        let feb01 = jan31 + 3_600; // 2026-02-01 00:00:00 UTC
        let tracker = TransferVolumeTracker::new(jan31);
        let cfg = BandwidthConfig {
            max_daily_transfer_gib: Some(1),
            max_monthly_transfer_gib: Some(1),
            ..Default::default()
        };
        tracker.record_transfer(1024 * 1024 * 1024, jan31);
        assert!(!tracker.is_transfer_admissible_at(TrafficClass::UserTransfer, &cfg, 1024, jan31));
        // Crossing UTC midnight & month rollover must unlock without any prior record_transfer.
        assert!(tracker.is_transfer_admissible_at(TrafficClass::UserTransfer, &cfg, 1024, feb01));
        assert_eq!(tracker.daily_bytes(), 0);
        assert_eq!(tracker.monthly_bytes(), 0);
    }
}
