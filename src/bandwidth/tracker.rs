//! Transfer volume accounting and operational gating (Phase 12).
//!
//! Implements:
//! - Guardrail 3: In-memory atomic volume accounting on the hot path (zero Redb writes per chunk).
//! - Guardrail 4: Inbound audit challenges and recovery lookups are NEVER blocked on volume caps.
//! - Decision 2: Rolling daily/monthly volume reset at UTC midnight.
//! - Decision 3: Metered mode selectively pauses routine maintenance while admitting emergency repairs.

use serde::{Deserialize, Serialize};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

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

struct VolumeState {
    daily_bytes: u64,
    monthly_bytes: u64,
    current_day_epoch: u64,
    current_month_epoch: u32,
}

impl VolumeState {
    fn apply_rollover(&mut self, now_ts: u64) {
        let day_epoch = now_ts / 86400;
        let (year, month) = unix_to_utc_year_month(now_ts);
        let month_epoch = year * 100 + (month as u32);
        if day_epoch > self.current_day_epoch {
            self.current_day_epoch = day_epoch;
            self.daily_bytes = 0;
        }
        if month_epoch > self.current_month_epoch {
            self.current_month_epoch = month_epoch;
            self.monthly_bytes = 0;
        }
    }
}

/// In-memory transfer volume tracker (Guardrail 3: zero Redb writes on hot path).
pub struct TransferVolumeTracker {
    state: Mutex<VolumeState>,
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
            state: Mutex::new(VolumeState {
                daily_bytes: 0,
                monthly_bytes: 0,
                current_day_epoch: day_epoch,
                current_month_epoch: month_epoch,
            }),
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

            let mut state = tracker.state.lock().unwrap_or_else(|e| e.into_inner());
            // Restore daily count only if within the same UTC day
            if record.day_epoch == current_day {
                state.daily_bytes = record.daily_bytes;
                state.current_day_epoch = current_day;
            }
            // Restore monthly count only if within the same UTC month
            if record.month_epoch == current_month {
                state.monthly_bytes = record.monthly_bytes;
                state.current_month_epoch = current_month;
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

        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if now_ts > 0 {
            state.apply_rollover(now_ts);
        }

        // Check daily volume cap
        if let Some(daily_cap_gib) = config.max_daily_transfer_gib {
            let daily_cap_bytes = (daily_cap_gib as u64).saturating_mul(1024 * 1024 * 1024);
            if state.daily_bytes.saturating_add(incoming_bytes) > daily_cap_bytes {
                return false;
            }
        }

        // Check monthly volume cap
        if let Some(monthly_cap_gib) = config.max_monthly_transfer_gib {
            let monthly_cap_bytes = (monthly_cap_gib as u64).saturating_mul(1024 * 1024 * 1024);
            if state.monthly_bytes.saturating_add(incoming_bytes) > monthly_cap_bytes {
                return false;
            }
        }

        true
    }

    /// Checks and applies UTC midnight and month rollover atomically with byte counters.
    pub fn check_rollover(&self, now_ts: u64) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.apply_rollover(now_ts);
    }

    /// Records transferred bytes on the hot path atomically with midnight/month rollover.
    pub fn record_transfer(&self, bytes: u64, now_ts: u64) {
        if bytes == 0 {
            return;
        }

        {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            state.apply_rollover(now_ts);
            state.daily_bytes = state.daily_bytes.saturating_add(bytes);
            state.monthly_bytes = state.monthly_bytes.saturating_add(bytes);
        }
        self.unflushed_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Returns true if accumulated in-memory transfers exceed the persistence threshold.
    pub fn needs_flush(&self) -> bool {
        self.unflushed_bytes.load(Ordering::Relaxed) >= FLUSH_THRESHOLD_BYTES
    }

    /// Flushes a consistent snapshot of in-memory counters to Redb (never holds lock across I/O).
    pub fn flush_to_db(&self, db: &MetadataDb, now_ts: u64) -> Result<(), MetadataError> {
        let record = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if now_ts > 0 {
                state.apply_rollover(now_ts);
            }
            BandwidthUsageRecord {
                day_epoch: state.current_day_epoch,
                daily_bytes: state.daily_bytes,
                month_epoch: state.current_month_epoch,
                monthly_bytes: state.monthly_bytes,
                updated_at: now_ts,
            }
        };
        let unflushed_before = self.unflushed_bytes.load(Ordering::Acquire);

        db.set_bandwidth_usage(&record)?;
        let _ = self
            .unflushed_bytes
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                Some(cur.saturating_sub(unflushed_before))
            });
        Ok(())
    }

    pub fn daily_bytes(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .daily_bytes
    }

    pub fn monthly_bytes(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .monthly_bytes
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
        tracker.record_transfer(100 * 1024 * 1024 * 1024, 1000);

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
        assert_eq!(tracker.state.lock().unwrap().current_day_epoch, 1);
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

    #[test]
    fn concurrent_rollover_and_flush_preserve_new_day_bytes_and_consistent_snapshot() {
        use std::sync::{Arc, Barrier};

        let day1 = 1_769_900_400u64; // 2026-01-31 23:00:00 UTC
        let day2 = day1 + 3_600; // 2026-02-01 00:00:00 UTC
        let tracker = Arc::new(TransferVolumeTracker::new(day1));
        tracker.record_transfer(50_000, day1);

        let threads = 8usize;
        let per_thread_iters = 500u64;
        let barrier = Arc::new(Barrier::new(threads));
        let mut handles = Vec::new();
        for _ in 0..threads {
            let t = Arc::clone(&tracker);
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                b.wait();
                for _ in 0..per_thread_iters {
                    t.record_transfer(100, day2);
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let expected = (threads as u64) * per_thread_iters * 100;
        assert_eq!(tracker.daily_bytes(), expected);
        assert_eq!(tracker.monthly_bytes(), expected);

        let db = MetadataDb::open_in_memory(&crate::config::MetadataConfig::default()).unwrap();
        tracker.flush_to_db(&db, day2 + 86_400).unwrap();
        let saved = db.get_bandwidth_usage().unwrap().unwrap();
        assert_eq!(saved.day_epoch, (day2 + 86_400) / 86_400);
        assert_eq!(saved.daily_bytes, 0);
        assert_eq!(saved.monthly_bytes, expected);
    }
}
