//! End-to-end integration and unit verification for Backdit Phase 12:
//! Bandwidth Controls and Resource Scheduling (§32, §33, §34).
//!
//! Verifies:
//! 1. Sub-chunked token bucket acquisition without deadlocks (Guardrail 1).
//! 2. Midnight wrap-around in BackgroundSchedule (Guardrail 2).
//! 3. In-memory atomic volume accounting & UTC midnight rollover (Guardrail 3, Decision 2).
//! 4. Never blocking inbound audits or recovery lookups on volume caps (Guardrail 4).
//! 5. Metered network mode selective gating (Decision 3).
//! 6. Low-core CPU partitioning (Guardrail 5).
//! 7. Route-class API concurrency isolation (Master Plan §34).

use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;

use backdit::api::concurrency::RouteClassConcurrency;
use backdit::bandwidth::{
    ResourceScheduler, TokenBucketRateLimiter, TrafficClass, TransferVolumeTracker,
};
use backdit::config::{BackgroundSchedule, BandwidthConfig, MetadataConfig};
use backdit::metadata::MetadataDb;
use backdit::workers::WorkerSet;
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn test_guardrail_1_sub_chunked_token_bucket_no_deadlock() {
    // 5 MiB/s limiter
    let limiter = TokenBucketRateLimiter::new(Some(5 * 1024 * 1024));

    // Request 1 MiB (sliced into sixteen 64 KiB internal chunks)
    let start = Instant::now();
    limiter.acquire(1024 * 1024).await;
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_millis(500),
        "Acquisition took too long: {:?}",
        elapsed
    );

    // Update to unlimited rate dynamically
    limiter.update_rate(None).await;
    let start_unlimited = Instant::now();
    // 16 MiB large frame should acquire instantly without deadlock
    limiter.acquire(16 * 1024 * 1024).await;
    assert!(start_unlimited.elapsed() < Duration::from_millis(50));
}

#[test]
fn test_guardrail_2_midnight_wrap_around_background_schedule() {
    // Overnight schedule: 22:00 to 06:00
    let overnight = BackgroundSchedule {
        window_start_hour: 22,
        window_end_hour: 6,
        off_window_throttle_basis_points: 2000,
    };
    assert!(overnight.validate().is_ok());

    // Inside window
    assert!(overnight.is_in_maintenance_window(22));
    assert!(overnight.is_in_maintenance_window(23));
    assert!(overnight.is_in_maintenance_window(0));
    assert!(overnight.is_in_maintenance_window(3));
    assert!(overnight.is_in_maintenance_window(5));

    // Outside window
    assert!(!overnight.is_in_maintenance_window(6));
    assert!(!overnight.is_in_maintenance_window(12));
    assert!(!overnight.is_in_maintenance_window(21));

    // Standard intra-day schedule: 01:00 to 05:00
    let intraday = BackgroundSchedule {
        window_start_hour: 1,
        window_end_hour: 5,
        off_window_throttle_basis_points: 3000,
    };
    assert!(intraday.is_in_maintenance_window(1));
    assert!(intraday.is_in_maintenance_window(3));
    assert!(intraday.is_in_maintenance_window(4));
    assert!(!intraday.is_in_maintenance_window(0));
    assert!(!intraday.is_in_maintenance_window(5));
    assert!(!intraday.is_in_maintenance_window(14));

    // 24-hour schedule: start == end
    let all_day = BackgroundSchedule {
        window_start_hour: 8,
        window_end_hour: 8,
        off_window_throttle_basis_points: 10_000,
    };
    for h in 0..=23 {
        assert!(all_day.is_in_maintenance_window(h));
    }
}

#[test]
fn test_guardrail_3_and_decision_2_atomic_volume_accounting_utc_midnight_reset() {
    let temp = TempDir::new().unwrap();
    let db_path = temp.path().join("bandwidth.redb");
    let db = MetadataDb::open(&db_path, &MetadataConfig::default()).unwrap();

    let day_epoch = 20_000u64;
    let t0 = day_epoch * 86400 + 23 * 3600; // 23:00 UTC
    let tracker = TransferVolumeTracker::new(t0);

    // Record 50 MiB on day 20,000
    let fifty_mib = 50 * 1024 * 1024;
    tracker.record_transfer(fifty_mib, t0);
    assert_eq!(tracker.daily_bytes(), fifty_mib);
    assert_eq!(tracker.monthly_bytes(), fifty_mib);

    // Advance to day 20,001 at 01:00 UTC (past UTC midnight)
    let t1 = (day_epoch + 1) * 86400 + 3600;
    let twenty_mib = 20 * 1024 * 1024;
    tracker.record_transfer(twenty_mib, t1);

    // Daily volume resets to 20 MiB; monthly volume accumulates to 70 MiB
    assert_eq!(tracker.daily_bytes(), twenty_mib);
    assert_eq!(tracker.monthly_bytes(), fifty_mib + twenty_mib);

    // Flush to Redb (zero per-chunk Redb writes)
    tracker.flush_to_db(&db, t1).unwrap();

    // Reload from Redb in fresh tracker instance
    let restored = TransferVolumeTracker::load_from_db(&db, t1).unwrap();
    assert_eq!(restored.daily_bytes(), twenty_mib);
    assert_eq!(restored.monthly_bytes(), fifty_mib + twenty_mib);
}

#[test]
fn test_guardrail_4_critical_inbound_never_blocked_on_volume_caps() {
    let tracker = TransferVolumeTracker::new(1000);
    let one_gib = 1024 * 1024 * 1024;

    // Simulate transfer volume exceeding daily and monthly caps
    tracker.record_transfer(10 * one_gib, 1000);

    let config = BandwidthConfig {
        max_daily_transfer_gib: Some(5),   // 5 GiB cap
        max_monthly_transfer_gib: Some(8), // 8 GiB cap
        ..Default::default()
    };

    // Routine maintenance and user transfers are rejected
    assert!(!tracker.is_transfer_admissible_at(
        TrafficClass::RoutineMaintenance,
        &config,
        1024,
        1000
    ));
    assert!(!tracker.is_transfer_admissible_at(TrafficClass::UserTransfer, &config, 1024, 1000));

    // Guardrail 4: Inbound audit challenges and recovery lookups MUST NEVER be blocked
    assert!(tracker.is_transfer_admissible_at(TrafficClass::CriticalInbound, &config, 1024, 1000));
}

#[test]
fn test_decision_3_metered_mode_behavior() {
    let tracker = Arc::new(TransferVolumeTracker::new(1000));
    let scheduler = ResourceScheduler::new(tracker);

    let config = BandwidthConfig {
        metered_mode: true,
        ..Default::default()
    };

    // Routine audits suspended in metered mode
    assert!(!scheduler.should_run_routine_audit(&config, 1000));

    // Routine repairs suspended in metered mode
    assert!(!scheduler.should_admit_repair(&config, false, 1024 * 1024));

    // Emergency repairs (stripe <= K + 1 surviving pieces) admitted in metered mode
    assert!(scheduler.should_admit_repair(&config, true, 1024 * 1024));
}

#[test]
fn test_guardrail_5_low_core_cpu_partitioning() {
    let cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2);
    let slots = WorkerSet::optimal_cpu_slots();

    if cores <= 4 {
        // On systems with <= 4 cores, cap to max(1, cores / 2)
        assert_eq!(slots, (cores / 2).max(1));
    } else {
        // On systems with > 4 cores, reserve at least 2 cores for Tokio reactor
        assert!(slots >= 2 && slots <= cores - 2);
    }

    let cancel = CancellationToken::new();
    let workers = WorkerSet::new(cancel);
    assert_eq!(workers.cpu_slots_capacity(), slots);
}

#[test]
fn test_master_plan_34_route_class_concurrency_isolation() {
    let concurrency = RouteClassConcurrency::new(32, 4, 16);

    // 1. Verify route classification
    let control_sem = concurrency.classify_path("/api/v1/status");
    let transfer_sem = concurrency.classify_path("/api/v1/files/upload-local");

    assert_eq!(control_sem.available_permits(), 32);
    assert_eq!(transfer_sem.available_permits(), 4);

    // 2. Exhaust all transfer permits (simulate 4 active heavy uploads)
    let permit1 = transfer_sem.try_acquire().unwrap();
    let permit2 = transfer_sem.try_acquire().unwrap();
    let permit3 = transfer_sem.try_acquire().unwrap();
    let permit4 = transfer_sem.try_acquire().unwrap();

    // Data transfer pool is fully saturated
    assert_eq!(transfer_sem.available_permits(), 0);
    assert!(transfer_sem.try_acquire().is_err());

    // 3. Control and status permits remain 100% available and unstarved!
    assert_eq!(control_sem.available_permits(), 32);
    let control_permit = control_sem.try_acquire();
    assert!(control_permit.is_ok());

    drop(permit1);
    drop(permit2);
    drop(permit3);
    drop(permit4);
    drop(control_permit);
}

#[tokio::test]
async fn test_hotpath_upload_download_rate_limiting_and_volume_recording() {
    use backdit::bandwidth::BandwidthManager;

    let tracker = Arc::new(TransferVolumeTracker::new(1000));
    let config = BandwidthConfig {
        max_upload_mbps: Some(10),   // 10 Mbps = 1,250,000 bytes/sec
        max_download_mbps: Some(20), // 20 Mbps = 2,500,000 bytes/sec
        max_daily_transfer_gib: Some(5),
        ..Default::default()
    };
    let mgr = BandwidthManager::new(tracker.clone(), &config, 1000);

    // 1. Foreground shard upload acquires from upload_limiter and records in tracker
    let initial_daily = tracker.daily_bytes();
    let upload_bytes = 65_536; // 64 KiB shard
    let ok = mgr.acquire_upload(upload_bytes, &config, 1000).await;
    assert!(ok);
    assert_eq!(tracker.daily_bytes(), initial_daily + upload_bytes as u64);

    // 2. Foreground shard download acquires from download_limiter and records in tracker
    let download_bytes = 131_072; // 128 KiB
    let ok = mgr.acquire_download(download_bytes, &config, 1000).await;
    assert!(ok);
    assert_eq!(
        tracker.daily_bytes(),
        initial_daily + upload_bytes as u64 + download_bytes as u64
    );

    // 3. Exceeding volume quota rejects non-critical foreground uploads
    tracker.record_transfer(6 * 1024 * 1024 * 1024, 1000); // Exceed 5 GiB cap
    let ok = mgr.acquire_upload(upload_bytes, &config, 1000).await;
    assert!(
        !ok,
        "Foreground upload must be rejected when volume quota is exhausted"
    );
}

#[tokio::test]
async fn test_hotpath_repair_and_audit_limiter_off_window_scaling() {
    use backdit::bandwidth::BandwidthManager;

    let tracker = Arc::new(TransferVolumeTracker::new(1000));
    // Off-window schedule: maintenance is from 02:00 to 05:00 UTC.
    // At t = 12 * 3600 (12:00 UTC), node is outside the maintenance window.
    // Off-window throttle is 20% (2000 basis points).
    let schedule = BackgroundSchedule {
        window_start_hour: 2,
        window_end_hour: 5,
        off_window_throttle_basis_points: 2000,
    };
    let config = BandwidthConfig {
        repair_bandwidth_bytes_per_sec: 2 * 1024 * 1024, // 2 MiB/s
        audit_bandwidth_bytes_per_sec: 500 * 1024,       // 500 KiB/s
        background_schedule: Some(schedule),
        ..Default::default()
    };
    let mgr = BandwidthManager::new(tracker.clone(), &config, 12 * 3600);

    // Outside window (12:00 UTC):
    // Effective repair rate = 2 MiB/s * 20% = 419,430 bytes/sec
    // Effective audit rate = 500 KiB/s * 20% = 100 KiB/s = 102,400 bytes/sec
    let effective_repair = mgr
        .scheduler()
        .effective_repair_bandwidth(&config, 12 * 3600);
    assert_eq!(effective_repair, 2 * 1024 * 1024 * 2000 / 10_000);

    let effective_audit = mgr
        .scheduler()
        .effective_audit_bandwidth(&config, 12 * 3600);
    assert_eq!(effective_audit, 500 * 1024 * 2000 / 10_000);

    // Inside window (03:00 UTC): 100% full bandwidth
    let effective_repair_in = mgr
        .scheduler()
        .effective_repair_bandwidth(&config, 3 * 3600);
    assert_eq!(effective_repair_in, 2 * 1024 * 1024);

    let effective_audit_in = mgr.scheduler().effective_audit_bandwidth(&config, 3 * 3600);
    assert_eq!(effective_audit_in, 500 * 1024);

    // Repair acquisition records bytes in tracker
    let initial = tracker.daily_bytes();
    let admitted = mgr.acquire_repair(65_536, &config, false, 12 * 3600).await;
    assert!(admitted);
    assert_eq!(tracker.daily_bytes(), initial + 65_536);

    // Audit acquisition records bytes in tracker
    let admitted_audit = mgr.acquire_audit(65_536, &config, 12 * 3600).await;
    assert!(admitted_audit);
    assert_eq!(tracker.daily_bytes(), initial + 2 * 65_536);
}

#[tokio::test]
async fn test_hotpath_host_critical_inbound_accounting_and_exemption() {
    use backdit::bandwidth::BandwidthManager;

    let tracker = Arc::new(TransferVolumeTracker::new(1000));
    let config = BandwidthConfig {
        max_daily_transfer_gib: Some(1), // 1 GiB cap
        ..Default::default()
    };
    let mgr = BandwidthManager::new(tracker.clone(), &config, 1000);

    // Exhaust daily cap completely
    tracker.record_transfer(2 * 1024 * 1024 * 1024, 1000);

    // Regular routine maintenance is blocked
    assert!(!tracker.is_transfer_admissible_at(
        TrafficClass::RoutineMaintenance,
        &config,
        1024,
        1000
    ));

    // Host Critical Inbound (Audit proof, GetCapsuleHeader, GetCapsule) is NEVER blocked!
    assert!(tracker.is_transfer_admissible_at(TrafficClass::CriticalInbound, &config, 1024, 1000));

    // Host records served critical inbound bytes
    let initial = tracker.daily_bytes();
    mgr.record_critical_inbound(65_536, 1000);
    assert_eq!(tracker.daily_bytes(), initial + 65_536);
}
