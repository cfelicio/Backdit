//! Lightweight runtime metrics and rolling history for UI/observability.
//!
//! These metrics are intentionally in-memory (reset on restart, zero database writes)
//! and power the local Desktop and Browser/Docker dashboards with live throughput and
//! historical sparklines.

use std::collections::VecDeque;
use std::sync::{
    LazyLock, Mutex,
    atomic::{AtomicU64, Ordering},
};

pub const MAX_MINUTE_SAMPLES: usize = 60;
pub const MAX_HOUR_SAMPLES: usize = 24;

#[derive(Debug, Clone, Copy)]
pub struct MetricsSnapshot {
    pub dial_success_total: u64,
    pub dial_failure_total: u64,
    pub relay_connection_total: u64,

    pub rate_limited_rejects_total: u64,

    pub repair_queue_depth: u64,
    pub repair_queue_overflow_rejects_total: u64,
    pub repairs_in_progress: u64,
    pub repairs_started_total: u64,
    pub repairs_completed_total: u64,
    pub repairs_failed_total: u64,
    pub last_repair_started_ts: u64,
    pub last_repair_completed_ts: u64,

    pub owner_upload_bytes_total: u64,
    pub owner_download_bytes_total: u64,
    pub peer_upload_bytes_total: u64,
    pub peer_download_bytes_total: u64,
    pub outbound_audits_passed_total: u64,
    pub outbound_audits_failed_total: u64,
    pub outbound_audits_unreachable_total: u64,
    pub repaired_shards_total: u64,
    pub repairs_from_local_source_total: u64,
    pub repairs_from_p2p_total: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, serde::Serialize)]
pub struct MetricsSample {
    pub timestamp: u64,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub owner_upload_bytes: u64,
    pub peer_upload_bytes: u64,
    pub owner_download_bytes: u64,
    pub peer_download_bytes: u64,
    pub upload_bps: f64,
    pub download_bps: f64,
    pub hosted_bytes: u64,
    pub stored_bytes: u64,
    pub bilateral_balance_gib_hours: f64,
    pub connected_peers: u32,
    pub sticky_partners_connected: usize,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct TelemetryGaugeSample {
    pub timestamp: u64,
    pub hosted_bytes: u64,
    pub stored_bytes: u64,
    pub bilateral_balance_gib_hours: f64,
    pub connected_peers: u32,
    pub sticky_partners_connected: usize,
}

#[derive(Debug, Clone, Copy, Default)]
struct CounterCursor {
    timestamp: u64,
    owner_up: u64,
    peer_up: u64,
    owner_down: u64,
    peer_down: u64,
}

#[derive(Debug, Clone, Copy, Default)]
struct HourAccumulator {
    hour_start: u64,
    latest_timestamp: u64,
    duration_secs: u64,
    upload_bytes: u64,
    download_bytes: u64,
    owner_upload_bytes: u64,
    peer_upload_bytes: u64,
    owner_download_bytes: u64,
    peer_download_bytes: u64,
    hosted_bytes: u64,
    stored_bytes: u64,
    bilateral_balance_gib_hours: f64,
    connected_peers: u32,
    sticky_partners_connected: usize,
}

impl HourAccumulator {
    fn into_sample(self) -> MetricsSample {
        let dt = self.duration_secs.max(1) as f64;
        MetricsSample {
            timestamp: self.latest_timestamp.max(self.hour_start),
            upload_bytes: self.upload_bytes,
            download_bytes: self.download_bytes,
            owner_upload_bytes: self.owner_upload_bytes,
            peer_upload_bytes: self.peer_upload_bytes,
            owner_download_bytes: self.owner_download_bytes,
            peer_download_bytes: self.peer_download_bytes,
            upload_bps: self.upload_bytes as f64 / dt,
            download_bps: self.download_bytes as f64 / dt,
            hosted_bytes: self.hosted_bytes,
            stored_bytes: self.stored_bytes,
            bilateral_balance_gib_hours: self.bilateral_balance_gib_hours,
            connected_peers: self.connected_peers,
            sticky_partners_connected: self.sticky_partners_connected,
        }
    }
}

/// Fixed-capacity in-memory time-series ring buffer holding up to 60 minute-level
/// samples (`1H`) and 24 hour-level rollups (`24H`).
#[derive(Debug, Default)]
pub struct MetricsHistory {
    minutes: VecDeque<MetricsSample>,
    hours: VecDeque<MetricsSample>,
    current_hour: Option<HourAccumulator>,
    prev_cursor: Option<CounterCursor>,
}

impl MetricsHistory {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push_sample(&mut self, gauge: TelemetryGaugeSample, counters: MetricsSnapshot) {
        let (dt, d_owner_up, d_peer_up, d_owner_down, d_peer_down) = match self.prev_cursor {
            Some(prev) => (
                gauge.timestamp.saturating_sub(prev.timestamp).max(1),
                counters
                    .owner_upload_bytes_total
                    .saturating_sub(prev.owner_up),
                counters
                    .peer_upload_bytes_total
                    .saturating_sub(prev.peer_up),
                counters
                    .owner_download_bytes_total
                    .saturating_sub(prev.owner_down),
                counters
                    .peer_download_bytes_total
                    .saturating_sub(prev.peer_down),
            ),
            None => (1, 0, 0, 0, 0),
        };

        self.prev_cursor = Some(CounterCursor {
            timestamp: gauge.timestamp,
            owner_up: counters.owner_upload_bytes_total,
            peer_up: counters.peer_upload_bytes_total,
            owner_down: counters.owner_download_bytes_total,
            peer_down: counters.peer_download_bytes_total,
        });

        let upload_bytes = d_owner_up.saturating_add(d_peer_up);
        let download_bytes = d_owner_down.saturating_add(d_peer_down);
        let sample = MetricsSample {
            timestamp: gauge.timestamp,
            upload_bytes,
            download_bytes,
            owner_upload_bytes: d_owner_up,
            peer_upload_bytes: d_peer_up,
            owner_download_bytes: d_owner_down,
            peer_download_bytes: d_peer_down,
            upload_bps: upload_bytes as f64 / dt as f64,
            download_bps: download_bytes as f64 / dt as f64,
            hosted_bytes: gauge.hosted_bytes,
            stored_bytes: gauge.stored_bytes,
            bilateral_balance_gib_hours: gauge.bilateral_balance_gib_hours,
            connected_peers: gauge.connected_peers,
            sticky_partners_connected: gauge.sticky_partners_connected,
        };

        self.minutes.push_back(sample);
        while self.minutes.len() > MAX_MINUTE_SAMPLES {
            self.minutes.pop_front();
        }

        let hour_start = (gauge.timestamp / 3600) * 3600;
        let is_first_tick_ever =
            self.current_hour.is_none() && upload_bytes == 0 && download_bytes == 0;
        if let Some(cur) = self.current_hour
            && cur.hour_start != hour_start
        {
            self.hours.push_back(cur.into_sample());
            while self.hours.len() > MAX_HOUR_SAMPLES {
                self.hours.pop_front();
            }
            self.current_hour = None;
        }

        let acc = self.current_hour.get_or_insert(HourAccumulator {
            hour_start,
            latest_timestamp: gauge.timestamp,
            duration_secs: 0,
            upload_bytes: 0,
            download_bytes: 0,
            owner_upload_bytes: 0,
            peer_upload_bytes: 0,
            owner_download_bytes: 0,
            peer_download_bytes: 0,
            hosted_bytes: gauge.hosted_bytes,
            stored_bytes: gauge.stored_bytes,
            bilateral_balance_gib_hours: gauge.bilateral_balance_gib_hours,
            connected_peers: gauge.connected_peers,
            sticky_partners_connected: gauge.sticky_partners_connected,
        });
        acc.latest_timestamp = gauge.timestamp;
        if !is_first_tick_ever {
            acc.duration_secs = acc.duration_secs.saturating_add(dt);
        } else if acc.duration_secs == 0 {
            acc.duration_secs = 1;
        }
        acc.upload_bytes = acc.upload_bytes.saturating_add(upload_bytes);
        acc.download_bytes = acc.download_bytes.saturating_add(download_bytes);
        acc.owner_upload_bytes = acc.owner_upload_bytes.saturating_add(d_owner_up);
        acc.peer_upload_bytes = acc.peer_upload_bytes.saturating_add(d_peer_up);
        acc.owner_download_bytes = acc.owner_download_bytes.saturating_add(d_owner_down);
        acc.peer_download_bytes = acc.peer_download_bytes.saturating_add(d_peer_down);
        acc.hosted_bytes = gauge.hosted_bytes;
        acc.stored_bytes = gauge.stored_bytes;
        acc.bilateral_balance_gib_hours = gauge.bilateral_balance_gib_hours;
        acc.connected_peers = gauge.connected_peers;
        acc.sticky_partners_connected = gauge.sticky_partners_connected;
    }

    /// Computes instantaneous upload/download bytes/sec since the last recorded sample.
    pub fn live_rates(&self, now_ts: u64, counters: MetricsSnapshot) -> (f64, f64) {
        if let Some(prev) = self.prev_cursor {
            let dt = now_ts.saturating_sub(prev.timestamp);
            if dt > 0 {
                let d_up = counters
                    .owner_upload_bytes_total
                    .saturating_sub(prev.owner_up)
                    .saturating_add(
                        counters
                            .peer_upload_bytes_total
                            .saturating_sub(prev.peer_up),
                    );
                let d_down = counters
                    .owner_download_bytes_total
                    .saturating_sub(prev.owner_down)
                    .saturating_add(
                        counters
                            .peer_download_bytes_total
                            .saturating_sub(prev.peer_down),
                    );
                return (d_up as f64 / dt as f64, d_down as f64 / dt as f64);
            }
        }
        self.minutes
            .back()
            .map(|s| (s.upload_bps, s.download_bps))
            .unwrap_or((0.0, 0.0))
    }

    pub fn series(&self) -> (Vec<MetricsSample>, Vec<MetricsSample>) {
        let minutes = self.minutes.iter().copied().collect();
        let mut hours: Vec<MetricsSample> = self.hours.iter().copied().collect();
        if let Some(cur) = self.current_hour {
            hours.push(cur.into_sample());
            if hours.len() > MAX_HOUR_SAMPLES {
                let excess = hours.len() - MAX_HOUR_SAMPLES;
                hours.drain(..excess);
            }
        }
        (minutes, hours)
    }
}

pub struct RuntimeMetrics {
    dial_success_total: AtomicU64,
    dial_failure_total: AtomicU64,
    relay_connection_total: AtomicU64,

    rate_limited_rejects_total: AtomicU64,

    repair_queue_depth: AtomicU64,
    repair_queue_overflow_rejects_total: AtomicU64,
    repairs_in_progress: AtomicU64,
    repairs_started_total: AtomicU64,
    repairs_completed_total: AtomicU64,
    repairs_failed_total: AtomicU64,
    last_repair_started_ts: AtomicU64,
    last_repair_completed_ts: AtomicU64,

    owner_upload_bytes_total: AtomicU64,
    owner_download_bytes_total: AtomicU64,
    peer_upload_bytes_total: AtomicU64,
    peer_download_bytes_total: AtomicU64,
    outbound_audits_passed_total: AtomicU64,
    outbound_audits_failed_total: AtomicU64,
    outbound_audits_unreachable_total: AtomicU64,
    repaired_shards_total: AtomicU64,
    repairs_from_local_source_total: AtomicU64,
    repairs_from_p2p_total: AtomicU64,
}

static METRICS: LazyLock<RuntimeMetrics> = LazyLock::new(RuntimeMetrics::new);
static HISTORY: LazyLock<Mutex<MetricsHistory>> =
    LazyLock::new(|| Mutex::new(MetricsHistory::new()));

impl RuntimeMetrics {
    fn new() -> Self {
        Self {
            dial_success_total: AtomicU64::new(0),
            dial_failure_total: AtomicU64::new(0),
            relay_connection_total: AtomicU64::new(0),
            rate_limited_rejects_total: AtomicU64::new(0),
            repair_queue_depth: AtomicU64::new(0),
            repair_queue_overflow_rejects_total: AtomicU64::new(0),
            repairs_in_progress: AtomicU64::new(0),
            repairs_started_total: AtomicU64::new(0),
            repairs_completed_total: AtomicU64::new(0),
            repairs_failed_total: AtomicU64::new(0),
            last_repair_started_ts: AtomicU64::new(0),
            last_repair_completed_ts: AtomicU64::new(0),
            owner_upload_bytes_total: AtomicU64::new(0),
            owner_download_bytes_total: AtomicU64::new(0),
            peer_upload_bytes_total: AtomicU64::new(0),
            peer_download_bytes_total: AtomicU64::new(0),
            outbound_audits_passed_total: AtomicU64::new(0),
            outbound_audits_failed_total: AtomicU64::new(0),
            outbound_audits_unreachable_total: AtomicU64::new(0),
            repaired_shards_total: AtomicU64::new(0),
            repairs_from_local_source_total: AtomicU64::new(0),
            repairs_from_p2p_total: AtomicU64::new(0),
        }
    }

    fn snapshot(&self) -> MetricsSnapshot {
        MetricsSnapshot {
            dial_success_total: self.dial_success_total.load(Ordering::Relaxed),
            dial_failure_total: self.dial_failure_total.load(Ordering::Relaxed),
            relay_connection_total: self.relay_connection_total.load(Ordering::Relaxed),

            rate_limited_rejects_total: self.rate_limited_rejects_total.load(Ordering::Relaxed),

            repair_queue_depth: self.repair_queue_depth.load(Ordering::Relaxed),
            repair_queue_overflow_rejects_total: self
                .repair_queue_overflow_rejects_total
                .load(Ordering::Relaxed),
            repairs_in_progress: self.repairs_in_progress.load(Ordering::Relaxed),
            repairs_started_total: self.repairs_started_total.load(Ordering::Relaxed),
            repairs_completed_total: self.repairs_completed_total.load(Ordering::Relaxed),
            repairs_failed_total: self.repairs_failed_total.load(Ordering::Relaxed),
            last_repair_started_ts: self.last_repair_started_ts.load(Ordering::Relaxed),
            last_repair_completed_ts: self.last_repair_completed_ts.load(Ordering::Relaxed),

            owner_upload_bytes_total: self.owner_upload_bytes_total.load(Ordering::Relaxed),
            owner_download_bytes_total: self.owner_download_bytes_total.load(Ordering::Relaxed),
            peer_upload_bytes_total: self.peer_upload_bytes_total.load(Ordering::Relaxed),
            peer_download_bytes_total: self.peer_download_bytes_total.load(Ordering::Relaxed),
            outbound_audits_passed_total: self.outbound_audits_passed_total.load(Ordering::Relaxed),
            outbound_audits_failed_total: self.outbound_audits_failed_total.load(Ordering::Relaxed),
            outbound_audits_unreachable_total: self
                .outbound_audits_unreachable_total
                .load(Ordering::Relaxed),
            repaired_shards_total: self.repaired_shards_total.load(Ordering::Relaxed),
            repairs_from_local_source_total: self
                .repairs_from_local_source_total
                .load(Ordering::Relaxed),
            repairs_from_p2p_total: self.repairs_from_p2p_total.load(Ordering::Relaxed),
        }
    }
}

pub fn snapshot() -> MetricsSnapshot {
    METRICS.snapshot()
}

pub fn record_sample(gauge: TelemetryGaugeSample) {
    let snap = METRICS.snapshot();
    let mut history = HISTORY.lock().unwrap_or_else(|e| e.into_inner());
    history.push_sample(gauge, snap);
}

pub fn history_snapshot(now_ts: u64) -> (Vec<MetricsSample>, Vec<MetricsSample>, (f64, f64)) {
    let snap = METRICS.snapshot();
    let history = HISTORY.lock().unwrap_or_else(|e| e.into_inner());
    let (minutes, hours) = history.series();
    let rates = history.live_rates(now_ts, snap);
    (minutes, hours, rates)
}

pub fn add_owner_upload_bytes(bytes: u64) {
    METRICS
        .owner_upload_bytes_total
        .fetch_add(bytes, Ordering::Relaxed);
}

pub fn add_owner_download_bytes(bytes: u64) {
    METRICS
        .owner_download_bytes_total
        .fetch_add(bytes, Ordering::Relaxed);
}

pub fn add_peer_upload_bytes(bytes: u64) {
    METRICS
        .peer_upload_bytes_total
        .fetch_add(bytes, Ordering::Relaxed);
}

pub fn add_peer_download_bytes(bytes: u64) {
    METRICS
        .peer_download_bytes_total
        .fetch_add(bytes, Ordering::Relaxed);
}

pub fn inc_outbound_audit_passed() {
    METRICS
        .outbound_audits_passed_total
        .fetch_add(1, Ordering::Relaxed);
}

pub fn inc_outbound_audit_failed() {
    METRICS
        .outbound_audits_failed_total
        .fetch_add(1, Ordering::Relaxed);
}

pub fn inc_outbound_audit_unreachable() {
    METRICS
        .outbound_audits_unreachable_total
        .fetch_add(1, Ordering::Relaxed);
}

pub fn inc_repaired_shard() {
    METRICS
        .repaired_shards_total
        .fetch_add(1, Ordering::Relaxed);
}

pub fn inc_repair_from_local_source() {
    METRICS
        .repairs_from_local_source_total
        .fetch_add(1, Ordering::Relaxed);
}

pub fn inc_repair_from_p2p() {
    METRICS
        .repairs_from_p2p_total
        .fetch_add(1, Ordering::Relaxed);
}

pub fn inc_dial_success() {
    METRICS.dial_success_total.fetch_add(1, Ordering::Relaxed);
}

pub fn inc_dial_failure() {
    METRICS.dial_failure_total.fetch_add(1, Ordering::Relaxed);
}

pub fn inc_relay_connection() {
    METRICS
        .relay_connection_total
        .fetch_add(1, Ordering::Relaxed);
}

pub fn inc_rate_limited_reject() {
    METRICS
        .rate_limited_rejects_total
        .fetch_add(1, Ordering::Relaxed);
}

pub fn inc_repair_queue_enqueued() {
    METRICS.repair_queue_depth.fetch_add(1, Ordering::Relaxed);
}

pub fn dec_repair_queue_dequeued() {
    // Saturating decrement.
    let _ = METRICS
        .repair_queue_depth
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
            Some(v.saturating_sub(1))
        });
}

pub fn inc_repair_queue_overflow_reject() {
    METRICS
        .repair_queue_overflow_rejects_total
        .fetch_add(1, Ordering::Relaxed);
}

pub fn mark_repair_started(now_ts: u64) {
    METRICS
        .repairs_started_total
        .fetch_add(1, Ordering::Relaxed);
    METRICS.repairs_in_progress.fetch_add(1, Ordering::Relaxed);
    METRICS
        .last_repair_started_ts
        .store(now_ts, Ordering::Relaxed);
}

pub fn mark_repair_completed(now_ts: u64) {
    METRICS
        .repairs_completed_total
        .fetch_add(1, Ordering::Relaxed);
    // Saturating decrement.
    let _ = METRICS
        .repairs_in_progress
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
            Some(v.saturating_sub(1))
        });
    METRICS
        .last_repair_completed_ts
        .store(now_ts, Ordering::Relaxed);
}

pub fn mark_repair_failed(now_ts: u64) {
    METRICS.repairs_failed_total.fetch_add(1, Ordering::Relaxed);
    // Saturating decrement.
    let _ = METRICS
        .repairs_in_progress
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
            Some(v.saturating_sub(1))
        });
    METRICS
        .last_repair_completed_ts
        .store(now_ts, Ordering::Relaxed);
}

/// Decrements `repairs_in_progress` when a worker run resolves as a healthy no-op
/// or defers on local pressure without performing shard replacements or failing.
pub fn mark_repair_finished_noop() {
    let _ = METRICS
        .repairs_in_progress
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
            Some(v.saturating_sub(1))
        });
}

/// Maximum structured integrity/repair incidents retained in memory.
pub const MAX_DAEMON_INCIDENTS: usize = 150;

#[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum IncidentKind {
    AuditFailed,
    PeerBanned,
    RepairCompleted,
    RepairFailed,
    CapsuleWarning,
}

#[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum IncidentSeverity {
    Info,
    Warning,
    Error,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct DaemonIncident {
    pub id: u64,
    pub timestamp: u64,
    pub kind: IncidentKind,
    pub severity: IncidentSeverity,
    pub summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_id: Option<String>,
}

struct IncidentRing {
    next_id: u64,
    entries: std::collections::VecDeque<DaemonIncident>,
}

static INCIDENTS: std::sync::LazyLock<std::sync::Mutex<IncidentRing>> =
    std::sync::LazyLock::new(|| {
        std::sync::Mutex::new(IncidentRing {
            next_id: 1,
            entries: std::collections::VecDeque::with_capacity(MAX_DAEMON_INCIDENTS),
        })
    });

/// Records a sanitized daemon integrity or repair incident in the bounded in-memory ring buffer.
pub fn record_incident(
    kind: IncidentKind,
    severity: IncidentSeverity,
    summary: impl Into<String>,
    file_id: Option<String>,
    peer_id: Option<String>,
) {
    let timestamp = crate::common::time::unix_timestamp().unwrap_or(0);
    let mut ring = INCIDENTS.lock().unwrap_or_else(|e| e.into_inner());
    let id = ring.next_id;
    ring.next_id = ring.next_id.saturating_add(1);
    if ring.entries.len() >= MAX_DAEMON_INCIDENTS {
        ring.entries.pop_front();
    }
    ring.entries.push_back(DaemonIncident {
        id,
        timestamp,
        kind,
        severity,
        summary: summary.into(),
        file_id,
        peer_id,
    });
}

/// Returns up to `limit` newest sanitized daemon incidents (newest first).
pub fn recent_incidents(limit: usize) -> Vec<DaemonIncident> {
    let ring = INCIDENTS.lock().unwrap_or_else(|e| e.into_inner());
    ring.entries.iter().rev().take(limit).cloned().collect()
}

/// Clears the in-memory incident ring buffer.
pub fn clear_incidents() {
    let mut ring = INCIDENTS.lock().unwrap_or_else(|e| e.into_inner());
    ring.entries.clear();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty_snap() -> MetricsSnapshot {
        MetricsSnapshot {
            dial_success_total: 0,
            dial_failure_total: 0,
            relay_connection_total: 0,
            rate_limited_rejects_total: 0,
            repair_queue_depth: 0,
            repair_queue_overflow_rejects_total: 0,
            repairs_in_progress: 0,
            repairs_started_total: 0,
            repairs_completed_total: 0,
            repairs_failed_total: 0,
            last_repair_started_ts: 0,
            last_repair_completed_ts: 0,
            owner_upload_bytes_total: 0,
            owner_download_bytes_total: 0,
            peer_upload_bytes_total: 0,
            peer_download_bytes_total: 0,
            outbound_audits_passed_total: 0,
            outbound_audits_failed_total: 0,
            outbound_audits_unreachable_total: 0,
            repaired_shards_total: 0,
            repairs_from_local_source_total: 0,
            repairs_from_p2p_total: 0,
        }
    }

    #[test]
    fn test_metrics_ring_buffer_rollup() {
        let mut history = MetricsHistory::new();
        let mut snap = empty_snap();
        let start_ts = 1_700_002_800u64; // aligned cleanly inside an hour

        // Push 75 minute samples (60-second cadence) across >1 hour
        for i in 0..75u64 {
            snap.owner_upload_bytes_total = i * 60_000;
            snap.peer_upload_bytes_total = i * 30_000;
            snap.owner_download_bytes_total = i * 12_000;
            snap.peer_download_bytes_total = i * 18_000;
            history.push_sample(
                TelemetryGaugeSample {
                    timestamp: start_ts + i * 60,
                    hosted_bytes: 1_000_000 + i * 100,
                    stored_bytes: 500_000 + i * 50,
                    bilateral_balance_gib_hours: 10.0 + i as f64 * 0.1,
                    connected_peers: 12,
                    sticky_partners_connected: 4,
                },
                snap,
            );
        }

        let (minutes, hours) = history.series();
        assert_eq!(minutes.len(), MAX_MINUTE_SAMPLES);
        assert_eq!(minutes.first().unwrap().timestamp, start_ts + 15 * 60);
        assert_eq!(minutes.last().unwrap().timestamp, start_ts + 74 * 60);
        // 60k + 30k bytes over 60 seconds = 1500.0 B/s
        assert!((minutes.last().unwrap().upload_bps - 1500.0).abs() < 1e-6);
        assert!((minutes.last().unwrap().download_bps - 500.0).abs() < 1e-6);
        assert_eq!(hours.len(), 2);

        // Advance across 30 more distinct hours and verify 24H cap
        for h in 2..32u64 {
            snap.owner_upload_bytes_total += 360_000;
            history.push_sample(
                TelemetryGaugeSample {
                    timestamp: start_ts + h * 3600,
                    hosted_bytes: 2_000_000,
                    stored_bytes: 1_000_000,
                    bilateral_balance_gib_hours: 20.0,
                    connected_peers: 20,
                    sticky_partners_connected: 8,
                },
                snap,
            );
        }

        let (_, hours_after) = history.series();
        assert_eq!(hours_after.len(), MAX_HOUR_SAMPLES);
        assert!(hours_after.last().unwrap().upload_bps.is_finite());
        let (live_up, live_down) = history.live_rates(start_ts + 31 * 3600 + 30, snap);
        assert_eq!((live_up, live_down), (0.0, 0.0));
    }

    #[test]
    fn test_incident_ring_buffer_cap_and_order() {
        clear_incidents();
        for i in 0..(MAX_DAEMON_INCIDENTS + 25) {
            record_incident(
                IncidentKind::AuditFailed,
                IncidentSeverity::Warning,
                format!("incident-{i}"),
                None,
                None,
            );
        }
        let all = recent_incidents(MAX_DAEMON_INCIDENTS + 50);
        assert_eq!(all.len(), MAX_DAEMON_INCIDENTS);
        assert_eq!(
            all.first().unwrap().summary,
            format!("incident-{}", MAX_DAEMON_INCIDENTS + 24)
        );
        assert_eq!(all.last().unwrap().summary, "incident-25");

        clear_incidents();
        assert!(recent_incidents(10).is_empty());
    }
}
