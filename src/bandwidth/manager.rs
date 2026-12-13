//! Unified Bandwidth Manager orchestrating rate limiters and volume quotas (Phase 12).
//!
//! Master Plan references: §32, §33, §34.

use super::limiter::TokenBucketRateLimiter;
use super::scheduler::ResourceScheduler;
use super::tracker::{TrafficClass, TransferVolumeTracker};
use crate::config::BandwidthConfig;
use std::sync::Arc;

/// Central manager coordinating all rate limiters and transfer volume accounting.
#[derive(Clone)]
pub struct BandwidthManager {
    tracker: Arc<TransferVolumeTracker>,
    scheduler: Arc<ResourceScheduler>,
    upload_limiter: Arc<TokenBucketRateLimiter>,
    download_limiter: Arc<TokenBucketRateLimiter>,
    repair_limiter: Arc<TokenBucketRateLimiter>,
    audit_limiter: Arc<TokenBucketRateLimiter>,
}

impl BandwidthManager {
    /// Creates a new `BandwidthManager` initialized from configuration and volume tracker.
    pub fn new(tracker: Arc<TransferVolumeTracker>, config: &BandwidthConfig, now_ts: u64) -> Self {
        let scheduler = Arc::new(ResourceScheduler::new(tracker.clone()));
        let upload_limiter = Arc::new(TokenBucketRateLimiter::new(
            config.max_upload_mbps.map(|m| (m as u64) * 125_000),
        ));
        let download_limiter = Arc::new(TokenBucketRateLimiter::new(
            config.max_download_mbps.map(|m| (m as u64) * 125_000),
        ));
        let repair_rate = scheduler.effective_repair_bandwidth(config, now_ts);
        let repair_limiter = Arc::new(TokenBucketRateLimiter::new(Some(repair_rate)));
        let audit_rate = scheduler.effective_audit_bandwidth(config, now_ts);
        let audit_limiter = Arc::new(TokenBucketRateLimiter::new(Some(audit_rate)));

        Self {
            tracker,
            scheduler,
            upload_limiter,
            download_limiter,
            repair_limiter,
            audit_limiter,
        }
    }

    pub fn tracker(&self) -> &Arc<TransferVolumeTracker> {
        &self.tracker
    }

    pub fn scheduler(&self) -> &Arc<ResourceScheduler> {
        &self.scheduler
    }

    pub fn upload_limiter(&self) -> &Arc<TokenBucketRateLimiter> {
        &self.upload_limiter
    }

    pub fn download_limiter(&self) -> &Arc<TokenBucketRateLimiter> {
        &self.download_limiter
    }

    pub fn repair_limiter(&self) -> &Arc<TokenBucketRateLimiter> {
        &self.repair_limiter
    }

    pub fn audit_limiter(&self) -> &Arc<TokenBucketRateLimiter> {
        &self.audit_limiter
    }

    /// Dynamically syncs limiter rates with current configuration and maintenance window state.
    pub async fn sync_config(&self, config: &BandwidthConfig, now_ts: u64) {
        self.upload_limiter
            .update_rate(config.max_upload_mbps.map(|m| (m as u64) * 125_000))
            .await;
        self.download_limiter
            .update_rate(config.max_download_mbps.map(|m| (m as u64) * 125_000))
            .await;
        let repair_rate = self.scheduler.effective_repair_bandwidth(config, now_ts);
        self.repair_limiter.update_rate(Some(repair_rate)).await;
        let audit_rate = self.scheduler.effective_audit_bandwidth(config, now_ts);
        self.audit_limiter.update_rate(Some(audit_rate)).await;
    }

    /// Foreground shard upload:
    /// - Checks volume quota admission.
    /// - Acquires tokens from the global upload rate limiter.
    /// - Records bytes in the volume tracker under `TrafficClass::UserTransfer`.
    pub async fn acquire_upload(
        &self,
        bytes: usize,
        config: &BandwidthConfig,
        now_ts: u64,
    ) -> bool {
        if !self.tracker.is_transfer_admissible_at(
            TrafficClass::UserTransfer,
            config,
            bytes as u64,
            now_ts,
        ) {
            return false;
        }
        self.upload_limiter.acquire(bytes).await;
        self.tracker.record_transfer(bytes as u64, now_ts);
        true
    }

    /// Foreground shard download:
    /// - Checks volume quota admission.
    /// - Acquires tokens from the global download rate limiter.
    /// - Records bytes in the volume tracker under `TrafficClass::UserTransfer`.
    pub async fn acquire_download(
        &self,
        bytes: usize,
        config: &BandwidthConfig,
        now_ts: u64,
    ) -> bool {
        if !self.tracker.is_transfer_admissible_at(
            TrafficClass::UserTransfer,
            config,
            bytes as u64,
            now_ts,
        ) {
            return false;
        }
        self.download_limiter.acquire(bytes).await;
        self.tracker.record_transfer(bytes as u64, now_ts);
        true
    }

    /// Repair transfer:
    /// - Respects metered mode and volume quota admission.
    /// - Dynamically applies effective throttled rate for maintenance windows.
    /// - Acquires tokens from the repair rate limiter.
    /// - Records bytes in the volume tracker under `EmergencyRepair` or `RoutineMaintenance`.
    pub async fn acquire_repair(
        &self,
        bytes: usize,
        config: &BandwidthConfig,
        is_emergency: bool,
        now_ts: u64,
    ) -> bool {
        if !self
            .scheduler
            .should_admit_repair_at(config, is_emergency, bytes as u64, now_ts)
        {
            return false;
        }
        let effective_rate = self.scheduler.effective_repair_bandwidth(config, now_ts);
        self.repair_limiter.update_rate(Some(effective_rate)).await;
        self.repair_limiter.acquire(bytes).await;
        self.tracker.record_transfer(bytes as u64, now_ts);
        true
    }

    /// Background audit transfer:
    /// - Respects metered mode and volume quota admission.
    /// - Dynamically applies effective throttled rate for maintenance windows.
    /// - Acquires tokens from the audit rate limiter.
    /// - Records bytes in the volume tracker under `TrafficClass::RoutineMaintenance`.
    pub async fn acquire_audit(&self, bytes: usize, config: &BandwidthConfig, now_ts: u64) -> bool {
        self.tracker.check_rollover(now_ts);
        if !self
            .scheduler
            .should_run_routine_audit_bytes(bytes as u64, config, now_ts)
        {
            return false;
        }
        let effective_rate = self.scheduler.effective_audit_bandwidth(config, now_ts);
        self.audit_limiter.update_rate(Some(effective_rate)).await;
        self.audit_limiter.acquire(bytes).await;
        self.tracker.record_transfer(bytes as u64, now_ts);
        true
    }

    /// Inbound critical response (Audit proofs, Capsule headers, Capsule downloads):
    /// - Never blocked by volume caps (Guardrail 4).
    /// - Records bytes in the volume tracker under `TrafficClass::CriticalInbound`.
    pub fn record_critical_inbound(&self, bytes: u64, now_ts: u64) {
        self.tracker.record_transfer(bytes, now_ts);
    }
}
