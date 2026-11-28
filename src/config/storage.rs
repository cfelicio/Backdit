use serde::{Deserialize, Serialize};
use std::path::PathBuf;

use super::{ConfigError, NetworkProfile, RepairPolicy};

pub(super) fn default_capacity() -> u64 {
    10
}
pub(super) fn default_true() -> bool {
    true
}
pub(super) fn default_reserve_basis_points() -> u16 {
    2000
}
pub(super) fn default_bootstrap_pool_basis_points() -> u16 {
    500
}
pub(super) fn default_max_bootstrap_debt_bytes() -> u64 {
    512 * 1024 * 1024
}
pub(super) fn default_default_stripe_mib() -> u32 {
    crate::metadata::DEFAULT_STRIPE_MIB
}
pub(super) fn default_bootstrap_reclaim_threshold_bps() -> u16 {
    8500
}
pub(super) fn default_bootstrap_reclaim_target_bps() -> u16 {
    7000
}
pub(super) fn default_bootstrap_reclaim_idle_days() -> u32 {
    14
}

/// Storage-related configuration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StorageConfig {
    /// Base directory for Backdit data (database, identity, etc.).
    pub data_dir: PathBuf,

    /// Directory where hosted shards are stored.
    pub chunks_dir: PathBuf,

    /// Maximum storage capacity offered to the network (in GB). `0` runs in pure routing/discovery mode.
    #[serde(default = "default_capacity")]
    pub max_capacity_gb: u64,

    /// Explicit offered storage override (in GB). When `None`, `NetworkProfile::Bootstrap`
    /// defaults to `0 GB` (pure zero-storage routing/signaling), while other profiles use
    /// `max_capacity_gb`.
    #[serde(default)]
    pub offered_storage_gb: Option<u64>,

    /// Optional local disk wrapping of already owner-sealed hosted objects.
    /// Existing hosted roots retain their persisted mode; changing it needs a fresh root.
    #[serde(default = "default_true")]
    pub host_store_encryption: bool,

    /// Path to the deliberately durable versioned local wrapper key (outside the hosted root).
    /// If omitted, a default path under the config directory is used.
    #[serde(default)]
    pub host_store_key_path: Option<PathBuf>,

    /// Basis points (0-10000) of capacity reserved for free headroom (default: 2000 = 20%).
    #[serde(default = "default_reserve_basis_points")]
    pub reserve_basis_points: u16,

    /// Basis points (0-10000) of usable capacity allocated for aggregate bootstrap pool (default: 500 = 5%).
    #[serde(default = "default_bootstrap_pool_basis_points")]
    pub bootstrap_pool_basis_points: u16,

    /// Maximum unbacked bootstrap debt in bytes allowed per unknown account (default: 512 MiB = 536,870,912).
    #[serde(default = "default_max_bootstrap_debt_bytes")]
    pub max_bootstrap_debt_bytes: u64,

    /// Default owner upload erasure stripe size in MiB (16, 32, or 64; default: 64).
    #[serde(default = "default_default_stripe_mib")]
    pub default_stripe_mib: u32,

    /// Bootstrap pool utilization threshold in basis points that triggers idle-debtor reclamation (default: 8500 = 85%).
    #[serde(default = "default_bootstrap_reclaim_threshold_bps")]
    pub bootstrap_reclaim_threshold_bps: u16,

    /// Target bootstrap pool utilization in basis points after reclaiming idle-debtor shards (default: 7000 = 70%).
    #[serde(default = "default_bootstrap_reclaim_target_bps")]
    pub bootstrap_reclaim_target_bps: u16,

    /// Minimum idle days before a zero-contribution debtor account becomes eligible for bootstrap reclamation (default: 14).
    #[serde(default = "default_bootstrap_reclaim_idle_days")]
    pub bootstrap_reclaim_idle_days: u32,
}

impl StorageConfig {
    /// Effective offered storage quota in GiB for `profile`.
    ///
    /// `NetworkProfile::Bootstrap` defaults to `0` GiB unless `offered_storage_gb` is
    /// explicitly overridden; setting `offered_storage_gb = Some(0)` or `max_capacity_gb == 0`
    /// selects zero-storage pure routing/discovery mode on any profile.
    pub fn effective_offered_storage_gb(&self, profile: NetworkProfile) -> u64 {
        match self.offered_storage_gb {
            Some(explicit) => explicit,
            None if profile == NetworkProfile::Bootstrap => 0,
            None => self.max_capacity_gb,
        }
    }

    /// Returns `true` when the node offers `0` storage and refuses shard/capsule disk storage.
    pub fn is_zero_storage(&self, profile: NetworkProfile) -> bool {
        self.effective_offered_storage_gb(profile) == 0
    }

    /// Total quota offered to the network in bytes (`max_capacity_gb`).
    pub fn total_capacity_bytes(&self) -> u64 {
        self.max_capacity_gb.saturating_mul(1024 * 1024 * 1024)
    }

    /// Profile-aware total quota offered to the network in bytes.
    pub fn total_capacity_bytes_for(&self, profile: NetworkProfile) -> u64 {
        self.effective_offered_storage_gb(profile)
            .saturating_mul(1024 * 1024 * 1024)
    }

    /// Free reserve in bytes using integer basis points.
    /// reserve = total * reserve_basis_points / 10_000
    pub fn reserve_bytes(&self) -> u64 {
        let total = self.total_capacity_bytes();
        total.saturating_mul(self.reserve_basis_points as u64) / 10_000
    }

    /// Profile-aware free reserve in bytes.
    pub fn reserve_bytes_for(&self, profile: NetworkProfile) -> u64 {
        let total = self.total_capacity_bytes_for(profile);
        total.saturating_mul(self.reserve_basis_points as u64) / 10_000
    }

    /// Usable storage capacity after deducting free reserve using integer basis points.
    /// usable = total - reserve
    pub fn usable_capacity_bytes(&self) -> u64 {
        self.total_capacity_bytes()
            .saturating_sub(self.reserve_bytes())
    }

    /// Profile-aware usable storage capacity in bytes.
    pub fn usable_capacity_bytes_for(&self, profile: NetworkProfile) -> u64 {
        self.total_capacity_bytes_for(profile)
            .saturating_sub(self.reserve_bytes_for(profile))
    }

    /// Aggregate bootstrap pool limit in bytes using integer basis points.
    /// bootstrap_pool = usable * bootstrap_pool_basis_points / 10_000
    pub fn bootstrap_pool_limit_bytes(&self) -> u64 {
        let usable = self.usable_capacity_bytes();
        usable.saturating_mul(self.bootstrap_pool_basis_points as u64) / 10_000
    }

    /// Profile-aware aggregate bootstrap pool limit in bytes.
    pub fn bootstrap_pool_limit_bytes_for(&self, profile: NetworkProfile) -> u64 {
        let usable = self.usable_capacity_bytes_for(profile);
        usable.saturating_mul(self.bootstrap_pool_basis_points as u64) / 10_000
    }

    /// Configured owner upload stripe profile, falling back safely to 64 MiB.
    pub fn default_stripe_profile(&self) -> crate::metadata::StripeProfile {
        crate::metadata::StripeProfile::new(self.default_stripe_mib).unwrap_or_default()
    }
}

/// Explicit per-account asymmetric hosting quota for a trusted peer (`AccountId`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TrustedAccountQuota {
    /// Canonical lowercase 64-character hex `AccountId`.
    pub account_id: String,
    /// Human-readable label shown in Settings.
    #[serde(default)]
    pub label: String,
    /// Explicit per-account ceiling (GiB) replacing the bilateral credit cap
    /// while still respecting physical usable storage on this node.
    pub max_hosted_gb: u64,
    /// Exempt shards hosted for this account from Tier 1 / Tier 2 garbage collection.
    #[serde(default = "default_true")]
    pub gc_exempt: bool,
}

impl TrustedAccountQuota {
    /// Maximum aggregate hosted bytes allowed for this trusted account.
    pub fn max_hosted_bytes(&self) -> u64 {
        self.max_hosted_gb.saturating_mul(1024 * 1024 * 1024)
    }

    /// Decode the configured hex `account_id` into a canonical `AccountId`.
    pub fn parsed_account_id(&self) -> Option<crate::account::AccountId> {
        let trimmed = self.account_id.trim();
        let bytes = hex::decode(trimmed).ok()?;
        let arr: [u8; 32] = bytes.try_into().ok()?;
        crate::account::AccountId::from_public_key(arr).ok()
    }
}

/// Bilateral economy and explicit trusted-account quota configuration.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct EconomyConfig {
    /// Explicit per-account asymmetric hosting quotas, keyed by canonical hex `AccountId`.
    /// Off (empty) by default and strictly separate from `network.friends` peering allowlists.
    #[serde(default)]
    pub trusted_accounts: Vec<TrustedAccountQuota>,
}

impl EconomyConfig {
    /// Look up an explicit trusted quota entry by canonical `AccountId`.
    pub fn trusted_quota(
        &self,
        account: &crate::account::AccountId,
    ) -> Option<&TrustedAccountQuota> {
        self.trusted_accounts
            .iter()
            .find(|entry| entry.parsed_account_id().as_ref() == Some(account))
    }

    /// Returns `true` when `account` is trusted and exempt from idle/pressure eviction.
    pub fn is_trusted_gc_exempt(&self, account: &crate::account::AccountId) -> bool {
        self.trusted_quota(account)
            .is_some_and(|entry| entry.gc_exempt)
    }

    /// Validate all configured trusted account quotas.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let mut seen = std::collections::HashSet::new();
        for entry in &self.trusted_accounts {
            let trimmed = entry.account_id.trim();
            if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(ConfigError::ValidationError(
                    "economy.trusted_accounts.account_id must be a 64-character hex AccountId"
                        .to_string(),
                ));
            }
            let Some(account) = entry.parsed_account_id() else {
                return Err(ConfigError::ValidationError(
                    "economy.trusted_accounts.account_id must be a valid Ed25519 AccountId"
                        .to_string(),
                ));
            };
            if !seen.insert(account) {
                return Err(ConfigError::ValidationError(format!(
                    "duplicate account_id in economy.trusted_accounts: {}",
                    trimmed.to_ascii_lowercase()
                )));
            }
            if entry.max_hosted_gb == 0 {
                return Err(ConfigError::ValidationError(
                    "economy.trusted_accounts.max_hosted_gb must be at least 1".to_string(),
                ));
            }
        }
        Ok(())
    }
}

/// Background repair controls. Limits apply across physical backups, including packs.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct RepairConfig {
    /// Pause admission of new repair jobs without losing durable queue entries.
    pub enabled: bool,
    pub policy: RepairPolicy,
    /// Worker capacity is established at startup; changes require restart.
    pub max_concurrent_jobs: usize,
    /// A physical file can have only one running repair, including all pack members.
    pub max_jobs_per_file: usize,
    /// Authoritative background repair traffic rate limit (`bytes/sec`).
    ///
    /// Unified at `2 MiB/s` default and kept synchronized with `bandwidth.repair_bandwidth_bytes_per_sec`.
    #[serde(default = "default_repair_bandwidth_bytes_per_sec")]
    pub bytes_per_second: u64,
    /// The limiter must admit at least one bounded transfer chunk.
    pub burst_bytes: u64,
    /// New durable claims use the active lease; existing claims retain their expiry.
    pub lease_secs: u64,
}

impl Default for RepairConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            policy: RepairPolicy::default(),
            max_concurrent_jobs: 2,
            max_jobs_per_file: 1,
            bytes_per_second: default_repair_bandwidth_bytes_per_sec(),
            burst_bytes: 1024 * 1024,
            lease_secs: 300,
        }
    }
}

impl RepairConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.policy.validate().map_err(|_| {
            ConfigError::ValidationError("repair.policy has invalid thresholds or intervals".into())
        })?;
        if !(1..=8).contains(&self.max_concurrent_jobs) {
            return Err(ConfigError::ValidationError(
                "repair.max_concurrent_jobs must be between 1 and 8".into(),
            ));
        }
        if self.max_jobs_per_file != 1 {
            return Err(ConfigError::ValidationError(
                "repair.max_jobs_per_file must be 1".into(),
            ));
        }
        if !(1024..=1024 * 1024 * 1024).contains(&self.bytes_per_second) {
            return Err(ConfigError::ValidationError(
                "repair.bytes_per_second must be between 1024 and 1073741824".into(),
            ));
        }
        if !(64 * 1024..=64 * 1024 * 1024).contains(&self.burst_bytes) {
            return Err(ConfigError::ValidationError(
                "repair.burst_bytes must be between 65536 and 67108864".into(),
            ));
        }
        if !(30..=3600).contains(&self.lease_secs) {
            return Err(ConfigError::ValidationError(
                "repair.lease_secs must be between 30 and 3600".into(),
            ));
        }
        Ok(())
    }
}

// ============================================================================
// Bandwidth & Resource Scheduling (Phase 12)
// ============================================================================

pub fn default_repair_bandwidth_bytes_per_sec() -> u64 {
    2 * 1024 * 1024 // 2 MiB/s
}

pub fn default_audit_bandwidth_bytes_per_sec() -> u64 {
    512 * 1024 // 512 KiB/s
}

pub fn default_off_window_throttle_basis_points() -> u16 {
    2000 // 20%
}

/// Bandwidth rate limiting, volume quotas, and operational scheduling controls (Phase 12).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct BandwidthConfig {
    /// Maximum upload rate in Mbps. None = unlimited.
    #[serde(default)]
    pub max_upload_mbps: Option<u32>,

    /// Maximum download rate in Mbps. None = unlimited.
    #[serde(default)]
    pub max_download_mbps: Option<u32>,

    /// Maximum daily combined transfer volume in GiB. None = unlimited.
    #[serde(default)]
    pub max_daily_transfer_gib: Option<u32>,

    /// Maximum monthly combined transfer volume in GiB. None = unlimited.
    #[serde(default)]
    pub max_monthly_transfer_gib: Option<u32>,

    /// Background repair bandwidth budget in bytes per second. Default 2 MiB/s.
    #[serde(default = "default_repair_bandwidth_bytes_per_sec")]
    pub repair_bandwidth_bytes_per_sec: u64,

    /// Background audit bandwidth budget in bytes per second. Default 512 KiB/s.
    #[serde(default = "default_audit_bandwidth_bytes_per_sec")]
    pub audit_bandwidth_bytes_per_sec: u64,

    /// Optional background schedule for maintenance windows (quiet hours).
    #[serde(default)]
    pub background_schedule: Option<BackgroundSchedule>,

    /// Metered network mode flag: pauses routine audits and non-critical repairs.
    #[serde(default)]
    pub metered_mode: bool,
}

impl Default for BandwidthConfig {
    fn default() -> Self {
        Self {
            max_upload_mbps: None,
            max_download_mbps: None,
            max_daily_transfer_gib: None,
            max_monthly_transfer_gib: None,
            repair_bandwidth_bytes_per_sec: default_repair_bandwidth_bytes_per_sec(),
            audit_bandwidth_bytes_per_sec: default_audit_bandwidth_bytes_per_sec(),
            background_schedule: None,
            metered_mode: false,
        }
    }
}

impl BandwidthConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if let Some(up) = self.max_upload_mbps
            && up == 0
        {
            return Err(ConfigError::ValidationError(
                "bandwidth.max_upload_mbps must be greater than 0".into(),
            ));
        }
        if let Some(down) = self.max_download_mbps
            && down == 0
        {
            return Err(ConfigError::ValidationError(
                "bandwidth.max_download_mbps must be greater than 0".into(),
            ));
        }
        if let Some(daily) = self.max_daily_transfer_gib
            && daily == 0
        {
            return Err(ConfigError::ValidationError(
                "bandwidth.max_daily_transfer_gib must be greater than 0".into(),
            ));
        }
        if let Some(monthly) = self.max_monthly_transfer_gib
            && monthly == 0
        {
            return Err(ConfigError::ValidationError(
                "bandwidth.max_monthly_transfer_gib must be greater than 0".into(),
            ));
        }
        if self.repair_bandwidth_bytes_per_sec < 1024 {
            return Err(ConfigError::ValidationError(
                "bandwidth.repair_bandwidth_bytes_per_sec must be at least 1024 bytes/sec".into(),
            ));
        }
        if self.audit_bandwidth_bytes_per_sec < 1024 {
            return Err(ConfigError::ValidationError(
                "bandwidth.audit_bandwidth_bytes_per_sec must be at least 1024 bytes/sec".into(),
            ));
        }
        if let Some(schedule) = &self.background_schedule {
            schedule.validate()?;
        }
        Ok(())
    }
}

/// Operational maintenance window and quiet hours schedule (Phase 12).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BackgroundSchedule {
    /// Start hour (0..23) of maintenance window.
    pub window_start_hour: u8,
    /// End hour (0..23) of maintenance window.
    pub window_end_hour: u8,
    /// Throttling multiplier outside maintenance window in basis points (e.g. 2000 = 20% speed).
    #[serde(default = "default_off_window_throttle_basis_points")]
    pub off_window_throttle_basis_points: u16,
}

impl BackgroundSchedule {
    /// Checks whether the given hour (0..23) falls within the maintenance window.
    ///
    /// Implements Guardrail 2 (Midnight wrap-around):
    /// - Standard range (start < end): hour >= start && hour < end
    /// - Overnight range (start > end): hour >= start || hour < end
    /// - 24-hour range (start == end): true
    pub fn is_in_maintenance_window(&self, hour: u8) -> bool {
        if self.window_start_hour == self.window_end_hour {
            true
        } else if self.window_start_hour < self.window_end_hour {
            hour >= self.window_start_hour && hour < self.window_end_hour
        } else {
            hour >= self.window_start_hour || hour < self.window_end_hour
        }
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.window_start_hour > 23 {
            return Err(ConfigError::ValidationError(
                "background_schedule.window_start_hour must be between 0 and 23".into(),
            ));
        }
        if self.window_end_hour > 23 {
            return Err(ConfigError::ValidationError(
                "background_schedule.window_end_hour must be between 0 and 23".into(),
            ));
        }
        if self.off_window_throttle_basis_points > 10_000 {
            return Err(ConfigError::ValidationError(
                "background_schedule.off_window_throttle_basis_points must be <= 10000".into(),
            ));
        }
        Ok(())
    }
}
