//! Configuration module: Application configuration and protocol constants.
//!
//! This module defines the "Physics" of the Backdit network - immutable protocol
//! constants that cannot be changed via configuration to prevent protocol splits.

mod env;
mod network;
mod storage;
#[cfg(test)]
mod tests;

pub(crate) use env::absolute_config_path;
pub use env::env_locked_fields;
pub use network::{
    BOOTSTRAP_MAX_READY_SESSIONS, BuildHashPolicy, DEFAULT_BOOTNODES,
    DEFAULT_BOOTSTRAP_MAX_INCOMING_CONNECTIONS, DEFAULT_BOOTSTRAP_MAX_OUTGOING_CONNECTIONS,
    DEFAULT_DESKTOP_MAX_INCOMING_CONNECTIONS, DEFAULT_DESKTOP_MAX_OUTGOING_CONNECTIONS,
    DEFAULT_IDLE_CONNECTION_TIMEOUT_SECS, DEFAULT_MAX_ESTABLISHED_PER_PEER,
    DEFAULT_MAX_READY_SESSIONS, MAX_CONFIGURABLE_READY_SESSIONS, NetworkConfig, NetworkMode,
    NetworkProfile, QUIC_KEEP_ALIVE_INTERVAL_SECS, QUIC_MAX_IDLE_TIMEOUT_MILLIS,
    RELAY_MAX_CIRCUIT_BYTES, RELAY_MAX_CIRCUIT_DURATION_SECS, RELAY_MAX_CIRCUITS,
    RELAY_MAX_CIRCUITS_PER_PEER, RELAY_MAX_RESERVATIONS, RELAY_MAX_RESERVATIONS_PER_PEER,
    RELAY_RESERVATION_DURATION_SECS,
};
pub use storage::{
    BackgroundSchedule, BandwidthConfig, EconomyConfig, RepairConfig, StorageConfig,
    TrustedAccountQuota, default_audit_bandwidth_bytes_per_sec,
    default_off_window_throttle_basis_points, default_repair_bandwidth_bytes_per_sec,
};
use storage::{
    default_bootstrap_pool_basis_points, default_bootstrap_reclaim_idle_days,
    default_bootstrap_reclaim_target_bps, default_bootstrap_reclaim_threshold_bps,
    default_capacity, default_default_stripe_mib, default_max_bootstrap_debt_bytes,
    default_reserve_basis_points, default_true,
};

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use thiserror::Error;
use tracing::warn;

pub use crate::metadata::repair_policy::RepairPolicy;
use crate::paths;

// ============================================================================
// Protocol Constants ("The Physics")
// ============================================================================

/// Protocol identifier for libp2p streams.
pub const PROTOCOL_ID: &str = "/backdit/1.2.0";

/// HTTP reception chunk size. Stored erasure stripes use the recorded StripeProfile.
pub const CHUNK_SIZE: usize = 1024 * 1024;

/// Number of data shards for Reed-Solomon encoding.
pub const ERASURE_K: usize = 8;

/// Number of parity shards for Reed-Solomon encoding.
pub const ERASURE_M: usize = 6;

/// Total shards per file (K + M = 14).
pub const TOTAL_SHARDS: usize = ERASURE_K + ERASURE_M;

/// Minimum shards required to recover a file.
pub const REPAIR_THRESHOLD: usize = ERASURE_K;

/// Default POW difficulty for Sybil resistance (number of leading zero bits).
/// 16 bits = ~65K hashes on average, ~10-50ms to solve.
pub const DEFAULT_POW_DIFFICULTY: u32 = 16;

/// Maximum concurrent chunked upload sessions per node.
/// Prevents resource exhaustion from too many parallel uploads.
pub const MAX_CONCURRENT_UPLOADS: usize = 10;

/// Maximum protocol frame size in bytes (256 KB).
/// Prevents OOM attacks from malicious peers sending oversized messages.
/// Sized to accommodate largest valid message: Store with ~128KB shard + overhead.
pub const MAX_FRAME_BYTES: usize = 262_144;

// ============================================================================
// Configuration Errors
// ============================================================================

#[derive(Error, Debug)]
#[non_exhaustive]
pub enum ConfigError {
    #[error("Configuration schema is missing; Backdit requires fresh configuration")]
    MissingSchema,

    #[error(
        "Unsupported configuration schema {found}; expected schema 1. Backdit requires fresh configuration"
    )]
    UnsupportedSchema { found: u32 },

    #[error("Configuration file not found at {path}")]
    NotFound { path: PathBuf },

    #[error("Failed to parse configuration: {0}")]
    ParseError(#[from] toml::de::Error),

    #[error("Failed to read configuration file: {0}")]
    IoError(#[from] std::io::Error),

    #[error("Failed to serialize configuration: {0}")]
    SerializeError(#[from] toml::ser::Error),

    #[error("Invalid configuration: {0}")]
    ValidationError(String),

    #[error("Path resolution error: {0}")]
    Paths(#[from] crate::paths::PathError),
}

// ============================================================================
// Configuration Structs
// ============================================================================

/// Persisted Backdit configuration schema.
pub const CONFIG_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BackditConfig {
    pub schema_version: u32,
    pub network: NetworkConfig,
    pub storage: StorageConfig,
    #[serde(default)]
    pub metadata: MetadataConfig,
    #[serde(default)]
    pub repair: RepairConfig,
    #[serde(default)]
    pub bandwidth: BandwidthConfig,
    #[serde(default)]
    pub economy: EconomyConfig,
    /// Optional log level/filter string (e.g. "info", "debug", "trace").
    ///
    /// If omitted, the daemon defaults to "info" unless `RUST_LOG` is set.
    #[serde(default)]
    pub log_level: Option<String>,
    /// Optional path to built frontend SPA assets (`BACKDIT_WEB_UI_DIR`) for opt-in Web UI serving.
    #[serde(default)]
    pub web_ui_dir: Option<PathBuf>,
}

// ============================================================================
// Metadata DB Tuning
// ============================================================================

/// Durability setting for metadata DB write transactions.
///
/// This is a thin wrapper around `redb::Durability` so it can live in config.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum MetadataDurability {
    None,
    #[default]
    Immediate,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SoftStateConfig {
    /// Enable soft-state write batching (coalesced in-memory + periodic flush).
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Flush interval for soft-state batching.
    #[serde(default = "default_soft_state_flush_interval_ms")]
    pub flush_interval_ms: u64,

    /// Max number of distinct pending keys buffered before applying backpressure.
    #[serde(default = "default_soft_state_max_pending_entries")]
    pub max_pending_entries: usize,

    /// Durability for soft-state flush commits.
    ///
    /// Note: `none` commits are not guaranteed to persist until a later
    /// `immediate` commit occurs.
    #[serde(default = "default_soft_state_durability")]
    pub durability: MetadataDurability,
}

impl Default for SoftStateConfig {
    fn default() -> Self {
        Self {
            enabled: default_true(),
            flush_interval_ms: default_soft_state_flush_interval_ms(),
            max_pending_entries: default_soft_state_max_pending_entries(),
            durability: default_soft_state_durability(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MetadataConfig {
    /// Durability for "critical" metadata writes (peer reputation, manifests, etc.).
    #[serde(default)]
    pub critical_durability: MetadataDurability,

    /// Apply redb's 2-phase commit algorithm.
    ///
    /// Safer (against theoretical partial-commit crash scenarios), but slower.
    #[serde(default)]
    pub two_phase_commit: bool,

    /// Enable quick-repair (faster crash recovery, slower commits).
    ///
    /// This also enables 2-phase commit inside redb.
    #[serde(default)]
    pub quick_repair: bool,

    #[serde(default)]
    pub soft_state: SoftStateConfig,
}

impl Default for MetadataConfig {
    fn default() -> Self {
        Self {
            critical_durability: MetadataDurability::Immediate,
            two_phase_commit: false,
            quick_repair: false,
            soft_state: SoftStateConfig::default(),
        }
    }
}

fn default_soft_state_flush_interval_ms() -> u64 {
    250
}

fn default_soft_state_max_pending_entries() -> usize {
    10_000
}

fn default_soft_state_durability() -> MetadataDurability {
    MetadataDurability::None
}

impl Default for BackditConfig {
    fn default() -> Self {
        // Default must not panic. If the OS data dir cannot be determined (restricted
        // environments, sandboxing), fall back to a temp dir so callers can still
        // construct an in-memory default config.
        let base_dir = paths::try_data_dir().unwrap_or_else(|e| {
            warn!(error = %e, "OS data dir unavailable; using temp dir for BackditConfig::default() base_dir");
            std::env::temp_dir().join(paths::APP_DIR_NAME)
        });

        Self {
            schema_version: CONFIG_SCHEMA_VERSION,
            network: NetworkConfig::default(),
            storage: StorageConfig {
                data_dir: base_dir.clone(),
                chunks_dir: base_dir.join("chunks"),
                max_capacity_gb: default_capacity(),
                offered_storage_gb: None,
                host_store_encryption: default_true(),
                host_store_key_path: None,
                reserve_basis_points: default_reserve_basis_points(),
                bootstrap_pool_basis_points: default_bootstrap_pool_basis_points(),
                max_bootstrap_debt_bytes: default_max_bootstrap_debt_bytes(),
                default_stripe_mib: default_default_stripe_mib(),
                bootstrap_reclaim_threshold_bps: default_bootstrap_reclaim_threshold_bps(),
                bootstrap_reclaim_target_bps: default_bootstrap_reclaim_target_bps(),
                bootstrap_reclaim_idle_days: default_bootstrap_reclaim_idle_days(),
            },
            metadata: MetadataConfig::default(),
            repair: RepairConfig::default(),
            bandwidth: BandwidthConfig::default(),
            economy: EconomyConfig::default(),
            log_level: None,
            web_ui_dir: None,
        }
    }
}

// ============================================================================
// Configuration Loading
// ============================================================================

impl BackditConfig {
    /// Load configuration from the default location (~/.backdit/config.toml).
    pub fn load() -> Result<Self, ConfigError> {
        let config_path = paths::try_config_path()?;
        Self::load_from(&config_path)
    }

    /// Load configuration from a specific path.
    pub fn load_from(path: &Path) -> Result<Self, ConfigError> {
        if !path.exists() {
            return Err(ConfigError::NotFound {
                path: path.to_path_buf(),
            });
        }

        let path = absolute_config_path(path)?;
        let content = std::fs::read_to_string(&path)?;
        // Identify versionless alpha state before decoding fields so callers can
        // give fresh-start guidance rather than a corruption/retry suggestion.
        let document: toml::Value = toml::from_str(&content)?;
        if document.get("schema_version").is_none() {
            return Err(ConfigError::MissingSchema);
        }
        let config: Self = document.try_into()?;
        config.normalized_for(&path)
    }

    /// Save configuration to the default location.
    pub fn save(&self) -> Result<(), ConfigError> {
        let config_path = paths::try_config_path()?;
        self.save_to(&config_path)
    }

    /// Save configuration to a specific path.
    pub fn save_to(&self, path: &Path) -> Result<(), ConfigError> {
        let path = absolute_config_path(path)?;
        let normalized = self.normalized_for(&path)?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let content = toml::to_string_pretty(&normalized)?;
        // Issue #13: atomic write-and-rename to avoid config corruption on crash.
        crate::common::fs::atomic_write_string(&path, &content)?;
        Ok(())
    }

    /// Authoritative background repair bandwidth budget (`bytes/sec`) enforced by `BandwidthManager`.
    pub fn effective_repair_bandwidth_bytes_per_sec(&self) -> u64 {
        self.bandwidth.repair_bandwidth_bytes_per_sec
    }

    /// Get the default configuration file path.
    pub fn try_default_config_path() -> Result<PathBuf, ConfigError> {
        Ok(paths::try_config_path()?)
    }

    /// Get the default configuration directory (~/.backdit/ or equivalent).
    /// This is separate from data_dir to keep sensitive files (identity, config)
    /// isolated from bulk storage (shards).
    pub fn try_default_config_dir() -> Result<PathBuf, ConfigError> {
        Ok(paths::try_config_dir()?)
    }

    /// Get the default identity file path (stored in config dir, not data dir).
    pub fn try_default_identity_path() -> Result<PathBuf, ConfigError> {
        Ok(paths::try_identity_path()?)
    }

    /// Validate the configuration.
    ///
    /// # Validation Rules
    /// - `max_capacity_gb` must be greater than 0
    /// - `pow_difficulty` must be between 8 and 24 (inclusive)
    /// - `port` must be above 1024 (non-privileged)
    pub(crate) fn validate(&self) -> Result<(), ConfigError> {
        if self.schema_version != CONFIG_SCHEMA_VERSION {
            return Err(ConfigError::UnsupportedSchema {
                found: self.schema_version,
            });
        }
        if self.storage.reserve_basis_points >= 10_000 {
            return Err(ConfigError::ValidationError(
                "storage.reserve_basis_points must be less than 10000 (100%)".into(),
            ));
        }
        if self.storage.bootstrap_pool_basis_points > 5000 {
            return Err(ConfigError::ValidationError(
                "storage.bootstrap_pool_basis_points must not exceed 5000 (50%)".into(),
            ));
        }
        crate::metadata::StripeProfile::new(self.storage.default_stripe_mib).map_err(|_| {
            ConfigError::ValidationError("storage.default_stripe_mib must be 16, 32, or 64".into())
        })?;
        if self.storage.bootstrap_reclaim_threshold_bps > 10_000 {
            return Err(ConfigError::ValidationError(
                "storage.bootstrap_reclaim_threshold_bps must not exceed 10000".into(),
            ));
        }
        if self.storage.bootstrap_reclaim_target_bps > self.storage.bootstrap_reclaim_threshold_bps
        {
            return Err(ConfigError::ValidationError(
                "storage.bootstrap_reclaim_target_bps must not exceed bootstrap_reclaim_threshold_bps".into(),
            ));
        }
        if self.storage.bootstrap_reclaim_idle_days == 0 {
            return Err(ConfigError::ValidationError(
                "storage.bootstrap_reclaim_idle_days must be at least 1".into(),
            ));
        }
        if self.network.allow_degraded_backups && self.network.mode != NetworkMode::FriendsOnly {
            return Err(ConfigError::ValidationError(
                "allow_degraded_backups requires friends_only mode".into(),
            ));
        }

        if self.network.pow_difficulty < 8 {
            return Err(ConfigError::ValidationError(
                "pow_difficulty must be at least 8 for Sybil resistance".to_string(),
            ));
        }

        if self.network.pow_difficulty > 24 {
            return Err(ConfigError::ValidationError(
                "pow_difficulty above 24 causes excessive startup time".to_string(),
            ));
        }

        if self.network.build_hash_policy == BuildHashPolicy::Allowlist
            && self.network.trusted_build_hashes.is_empty()
        {
            return Err(ConfigError::ValidationError(
                "build_hash_policy=allowlist requires trusted_build_hashes".to_string(),
            ));
        }

        if self.network.build_hash_policy == BuildHashPolicy::FriendsMajority
            && self.network.friends.is_empty()
        {
            return Err(ConfigError::ValidationError(
                "build_hash_policy=friends_majority requires network.friends".to_string(),
            ));
        }

        if self.network.attestation_window_secs == 0 {
            return Err(ConfigError::ValidationError(
                "attestation_window_secs must be > 0".to_string(),
            ));
        }

        if self.network.attestation_quorum > 0 {
            if self.network.friends.is_empty() {
                return Err(ConfigError::ValidationError(
                    "attestation_quorum requires network.friends".to_string(),
                ));
            }

            if self.network.attestation_quorum > self.network.friends.len() {
                return Err(ConfigError::ValidationError(
                    "attestation_quorum cannot exceed network.friends count".to_string(),
                ));
            }
        }

        for hash in &self.network.trusted_build_hashes {
            let trimmed = hash.trim();
            if trimmed.is_empty() || !trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(ConfigError::ValidationError(
                    "trusted_build_hashes must contain hex strings".to_string(),
                ));
            }
        }

        if self.network.port != 0 && self.network.port <= 1024 {
            return Err(ConfigError::ValidationError(
                "port must be above 1024 (privileged ports require elevated permissions)"
                    .to_string(),
            ));
        }
        if self.network.api_port != 0 && self.network.api_port <= 1024 {
            return Err(ConfigError::ValidationError(
                "api_port must be above 1024 (privileged ports require elevated permissions)"
                    .to_string(),
            ));
        }
        if self.network.api_port != 0 && self.network.api_port == self.network.port {
            return Err(ConfigError::ValidationError(
                "network.api_port cannot match network.port".to_string(),
            ));
        }
        if let Some(max_in) = self.network.max_incoming_connections
            && max_in < 16
        {
            return Err(ConfigError::ValidationError(
                "network.max_incoming_connections must be at least 16".into(),
            ));
        }
        if let Some(max_out) = self.network.max_outgoing_connections
            && max_out < 16
        {
            return Err(ConfigError::ValidationError(
                "network.max_outgoing_connections must be at least 16".into(),
            ));
        }
        if let Some(max_ready) = self.network.max_ready_sessions
            && !(16..=MAX_CONFIGURABLE_READY_SESSIONS).contains(&max_ready)
        {
            return Err(ConfigError::ValidationError(format!(
                "network.max_ready_sessions must be between 16 and {MAX_CONFIGURABLE_READY_SESSIONS}"
            )));
        }

        if let Some(path) = &self.storage.host_store_key_path
            && !path.is_absolute()
        {
            return Err(ConfigError::ValidationError(
                "storage.host_store_key_path must be an absolute path".to_string(),
            ));
        }

        self.repair.validate()?;
        self.bandwidth.validate()?;
        self.economy.validate()?;

        // Metadata tuning validation
        if self.metadata.soft_state.flush_interval_ms == 0 {
            return Err(ConfigError::ValidationError(
                "metadata.soft_state.flush_interval_ms must be > 0".to_string(),
            ));
        }
        if self.metadata.soft_state.max_pending_entries == 0 {
            return Err(ConfigError::ValidationError(
                "metadata.soft_state.max_pending_entries must be > 0".to_string(),
            ));
        }

        // Log level validation (keep intentionally simple for maintainability).
        if let Some(level) = &self.log_level {
            let level = level.trim().to_ascii_lowercase();
            let ok = matches!(
                level.as_str(),
                "error" | "warn" | "info" | "debug" | "trace"
            );
            if !ok {
                return Err(ConfigError::ValidationError(
                    "log_level must be one of: error, warn, info, debug, trace".to_string(),
                ));
            }
        }

        Ok(())
    }
}
