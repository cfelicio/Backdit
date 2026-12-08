use std::path::{Path, PathBuf};

use super::{BackditConfig, ConfigError, NetworkProfile, default_repair_bandwidth_bytes_per_sec};

impl BackditConfig {
    /// Resolve relative storage paths against the config file's directory, never CWD.
    pub fn normalized_for(&self, config_path: &Path) -> Result<Self, ConfigError> {
        self.normalized_for_env(config_path, |key| std::env::var(key).ok())
    }

    pub(crate) fn normalized_for_env<F>(
        &self,
        config_path: &Path,
        env: F,
    ) -> Result<Self, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let config_path = absolute_config_path(config_path)?;
        let base = config_path.parent().ok_or_else(|| {
            ConfigError::ValidationError("config file requires a parent directory".into())
        })?;
        let normalized = config_path.file_name();
        let _ = normalized;
        fn parse_bool_env(var: &str, raw: &str) -> Result<bool, ConfigError> {
            match raw.trim().to_ascii_lowercase().as_str() {
                "1" | "true" | "yes" | "on" => Ok(true),
                "0" | "false" | "no" | "off" => Ok(false),
                _ => Err(ConfigError::ValidationError(format!(
                    "Invalid {var} boolean value: {raw}"
                ))),
            }
        }
        let mut config = self.clone();
        // Auto-migrate the exact legacy v0.1.3-v0.1.18 init.rs starter-debt triple
        // (512 MiB / 85% / 70%) to the canonical 64 MiB / 50% / 30% defaults while leaving
        // any explicit custom operator overrides untouched.
        const LEGACY_BOOTSTRAP_DEBT_BYTES: u64 = 512 * 1024 * 1024;
        if config.storage.max_bootstrap_debt_bytes == LEGACY_BOOTSTRAP_DEBT_BYTES
            && config.storage.bootstrap_reclaim_threshold_bps == 8500
            && config.storage.bootstrap_reclaim_target_bps == 7000
        {
            tracing::info!(
                "Migrating legacy starter bootstrap config (512 MiB / 85% / 70%) to canonical defaults (64 MiB / 50% / 30%)"
            );
            config.storage.max_bootstrap_debt_bytes =
                super::storage::default_max_bootstrap_debt_bytes();
            config.storage.bootstrap_reclaim_threshold_bps =
                super::storage::default_bootstrap_reclaim_threshold_bps();
            config.storage.bootstrap_reclaim_target_bps =
                super::storage::default_bootstrap_reclaim_target_bps();
        }
        config.storage.data_dir = normalize_path(&config.storage.data_dir, base)?;
        config.storage.chunks_dir = normalize_path(&config.storage.chunks_dir, base)?;
        config.storage.host_store_key_path = Some(normalize_path(
            config
                .storage
                .host_store_key_path
                .as_deref()
                .unwrap_or(Path::new("host_store.key")),
            base,
        )?);
        let non_empty_env = |name: &str| {
            env(name)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let parse_num = |name: &str, val: &str| -> Result<u64, ConfigError> {
            val.parse::<u64>()
                .map_err(|_| ConfigError::ValidationError(format!("Invalid {name} value: {val}")))
        };
        if let Some(val) = non_empty_env("BACKDIT_STORAGE_BOOTSTRAP_POOL_BPS") {
            let bps = u16::try_from(parse_num("BACKDIT_STORAGE_BOOTSTRAP_POOL_BPS", &val)?)
                .map_err(|_| {
                    ConfigError::ValidationError(format!(
                        "Invalid BACKDIT_STORAGE_BOOTSTRAP_POOL_BPS value: {val}"
                    ))
                })?;
            config.storage.bootstrap_pool_basis_points = bps;
        }
        if let Some(val) = non_empty_env("BACKDIT_DEFAULT_STRIPE_MIB") {
            let mib =
                u32::try_from(parse_num("BACKDIT_DEFAULT_STRIPE_MIB", &val)?).map_err(|_| {
                    ConfigError::ValidationError(format!(
                        "Invalid BACKDIT_DEFAULT_STRIPE_MIB value: {val}"
                    ))
                })?;
            config.storage.default_stripe_mib = mib;
        }
        if let Some(val) = non_empty_env("BACKDIT_STORAGE_BOOTSTRAP_RECLAIM_THRESHOLD_BPS") {
            let bps = u16::try_from(parse_num(
                "BACKDIT_STORAGE_BOOTSTRAP_RECLAIM_THRESHOLD_BPS",
                &val,
            )?)
            .map_err(|_| {
                ConfigError::ValidationError(format!(
                    "Invalid BACKDIT_STORAGE_BOOTSTRAP_RECLAIM_THRESHOLD_BPS value: {val}"
                ))
            })?;
            config.storage.bootstrap_reclaim_threshold_bps = bps;
        }
        if let Some(val) = non_empty_env("BACKDIT_STORAGE_BOOTSTRAP_RECLAIM_TARGET_BPS") {
            let bps = u16::try_from(parse_num(
                "BACKDIT_STORAGE_BOOTSTRAP_RECLAIM_TARGET_BPS",
                &val,
            )?)
            .map_err(|_| {
                ConfigError::ValidationError(format!(
                    "Invalid BACKDIT_STORAGE_BOOTSTRAP_RECLAIM_TARGET_BPS value: {val}"
                ))
            })?;
            config.storage.bootstrap_reclaim_target_bps = bps;
        }
        if let Some(val) = non_empty_env("BACKDIT_STORAGE_BOOTSTRAP_RECLAIM_IDLE_DAYS") {
            let days = u32::try_from(parse_num(
                "BACKDIT_STORAGE_BOOTSTRAP_RECLAIM_IDLE_DAYS",
                &val,
            )?)
            .map_err(|_| {
                ConfigError::ValidationError(format!(
                    "Invalid BACKDIT_STORAGE_BOOTSTRAP_RECLAIM_IDLE_DAYS value: {val}"
                ))
            })?;
            config.storage.bootstrap_reclaim_idle_days = days;
        }
        if let Some(val) = non_empty_env("BACKDIT_NODE_PROFILE") {
            match val.to_ascii_lowercase().as_str() {
                "desktop" => config.network.profile = NetworkProfile::Desktop,
                "bootstrap" => config.network.profile = NetworkProfile::Bootstrap,
                "seed" => config.network.profile = NetworkProfile::Seed,
                _ => {
                    return Err(ConfigError::ValidationError(format!(
                        "Unknown network profile value: {val}"
                    )));
                }
            }
        }
        if let Some(val) = non_empty_env("BACKDIT_MAX_INCOMING_CONNECTIONS") {
            let max_in = u32::try_from(parse_num("BACKDIT_MAX_INCOMING_CONNECTIONS", &val)?)
                .map_err(|_| {
                    ConfigError::ValidationError(format!(
                        "Invalid BACKDIT_MAX_INCOMING_CONNECTIONS value: {val}"
                    ))
                })?;
            config.network.max_incoming_connections = Some(max_in);
        }
        if let Some(val) = non_empty_env("BACKDIT_MAX_OUTGOING_CONNECTIONS") {
            let max_out = u32::try_from(parse_num("BACKDIT_MAX_OUTGOING_CONNECTIONS", &val)?)
                .map_err(|_| {
                    ConfigError::ValidationError(format!(
                        "Invalid BACKDIT_MAX_OUTGOING_CONNECTIONS value: {val}"
                    ))
                })?;
            config.network.max_outgoing_connections = Some(max_out);
        }
        if let Some(val) = non_empty_env("BACKDIT_MAX_READY_SESSIONS") {
            let max_ready = usize::try_from(parse_num("BACKDIT_MAX_READY_SESSIONS", &val)?)
                .map_err(|_| {
                    ConfigError::ValidationError(format!(
                        "Invalid BACKDIT_MAX_READY_SESSIONS value: {val}"
                    ))
                })?;
            config.network.max_ready_sessions = Some(max_ready);
        }
        if let Some(val) = non_empty_env("BACKDIT_P2P_PORT") {
            let port = u16::try_from(parse_num("BACKDIT_P2P_PORT", &val)?).map_err(|_| {
                ConfigError::ValidationError(format!("Invalid BACKDIT_P2P_PORT value: {val}"))
            })?;
            config.network.port = port;
        }
        if let Some(val) = non_empty_env("BACKDIT_API_PORT") {
            let port = u16::try_from(parse_num("BACKDIT_API_PORT", &val)?).map_err(|_| {
                ConfigError::ValidationError(format!("Invalid BACKDIT_API_PORT value: {val}"))
            })?;
            config.network.api_port = port;
        }
        if let Some(val) = non_empty_env("BACKDIT_ENABLE_IPV6") {
            config.network.enable_ipv6 = parse_bool_env("BACKDIT_ENABLE_IPV6", &val)?;
        }
        if let Some(val) = non_empty_env("BACKDIT_ENABLE_UPNP") {
            config.network.enable_upnp = Some(parse_bool_env("BACKDIT_ENABLE_UPNP", &val)?);
        }
        if let Some(val) = non_empty_env("BACKDIT_ENABLE_RELAY_SERVER") {
            config.network.enable_relay_server =
                Some(parse_bool_env("BACKDIT_ENABLE_RELAY_SERVER", &val)?);
        }
        if let Some(val) = non_empty_env("BACKDIT_ALLOW_LOCAL_PEERS") {
            config.network.allow_local_peers =
                Some(parse_bool_env("BACKDIT_ALLOW_LOCAL_PEERS", &val)?);
        }
        if let Some(val) = non_empty_env("BACKDIT_ALLOW_DEGRADED_OPEN_MESH") {
            config.network.allow_degraded_open_mesh =
                parse_bool_env("BACKDIT_ALLOW_DEGRADED_OPEN_MESH", &val)?;
        }
        if let Some(val) =
            non_empty_env("BACKDIT_BOOTSTRAP_PEERS").or_else(|| non_empty_env("BACKDIT_BOOTNODES"))
        {
            config.network.bootnodes = val
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }
        if let Some(val) = non_empty_env("BACKDIT_EXTERNAL_ADDRESSES")
            .or_else(|| non_empty_env("BACKDIT_EXTERNAL_ADDR"))
        {
            config.network.external_addresses = val
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }
        if let Some(val) = non_empty_env("BACKDIT_STORAGE_MAX_BYTES") {
            let bytes = parse_num("BACKDIT_STORAGE_MAX_BYTES", &val)?;
            let gb = bytes.div_ceil(1024 * 1024 * 1024);
            config.storage.max_capacity_gb = gb;
            config.storage.offered_storage_gb = Some(gb);
        }
        if let Some(val) = non_empty_env("BACKDIT_STORAGE_MAX_CAPACITY_GB")
            .or_else(|| non_empty_env("BACKDIT_OFFERED_STORAGE_GB"))
        {
            let gb = parse_num("BACKDIT_OFFERED_STORAGE_GB", &val)?;
            config.storage.max_capacity_gb = gb;
            config.storage.offered_storage_gb = Some(gb);
        }
        if let Some(val) = non_empty_env("BACKDIT_MONTHLY_TRANSFER_CAP_GIB") {
            let cap = u32::try_from(parse_num("BACKDIT_MONTHLY_TRANSFER_CAP_GIB", &val)?).map_err(
                |_| {
                    ConfigError::ValidationError(format!(
                        "Invalid BACKDIT_MONTHLY_TRANSFER_CAP_GIB value: {val}"
                    ))
                },
            )?;
            config.bandwidth.max_monthly_transfer_gib = Some(cap);
        }
        if let Some(val) = non_empty_env("BACKDIT_WEB_UI_DIR") {
            config.web_ui_dir = Some(PathBuf::from(val));
        }
        // Consolidate repair bandwidth settings so `RepairConfig::bytes_per_second` and
        // `BandwidthConfig::repair_bandwidth_bytes_per_sec` share one authoritative value.
        let default_repair_bps = default_repair_bandwidth_bytes_per_sec();
        if config.repair.bytes_per_second != default_repair_bps
            && config.bandwidth.repair_bandwidth_bytes_per_sec == default_repair_bps
        {
            config.bandwidth.repair_bandwidth_bytes_per_sec = config.repair.bytes_per_second;
        } else {
            config.repair.bytes_per_second = config.bandwidth.repair_bandwidth_bytes_per_sec;
        }
        config.validate()?;
        Ok(config)
    }
}

/// Config locations must be supplied by the platform path owner or an explicit absolute override.
pub(crate) fn absolute_config_path(path: &Path) -> Result<PathBuf, ConfigError> {
    if !path.is_absolute() {
        return Err(ConfigError::ValidationError(
            "configuration file path must be absolute".into(),
        ));
    }
    normalize_path(path, path.parent().unwrap_or(path))
}

pub(super) fn normalize_path(path: &Path, base: &Path) -> Result<PathBuf, ConfigError> {
    use std::path::Component;
    if path.as_os_str().is_empty()
        || (!path.is_absolute()
            && (path.has_root()
                || path
                    .components()
                    .any(|component| matches!(component, Component::Prefix(_)))))
    {
        return Err(ConfigError::ValidationError(
            "empty or drive-relative paths are unsupported".into(),
        ));
    }
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    };
    let mut lexical = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !lexical.pop() {
                    return Err(ConfigError::ValidationError(
                        "path escapes filesystem root".into(),
                    ));
                }
            }
            component => lexical.push(component.as_os_str()),
        }
    }
    let mut existing = lexical.as_path();
    let mut suffix = Vec::new();
    loop {
        match std::fs::symlink_metadata(existing) {
            Ok(_) => break,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        let name = existing.file_name().ok_or_else(|| {
            ConfigError::ValidationError("path has no existing absolute ancestor".into())
        })?;
        suffix.push(name.to_os_string());
        existing = existing
            .parent()
            .ok_or_else(|| ConfigError::ValidationError("path has no absolute ancestor".into()))?;
    }
    let mut resolved = std::fs::canonicalize(existing)?;
    for name in suffix.into_iter().rev() {
        resolved.push(name);
    }
    #[cfg(windows)]
    {
        let display = resolved.to_string_lossy();
        if let Some(rest) = display.strip_prefix(r"\\?\UNC\") {
            resolved = PathBuf::from(format!(r"\\{}", rest));
        } else if let Some(rest) = display.strip_prefix(r"\\?\") {
            resolved = PathBuf::from(rest);
        }
    }
    Ok(resolved)
}

/// Returns UI setting field names currently overridden by non-empty environment variables
/// (for example in Docker Compose deployments).
pub fn env_locked_fields() -> Vec<String> {
    env_locked_fields_with(|name| std::env::var(name).ok())
}

pub(crate) fn env_locked_fields_with<F>(env: F) -> Vec<String>
where
    F: Fn(&str) -> Option<String>,
{
    let has = |name: &str| env(name).is_some_and(|v| !v.trim().is_empty());
    let mut locked = Vec::new();
    if has("BACKDIT_API_PORT") {
        locked.push("api_port".to_string());
    }
    if has("BACKDIT_P2P_PORT") {
        locked.push("port".to_string());
    }
    if has("BACKDIT_ALLOW_DEGRADED_OPEN_MESH") {
        locked.push("allow_degraded_open_mesh".to_string());
    }
    if has("BACKDIT_ENABLE_IPV6") {
        locked.push("enable_ipv6".to_string());
    }
    if has("BACKDIT_ENABLE_UPNP") {
        locked.push("enable_upnp".to_string());
    }
    if has("BACKDIT_BOOTSTRAP_PEERS") || has("BACKDIT_BOOTNODES") {
        locked.push("bootnodes".to_string());
    }
    if has("BACKDIT_STORAGE_BOOTSTRAP_POOL_BPS") {
        locked.push("bootstrap_pool_basis_points".to_string());
    }
    if has("BACKDIT_OFFERED_STORAGE_GB")
        || has("BACKDIT_STORAGE_MAX_CAPACITY_GB")
        || has("BACKDIT_STORAGE_MAX_BYTES")
    {
        locked.push("max_capacity_gb".to_string());
        locked.push("offered_storage_gb".to_string());
    }
    if has("BACKDIT_MONTHLY_TRANSFER_CAP_GIB") {
        locked.push("max_monthly_transfer_gib".to_string());
    }
    locked
}
