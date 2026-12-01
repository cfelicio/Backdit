use super::*;

#[derive(Debug, Serialize)]
pub struct FullConfigResponse {
    pub network: NetworkConfigResponse,
    pub storage: StorageConfigResponse,
    pub bandwidth: crate::config::BandwidthConfig,
    pub economy: crate::config::EconomyConfig,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_level: Option<String>,
    pub config_dir: String,
    pub logs_dir: String,
    pub portable_mode: bool,
    pub is_container: bool,
    pub env_locked_fields: Vec<String>,
}

/// Network configuration for settings UI.
#[derive(Debug, Serialize)]
pub struct NetworkConfigResponse {
    pub mode: crate::config::NetworkMode,
    pub allow_degraded_backups: bool,
    pub allow_degraded_open_mesh: bool,
    pub port: u16,
    pub api_port: u16,
    pub enable_ipv6: bool,
    pub enable_upnp: bool,
    pub bootnodes: Vec<String>,
    pub friends: Vec<String>,
    pub banned_peers: Vec<String>,
    pub pow_difficulty: u32,
    pub build_hash_policy: crate::config::BuildHashPolicy,
    pub trusted_build_hashes: Vec<String>,
    pub attestation_quorum: usize,
    pub attestation_window_secs: u64,
}

/// Storage configuration for settings UI.
#[derive(Debug, Serialize)]
pub struct StorageConfigResponse {
    pub data_dir: String,
    pub chunks_dir: String,
    pub max_capacity_gb: u64,
    pub reserve_basis_points: u16,
    pub bootstrap_pool_basis_points: u16,
    pub max_bootstrap_debt_bytes: u64,
}

/// Request to update config (partial update - all fields optional).
#[derive(Debug, Deserialize)]
pub struct UpdateConfigRequest {
    pub port: Option<u16>,
    pub api_port: Option<u16>,
    pub enable_ipv6: Option<bool>,
    pub enable_upnp: Option<bool>,
    pub bootnodes: Option<Vec<String>>,
    pub friends: Option<Vec<String>>,
    pub banned_peers: Option<Vec<String>>,
    pub build_hash_policy: Option<crate::config::BuildHashPolicy>,
    pub trusted_build_hashes: Option<Vec<String>>,
    pub attestation_quorum: Option<usize>,
    pub attestation_window_secs: Option<u64>,
    pub network_mode: Option<crate::config::NetworkMode>,
    pub allow_degraded_backups: Option<bool>,
    pub allow_degraded_open_mesh: Option<bool>,
    pub bootstrap_pool_basis_points: Option<u16>,
    pub log_level: Option<String>,
    pub metered_mode: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_optional_nullable")]
    pub max_upload_mbps: Option<Option<u32>>,
    #[serde(default, deserialize_with = "deserialize_optional_nullable")]
    pub max_download_mbps: Option<Option<u32>>,
    #[serde(default, deserialize_with = "deserialize_optional_nullable")]
    pub max_daily_transfer_gib: Option<Option<u32>>,
    #[serde(default, deserialize_with = "deserialize_optional_nullable")]
    pub max_monthly_transfer_gib: Option<Option<u32>>,
    pub repair_bandwidth_bytes_per_sec: Option<u64>,
    pub audit_bandwidth_bytes_per_sec: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_optional_nullable")]
    pub background_schedule: Option<Option<crate::config::BackgroundSchedule>>,
    pub trusted_accounts: Option<Vec<crate::config::TrustedAccountQuota>>,
}

// ============================================================================
// Peer / Hosting Introspection Types
// ============================================================================

/// A peer for which we are currently hosting shards (HOST perspective).
///
/// Shows data relevant to YOUR role as a HOST: their audits of you,
/// shards you serve to them, and their earned credit with you.
#[derive(Debug, Clone, Serialize)]
pub struct HostedPeerInfo {
    pub peer_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
    pub has_stats: bool,

    pub hosted_shards: u64,
    pub hosted_bytes: u64,
    pub bytes_stored_by_peer: u64,
    pub verified_shards: u64,
    pub verified_bytes: u64,

    // -------------------------------------------------------------------------
    // Inbound activity: this peer interacting with YOU as their host
    // -------------------------------------------------------------------------
    /// Inbound audit challenges from this peer (they audit you)
    #[serde(rename = "inbound_audits_pass")]
    pub inbound_audit_challenges_pass: u64,
    #[serde(rename = "inbound_audits_fail")]
    pub inbound_audit_challenges_fail: u64,
    pub last_inbound_audit_challenge: u64,

    /// Shards served to this peer
    #[serde(rename = "shards_served_ok")]
    pub get_served_found: u64,
    #[serde(rename = "shards_served_missing")]
    pub get_served_not_found: u64,

    /// M3/B6: last time we successfully served a shard to this peer.
    pub last_shard_served: u64,

    // -------------------------------------------------------------------------
    // Peer status & economics
    // -------------------------------------------------------------------------
    pub score: i32,
    pub successful_audits: u32,
    pub last_seen: u64,

    /// Issue #5: Their retention credit in hours (how much data retention they've earned with you)
    pub retention_credit_hours: u32,
    /// Issue #5: Whether peer has passed 20+ audits (mature vs intern)
    pub is_mature: bool,
    /// Issue #5: Risk classification ("Intern", "Tenured", or "Suspect")
    pub risk_level: String,

    pub soft_banned: bool,
    pub hard_banned_until: Option<u64>,
    pub hard_banned_remaining_secs: Option<u64>,
    /// P3: Human-readable ban reason summary for operator visibility.
    /// None if peer is in good standing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ban_reason: Option<String>,
}

/// A peer that is hosting shards for our files (CLIENT perspective).
///
/// Shows data relevant to YOUR role as a CLIENT: your audits of them,
/// how reliably they store your data.
#[derive(Debug, Clone, Serialize)]
pub struct RemoteHostPeerInfo {
    pub peer_id: String,

    /// Total shards of ours hosted by this peer.
    pub shards_hosted: u64,
    /// Approximate total bytes (estimated from shard count).
    pub bytes_hosted: u64,

    // -------------------------------------------------------------------------
    // Outbound audits: YOUR Sentinel auditing this peer (checking your data on them)
    // -------------------------------------------------------------------------
    /// Quick integrity checks (Merkle proofs)
    #[serde(rename = "quick_check_pass")]
    pub merkle_audits_pass: u64,
    #[serde(rename = "quick_check_fail")]
    pub merkle_audits_fail: u64,
    /// Full data verification (complete shard fetch)
    #[serde(rename = "data_proof_pass")]
    pub full_fetch_audits_pass: u64,
    #[serde(rename = "data_proof_fail")]
    pub full_fetch_audits_fail: u64,

    /// Issue #5: When you last audited this peer
    pub last_audit_timestamp: u64,
    /// Issue #5: Whether peer has passed 20+ audits (mature vs intern)
    pub is_mature: bool,

    /// Issue #79: Risk classification ("Intern", "Tenured", or "Suspect").
    pub risk_level: String,

    pub score: i32,
    pub last_seen: u64,

    pub soft_banned: bool,
    pub hard_banned_until: Option<u64>,
    /// P3: Human-readable ban reason summary.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ban_reason: Option<String>,
}

/// Paginated response for hosted peers (HOST perspective).
#[derive(Debug, Serialize)]
pub struct HostedPeersResponse {
    pub peers: Vec<HostedPeerInfo>,
    pub total: usize,
    pub page: usize,
    pub limit: usize,
    pub total_pages: usize,
}

/// Paginated response for peers hosting our data (CLIENT perspective).
#[derive(Debug, Serialize)]
pub struct MyDataHostsResponse {
    pub peers: Vec<RemoteHostPeerInfo>,
    pub total: usize,
    pub page: usize,
    pub limit: usize,
    pub total_pages: usize,
}

// ============================================================================
// Batch Upload Types
// ============================================================================

/// Result for a single file in a batch upload.
/// Shutdown response (P1-6: Graceful daemon shutdown).
#[derive(Debug, Serialize)]
pub struct ShutdownResponse {
    pub success: bool,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct DurabilitySummary {
    pub total_files: usize,
    pub durable_files: usize,
    pub degraded_files: usize,
    pub unavailable_files: usize,
    pub unknown_files: usize,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct RecoveryTelemetryResponse {
    pub root_bytes: u64,
    pub base_segments: usize,
    pub delta_segments: usize,
    pub last_published_sequence: u64,
    pub last_published_unix: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct AuditRepairTelemetryResponse {
    pub inbound_audits_passed: u64,
    pub outbound_audits_passed: u64,
    pub outbound_audits_failed: u64,
    pub repaired_shards_total: u64,
    pub repairs_in_progress: u64,
    pub repairs_completed_total: u64,
    pub repairs_failed_total: u64,
}

#[derive(Debug, Serialize)]
pub struct MetricsResponse {
    pub timestamp: u64,
    pub uptime_seconds: u64,
    pub upload_bps: f64,
    pub download_bps: f64,
    pub owner_upload_bytes_total: u64,
    pub owner_download_bytes_total: u64,
    pub peer_upload_bytes_total: u64,
    pub peer_download_bytes_total: u64,
    pub bilateral_balance_gib_hours: f64,
    pub bilateral_net_rate_gib_hours_per_hour: f64,
    pub bootstrap_pool_debt_bytes: u64,
    pub bootstrap_pool_limit_bytes: u64,
    pub hosted_bytes: u64,
    pub stored_bytes: u64,
    pub connected_peers: u32,
    pub sticky_partners_connected: usize,
    pub sticky_partners_total: usize,
    pub connections_in: usize,
    pub connections_out: usize,
    pub connections_total: usize,
    pub soft_watermark_in: usize,
    pub soft_watermark_out: usize,
    pub soft_watermark_total: usize,
    pub nat_status: String,
    pub nat_reachability: String,
    pub ipv4_listening: bool,
    pub ipv6_listening: bool,
    pub relay_reservations: usize,
    pub recovery: RecoveryTelemetryResponse,
    pub audits_and_repairs: AuditRepairTelemetryResponse,
    pub shards_pending_repair: usize,
    pub stripes_below_target_redundancy: usize,
    pub percent_recently_audited: f64,
    pub series_1h: Vec<crate::metrics::MetricsSample>,
    pub series_24h: Vec<crate::metrics::MetricsSample>,
}

/// Query parameters for `GET /api/v1/fs/list`.
#[derive(Debug, Deserialize)]
pub struct FsListQuery {
    pub path: Option<String>,
    pub include_files: Option<bool>,
}

/// Single entry returned by `GET /api/v1/fs/list`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FsEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size_bytes: Option<u64>,
}

/// Response for `GET /api/v1/fs/list`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsListResponse {
    pub current_path: Option<String>,
    pub parent_path: Option<String>,
    pub entries: Vec<FsEntry>,
}

/// Response for `GET /api/v1/autostart` and `POST /api/v1/autostart`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AutostartStatusResponse {
    pub supported: bool,
    pub enabled: bool,
    #[serde(default)]
    pub executable_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temporary_location_warning: Option<String>,
}

/// Request body for `POST /api/v1/autostart`.
#[derive(Debug, Deserialize)]
pub struct AutostartUpdateRequest {
    pub enabled: bool,
}
