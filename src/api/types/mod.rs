//! Request and response types for the API.

use serde::{Deserialize, Serialize};

mod settings;

pub use settings::*;

// ============================================================================
// Response Types
// ============================================================================

/// Node status response.
#[derive(Debug, Serialize)]
pub struct StatusResponse {
    pub version: String,
    pub peer_id: Option<String>,
    pub connected_peers: u32,
    /// Total size of user's backed up files (sum of file sizes)
    pub storage_used_bytes: u64,
    /// Storage quota configured for network contribution
    pub storage_quota_bytes: u64,
    /// Physical bytes occupied by owner-sealed hosted objects.
    pub shard_storage_used_bytes: u64,
    /// Local owned reconstruction cache; never credited as hosted contribution.
    pub owned_cache_used_bytes: u64,
    /// Offered capacity reserved from hosted-object admission (20%).
    pub storage_reserve_bytes: u64,
    pub storage_usable_bytes: u64,
    pub storage_available_bytes: u64,
    pub storage_disk_available_bytes: u64,
    pub hosted_objects_count: u64,
    pub files_count: usize,
    pub uptime_seconds: u64,
    /// UI1: NAT status from AutoNAT probing ("public", "private", or "unknown")
    pub nat_status: String,

    /// Issue #4: Actionable NAT reachability hint for UI.
    ///
    /// Values:
    /// - "public": direct inbound connectivity
    /// - "private": behind NAT and no relay address observed
    /// - "relay_only": behind NAT but a relay address is available
    /// - "unknown": still probing / unavailable
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nat_reachability: Option<String>,

    /// Issue #4: Current listening addresses (multiaddrs) for diagnostics.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub listening_addresses: Option<Vec<String>>,
    /// True when at least one non-relayed IPv4 listener is active.
    pub ipv4_listening: bool,
    /// True when at least one non-relayed IPv6 listener is active.
    pub ipv6_listening: bool,
    /// Verified external multiaddresses currently advertised by Swarm / AutoNAT / UPnP / config.
    #[serde(default)]
    pub external_addresses: Vec<String>,
    /// Active Circuit Relay v2 reservations (inbound on Bootstrap/Seed relays, outbound when behind NAT).
    pub relay_reservations: usize,
    /// Cohort affinity & connection headroom counters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sticky_partners_connected: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sticky_partners_total: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connections_in: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connections_out: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connections_total: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub soft_watermark_in: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub soft_watermark_out: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub soft_watermark_total: Option<usize>,
    /// Issue #6: DHT mode ("full", "partial", or "unknown")
    pub dht_mode: String,
    /// Issue #14: Estimated worst-case survival window in hours (None = no files or all healthy)
    /// Issue #44: Now capped by retention credit for accuracy.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub survival_window_hours: Option<u64>,

    /// Worst/Avg/Best survival grid: average survival window in hours.
    /// Calculated as a weighted average across files (weighted by unique hosting peer count).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avg_survival_window_hours: Option<u64>,

    /// Worst/Avg/Best survival grid: best-case survival window in hours.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_survival_window_hours: Option<u64>,
    /// Issue #14: The file ID with the weakest chunk (bottleneck). None if all healthy.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub weakest_file_id: Option<String>,
    /// Issue #14: Minimum shards in the weakest chunk (0-14). 8 = threshold for recovery.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub weakest_chunk_shards: Option<u8>,
    /// Issue #44: Survival state for UI display.
    /// Values: "healthy", "degraded", "critical", "online_only", or None (no files).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub survival_state: Option<String>,
    pub durability: DurabilitySummary,

    /// Compatibility aliases for actual hosted object inventory and physical bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hosted_shards: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hosted_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified_hosted_shards: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified_hosted_bytes: Option<u64>,

    /// Unavailable until verified storage-time credit is implemented.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub estimated_upload_capacity_bytes: Option<u64>,
    /// Conservative immediate upload allowance in source-file bytes across connected/sticky hosts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub estimated_immediate_upload_bytes: Option<u64>,
    /// Count of connected/sticky eligible hosts factored into `estimated_immediate_upload_bytes`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub estimated_immediate_upload_hosts: Option<usize>,
    /// Bilateral net balance in GiB-hours across all peers.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bilateral_balance_gib_hours: Option<f64>,
    /// Estimated storage runway in days at current consumption rate.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub storage_runway_days: Option<f64>,
    /// Total inbound audit challenges successfully passed on this host.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit_challenges_passed: Option<u64>,
    /// Aggregate unbacked bootstrap debt in bytes consumed by other peers on this host.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bootstrap_debt_bytes: Option<u64>,

    /// Daily transferred bytes (combined upload and download).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub daily_transfer_bytes: Option<u64>,
    /// Monthly transferred bytes (combined upload and download).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub monthly_transfer_bytes: Option<u64>,
    /// Whether metered network mode is currently active.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_metered_mode: Option<bool>,
    /// Whether node is currently operating inside scheduled maintenance window (quiet hours).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_in_maintenance_window: Option<bool>,
    /// Highest SemVer version observed on connected configured bootnodes (for update banner).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_bootnode_version: Option<String>,

    /// Issue #4: In-memory runtime metrics snapshot (resets on restart).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runtime_metrics: Option<RuntimeMetricsResponse>,

    /// Alternative C: Self-integrity hash (SHA-256) of the running executable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub self_integrity_hash: Option<String>,

    /// Unix timestamp of the most recent self-integrity check.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub self_integrity_checked_at: Option<u64>,

    /// Unix timestamp when a hash change was last detected while running.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub self_integrity_change_detected_at: Option<u64>,

    /// Alternative D: Build provenance JSON (hex-decoded) for operator visibility.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build_provenance_json: Option<String>,

    /// Structured inbound reachability diagnostic distinguishing `Probing / Detecting`,
    /// `Direct (IPv4 + IPv6)`, `Direct (IPv4)`, `Direct (IPv6-only)`, and `Relayed / CGNAT`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reachability_diagnostic: Option<ReachabilityDiagnostic>,

    /// Alternative D: SHA-256 of the provenance JSON for quick comparisons.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build_provenance_sha256: Option<String>,
}

/// Explicit inbound reachability classification for CLI and Web UI onboarding diagnostics.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReachabilityDiagnostic {
    /// Machine-readable classification:
    /// `"probing"`, `"direct_dual_stack"`, `"direct_ipv4"`, `"direct_ipv6_only"`, or `"relayed_cgnat"`.
    pub kind: String,
    /// Human-readable label shown in `backdit status` and Web UI badges.
    pub label: String,
    /// Concise, actionable remediation or status explanation.
    pub detail: String,
}

/// Classifies inbound reachability strictly from `nat_status` and confirmed, globally routable,
/// non-`/p2p-circuit` external addresses.
pub fn classify_reachability_diagnostic(
    nat_status: &str,
    external_addresses: &[String],
) -> ReachabilityDiagnostic {
    use libp2p::multiaddr::Protocol;

    let mut has_global_v4 = false;
    let mut has_global_v6 = false;
    for raw in external_addresses {
        let Ok(addr) = raw.parse::<libp2p::Multiaddr>() else {
            continue;
        };
        if !crate::network::address_hygiene::is_direct_routable_external_addr(&addr) {
            continue;
        }
        for proto in addr.iter() {
            match proto {
                Protocol::Ip4(ip)
                    if crate::network::address_hygiene::is_global_unicast_ip(
                        std::net::IpAddr::V4(ip),
                    ) =>
                {
                    has_global_v4 = true;
                }
                Protocol::Ip6(ip) => {
                    if let Some(mapped) = ip.to_ipv4_mapped() {
                        if crate::network::address_hygiene::is_global_unicast_ip(
                            std::net::IpAddr::V4(mapped),
                        ) {
                            has_global_v4 = true;
                        }
                    } else if crate::network::address_hygiene::is_global_unicast_ip(
                        std::net::IpAddr::V6(ip),
                    ) {
                        has_global_v6 = true;
                    }
                }
                _ => {}
            }
        }
    }

    let normalized = nat_status.trim().to_ascii_lowercase();
    if has_global_v4 && has_global_v6 {
        return ReachabilityDiagnostic {
            kind: "direct_dual_stack".to_string(),
            label: "Direct (IPv4 + IPv6)".to_string(),
            detail: "Inbound port 9010 is reachable over IPv4 and IPv6; eligible for open-mesh starter credit."
                .to_string(),
        };
    }
    if has_global_v4 {
        return ReachabilityDiagnostic {
            kind: "direct_ipv4".to_string(),
            label: "Direct (IPv4)".to_string(),
            detail:
                "Inbound port 9010 is reachable over IPv4; eligible for open-mesh starter credit."
                    .to_string(),
        };
    }
    if has_global_v6 {
        return ReachabilityDiagnostic {
            kind: "direct_ipv6_only".to_string(),
            label: "Direct (IPv6-only)".to_string(),
            detail: "Inbound port 9010 is reachable over IPv6 (IPv4 behind NAT/CGNAT); direct hosting and starter credit work with IPv6 peers without IPv4 port forwarding."
                .to_string(),
        };
    }
    if normalized == "unknown" || normalized.is_empty() {
        return ReachabilityDiagnostic {
            kind: "probing".to_string(),
            label: "Probing / Detecting".to_string(),
            detail: "AutoNAT is probing inbound reachability on port 9010; this typically completes within 30–60 seconds after startup."
                .to_string(),
        };
    }
    ReachabilityDiagnostic {
        kind: "relayed_cgnat".to_string(),
        label: "Relayed / CGNAT (Unreachable Inbound)".to_string(),
        detail: "Open-mesh starter credit is gated to 0 MiB while port 9010 is unreachable inbound. Enable IPv6, forward 9010/tcp+udp, or use friends_only / [[economy.trusted_accounts]]."
            .to_string(),
    }
}

/// Issue #4: Runtime metrics snapshot for UI diagnostics.
#[derive(Debug, Serialize)]
pub struct RuntimeMetricsResponse {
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
}

/// UI2: Detailed breakdown of file health for tooltip display.
#[derive(Debug, Serialize)]
pub struct FileHealthDetails {
    /// Transitional diagnostics; absent when no corresponding location assessment ran.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub missing_locations: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shards_on_banned_peers: Option<usize>,
    /// Human-readable summary explaining the health status.
    pub reason: String,
}

/// File info for listing.
#[derive(Debug, Serialize)]
pub struct FileInfo {
    pub id: String,
    pub name: String,
    pub size_bytes: u64,
    pub chunks_count: usize,
    /// Number of shards with at least 1 known peer location.
    pub healthy_shards: usize,
    /// Total expected shards (chunks × 14).
    pub total_shards: usize,
    /// Overall health status: "healthy", "at_risk", or "critical".
    pub health_status: String,
    pub durability: crate::controller::durability::DurabilityFacts,
    pub created_at: Option<String>,
    /// UI2: Detailed health breakdown for tooltip (optional for backward compat).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub health_details: Option<FileHealthDetails>,
}

/// File list response.
#[derive(Debug, Serialize)]
pub struct FilesResponse {
    pub files: Vec<FileInfo>,
    pub total: usize,
    pub page: usize,
    pub limit: usize,
    pub total_pages: usize,
}

/// Query params for file listing with pagination and search.
#[derive(Debug, Deserialize)]
pub struct ListFilesQuery {
    pub page: Option<usize>,
    pub limit: Option<usize>,
    pub search: Option<String>,
}

/// Query params for peer listing with pagination and search.
///
/// `search` is a substring match against the peer ID string returned by the API.
#[derive(Debug, Deserialize)]
pub struct ListPeersQuery {
    pub page: Option<usize>,
    pub limit: Option<usize>,
    pub search: Option<String>,
    /// Optional sort key. Supported values depend on endpoint.
    pub sort: Option<String>,
    /// Optional filter. Supported values: "all" (default), "banned", "suspect", "intern", "tenured".
    pub filter: Option<String>,
}

/// Manual ban controls for a peer.
#[derive(Debug, Deserialize)]
pub struct BanPeerRequest {
    /// "soft" or "hard".
    #[serde(default)]
    pub mode: String,
    /// If true, immediately delete all hosted shard files and metadata we attribute to this peer.
    #[serde(default)]
    pub delete_shards: bool,
}

/// Response for manual peer ban action.
#[derive(Debug, Serialize)]
pub struct BanPeerResponse {
    pub success: bool,
    pub message: String,
    pub deleted_shards: usize,
}

/// Request to back up a local file or directory directly from disk (zero staging copy).
#[derive(Debug, Deserialize)]
pub struct LocalUploadRequest {
    pub path: String,
    #[serde(default)]
    pub overwrite_file_id: Option<uuid::Uuid>,
    #[serde(default)]
    pub stripe_mib: Option<u32>,
}

/// Response after queuing a direct local-path upload job.
#[derive(Debug, Serialize)]
pub struct LocalUploadResponse {
    pub accepted: bool,
    pub kind: String,
    pub path: String,
    pub queued_files: usize,
    pub message: String,
}

/// Request to restore a backed-up file directly to a local directory on the daemon host.
#[derive(Debug, Deserialize)]
pub struct LocalDownloadRequest {
    pub dest_dir: String,
    #[serde(default)]
    pub filename: Option<String>,
    #[serde(default)]
    pub overwrite: bool,
}

/// Response after queuing a direct local-path restore job.
#[derive(Debug, Serialize)]
pub struct LocalDownloadResponse {
    pub accepted: bool,
    pub file_id: String,
    pub destination_path: String,
    pub message: String,
}

pub use crate::api::error_contract::ErrorResponse;

/// Simple success/message response used by small mutation endpoints.
#[derive(Debug, Serialize)]
pub struct SimpleResponse {
    pub success: bool,
    pub message: String,
}

/// Request to update storage quota.
#[derive(Debug, Deserialize)]
pub struct QuotaRequest {
    pub quota_gb: u64,
}

/// Response after updating config.
#[derive(Debug, Serialize)]
pub struct ConfigResponse {
    pub success: bool,
    pub message: String,
    pub quota_gb: u64,
}

/// Transfer info for progress UI.
#[derive(Debug, Serialize)]
pub struct TransferInfo {
    /// Transfer ID.
    pub id: String,
    /// Associated file ID (if known).
    pub file_id: Option<String>,
    /// Direction: "upload" or "download".
    pub direction: String,
    /// Status: "in_progress", "paused", "completed", or "failed".
    pub status: String,
    /// Filename.
    pub file_name: String,
    /// Total file size in bytes.
    pub file_size: u64,
    /// Bytes transferred so far.
    pub bytes_transferred: u64,
    /// Progress percentage (0-100).
    pub percent_complete: f64,
    /// Chunks completed.
    pub chunks_completed: u32,
    /// Total chunks.
    pub total_chunks: u32,
    /// Estimated time remaining in seconds.
    pub eta_seconds: Option<u64>,
    /// Unix timestamp when transfer started.
    pub started_at: u64,
    /// Error message if failed or pause reason if paused.
    pub error: Option<String>,
    /// True when the local source file path is retained on disk for direct resume.
    pub has_retained_source: bool,
}

/// Config status response (for init wizard).
#[derive(Debug, Serialize)]
pub struct ConfigStatusResponse {
    pub initialized: bool,
    pub data_dir: Option<String>,
    pub chunks_dir: Option<String>,
    pub quota_gb: Option<u64>,
}

/// Disk info response (for quota slider and first-time setup defaults).
#[derive(Debug, Serialize)]
pub struct DiskInfoResponse {
    /// Available disk space in GB (null if query failed).
    pub available_gb: Option<u64>,
    /// Total disk space in GB (null if query failed).
    pub total_gb: Option<u64>,
    /// Suggested default Node Data directory for first-time setup.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_data_dir: Option<String>,
    /// Resolved App & Config directory (portable `<exe_dir>/config`, Docker `/data`, or OS config dir).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config_dir: Option<String>,
    /// Resolved logs directory (portable `<exe_dir>/logs` or `<data_dir>/logs`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logs_dir: Option<String>,
    /// True when running in self-contained Portable Mode.
    pub portable_mode: bool,
    /// True when running inside a container environment.
    pub is_container: bool,
    /// Built-in or environment-configured bootnode multiaddresses already active before setup.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub default_bootnodes: Vec<String>,
    /// True when built-in or environment-configured bootnodes are already present.
    pub has_default_bootnodes: bool,
    /// True when the suggested default data directory already contains Backdit state or shard files.
    pub default_data_has_existing_state: bool,
    /// Error message if disk query failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorResponse>,
}

/// Request to validate whether selected setup storage paths are empty and ready.
#[derive(Debug, Deserialize)]
pub struct CheckStorageRequest {
    pub data_dir: String,
    #[serde(default)]
    pub chunks_dir: Option<String>,
}

/// Result of setup storage preflight check.
#[derive(Debug, Serialize)]
pub struct CheckStorageResponse {
    pub fresh: bool,
    pub chunks_inside_data: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Init request (first-time setup).
#[derive(Debug, Deserialize)]
pub struct InitRequest {
    pub data_dir: String,
    #[serde(default)]
    pub chunks_dir: Option<String>,
    pub quota_gb: u64,
    pub port: u16,
    #[serde(default)]
    pub bootnodes: Vec<String>,
}

/// Init response with generated mnemonic.
#[derive(Serialize)]
pub struct InitResponse {
    pub success: bool,
    pub mnemonic: Vec<String>,
    pub peer_id: String,
    pub message: String,
}

impl std::fmt::Debug for InitResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InitResponse")
            .field("success", &self.success)
            .field("mnemonic", &"[REDACTED]")
            .field("peer_id", &self.peer_id)
            .field("message", &self.message)
            .finish()
    }
}

impl Drop for InitResponse {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        for word in &mut self.mnemonic {
            word.zeroize();
        }
    }
}

/// Recover request - restore node from seed phrase.
#[derive(Deserialize)]
pub struct RecoverRequest {
    pub mnemonic: Vec<String>,
    pub data_dir: String,
    #[serde(default)]
    pub chunks_dir: Option<String>,
    pub quota_gb: u64,
    pub port: u16,
    #[serde(default)]
    pub bootnodes: Vec<String>,
}

impl std::fmt::Debug for RecoverRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoverRequest")
            .field("mnemonic", &"[REDACTED]")
            .field("data_dir", &self.data_dir)
            .field("chunks_dir", &self.chunks_dir)
            .field("quota_gb", &self.quota_gb)
            .field("port", &self.port)
            .field("bootnodes_count", &self.bootnodes.len())
            .finish()
    }
}

impl Drop for RecoverRequest {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        for word in &mut self.mnemonic {
            word.zeroize();
        }
    }
}

/// Recover response.
#[derive(Debug, Serialize)]
pub struct RecoverResponse {
    pub success: bool,
    pub peer_id: String,
    pub message: String,
}

/// Request to probe DHT/peers for an account's latest Recovery Capsule before hydration.
#[derive(Deserialize)]
pub struct DiscoverRecoveryRequest {
    pub mnemonic: Vec<String>,
    #[serde(default)]
    pub bootnodes: Vec<String>,
}

impl std::fmt::Debug for DiscoverRecoveryRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DiscoverRecoveryRequest")
            .field("mnemonic", &"[REDACTED]")
            .finish()
    }
}

impl Drop for DiscoverRecoveryRequest {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        for word in &mut self.mnemonic {
            word.zeroize();
        }
    }
}

/// Recovery Capsule discovery summary for rollback sanity confirmation.
#[derive(Debug, Clone, Serialize)]
pub struct DiscoverRecoveryResponse {
    pub found: bool,
    pub capsule_sequence: Option<u64>,
    pub capsule_published_unix: Option<u64>,
    pub confirming_hosts: usize,
    #[serde(default)]
    pub equivocation_detected: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Degraded or unavailable file entry returned by `GET /api/v1/integrity`.
#[derive(Debug, Clone, Serialize)]
pub struct DegradedFileEntry {
    pub file_id: String,
    pub file_name: String,
    pub size_bytes: u64,
    pub health_status: String,
    pub healthy_shards: usize,
    pub total_shards: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Queued stripe repair job returned by `GET /api/v1/integrity`.
#[derive(Debug, Clone, Serialize)]
pub struct ActiveRepairEntry {
    pub file_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_name: Option<String>,
    pub stripe: u32,
    pub condition: String,
    pub manual_requested: bool,
    pub due_at: u64,
    pub failed_attempts: u8,
    pub retry_at: u64,
}

/// Finalized repair plan history entry returned by `GET /api/v1/integrity`.
#[derive(Debug, Clone, Serialize)]
pub struct RepairHistoryEntry {
    pub plan_id: String,
    pub file_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_name: Option<String>,
    pub stripe: u32,
    pub published_shards: usize,
    pub abandoned_shards: usize,
    pub total_shards: usize,
    pub created_at: u64,
    pub updated_at: u64,
}

/// Remote host with audit failures, negative reputation, or an active ban (no raw IPs).
#[derive(Debug, Clone, Serialize)]
pub struct ProblemPeerEntry {
    pub peer_id: String,
    pub shards_hosted: u64,
    pub score: i32,
    pub risk_level: String,
    pub merkle_audits_fail: u64,
    pub full_fetch_audits_fail: u64,
    pub last_seen: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ban_reason: Option<String>,
}

/// Response for `GET /api/v1/integrity`.
#[derive(Debug, Clone, Serialize)]
pub struct IntegrityResponse {
    pub degraded_files: Vec<DegradedFileEntry>,
    pub active_repairs: Vec<ActiveRepairEntry>,
    pub recent_repairs: Vec<RepairHistoryEntry>,
    pub problem_peers: Vec<ProblemPeerEntry>,
    pub recent_events: Vec<crate::metrics::DaemonIncident>,
}

pub(super) fn deserialize_optional_nullable<'de, D, T>(
    deserializer: D,
) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    Ok(Some(Option::<T>::deserialize(deserializer)?))
}
