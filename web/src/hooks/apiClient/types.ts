import {
    ApiError,
    classifyErrorOrigin,
    errorEnvelope,
    localFailure,
    normalizeApiError,
    type ErrorCode,
    type ErrorOrigin,
    type ErrorOriginClassification,
    type ErrorResponse,
} from '../../utils/errors';

export type { ErrorCode, ErrorOrigin, ErrorOriginClassification, ErrorResponse };
export { ApiError, classifyErrorOrigin, errorEnvelope, localFailure, normalizeApiError };

export interface StatusResponse {
    version: string;
    peer_id: string | null;
    connected_peers: number;
    /** Total size of user's backed up files */
    storage_used_bytes: number;
    /** Storage quota configured for network contribution */
    storage_quota_bytes: number;
    /** Physical bytes occupied by owner-sealed hosted objects */
    shard_storage_used_bytes: number;
    owned_cache_used_bytes: number;
    storage_reserve_bytes: number;
    storage_usable_bytes: number;
    storage_available_bytes: number;
    storage_disk_available_bytes: number;
    hosted_objects_count: number;
    files_count: number;
    uptime_seconds: number;
    /** UI1: NAT status from AutoNAT probing ("public", "private", or "unknown") */
    nat_status: string;

    /** Issue #4: Actionable NAT reachability hint ("public" | "private" | "relay_only" | "unknown") */
    nat_reachability?: string;

    /** Structured inbound reachability diagnostic ("probing" | "direct_dual_stack" | "direct_ipv4" | "direct_ipv6_only" | "relayed_cgnat") */
    reachability_diagnostic?: {
        kind: 'probing' | 'direct_dual_stack' | 'direct_ipv4' | 'direct_ipv6_only' | 'relayed_cgnat' | string;
        label: string;
        detail: string;
    };

    /** Issue #4: Listening addresses (multiaddrs) for diagnostics */
    listening_addresses?: string[];
    /** True when an IPv4 listener is active */
    ipv4_listening?: boolean;
    /** True when an IPv6 listener is active */
    ipv6_listening?: boolean;
    /** Advertised external multiaddresses */
    external_addresses?: string[];
    /** Active Circuit Relay v2 reservations */
    relay_reservations?: number;

    /** Cohort affinity & connection headroom counters */
    sticky_partners_connected?: number;
    sticky_partners_total?: number;
    connections_in?: number;
    connections_out?: number;
    connections_total?: number;
    soft_watermark_in?: number;
    soft_watermark_out?: number;
    soft_watermark_total?: number;

    /** Issue #6: DHT mode ("full", "partial", or "unknown") */
    dht_mode: string;
    /** Issue #14: Estimated worst-case survival window in hours (undefined = all healthy) */
    survival_window_hours?: number;
    /** Worst/Avg/Best survival grid: average survival window in hours */
    avg_survival_window_hours?: number;
    /** Worst/Avg/Best survival grid: best-case survival window in hours */
    max_survival_window_hours?: number;
    /** Issue #14: The file ID with the weakest chunk (bottleneck) */
    weakest_file_id?: string;
    /** Issue #14: Minimum shards in the weakest chunk (0-14). 8 = threshold for recovery */
    weakest_chunk_shards?: number;

    /** Issue #44: Survival state for UI display */
    survival_state?: 'healthy' | 'degraded' | 'critical' | 'unknown';
    durability?: DurabilitySummary;

    /** Issue #4: Hosting contribution (from hosted shard metadata) */
    hosted_shards?: number;
    hosted_bytes?: number;
    verified_hosted_shards?: number;
    verified_hosted_bytes?: number;

    /** Issue #4: Simple 2:1 economy estimate derived from verified hosting */
    estimated_upload_capacity_bytes?: number;
    /** Conservative immediate upload allowance across connected/sticky hosts */
    estimated_immediate_upload_bytes?: number;
    /** Eligible hosts factored into estimated_immediate_upload_bytes */
    estimated_immediate_upload_hosts?: number;

    /** Net Bilateral balance in GiB-hours across all network peers */
    bilateral_balance_gib_hours?: number;
    /** Estimated storage runway in days at current physical consumption rate */
    storage_runway_days?: number;
    /** Total inbound audit challenges passed on this host */
    audit_challenges_passed?: number;
    /** Active unbacked bootstrap debt bytes */
    bootstrap_debt_bytes?: number;

    /** Daily transferred bytes (combined upload + download) */
    daily_transfer_bytes?: number;
    /** Monthly transferred bytes (combined upload + download) */
    monthly_transfer_bytes?: number;
    /** Whether metered network mode is currently active */
    is_metered_mode?: boolean;
    /** Whether node is currently operating inside scheduled maintenance hours (UTC) */
    is_in_maintenance_window?: boolean;
    /** Highest SemVer version advertised by connected configured bootnodes */
    latest_bootnode_version?: string | null;

    /** Issue #4: In-memory runtime metrics snapshot (resets on restart) */
    runtime_metrics?: RuntimeMetricsResponse;

    /** Alternative C: Self-integrity hash (SHA-256) of the running executable */
    self_integrity_hash?: string;
    /** Unix timestamp of the most recent self-integrity check */
    self_integrity_checked_at?: number;
    /** Unix timestamp when a hash change was last detected while running */
    self_integrity_change_detected_at?: number;

    /** Alternative D: Build provenance JSON (hex-decoded) */
    build_provenance_json?: string;
    /** Alternative D: SHA-256 of the build provenance JSON */
    build_provenance_sha256?: string;
}

export interface RuntimeMetricsResponse {
    dial_success_total: number;
    dial_failure_total: number;
    relay_connection_total: number;
    rate_limited_rejects_total: number;

    repair_queue_depth: number;
    repair_queue_overflow_rejects_total: number;
    repairs_in_progress: number;
    repairs_started_total: number;
    repairs_completed_total: number;
    repairs_failed_total: number;
    last_repair_started_ts: number;
    last_repair_completed_ts: number;
}

export interface MetricsSample {
    timestamp: number;
    upload_bytes: number;
    download_bytes: number;
    owner_upload_bytes: number;
    peer_upload_bytes: number;
    owner_download_bytes: number;
    peer_download_bytes: number;
    upload_bps: number;
    download_bps: number;
    hosted_bytes: number;
    stored_bytes: number;
    bilateral_balance_gib_hours: number;
    connected_peers: number;
    sticky_partners_connected: number;
}

export interface RecoveryTelemetryResponse {
    root_bytes: number;
    base_segments: number;
    delta_segments: number;
    last_published_sequence: number;
    last_published_unix: number | null;
}

export interface AuditRepairTelemetryResponse {
    inbound_audits_passed: number;
    outbound_audits_passed: number;
    outbound_audits_failed: number;
    repaired_shards_total: number;
    repairs_in_progress: number;
    repairs_completed_total: number;
    repairs_failed_total: number;
}

export interface MetricsResponse {
    timestamp: number;
    uptime_seconds: number;
    upload_bps: number;
    download_bps: number;
    owner_upload_bytes_total: number;
    owner_download_bytes_total: number;
    peer_upload_bytes_total: number;
    peer_download_bytes_total: number;
    bilateral_balance_gib_hours: number;
    bilateral_net_rate_gib_hours_per_hour: number;
    bootstrap_pool_debt_bytes: number;
    bootstrap_pool_limit_bytes: number;
    hosted_bytes: number;
    stored_bytes: number;
    connected_peers: number;
    sticky_partners_connected: number;
    sticky_partners_total: number;
    connections_in: number;
    connections_out: number;
    connections_total: number;
    soft_watermark_in: number;
    soft_watermark_out: number;
    soft_watermark_total: number;
    nat_status: string;
    nat_reachability: string;
    ipv4_listening: boolean;
    ipv6_listening: boolean;
    relay_reservations: number;
    recovery: RecoveryTelemetryResponse;
    audits_and_repairs: AuditRepairTelemetryResponse;
    shards_pending_repair: number;
    stripes_below_target_redundancy: number;
    percent_recently_audited: number;
    series_1h: MetricsSample[];
    series_24h: MetricsSample[];
}

/** UI2: Detailed breakdown of file health for tooltip display */
export interface FileHealthDetails {
    missing_locations?: number;
    shards_on_banned_peers?: number;
    reason: string;
}

export interface FileInfo {
    id: string;
    name: string;
    size_bytes: number;
    chunks_count: number;
    healthy_shards: number;
    total_shards: number;
    health_status: 'healthy' | 'at_risk' | 'critical' | 'unknown';
    durability?: FileDurability;
    created_at: string | null;
    health_details?: FileHealthDetails;
}

export interface FilesResponse {
    files: FileInfo[];
    total: number;
    page: number;
    limit: number;
    total_pages: number;
}

export interface ListFilesParams {
    page?: number;
    limit?: number;
    search?: string;
}

export interface UploadResponse {
    success: boolean;
    file_id: string | null;
    message: string;
}

export interface LocalUploadRequest {
    path: string;
    overwrite_file_id?: string;
    stripe_mib?: number;
}

export interface LocalUploadResponse {
    accepted: boolean;
    kind: string;
    path: string;
    queued_files: number;
    skipped_count?: number;
    skipped?: string[];
    message: string;
}

export interface LocalDownloadRequest {
    dest_dir: string;
    filename?: string;
    overwrite?: boolean;
}

export interface LocalDownloadResponse {
    accepted: boolean;
    file_id: string;
    destination_path: string;
    message: string;
}

export interface ConfigStatusResponse {
    initialized: boolean;
    data_dir: string | null;
    chunks_dir: string | null;
    quota_gb: number | null;
}

export interface DiskInfoResponse {
    available_gb: number | null;
    total_gb: number | null;
    default_data_dir?: string;
    config_dir?: string;
    logs_dir?: string;
    portable_mode?: boolean;
    is_container?: boolean;
    default_bootnodes?: string[];
    has_default_bootnodes?: boolean;
    default_data_has_existing_state?: boolean;
    error?: ErrorResponse;
}

export interface CheckStorageResponse {
    fresh: boolean;
    chunks_inside_data: boolean;
    reason?: string;
}

export interface InitRequest {
    data_dir: string;
    chunks_dir?: string;
    quota_gb: number;
    port: number;
    bootnodes?: string[];
}

export interface InitResponse {
    success: boolean;
    mnemonic: string[];
    peer_id: string;
    account_id?: string;
    api_token?: string;
    message: string;
}

export interface RecoverRequest {
    mnemonic: string[];
    data_dir: string;
    chunks_dir?: string;
    quota_gb: number;
    port: number;
    bootnodes?: string[];
}

export interface RecoverResponse {
    success: boolean;
    peer_id: string;
    account_id?: string;
    api_token?: string;
    message: string;
}

export interface LaunchExchangeResponse {
    token: string;
    mode: 'init' | 'daemon';
}

export interface DiscoverRecoveryResponse {
    found: boolean;
    capsule_sequence: number | null;
    capsule_published_unix: number | null;
    confirming_hosts: number;
    equivocation_detected?: boolean;
    reason?: string | null;
}

export interface FsEntry {
    name: string;
    path: string;
    is_dir: boolean;
    size_bytes: number | null;
}

export interface FsListResponse {
    current_path: string | null;
    parent_path: string | null;
    entries: FsEntry[];
}

export interface AutostartStatusResponse {
    supported: boolean;
    enabled: boolean;
    executable_path?: string;
    temporary_location_warning?: string | null;
}

export interface ListPeersParams {
    page?: number;
    limit?: number;
    search?: string;
    sort?: string;
    filter?: string;
}

/** Empty payload; device bans always retain hosted account data. */
export type BanPeerRequest = Record<string, never>;

export interface BanPeerResponse {
    success: boolean;
    message: string;
    deleted_shards: number;
}

export interface PaginatedResponse<T> {
    peers: T[];
    total: number;
    page: number;
    limit: number;
    total_pages: number;
}

export interface HostedPeerInfo {
    peer_id: string;
    account_id?: string;
    has_stats: boolean;
    hosted_shards: number;
    hosted_bytes: number;
    bytes_stored_by_peer?: number;
    verified_shards: number;
    verified_bytes: number;
    inbound_audits_pass: number;
    inbound_audits_fail: number;
    last_inbound_audit_challenge: number;
    shards_served_ok: number;
    shards_served_missing: number;
    last_shard_served: number;
    score: number;
    successful_audits: number;
    last_seen: number;
    retention_credit_hours: number;
    is_mature: boolean;
    risk_level: 'Client' | 'Intern' | 'Tenured' | 'Suspect';
    soft_banned: boolean;
    hard_banned_until: number | null;
    hard_banned_remaining_secs: number | null;
    ban_reason?: string;
}

export interface RemoteHostPeerInfo {
    peer_id: string;
    shards_hosted: number;
    bytes_hosted: number;
    quick_check_pass: number;
    quick_check_fail: number;
    data_proof_pass: number;
    data_proof_fail: number;
    last_audit_timestamp: number;
    is_mature: boolean;
    risk_level: 'Intern' | 'Tenured' | 'Suspect';
    score: number;
    last_seen: number;
    soft_banned: boolean;
    hard_banned_until: number | null;
    ban_reason?: string;
}

export interface AuditFileResult {
    file_id: string;
    placements_audited: number;
    placements_passed: number;
    placements_failed: number;
}

export interface RepairFileResult {
    status: string;
    file_id: string;
    chunks_repaired: number;
    shards_regenerated: number;
    new_peer_assignments: number;
}

export interface PublishRecoveryResponse {
    status: string;
    sequence: number;
}

export interface BilateralAccountLedger {
    remote_account: number[] | string;
    bytes_hosted_for_peer: number;
    bytes_stored_by_peer: number;
    balance_byte_seconds: number;
    last_accrual_timestamp: number;
    bootstrap_debt_bytes: number;
    total_bytes_served: number;
    total_bytes_received: number;
    evicted_for_non_recip?: boolean;
    availability?: number;
    availability_samples?: number;
    elastic_multiplier?: number;
    draining_shards?: number;
    created_at: number;
    updated_at: number;
}

export interface TrustedAccountQuota {
    account_id: string;
    label: string;
    max_hosted_gb: number;
    gc_exempt: boolean;
}

export interface EconomyConfigResponse {
    trusted_accounts: TrustedAccountQuota[];
}

export interface FullConfigResponse {
    active?: FullConfigResponse;
    restart_required?: boolean;
    pending_fields?: string[];
    revision?: number;
    network: NetworkConfigResponse;
    storage: StorageConfigResponse;
    bandwidth: BandwidthConfigResponse;
    economy?: EconomyConfigResponse;
    log_level?: string | null;
    config_dir?: string;
    logs_dir?: string;
    portable_mode?: boolean;
    is_container?: boolean;
    env_locked_fields?: string[];
}

export type NetworkMode = 'open' | 'friends_only';
export type BuildHashPolicy = 'off' | 'allowlist' | 'friends_majority';

export interface NetworkConfigResponse {
    mode: NetworkMode;
    allow_degraded_backups: boolean;
    allow_degraded_open_mesh: boolean;
    port: number;
    api_port: number;
    enable_ipv6: boolean;
    enable_upnp: boolean;
    bootnodes: string[];
    friends: string[];
    banned_peers: string[];
    pow_difficulty: number;
    build_hash_policy: BuildHashPolicy;
    trusted_build_hashes: string[];
    attestation_quorum?: number;
    attestation_window_secs?: number;
}

export interface StorageConfigResponse {
    data_dir: string;
    chunks_dir: string;
    max_capacity_gb: number;
    reserve_basis_points: number;
    bootstrap_pool_basis_points: number;
    max_bootstrap_debt_bytes: number;
}

export interface BackgroundSchedule {
    window_start_hour: number;
    window_end_hour: number;
    off_window_throttle_basis_points: number;
}

export interface BandwidthConfigResponse {
    max_upload_mbps: number | null;
    max_download_mbps: number | null;
    max_daily_transfer_gib: number | null;
    max_monthly_transfer_gib: number | null;
    repair_bandwidth_bytes_per_sec: number;
    audit_bandwidth_bytes_per_sec: number;
    background_schedule: BackgroundSchedule | null;
    metered_mode: boolean;
}

export interface UpdateConfigRequest {
    port?: number;
    api_port?: number;
    enable_ipv6?: boolean;
    enable_upnp?: boolean;
    bootnodes?: string[];
    friends?: string[];
    banned_peers?: string[];
    build_hash_policy?: BuildHashPolicy;
    trusted_build_hashes?: string[];
    attestation_quorum?: number;
    attestation_window_secs?: number;
    network_mode?: NetworkMode;
    allow_degraded_backups?: boolean;
    allow_degraded_open_mesh?: boolean;
    bootstrap_pool_basis_points?: number;
    log_level?: string;
    metered_mode?: boolean;
    max_upload_mbps?: number | null;
    max_download_mbps?: number | null;
    max_daily_transfer_gib?: number | null;
    max_monthly_transfer_gib?: number | null;
    repair_bandwidth_bytes_per_sec?: number;
    audit_bandwidth_bytes_per_sec?: number;
    background_schedule?: BackgroundSchedule | null;
    trusted_accounts?: TrustedAccountQuota[];
}

export interface UpdateConfigResponse {
    active?: FullConfigResponse;
    pending_fields?: string[];
    revision?: number;
    success: boolean;
    message: string;
    changes: string[];
    restart_required: boolean;
}

export interface FileDurability {
    state: 'unknown' | 'durable' | 'degraded' | 'unavailable';
    reconstructable: boolean | null;
    durable: boolean | null;
    degraded: boolean | null;
    min_reachable_shards: number | null;
    min_independent_hosts: number | null;
    reachable_shards: number | null;
    total_chunks: number;
    total_shards: number;
    observed_at: number | null;
    valid_for_secs: number;
    policy: 'independent_hosts' | 'degraded_private' | 'degraded_alpha' | null;
    reason: string;
}

export interface DurabilitySummary {
    total_files: number;
    durable_files: number;
    degraded_files: number;
    unavailable_files: number;
    unknown_files: number;
}

export interface DegradedFileEntry {
    file_id: string;
    file_name: string;
    size_bytes: number;
    health_status: 'at_risk' | 'critical' | 'healthy' | 'unknown';
    healthy_shards: number;
    total_shards: number;
    reason?: string;
}

export interface ActiveRepairEntry {
    file_id: string;
    file_name?: string;
    stripe: number;
    condition: 'queued' | 'healthy' | 'watch' | 'urgent' | 'critical';
    manual_requested: boolean;
    due_at: number;
    failed_attempts: number;
    retry_at: number;
}

export interface RepairHistoryEntry {
    plan_id: string;
    file_id: string;
    file_name?: string;
    stripe: number;
    published_shards: number;
    abandoned_shards: number;
    total_shards: number;
    created_at: number;
    updated_at: number;
}

export interface ProblemPeerEntry {
    peer_id: string;
    shards_hosted: number;
    score: number;
    risk_level: 'Intern' | 'Tenured' | 'Suspect';
    merkle_audits_fail: number;
    full_fetch_audits_fail: number;
    last_seen: number;
    ban_reason?: string;
}

export interface ExpiringHostEntry {
    account_id: string;
    bytes_stored: number;
    days_left: number;
}

export interface DaemonIncident {
    id: number;
    timestamp: number;
    kind: 'audit_failed' | 'peer_banned' | 'repair_completed' | 'repair_failed' | 'capsule_warning';
    severity: 'info' | 'warning' | 'error';
    summary: string;
    file_id?: string;
    peer_id?: string;
}

export interface IntegrityResponse {
    degraded_files: DegradedFileEntry[];
    active_repairs: ActiveRepairEntry[];
    recent_repairs: RepairHistoryEntry[];
    problem_peers: ProblemPeerEntry[];
    expiring_hosts?: ExpiringHostEntry[];
    recent_events: DaemonIncident[];
}
