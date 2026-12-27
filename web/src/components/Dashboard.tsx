import { Link } from 'react-router-dom';
import { useFiles, useIntegrity, useMetrics, useStatus } from '../hooks/useApi';
import { useAdvancedMode } from '../context/AdvancedModeContext';
import { useTransfers } from '../context/TransferContext';
import { InfoTooltip } from './InfoTooltip';
import { NatStatusBadge } from './NatStatusBadge';
import { Sparkline } from './Sparkline';
import { HealthIndicator } from './HealthIndicator';
import {
  StatCard,
  StorageBar,
  formatHash,
  formatTimestamp,
  formatUptime,
  parseBuildProvenance,
} from './dashboard/DashboardWidgets';
import { formatBytes } from '../utils/transferMath';
import { formatTransferRate } from '../utils/transferSpeed';
import {
  countActivePeerAuditFailures,
  summarizeIntegrityBanner,
} from '../utils/integrityAlerts';

export function Dashboard() {
  const { status, loading, error, refetch } = useStatus(5000);
  const { metrics: telemetry } = useMetrics(15000);
  const { files } = useFiles(15000);
  const { integrity } = useIntegrity(15000);
  const { transfers } = useTransfers();
  const { advancedMode } = useAdvancedMode();

  if (loading && !status) {
    return (
      <div className="flex items-center justify-center h-64">
        <div className="text-center space-y-2">
          <div className="text-[var(--accent-primary)] text-2xl spin">◈</div>
          <p className="text-[var(--text-muted)] mono text-sm">Connecting to node…</p>
        </div>
      </div>
    );
  }

  if (error && !status) {
    return (
      <div className="card p-8 text-center space-y-3">
        <div className="text-4xl text-[var(--accent-warning)]">⚠</div>
        <h2 className="text-lg font-semibold">Storage status unavailable</h2>
        <p className="text-sm text-[var(--text-secondary)]">{error}</p>
        <button type="button" onClick={() => refetch()} className="btn btn-secondary">
          Retry
        </button>
      </div>
    );
  }

  if (!status) return null;

  const protection = status.durability;
  const listenAddrs = status.listening_addresses ?? [];
  const runtimeMetrics = status.runtime_metrics;
  const hasSelfIntegrity = Boolean(
    status.self_integrity_hash ||
      status.self_integrity_checked_at ||
      status.self_integrity_change_detected_at
  );

  const buildProvenanceJson = status.build_provenance_json;
  const buildProvenanceSha = status.build_provenance_sha256;
  const buildProvenance = parseBuildProvenance(buildProvenanceJson);
  const hasBuildProvenance = Boolean(buildProvenanceJson || buildProvenanceSha);

  const sparkSeries =
    telemetry && telemetry.series_24h.length > 1
      ? telemetry.series_24h
      : telemetry?.series_1h ?? [];

  const isBuildingCredit =
    status.storage_runway_days != null &&
    status.storage_runway_days <= 0 &&
    (status.shard_storage_used_bytes > 0 ||
      status.hosted_objects_count > 0 ||
      (status.bootstrap_debt_bytes ?? 0) > 0 ||
      (status.bilateral_balance_gib_hours ?? 0) >= 0);

  const backupHealthHeadline = !protection || status.files_count === 0
    ? 'Ready'
    : protection.unavailable_files > 0
      ? `${protection.unavailable_files} Attention Needed`
      : protection.degraded_files > 0
        ? `${protection.degraded_files} Repairing`
        : protection.durable_files === protection.total_files
          ? 'All Protected'
          : `${protection.durable_files}/${protection.total_files} Verified`;

  const backupHealthTone: 'good' | 'warn' | 'bad' = !protection || status.files_count === 0
    ? 'good'
    : protection.unavailable_files > 0
      ? 'bad'
      : protection.degraded_files > 0
        ? 'warn'
        : 'good';

  const recentFiles = files.slice(0, 5);
  const failedTransferCount = transfers.filter((t) => t.status === 'failed').length;
  const auditFailureCount = countActivePeerAuditFailures(integrity?.problem_peers);
  const integrityBanner = summarizeIntegrityBanner({
    unavailableFiles: protection?.unavailable_files ?? 0,
    degradedFiles: Math.max(protection?.degraded_files ?? 0, integrity?.degraded_files.length ?? 0),
    failedTransfers: failedTransferCount,
    auditFailures: auditFailureCount,
    activeRepairs: integrity?.active_repairs.length ?? 0,
    expiringHosts: integrity?.expiring_hosts?.length ?? 0,
  });

  const alertBannerEl = integrityBanner.show ? (
    <Link
      to="/errors"
      className={`card p-4 flex flex-wrap items-center justify-between gap-3 transition-colors border ${
        integrityBanner.severity === 'danger'
          ? 'border-[var(--accent-danger)] bg-[var(--bg-secondary)]'
          : 'border-[var(--accent-warning)] bg-[var(--bg-secondary)]'
      }`}
    >
      <div className="flex items-center gap-3 min-w-0">
        <span
          className={`badge shrink-0 ${
            integrityBanner.severity === 'danger' ? 'badge-danger' : 'badge-warning'
          }`}
        >
          ⚠
        </span>
        <div className="min-w-0">
          <div className="text-sm font-semibold text-[var(--text-primary)]">
            {integrityBanner.title}
          </div>
          <div className="text-xs text-[var(--text-secondary)]">{integrityBanner.detail}</div>
        </div>
      </div>
      <span className="text-xs font-medium text-[var(--accent-primary)] shrink-0">
        View Integrity & Alerts →
      </span>
    </Link>
  ) : null;

  const staleBanner = error ? (
    <div
      role="alert"
      className="flex items-center justify-between gap-3 px-4 py-2.5 rounded-lg border border-[var(--accent-warning)]/35 bg-[var(--accent-warning)]/10 text-xs text-[var(--accent-warning)]"
    >
      <span>Status refresh failed (showing last known data): {error}</span>
      <button type="button" onClick={() => void refetch()} className="btn btn-secondary px-2.5 py-1 text-xs shrink-0">
        Retry
      </button>
    </div>
  ) : null;

  if (!advancedMode) {
    return (
      <div className="space-y-6">
        {staleBanner}
        {/* Simple Mode Header */}
        <div className="flex items-center justify-between flex-wrap gap-3">
          <div>
            <h1>Dashboard</h1>
            <p className="text-xs text-[var(--text-secondary)] mt-0.5">
              Encrypted peer-to-peer backup status
            </p>
          </div>
          <div className="flex items-center gap-2.5 flex-wrap">
            {status.is_metered_mode && (
              <Link
                to="/settings?tab=bandwidth"
                className="badge badge-warning"
                title="Metered mode pauses routine background checks"
              >
                Metered Mode On
              </Link>
            )}
            <span className={`badge ${status.connected_peers > 0 ? 'badge-success' : 'badge-danger'}`}>
              <span className={`status-dot ${status.connected_peers > 0 ? 'good pulse' : 'bad'}`} />
              {status.connected_peers > 0 ? `${status.connected_peers} Peers Online` : 'Searching for Peers'}
            </span>
          </div>
        </div>

        {alertBannerEl}

        {/* Simple Mode 3-Card Hero */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <StatCard
            label="Files Protected"
            value={status.files_count}
            sub={formatBytes(status.storage_used_bytes)}
            tooltip="Count and original size of your backed-up files stored across peers."
          />
          <StatCard
            label="Backup Health"
            value={backupHealthHeadline}
            sub={
              status.files_count === 0
                ? 'Add a file or folder to start'
                : protection
                  ? `${protection.durable_files} durable · ${protection.unknown_files} pending audit`
                  : 'Checking shard health'
            }
            tone={backupHealthTone}
            tooltip="Shows whether all your backups currently pass integrity verification."
          />
          <StatCard
            label="Storage Shared"
            value={formatBytes(status.shard_storage_used_bytes)}
            sub={`${formatBytes(status.storage_usable_bytes)} usable of ${formatBytes(status.storage_quota_bytes)} offered`}
            tone="good"
            tooltip="Encrypted peer shards stored on this disk in exchange for offsite backup space."
          />
        </div>

        {/* Storage Balance & Runway */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <StorageBar
            used={status.shard_storage_used_bytes}
            total={status.storage_usable_bytes}
            label="Hosted Storage Capacity"
            tooltip="Peer shards hosted on your disk to earn reciprocal offsite storage."
            footer={
              <div className="space-y-1.5">
                <div className="flex justify-between gap-3">
                  <span>Your backed-up files</span>
                  <span className="mono">{formatBytes(status.storage_used_bytes)}</span>
                </div>
                <div className="flex justify-between gap-3">
                  <span>Free disk space remaining</span>
                  <span className="mono">{formatBytes(status.storage_disk_available_bytes)}</span>
                </div>
              </div>
            }
          />

          <div className="card space-y-3">
            <div className="card-title">RECIPROCAL STORAGE BALANCE</div>
            <dl className="space-y-2.5 text-sm">
              <div className="flex justify-between gap-3 items-center">
                <dt className="text-[var(--text-secondary)]">Storage Runway</dt>
                <dd className="mono font-semibold">
                  {status.storage_runway_days != null ? (
                    isBuildingCredit ? (
                      <span className="badge badge-info">Building reciprocal credit</span>
                    ) : status.storage_runway_days <= 0 ? (
                      <span className="badge badge-danger">0.0 Days (Credit low)</span>
                    ) : (
                      <span className="text-[var(--accent-primary)]">
                        {status.storage_runway_days.toFixed(1)} Days
                      </span>
                    )
                  ) : (
                    <span className="text-[var(--accent-primary)]">Ready</span>
                  )}
                </dd>
              </div>
              {status.bilateral_balance_gib_hours != null && (
                <div className="flex justify-between gap-3 text-xs">
                  <dt className="text-[var(--text-secondary)]">Net Shared Balance</dt>
                  <dd className="mono">
                    {status.bilateral_balance_gib_hours >= 0 ? '+' : ''}
                    {status.bilateral_balance_gib_hours.toFixed(2)} GiB-hrs
                  </dd>
                </div>
              )}
              <div className="flex justify-between gap-3 text-xs">
                <dt className="text-[var(--text-secondary)]">Network Transfer (30d)</dt>
                <dd className="mono">{formatBytes(status.monthly_transfer_bytes ?? 0)}</dd>
              </div>
            </dl>
          </div>
        </div>

        {/* Recent Backups */}
        <div className="card space-y-3">
          <div className="flex items-center justify-between gap-2">
            <span className="card-title">RECENT BACKUPS</span>
            <Link to="/files" className="text-xs font-medium text-[var(--accent-primary)] hover:underline">
              Manage Files →
            </Link>
          </div>
          {recentFiles.length === 0 ? (
            <div className="py-6 text-center space-y-3">
              <p className="text-sm text-[var(--text-secondary)]">
                No files backed up yet. Select any local file or folder to protect it across the network.
              </p>
              <Link to="/upload" className="btn btn-primary text-xs">
                Back Up Files
              </Link>
            </div>
          ) : (
            <ul className="divide-y divide-[var(--border-subtle)]">
              {recentFiles.map((file) => (
                <li key={file.id} className="py-2.5 flex items-center justify-between gap-3">
                  <div className="min-w-0">
                    <div className="text-sm font-medium text-[var(--text-primary)] truncate">{file.name}</div>
                    <div className="text-xs text-[var(--text-muted)] mono">{formatBytes(file.size_bytes)}</div>
                  </div>
                  <HealthIndicator
                    healthStatus={file.health_status}
                    healthyShards={file.healthy_shards}
                    totalShards={file.total_shards}
                    durability={file.durability}
                    showLabel
                  />
                </li>
              ))}
            </ul>
          )}
        </div>

        {/* Quick Actions */}
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
          <Link
            to="/upload"
            className="card flex items-center gap-3 p-4 hover:border-[var(--accent-primary)] transition-colors"
          >
            <span className="mono text-lg text-[var(--accent-primary)]">↑</span>
            <span className="font-medium text-sm">Back Up Files</span>
          </Link>
          <Link
            to="/files"
            className="card flex items-center gap-3 p-4 hover:border-[var(--accent-primary)] transition-colors"
          >
            <span className="mono text-lg text-[var(--accent-primary)]">▤</span>
            <span className="font-medium text-sm">Browse & Restore</span>
          </Link>
          <Link
            to="/nodes"
            className="card flex items-center gap-3 p-4 hover:border-[var(--accent-primary)] transition-colors"
          >
            <span className="mono text-lg text-[var(--accent-primary)]">◎</span>
            <span className="font-medium text-sm">View Network</span>
          </Link>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {staleBanner}
      {/* Header */}
      <div className="flex items-center justify-between flex-wrap gap-3">
        <div>
          <h1>Dashboard</h1>
          <p className="text-xs text-[var(--text-secondary)] mt-0.5">
            {status.peer_id ? (
              <span className="mono">Node {status.peer_id.slice(0, 10)}…{status.peer_id.slice(-6)}</span>
            ) : (
              'P2P storage node overview'
            )}
          </p>
        </div>
        <div className="flex items-center gap-2.5 flex-wrap">
          {status.is_metered_mode && (
            <Link
              to="/settings?tab=bandwidth"
              className="badge badge-warning"
              title="Metered mode pauses routine background audits and non-critical repairs"
            >
              Metered Mode On
            </Link>
          )}
          <NatStatusBadge
            status={status.nat_reachability ?? status.nat_status ?? 'unknown'}
            diagnostic={status.reachability_diagnostic}
          />
          <span className={`badge ${status.connected_peers > 0 ? 'badge-success' : 'badge-danger'}`}>
            <span className={`status-dot ${status.connected_peers > 0 ? 'good pulse' : 'bad'}`} />
            {status.connected_peers > 0 ? 'Online' : 'Offline'}
          </span>
        </div>
      </div>

      {status.reachability_diagnostic?.kind === 'relayed_cgnat' && (
        <div
          role="status"
          className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-xs text-[var(--text-secondary)] flex items-start justify-between gap-3"
        >
          <div>
            <span className="font-semibold text-amber-400">
              {status.reachability_diagnostic.label}:
            </span>{' '}
            {status.reachability_diagnostic.detail}
          </div>
        </div>
      )}

      {alertBannerEl}

      {/* Primary KPI Row */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard
          label="Connected Peers"
          value={status.connected_peers}
          sub={
            status.sticky_partners_total !== undefined
              ? `Cohort ${status.sticky_partners_connected ?? 0}/${Math.max(status.sticky_partners_total, 48)}`
              : undefined
          }
          tone={status.connected_peers > 0 ? 'good' : 'bad'}
          tooltip="Active libp2p Swarm connections plus your Sticky Partner cohort tracked in the Reliable Peer Cache."
        />
        <StatCard
          label="My Files"
          value={status.files_count}
          sub={formatBytes(status.storage_used_bytes)}
          tooltip="Logical count and plain size of your backed-up files distributed across peer shards."
        />
        <div className="card">
          <div className="card-title inline-flex items-center gap-1">
            DHT Routing
            <InfoTooltip
              label="DHT Routing and NAT"
              text="Shows Kademlia DHT participation plus AutoNAT / UPnP / Circuit Relay v2 reachability across IPv4 and IPv6."
            />
          </div>
          <div className="mt-2 flex items-center gap-2">
            <span
              className={`status-dot ${
                status.dht_mode === 'full' ? 'good' : status.dht_mode === 'partial' ? 'warn' : 'bad'
              }`}
            />
            <span
              className={`text-2xl mono font-semibold ${
                status.dht_mode === 'full'
                  ? 'text-[var(--accent-primary)]'
                  : status.dht_mode === 'partial'
                    ? 'text-[var(--accent-warning)]'
                    : 'text-[var(--accent-danger)]'
              }`}
            >
              {status.dht_mode === 'full' ? 'Full' : status.dht_mode === 'partial' ? 'Partial' : 'Unknown'}
            </span>
          </div>
          <div className="mt-1 text-xs text-[var(--text-muted)] mono">
            {status.ipv4_listening && status.ipv6_listening
              ? 'IPv4 + IPv6'
              : status.ipv6_listening
                ? 'IPv6'
                : status.ipv4_listening
                  ? 'IPv4 only'
                  : 'No listeners'}
          </div>
        </div>
        <StatCard label="Uptime" value={formatUptime(status.uptime_seconds)} />
      </div>

      {/* Mini Throughput & Net Balance Sparkline Strip */}
      <section className="card space-y-3" aria-label="Telemetry Summary">
        <div className="flex items-center justify-between gap-2 flex-wrap">
          <span className="card-title">Telemetry & Throughput Summary</span>
          <Link to="/metrics" className="text-xs font-medium text-[var(--accent-primary)] hover:underline">
            Open Full Metrics →
          </Link>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <Sparkline
            label="Upload"
            points={sparkSeries.map((s) => ({ timestamp: s.timestamp, value: s.upload_bps }))}
            height={58}
            accentColor="var(--accent-primary)"
            formatValue={(v) => formatTransferRate(v)}
          />
          <Sparkline
            label="Download"
            points={sparkSeries.map((s) => ({ timestamp: s.timestamp, value: s.download_bps }))}
            height={58}
            accentColor="var(--accent-info)"
            formatValue={(v) => formatTransferRate(v)}
          />
          <Sparkline
            label="Net Balance"
            points={sparkSeries.map((s) => ({
              timestamp: s.timestamp,
              value: s.bilateral_balance_gib_hours,
            }))}
            height={58}
            accentColor="var(--accent-primary)"
            formatValue={(v) => `${v >= 0 ? '+' : ''}${v.toFixed(1)} GiB-hrs`}
          />
        </div>
      </section>

      {/* Diagnostics Accordion */}
      {(runtimeMetrics || listenAddrs.length > 0 || hasSelfIntegrity || hasBuildProvenance) && (
        <details className="card">
          <summary className="card-title cursor-pointer select-none">Runtime Diagnostics & Provenance</summary>
          <div className="mt-4 space-y-4">
            {runtimeMetrics && (
              <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
                <StatCard
                  label="Dial OK"
                  value={runtimeMetrics.dial_success_total}
                  tooltip="Successful outbound peer socket connections established in this session."
                />
                <StatCard
                  label="Dial Fail"
                  value={runtimeMetrics.dial_failure_total}
                  tooltip="Failed per-address dial attempts (includes multi-address IPv4/IPv6 probes, NAT hole-punch misses, and periodic retries to offline peers)."
                />
                <StatCard label="Relay Conns" value={runtimeMetrics.relay_connection_total} />
                <StatCard label="Rate Limited" value={runtimeMetrics.rate_limited_rejects_total} />
                <StatCard label="Repair Queue" value={runtimeMetrics.repair_queue_depth} />
                <StatCard label="Repair Active" value={runtimeMetrics.repairs_in_progress} />
              </div>
            )}

            {listenAddrs.length > 0 && (
              <div className="text-xs text-[var(--text-secondary)] mono break-all" title={listenAddrs.join('\n')}>
                Listen Addrs ({listenAddrs.length}): {listenAddrs[0]}
                {listenAddrs.length > 1 ? ` (+${listenAddrs.length - 1} more)` : ''}
              </div>
            )}

            {hasSelfIntegrity && (
              <div className="space-y-1 text-xs text-[var(--text-secondary)] mono">
                <div className="flex items-center justify-between gap-3 flex-wrap">
                  <span title={status.self_integrity_hash ?? ''}>
                    Self Integrity: {formatHash(status.self_integrity_hash)}
                  </span>
                  <button
                    type="button"
                    onClick={() => {
                      if (status.self_integrity_hash) {
                        void navigator.clipboard.writeText(status.self_integrity_hash);
                      }
                    }}
                    className="btn btn-ghost text-xs py-1"
                    disabled={!status.self_integrity_hash}
                  >
                    Copy
                  </button>
                </div>
                <div>Checked: {formatTimestamp(status.self_integrity_checked_at)}</div>
                {status.self_integrity_change_detected_at && (
                  <div className="text-[var(--accent-warning)]">
                    Change Detected: {formatTimestamp(status.self_integrity_change_detected_at)}
                  </div>
                )}
              </div>
            )}

            {hasBuildProvenance && (
              <div className="space-y-1 text-xs text-[var(--text-secondary)] mono">
                <div className="flex items-center justify-between gap-3 flex-wrap">
                  <span title={buildProvenanceSha ?? ''}>
                    Build Provenance: {formatHash(buildProvenanceSha)}
                  </span>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => {
                        if (buildProvenanceSha) {
                          void navigator.clipboard.writeText(buildProvenanceSha);
                        }
                      }}
                      className="btn btn-ghost text-xs py-1"
                      disabled={!buildProvenanceSha}
                    >
                      Copy SHA
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        if (buildProvenanceJson) {
                          void navigator.clipboard.writeText(buildProvenanceJson);
                        }
                      }}
                      className="btn btn-ghost text-xs py-1"
                      disabled={!buildProvenanceJson}
                    >
                      Copy JSON
                    </button>
                  </div>
                </div>
                {buildProvenance && (
                  <>
                    <div>Git: {buildProvenance.git_commit ? formatHash(buildProvenance.git_commit) : '-'}</div>
                    <div>Rustc: {buildProvenance.rustc_version ?? '-'}</div>
                    <div>
                      Profile: {buildProvenance.profile ?? '-'} · Target: {buildProvenance.target ?? '-'}
                    </div>
                  </>
                )}
              </div>
            )}
          </div>
        </details>
      )}

      {/* Backup Protection */}
      {status.files_count > 0 && (
        <section className="card" aria-label="Backup protection">
          <div className="flex items-center justify-between mb-3 gap-2 flex-wrap">
            <div className="flex items-center gap-2 flex-wrap">
              <span className="card-title inline-flex items-center gap-1">
                Backup Protection
                <InfoTooltip
                  label="Reed-Solomon 8+6 and Local-Source Repair"
                  text="Every 64 MiB stripe uses Reed-Solomon 8+6 (14 shards total, any 8 restore). Missing shards rebuild directly from untouched local source files with zero WAN downloads when available, or via 8-of-14 P2P reconstruction otherwise."
                />
              </span>
              {telemetry && telemetry.stripes_below_target_redundancy > 0 && (
                <span className="badge badge-warning mono">
                  ⚠ {telemetry.stripes_below_target_redundancy}{' '}
                  {telemetry.stripes_below_target_redundancy === 1 ? 'Stripe' : 'Stripes'} Below Target
                </span>
              )}
            </div>
            <Link to="/files" className="text-xs font-medium text-[var(--accent-primary)] hover:underline">
              Manage Files →
            </Link>
          </div>
          {protection ? (
            <dl className="grid grid-cols-2 sm:grid-cols-4 gap-4 text-sm">
              <div>
                <dt className="text-[var(--text-muted)] text-xs">Durable</dt>
                <dd className="mono text-lg font-semibold text-[var(--accent-primary)]">
                  {protection.durable_files}
                </dd>
              </div>
              <div>
                <dt className="text-[var(--text-muted)] text-xs">Degraded</dt>
                <dd className="mono text-lg font-semibold text-[var(--accent-warning)]">
                  {protection.degraded_files}
                </dd>
              </div>
              <div>
                <dt className="text-[var(--text-muted)] text-xs">Unavailable Now</dt>
                <dd className="mono text-lg font-semibold text-[var(--accent-danger)]">
                  {protection.unavailable_files}
                </dd>
              </div>
              <div>
                <dt className="text-[var(--text-muted)] text-xs">Awaiting Audit</dt>
                <dd className="mono text-lg font-semibold text-[var(--accent-info)]">
                  {protection.unknown_files}
                </dd>
              </div>
            </dl>
          ) : (
            <p className="text-sm text-[var(--text-secondary)]">Current protection has not been verified.</p>
          )}
          {telemetry && (
            <dl className="grid grid-cols-3 gap-4 mt-3 pt-3 border-t border-[var(--border-subtle)] text-xs">
              <div>
                <dt className="text-[var(--text-muted)] inline-flex items-center gap-1">
                  Shards Pending Repair
                  <InfoTooltip
                    label="Shards Pending Repair"
                    text="Missing or degraded shard placements queued for Sentinel regeneration from local source or P2P reconstruction."
                  />
                </dt>
                <dd className={`mono text-sm font-semibold ${telemetry.shards_pending_repair > 0 ? 'text-[var(--accent-warning)]' : 'text-[var(--text-primary)]'}`}>
                  {telemetry.shards_pending_repair}
                </dd>
              </div>
              <div>
                <dt className="text-[var(--text-muted)] inline-flex items-center gap-1">
                  Stripes Below Target
                  <InfoTooltip
                    label="Stripes Below Target"
                    text="Number of 64 MiB stripes currently holding fewer than 14/14 shards across distinct host accounts."
                  />
                </dt>
                <dd className={`mono text-sm font-semibold ${telemetry.stripes_below_target_redundancy > 0 ? 'text-[var(--accent-warning)]' : 'text-[var(--accent-primary)]'}`}>
                  {telemetry.stripes_below_target_redundancy}
                </dd>
              </div>
              <div>
                <dt className="text-[var(--text-muted)] inline-flex items-center gap-1">
                  Recently Audited (24h)
                  <InfoTooltip
                    label="Recently Audited (24h)"
                    text="Percentage of your backed-up stripes verified by live cryptographic Merkle challenges in the last 24 hours."
                  />
                </dt>
                <dd className="mono text-sm font-semibold text-[var(--text-primary)]">
                  {telemetry.percent_recently_audited.toFixed(1)}%
                </dd>
              </div>
            </dl>
          )}
          <p className="mt-3 text-xs text-[var(--text-secondary)]">
            Restore requires 8 shards per 64 MiB stripe; full protection requires 14 distinct host accounts.
            Newly uploaded files remain Awaiting Audit with zero background probing until Sentinel or a manual Verify audit inspects live shards.
          </p>
        </section>
      )}

      {/* Storage & Economy */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="card">
          <div className="card-title">Your Storage & Bilateral Economy</div>
          <dl className="mt-3 space-y-2 text-sm">
            <div className="flex justify-between gap-3">
              <dt className="text-[var(--text-secondary)]">Backed up files</dt>
              <dd className="mono">{formatBytes(status.storage_used_bytes)}</dd>
            </div>
            <div className="flex justify-between gap-3">
              <dt className="text-[var(--text-secondary)]">Owned shard cache</dt>
              <dd className="mono">{formatBytes(status.owned_cache_used_bytes)}</dd>
            </div>
            <div className="flex justify-between gap-3 pt-2 border-t border-[var(--border-subtle)] items-center">
              <dt className="text-[var(--text-secondary)] inline-flex items-center gap-1">
                Storage Runway
                <InfoTooltip
                  label="Storage Runway"
                  text="Estimated days your current net GiB-hour credit surplus covers your backed-up shards if you stopped hosting new data today (Net Credit / Stored Bytes)."
                />
              </dt>
              <dd className="mono font-semibold">
                {status.storage_runway_days != null ? (
                  isBuildingCredit ? (
                    <span className="badge badge-info">Building reciprocal credit</span>
                  ) : status.storage_runway_days <= 0 ? (
                    <span className="badge badge-danger">0.0 Days (Credit depleted)</span>
                  ) : (
                    <span className="text-[var(--accent-primary)]">
                      {status.storage_runway_days.toFixed(1)} Days
                    </span>
                  )
                ) : (
                  <span className="text-[var(--accent-primary)]">Infinite (No stored data)</span>
                )}
              </dd>
            </div>
            {status.bilateral_balance_gib_hours != null && (
              <div className="flex justify-between gap-3 text-xs">
                <dt className="text-[var(--text-secondary)] inline-flex items-center gap-1">
                  Net Bilateral Credit
                  <InfoTooltip
                    label="Net Bilateral Credit"
                    text="GiB-hours earned hosting peer shards minus GiB-hours burned storing yours. Keep Offered Quota around 2.2-2.5x your backed-up data so RS (8+6) overhead stays balanced."
                  />
                </dt>
                <dd className="mono">
                  {status.bilateral_balance_gib_hours >= 0 ? '+' : ''}
                  {status.bilateral_balance_gib_hours.toFixed(2)} GiB-hrs (
                  {status.bilateral_balance_gib_hours >= 0 ? '+' : ''}
                  {(status.bilateral_balance_gib_hours / 24).toFixed(2)} GiB-days)
                </dd>
              </div>
            )}
            {status.bootstrap_debt_bytes != null && (
              <div className="flex justify-between gap-3 text-xs">
                <dt className="text-[var(--text-secondary)] inline-flex items-center gap-1">
                  Active Bootstrap Debt
                  <InfoTooltip
                    label="Bootstrap Debt"
                    text="Temporary unbacked credit granted out of peers' 5% bootstrap pool (capped at 64 MiB per peer) while a new node begins hosting reciprocal shards."
                  />
                </dt>
                <dd className="mono">{formatBytes(status.bootstrap_debt_bytes)}</dd>
              </div>
            )}
            {status.audit_challenges_passed != null && (
              <div className="flex justify-between gap-3 text-xs">
                <dt className="text-[var(--text-secondary)] inline-flex items-center gap-1">
                  Inbound Audits Passed
                  <InfoTooltip
                    label="Inbound Audits Passed"
                    text="Cryptographic 64 KiB Merkle challenges from peers whose shards you host that your node answered accurately. Passing audits keeps bilateral credit accruing."
                  />
                </dt>
                <dd className="mono">{status.audit_challenges_passed}</dd>
              </div>
            )}
          </dl>
        </div>

        <StorageBar
          used={status.shard_storage_used_bytes}
          total={status.storage_usable_bytes}
          label="Hosted Storage Contribution"
          tooltip="Encrypted peer shards stored on this host. Rule of thumb: backing up 1 TB requires offering ~2.2-2.5 TB to cover 1.75x RS (8+6) redundancy plus repair and bootstrap headroom."
          footer={
            <div className="space-y-2">
              <dl className="space-y-1">
                <div className="flex justify-between gap-3">
                  <dt className="inline-flex items-center gap-1">
                    Offered capacity
                    <InfoTooltip
                      label="Offered Capacity Rule of Thumb"
                      text="Rule of thumb: 2.2-2.5x your target backup size (e.g., offer 2.2-2.5 TB to back up 1 TB) for 1.75x RS (8+6) overhead plus repair and bootstrap headroom."
                    />
                  </dt>
                  <dd className="mono">{formatBytes(status.storage_quota_bytes)}</dd>
                </div>
                <div className="flex justify-between gap-3">
                  <dt>Reserved capacity</dt>
                  <dd className="mono">{formatBytes(status.storage_reserve_bytes)}</dd>
                </div>
                <div className="flex justify-between gap-3">
                  <dt>Available hosted capacity</dt>
                  <dd className="mono">{formatBytes(status.storage_available_bytes)}</dd>
                </div>
                <div className="flex justify-between gap-3">
                  <dt>Free space on hosting disk</dt>
                  <dd className="mono">{formatBytes(status.storage_disk_available_bytes)}</dd>
                </div>
                <div className="flex justify-between gap-3">
                  <dt className="inline-flex items-center gap-1">
                    Sealed objects
                    <InfoTooltip
                      label="Sealed Objects"
                      text="Count of encrypted peer shard files currently stored on your host disk (sealed with RFC 9180 HPKE inside locked RAM before disk write)."
                    />
                  </dt>
                  <dd className="mono">{status.hosted_objects_count}</dd>
                </div>
              </dl>
              {status.shard_storage_used_bytes > status.storage_usable_bytes && (
                <p className="text-[var(--accent-warning)]">
                  Usage exceeds current quota. Existing objects remain safe; new hosted admissions are paused.
                </p>
              )}
            </div>
          }
        />
      </div>

      {/* Bandwidth Summary */}
      <div className="card">
        <div className="card-header">
          <span className="card-title">Bandwidth & Metered Mode</span>
          <Link to="/settings?tab=bandwidth" className="text-xs font-medium text-[var(--accent-primary)] hover:underline">
            Configure →
          </Link>
        </div>
        <dl className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-sm">
          <div>
            <dt className="text-[var(--text-secondary)]">Metered Network Mode</dt>
            <dd className="mt-1">
              <span className={`badge ${status.is_metered_mode ? 'badge-warning' : 'badge-success'}`}>
                {status.is_metered_mode ? 'Enabled' : 'Standard'}
              </span>
            </dd>
          </div>
          <div>
            <dt className="text-[var(--text-secondary)]">Maintenance Window</dt>
            <dd className="mono text-xs mt-1">
              {status.is_in_maintenance_window ? 'Active Window' : 'Throttled Hours'}
            </dd>
          </div>
          <div>
            <dt className="text-[var(--text-secondary)]">Daily Transfer</dt>
            <dd className="mono mt-1">{formatBytes(status.daily_transfer_bytes ?? 0)}</dd>
          </div>
          <div>
            <dt className="text-[var(--text-secondary)]">Monthly Transfer</dt>
            <dd className="mono mt-1">{formatBytes(status.monthly_transfer_bytes ?? 0)}</dd>
          </div>
        </dl>
      </div>

      {/* Quick Actions */}
      <div className="card">
        <div className="card-title mb-3">Quick Actions</div>
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
          <Link
            to="/upload"
            className="flex items-center gap-3 p-3.5 bg-[var(--bg-elevated)] rounded-lg border border-[var(--border-subtle)] hover:border-[var(--accent-primary)] transition-colors"
          >
            <span className="mono text-lg text-[var(--accent-primary)]">↑</span>
            <span className="font-medium text-sm">Upload Files</span>
          </Link>
          <Link
            to="/files"
            className="flex items-center gap-3 p-3.5 bg-[var(--bg-elevated)] rounded-lg border border-[var(--border-subtle)] hover:border-[var(--accent-primary)] transition-colors"
          >
            <span className="mono text-lg text-[var(--accent-primary)]">▤</span>
            <span className="font-medium text-sm">Browse Files</span>
          </Link>
          <Link
            to="/nodes"
            className="flex items-center gap-3 p-3.5 bg-[var(--bg-elevated)] rounded-lg border border-[var(--border-subtle)] hover:border-[var(--accent-primary)] transition-colors"
          >
            <span className="mono text-lg text-[var(--accent-primary)]">◎</span>
            <span className="font-medium text-sm">Peers & Ledgers</span>
          </Link>
        </div>
      </div>
    </div>
  );
}
