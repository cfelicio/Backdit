import { useState } from 'react';
import { useMetrics, useStatus } from '../hooks/useApi';
import { InfoTooltip } from './InfoTooltip';
import { Sparkline } from './Sparkline';
import { NatStatusBadge } from './NatStatusBadge';
import { formatBytes } from '../utils/transferMath';
import { formatTransferRate } from '../utils/transferSpeed';

type WindowRange = '1h' | '24h';

function formatUnix(ts: number | null | undefined): string {
  if (!ts) return 'Never';
  return new Date(ts * 1000).toLocaleString();
}

function MetricBox({
  label,
  value,
  sub,
  tone = 'default',
  tooltip,
}: {
  label: string;
  value: string | number;
  sub?: string;
  tone?: 'default' | 'good' | 'warn' | 'bad';
  tooltip?: string;
}) {
  const valueClass =
    tone === 'good'
      ? 'text-[var(--accent-primary)]'
      : tone === 'warn'
        ? 'text-[var(--accent-warning)]'
        : tone === 'bad'
          ? 'text-[var(--accent-danger)]'
          : 'text-[var(--text-primary)]';
  return (
    <div className="p-3.5 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)] space-y-1">
      <div className="text-xs text-[var(--text-secondary)] flex items-center gap-1">
        <span>{label}</span>
        {tooltip && <InfoTooltip text={tooltip} label={label} />}
      </div>
      <div className={`text-lg mono font-semibold ${valueClass}`}>{value}</div>
      {sub && <div className="text-[11px] text-[var(--text-muted)] mono">{sub}</div>}
    </div>
  );
}

export function Metrics() {
  const { metrics, loading, error, refetch } = useMetrics(10000);
  const { status } = useStatus(10000);
  const [range, setRange] = useState<WindowRange>('1h');

  if (loading && !metrics) {
    return (
      <div className="flex items-center justify-center h-64">
        <div className="text-center space-y-2">
          <div className="text-[var(--accent-primary)] text-2xl spin">◈</div>
          <p className="text-xs text-[var(--text-muted)] mono">Loading telemetry…</p>
        </div>
      </div>
    );
  }

  if (error && !metrics) {
    return (
      <div className="card p-8 text-center space-y-3">
        <div className="text-3xl text-[var(--accent-warning)]">⚠</div>
        <h2 className="text-lg font-semibold">Telemetry unavailable</h2>
        <p className="text-sm text-[var(--text-secondary)]">{error}</p>
        <button type="button" onClick={() => refetch()} className="btn btn-secondary">
          Retry
        </button>
      </div>
    );
  }

  if (!metrics) return null;

  const series = range === '1h' ? metrics.series_1h : metrics.series_24h;
  const uploadPoints = series.map((s) => ({ timestamp: s.timestamp, value: s.upload_bps }));
  const downloadPoints = series.map((s) => ({ timestamp: s.timestamp, value: s.download_bps }));
  const creditPoints = series.map((s) => ({
    timestamp: s.timestamp,
    value: s.bilateral_balance_gib_hours,
  }));
  const peerPoints = series.map((s) => ({ timestamp: s.timestamp, value: s.connected_peers }));

  const poolLimit = metrics.bootstrap_pool_limit_bytes || 0;
  const poolUsed = metrics.bootstrap_pool_debt_bytes || 0;
  const poolPct = poolLimit > 0 ? Math.min(100, (poolUsed / poolLimit) * 100) : 0;

  const netRate = metrics.bilateral_net_rate_gib_hours_per_hour;
  const netRateLabel = `${netRate >= 0 ? '+' : ''}${netRate.toFixed(3)} GiB-hrs/hr`;

  return (
    <div className="space-y-6">
      {/* Header & Range Toggle */}
      <div className="flex items-center justify-between flex-wrap gap-3">
        <div>
          <h1>Node Metrics</h1>
          <p className="text-xs text-[var(--text-secondary)] mt-0.5">
            In-memory ring buffer · zero metadata DB overhead · resets cleanly on daemon restart
          </p>
        </div>
        <div className="flex items-center gap-2">
          <div className="inline-flex rounded-lg border border-[var(--border-default)] bg-[var(--bg-surface)] p-0.5">
            <button
              type="button"
              onClick={() => setRange('1h')}
              className={`px-3 py-1 rounded-md text-xs mono font-medium transition-colors ${
                range === '1h'
                  ? 'bg-[var(--accent-primary)] text-[var(--accent-primary-contrast)]'
                  : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
              }`}
            >
              1H (1m)
            </button>
            <button
              type="button"
              onClick={() => setRange('24h')}
              className={`px-3 py-1 rounded-md text-xs mono font-medium transition-colors ${
                range === '24h'
                  ? 'bg-[var(--accent-primary)] text-[var(--accent-primary-contrast)]'
                  : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
              }`}
            >
              24H (1h)
            </button>
          </div>
          <button type="button" onClick={() => refetch()} className="btn btn-secondary text-xs">
            Refresh
          </button>
        </div>
      </div>

      {/* Throughput & Session Byte Split */}
      <div className="card space-y-5">
        <div className="card-header">
          <span className="card-title">Throughput & Traffic Split</span>
          <span className="text-xs mono text-[var(--text-muted)]">
            {series.length} {range === '1h' ? 'minute' : 'hour'} samples
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
          <Sparkline
            label="Upload Rate"
            points={uploadPoints}
            height={104}
            accentColor="var(--accent-primary)"
            formatValue={(v) => formatTransferRate(v)}
          />
          <Sparkline
            label="Download Rate"
            points={downloadPoints}
            height={104}
            accentColor="var(--accent-info)"
            formatValue={(v) => formatTransferRate(v)}
          />
        </div>

        <div className="grid grid-cols-2 md:grid-cols-4 gap-3 pt-2 border-t border-[var(--border-subtle)]">
          <MetricBox
            label="Live Upload Rate"
            value={formatTransferRate(metrics.upload_bps)}
            tone="good"
          />
          <MetricBox
            label="Live Download Rate"
            value={formatTransferRate(metrics.download_bps)}
          />
          <MetricBox
            label="My Backups (Up / Down)"
            value={formatBytes(metrics.owner_upload_bytes_total)}
            sub={`Down: ${formatBytes(metrics.owner_download_bytes_total)}`}
          />
          <MetricBox
            label="Peer Hosting / Audits / Repairs"
            value={formatBytes(metrics.peer_upload_bytes_total)}
            sub={`Recv: ${formatBytes(metrics.peer_download_bytes_total)}`}
          />
        </div>
      </div>

      {/* Bilateral Economy & Bootstrap Pool */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="card space-y-4">
          <div className="card-header">
            <span className="card-title">Bilateral Economy & Credit Trend</span>
            <span className={`badge ${netRate >= 0 ? 'badge-success' : 'badge-warning'}`}>
              {netRate >= 0 ? 'Earning Credit' : 'Consuming Credit'}
            </span>
          </div>

          <Sparkline
            label="Net Credit Balance"
            points={creditPoints}
            height={92}
            accentColor={metrics.bilateral_balance_gib_hours >= 0 ? 'var(--accent-primary)' : 'var(--accent-warning)'}
            formatValue={(v) => `${v >= 0 ? '+' : ''}${v.toFixed(2)} GiB-hrs`}
          />

          <div className="grid grid-cols-2 gap-3">
            <MetricBox
              label="Net Credit Balance"
              value={`${metrics.bilateral_balance_gib_hours >= 0 ? '+' : ''}${metrics.bilateral_balance_gib_hours.toFixed(2)} GiB-hrs`}
              tone={metrics.bilateral_balance_gib_hours >= 0 ? 'good' : 'warn'}
              tooltip="Cumulative GiB-hours earned by hosting peer shards minus GiB-hours spent storing your own shards across bilateral ledgers."
            />
            <MetricBox
              label="Net Earn / Burn Rate"
              value={netRateLabel}
              sub={`Hosting ${formatBytes(metrics.hosted_bytes)} for peers vs. ${formatBytes(metrics.stored_bytes)} logical backups (${status?.files_count ?? 0} files)`}
              tone={netRate >= 0 ? 'good' : 'warn'}
              tooltip="Live balance delta per hour. To stay positive after 1.75x RS (8+6) overhead, keep Offered Quota around 2.2-2.5x your backed-up data."
            />
          </div>
        </div>

        {/* Bootstrap Pool & Cohort Affinity */}
        <div className="card space-y-4">
          <div className="card-header">
            <span className="card-title">Cohort Affinity, Headroom & Reachability</span>
            <NatStatusBadge status={metrics.nat_reachability || metrics.nat_status} />
          </div>

          <Sparkline
            label="Connected Peers"
            points={peerPoints}
            height={92}
            accentColor="var(--accent-primary)"
            formatValue={(v) => `${Math.round(v)} peers`}
          />

          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-xs">
              <span className="text-[var(--text-secondary)] font-medium inline-flex items-center gap-1">
                Bootstrap Debt Pool
                <InfoTooltip
                  label="Bootstrap Debt Pool"
                  text="Share of your usable quota (5% default pool) reserved to front shards for newcomer peers while they earn credit, capped at 64 MiB debt per peer."
                />
              </span>
              <span className="mono text-[var(--text-primary)]">
                {formatBytes(poolUsed)} / {formatBytes(poolLimit)} ({poolPct.toFixed(1)}%)
              </span>
            </div>
            <div className="progress-bar">
              <div
                className={`progress-fill ${poolPct > 85 ? 'danger' : poolPct > 65 ? 'warning' : ''}`}
                style={{ width: `${poolPct}%` }}
              />
            </div>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-3 gap-2.5 text-xs">
            <MetricBox
              label="Sticky Cohort"
              value={`${metrics.sticky_partners_connected} / ${Math.max(metrics.sticky_partners_total, 48)}`}
              sub={`${metrics.sticky_partners_total} active partners`}
              tooltip="Long-lived bilateral partner peers prioritized on startup and via the Reliable Peer Cache to avoid churning hosts."
            />
            <MetricBox
              label="Connections (In/Out/Tot)"
              value={`${metrics.connections_in}/${metrics.connections_out}/${metrics.connections_total}`}
              sub={`Soft cap ${metrics.soft_watermark_in}/${metrics.soft_watermark_out}/${metrics.soft_watermark_total}`}
              tooltip="Live inbound/outbound libp2p Swarm connections against your configured soft watermarks."
            />
            <MetricBox
              label="Dual-Stack & Relay"
              value={`${metrics.ipv4_listening ? 'IPv4' : 'No IPv4'} · ${metrics.ipv6_listening ? 'IPv6' : 'No IPv6'}`}
              sub={`Relays reserved: ${metrics.relay_reservations}`}
              tooltip="Reachability via AutoNAT probing, home router UPnP port forwarding, and Circuit Relay v2 reservations when behind strict NAT."
            />
          </div>
        </div>
      </div>

      {/* Recovery Index Sync & Audits/Repairs */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="card space-y-3">
          <div className="card-header">
            <span className="card-title inline-flex items-center gap-1">
              Recovery Index Sync
              <InfoTooltip
                label="Recovery Index"
                text="Encrypted index published across peers so your 24-word recovery phrase can rebuild metadata on a clean machine."
              />
            </span>
            <span className="badge badge-neutral mono">
              Seq #{metrics.recovery.last_published_sequence}
            </span>
          </div>
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
            <MetricBox
              label="Root Index Size"
              value={metrics.recovery.root_bytes > 0 ? formatBytes(metrics.recovery.root_bytes) : 'Unpublished'}
              sub="Root index only (1 MiB limit); spills to 2 MiB P2P segments"
              tooltip="Root index only (1 MiB limit). Your file catalog automatically spills into encrypted 2 MiB P2P segments, scaling to multi-terabyte backups."
            />
            <MetricBox
              label="Base Segments"
              value={metrics.recovery.base_segments}
              tooltip="Encrypted 2 MiB snapshot segments holding your full file catalog when it grows past the compact root index."
            />
            <MetricBox
              label="Delta Segments"
              value={metrics.recovery.delta_segments}
              tooltip="Incremental catalog change segments appended between full base checkpoints."
            />
            <MetricBox
              label="Last Published"
              value={metrics.recovery.last_published_unix ? 'Synced' : 'Pending'}
              sub={formatUnix(metrics.recovery.last_published_unix)}
              tooltip="Timestamp when your latest encrypted Root Index and segments were confirmed by peer hosts."
            />
          </div>
        </div>

        <div className="card space-y-3">
          <div className="card-header">
            <span className="card-title inline-flex items-center gap-1">
              Merkle Audits &amp; Self-Healing
              <InfoTooltip
                label="Reed-Solomon 8+6 and Local-Source Repair"
                text="Files are protected with Reed-Solomon 8+6 (any 8 of 14 shards reconstruct a 64 MiB stripe). When repairing missing shards, untouched local source files regenerate shards straight from disk with zero WAN downloads before falling back to P2P 8-of-14 repair."
              />
            </span>
            <div className="flex items-center gap-2">
              {metrics.stripes_below_target_redundancy > 0 && (
                <span className="badge badge-warning mono">
                  ⚠ {metrics.stripes_below_target_redundancy} Below Target
                </span>
              )}
              <span className="badge badge-info mono">Session Totals</span>
            </div>
          </div>
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
            <MetricBox
              label="Inbound Audits OK"
              value={metrics.audits_and_repairs.inbound_audits_passed}
              tone="good"
              tooltip="Cryptographic Merkle proofs of hosted peer shards you answered accurately in this session."
            />
            <MetricBox
              label="Outbound Audits"
              value={`${metrics.audits_and_repairs.outbound_audits_passed} ok`}
              sub={`${metrics.audits_and_repairs.outbound_audits_failed} failed`}
              tooltip="Merkle challenges (64 KiB block proofs every 30m/4h/12h) plus Full Verified Fetches (full shard download & hash check: 100% Degraded, 20% New Host, 5% Trusted; max 10/cycle)."
            />
            <MetricBox
              label="Shards Repaired"
              value={metrics.audits_and_repairs.repaired_shards_total}
              sub={`${metrics.audits_and_repairs.repairs_in_progress} active`}
              tooltip="Replacement shards uploaded using local-source zero-WAN regeneration when available, or 8-of-14 P2P reconstruction otherwise."
            />
            <MetricBox
              label="Repair Jobs"
              value={`${metrics.audits_and_repairs.repairs_completed_total} done`}
              sub={`${metrics.audits_and_repairs.repairs_failed_total} failed`}
            />
          </div>
          <div className="grid grid-cols-3 gap-3 pt-2 border-t border-[var(--border-subtle)]">
            <MetricBox
              label="Shards Pending Repair"
              value={metrics.shards_pending_repair}
              tone={metrics.shards_pending_repair > 0 ? 'warn' : undefined}
              sub="queued or planning"
              tooltip="Missing or failed shard placements currently queued for Sentinel background regeneration."
            />
            <MetricBox
              label="Stripes < 14/14"
              value={metrics.stripes_below_target_redundancy}
              tone={metrics.stripes_below_target_redundancy > 0 ? 'warn' : 'good'}
              sub="below target redundancy"
              tooltip="Number of 64 MiB stripes currently holding fewer than 14 healthy shards across distinct host accounts."
            />
            <MetricBox
              label="Audited (24h)"
              value={`${metrics.percent_recently_audited.toFixed(1)}%`}
              tone={metrics.percent_recently_audited >= 95 ? 'good' : undefined}
              sub="of total stripes"
              tooltip="Share of your backed-up stripes verified via live Merkle challenge within the last 24 hours."
            />
          </div>
        </div>
      </div>
    </div>
  );
}
