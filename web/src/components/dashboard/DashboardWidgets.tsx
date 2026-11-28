import { type ReactNode } from 'react';
import { InfoTooltip } from '../InfoTooltip';
import { formatBytes } from '../../utils/transferMath';

export function formatUptime(seconds: number): string {
  if (seconds < 60) return `${seconds}s`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ${seconds % 60}s`;
  const hours = Math.floor(seconds / 3600);
  const mins = Math.floor((seconds % 3600) / 60);
  return `${hours}h ${mins}m`;
}

export function formatTimestamp(ts: number | null | undefined): string {
  if (!ts) return '-';
  return new Date(ts * 1000).toLocaleString();
}

export function formatHash(hash: string | null | undefined): string {
  if (!hash) return '-';
  if (hash.length <= 16) return hash;
  return `${hash.slice(0, 8)}…${hash.slice(-8)}`;
}

export type BuildProvenance = {
  git_commit?: string;
  rustc_version?: string;
  profile?: string;
  target?: string;
  crate_version?: string;
  build_timestamp?: number;
  features?: string[];
};

export function parseBuildProvenance(json?: string): BuildProvenance | null {
  if (!json) return null;
  try {
    return JSON.parse(json) as BuildProvenance;
  } catch {
    return null;
  }
}

export function StatCard({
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
  const color =
    tone === 'good'
      ? 'text-[var(--accent-primary)]'
      : tone === 'warn'
        ? 'text-[var(--accent-warning)]'
        : tone === 'bad'
          ? 'text-[var(--accent-danger)]'
          : 'text-[var(--text-primary)]';

  return (
    <div className="card">
      <div className="card-title flex items-center gap-1">
        <span>{label}</span>
        {tooltip && <InfoTooltip text={tooltip} label={label} />}
      </div>
      <div className="mt-2 flex items-baseline gap-2">
        <span className={`text-2xl mono font-semibold ${color}`}>{value}</span>
      </div>
      {sub && <div className="mt-1 text-xs text-[var(--text-muted)] mono">{sub}</div>}
    </div>
  );
}

export function StorageBar({
  used,
  total,
  label,
  footer,
  tooltip,
}: {
  used: number;
  total: number;
  label: string;
  footer?: ReactNode;
  tooltip?: string;
}) {
  const percentage = total > 0 ? (used / total) * 100 : 0;
  const isHigh = percentage > 80;
  const isMedium = percentage > 50;

  return (
    <div className="card">
      <div className="flex items-center justify-between mb-3 gap-2 flex-wrap">
        <span className="card-title inline-flex items-center gap-1">
          {label}
          {tooltip && <InfoTooltip text={tooltip} label={label} />}
        </span>
        <span className="mono text-sm">
          {formatBytes(used)} <span className="text-[var(--text-muted)]">/ {formatBytes(total)}</span>
        </span>
      </div>
      <div
        role="progressbar"
        aria-valuenow={Math.round(percentage)}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-label={`${label} utilization`}
        className="progress-bar"
      >
        <div
          className={`progress-fill ${isHigh ? 'danger' : isMedium ? 'warning' : ''}`}
          style={{ width: `${Math.min(percentage, 100)}%` }}
        />
      </div>
      <div className="mt-2 text-xs text-[var(--text-muted)] mono">{percentage.toFixed(1)}% used</div>
      {footer && <div className="mt-3 text-xs text-[var(--text-secondary)]">{footer}</div>}
    </div>
  );
}
