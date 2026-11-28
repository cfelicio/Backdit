import { useId, useMemo, useState } from 'react';

export interface SparklinePoint {
  timestamp: number;
  value: number;
}

interface SparklineProps {
  points: SparklinePoint[];
  height?: number;
  accentColor?: string;
  formatValue?: (v: number) => string;
  label?: string;
  emptyText?: string;
  showSummaryHeader?: boolean;
}

function defaultFormat(v: number): string {
  return Number.isFinite(v) ? v.toFixed(1) : '0';
}

function formatTime(unixSec: number): string {
  if (!unixSec) return '--:--';
  const d = new Date(unixSec * 1000);
  return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
}

export function Sparkline({
  points,
  height = 84,
  accentColor = 'var(--accent-primary)',
  formatValue = defaultFormat,
  label,
  emptyText = 'Awaiting telemetry samples…',
  showSummaryHeader = true,
}: SparklineProps) {
  const gradientId = useId();
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

  const width = 320;
  const padX = 4;
  const padY = 6;
  const innerW = width - padX * 2;
  const innerH = height - padY * 2;

  const stats = useMemo(() => {
    if (!points.length) {
      return { min: 0, max: 0, latest: 0 };
    }
    let min = Infinity;
    let max = -Infinity;
    for (const p of points) {
      const val = Number.isFinite(p.value) ? p.value : 0;
      if (val < min) min = val;
      if (val > max) max = val;
    }
    const latest = Number.isFinite(points[points.length - 1].value)
      ? points[points.length - 1].value
      : 0;
    return { min, max, latest };
  }, [points]);

  const coords = useMemo(() => {
    if (!points.length) return [];
    const span = stats.max - stats.min;
    return points.map((p, idx) => {
      const x =
        points.length === 1
          ? padX + innerW / 2
          : padX + (idx / (points.length - 1)) * innerW;
      const safeVal = Number.isFinite(p.value) ? p.value : 0;
      const norm = span > 1e-12 ? (safeVal - stats.min) / span : 0.5;
      const y = padY + innerH * (1 - norm);
      return { x, y, timestamp: p.timestamp, value: safeVal };
    });
  }, [points, stats, innerW, innerH]);

  const linePath = useMemo(() => {
    if (!coords.length) return '';
    if (coords.length === 1) {
      return `M ${padX} ${coords[0].y.toFixed(1)} L ${(padX + innerW).toFixed(1)} ${coords[0].y.toFixed(1)}`;
    }
    return coords
      .map((c, idx) => `${idx === 0 ? 'M' : 'L'} ${c.x.toFixed(1)} ${c.y.toFixed(1)}`)
      .join(' ');
  }, [coords, innerW]);

  const areaPath = useMemo(() => {
    if (!coords.length) return '';
    const bottom = (padY + innerH).toFixed(1);
    if (coords.length === 1) {
      return `M ${padX} ${bottom} L ${padX} ${coords[0].y.toFixed(1)} L ${(padX + innerW).toFixed(1)} ${coords[0].y.toFixed(1)} L ${(padX + innerW).toFixed(1)} ${bottom} Z`;
    }
    const first = coords[0];
    const last = coords[coords.length - 1];
    return `${linePath} L ${last.x.toFixed(1)} ${bottom} L ${first.x.toFixed(1)} ${bottom} Z`;
  }, [coords, linePath, innerW, innerH]);

  const activePoint =
    hoverIdx !== null && coords[hoverIdx] ? coords[hoverIdx] : null;

  return (
    <div className="space-y-1.5 select-none">
      {showSummaryHeader && (
        <div className="flex items-center justify-between gap-2 text-xs">
          <div className="flex items-center gap-2 min-w-0">
            {label && <span className="text-[var(--text-secondary)] font-medium truncate">{label}</span>}
            {activePoint ? (
              <span className="mono text-[11px] text-[var(--text-muted)]">
                {formatTime(activePoint.timestamp)}
              </span>
            ) : null}
          </div>
          <span className="mono font-semibold text-[var(--text-primary)]">
            {activePoint ? formatValue(activePoint.value) : formatValue(stats.latest)}
          </span>
        </div>
      )}

      {points.length === 0 ? (
        <div
          className="flex items-center justify-center rounded-md border border-dashed border-[var(--border-subtle)] bg-[var(--bg-elevated)]/50 text-xs text-[var(--text-muted)]"
          style={{ height }}
        >
          {emptyText}
        </div>
      ) : (
        <div className="relative">
          <svg
            viewBox={`0 0 ${width} ${height}`}
            className="w-full overflow-visible block"
            style={{ height }}
            role="img"
            aria-label={label ? `${label} sparkline chart` : 'Telemetry sparkline chart'}
            onMouseLeave={() => setHoverIdx(null)}
            onMouseMove={(e) => {
              const rect = e.currentTarget.getBoundingClientRect();
              if (!rect.width || coords.length === 0) return;
              const relX = Math.max(0, Math.min(1, (e.clientX - rect.left) / rect.width));
              const idx = Math.min(
                coords.length - 1,
                Math.max(0, Math.round(relX * (coords.length - 1)))
              );
              setHoverIdx(idx);
            }}
          >
            <defs>
              <linearGradient id={gradientId} x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor={accentColor} stopOpacity="0.24" />
                <stop offset="100%" stopColor={accentColor} stopOpacity="0.01" />
              </linearGradient>
            </defs>

            <path d={areaPath} fill={`url(#${gradientId})`} />
            <path
              d={linePath}
              fill="none"
              stroke={accentColor}
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
              vectorEffect="non-scaling-stroke"
            />

            {activePoint && (
              <>
                <line
                  x1={activePoint.x}
                  x2={activePoint.x}
                  y1={padY}
                  y2={height - padY}
                  stroke="var(--border-default)"
                  strokeWidth="1"
                  strokeDasharray="2 2"
                />
                <circle
                  cx={activePoint.x}
                  cy={activePoint.y}
                  r="3.5"
                  fill={accentColor}
                  stroke="var(--bg-surface)"
                  strokeWidth="1.5"
                />
              </>
            )}
          </svg>

          {showSummaryHeader && (
            <div className="flex items-center justify-between text-[11px] mono text-[var(--text-muted)] mt-1">
              <span>Min {formatValue(stats.min)}</span>
              <span>Max {formatValue(stats.max)}</span>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
