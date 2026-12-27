/**
 * Pure classification logic for backend DurabilityFacts and passive audit state.
 * Keep in sync with src/controller/durability.rs.
 */
import type { FileDurability } from '../hooks/api';

export interface DurabilityClassification {
  state: 'unknown' | 'durable' | 'degraded' | 'unavailable';
  label: string;
  dotClass: 'good' | 'warn' | 'bad' | 'neutral';
  badgeClass: 'badge-success' | 'badge-warning' | 'badge-danger' | 'badge-neutral';
  isAwaitingAudit: boolean;
  tooltip: string;
}

type FallbackHealthStatus = 'healthy' | 'at_risk' | 'critical' | 'unknown';

function normalizeState(
  durability: Partial<FileDurability> | undefined,
  nowMs: number,
  fallbackHealthStatus: FallbackHealthStatus
): DurabilityClassification['state'] {
  if (!durability) {
    if (fallbackHealthStatus === 'healthy') return 'durable';
    if (fallbackHealthStatus === 'at_risk') return 'degraded';
    if (fallbackHealthStatus === 'critical') return 'unavailable';
    return 'unknown';
  }
  const hasObservedAt = typeof durability.observed_at === 'number';
  const validForMs = Number(durability.valid_for_secs || 0) * 1000;
  const observedMs = Number(durability.observed_at || 0) * 1000;
  const fresh = hasObservedAt && observedMs <= nowMs && nowMs < observedMs + validForMs;
  return fresh ? durability.state || 'unknown' : 'unknown';
}

function isActionRequiredReason(reasonLower: string): boolean {
  return (
    reasonLower.includes('repair required') ||
    reasonLower.includes('failed') ||
    reasonLower.includes('corrupt') ||
    reasonLower.includes('missing') ||
    reasonLower.includes('unavailable')
  );
}

/**
 * Maps FileDurability into UI badge/dot classes, user-friendly labels, and tooltips.
 * Fresh passive uploads ("committed placements ... unverified until Sentinel or manual
 * Merkle audit") render as a calm neutral "Awaiting Audit" badge rather than an error.
 */
export function classifyFileDurability(
  durability?: Partial<FileDurability>,
  nowMs: number = Date.now(),
  fallbackHealthStatus: FallbackHealthStatus = 'unknown'
): DurabilityClassification {
  const state = normalizeState(durability, nowMs, fallbackHealthStatus);
  const rawReason = typeof durability?.reason === 'string' ? durability.reason.trim() : '';

  if (state === 'durable') {
    return {
      state,
      label: 'Durable',
      dotClass: 'good',
      badgeClass: 'badge-success',
      isAwaitingAudit: false,
      tooltip: rawReason || 'All 14 independent host accounts verified.',
    };
  }

  if (state === 'degraded') {
    const piecesIntact =
      typeof durability?.min_reachable_shards === 'number' &&
      durability.min_reachable_shards >= 14;
    const isDegradedPrivate = piecesIntact && durability?.policy === 'degraded_private';
    const isDegradedAlpha = piecesIntact && durability?.policy === 'degraded_alpha';
    const label = isDegradedPrivate
      ? 'Private'
      : isDegradedAlpha
        ? 'Alpha Mesh'
        : 'Degraded';
    const fallbackTip = isDegradedPrivate
      ? 'All 14/14 pieces verified across your private hosts (fewer than 14 distinct hosts configured).'
      : isDegradedAlpha
        ? 'All 14/14 pieces verified in alpha small-swarm mode; background rebalance will spread shards as more peers join.'
        : 'Restore possible, but redundancy is below 14 independent hosts.';
    return {
      state,
      label,
      dotClass: 'warn',
      badgeClass: 'badge-warning',
      isAwaitingAudit: false,
      tooltip: rawReason || fallbackTip,
    };
  }

  if (state === 'unavailable') {
    return {
      state,
      label: 'Unavailable',
      dotClass: 'bad',
      badgeClass: 'badge-danger',
      isAwaitingAudit: false,
      tooltip: rawReason || 'Fewer than 8 shards are currently reachable.',
    };
  }

  const reasonLower = rawReason.toLowerCase();
  if (isActionRequiredReason(reasonLower)) {
    return {
      state: 'unknown',
      label: 'Audit Needed',
      dotClass: 'warn',
      badgeClass: 'badge-warning',
      isAwaitingAudit: false,
      tooltip: rawReason || 'Committed shard diversity is below threshold; run Verify or Repair.',
    };
  }

  const isExpiredCheck =
    typeof durability?.observed_at === 'number' &&
    nowMs >= (durability.observed_at + Number(durability.valid_for_secs || 0)) * 1000;

  const fallbackTooltip = isExpiredCheck
    ? 'Previous Merkle audit expired; awaiting Sentinel or click Verify to re-check.'
    : 'Committed placements recorded; awaiting Sentinel or manual Verify audit.';

  return {
    state: 'unknown',
    label: 'Awaiting Audit',
    dotClass: 'neutral',
    badgeClass: 'badge-neutral',
    isAwaitingAudit: true,
    tooltip: rawReason || fallbackTooltip,
  };
}
