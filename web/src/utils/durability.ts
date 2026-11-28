/**
 * Type-safe TypeScript facade for passive & active durability classification.
 * Single source of truth for runtime logic: `./durability.cjs`.
 */
// @ts-expect-error - CommonJS runtime module import
import durabilityCjs from './durability.cjs';
import type { FileDurability } from '../hooks/api';

export interface DurabilityClassification {
  state: 'unknown' | 'durable' | 'degraded' | 'unavailable';
  label: string;
  dotClass: 'good' | 'warn' | 'bad' | 'neutral';
  badgeClass: 'badge-success' | 'badge-warning' | 'badge-danger' | 'badge-neutral';
  isAwaitingAudit: boolean;
  tooltip: string;
}

export const classifyFileDurability: (
  durability?: FileDurability,
  nowMs?: number,
  fallbackHealthStatus?: 'healthy' | 'at_risk' | 'critical' | 'unknown'
) => DurabilityClassification = durabilityCjs.classifyFileDurability;
