// @ts-expect-error - CommonJS runtime module import
import transferSpeedCjs from './transferSpeed.cjs';

export interface EmaSpeedState {
  lastBytes: number;
  lastTimeMs: number;
  emaBps: number;
  hasRate: boolean;
}

export const DEFAULT_EMA_WINDOW_MS: number = transferSpeedCjs.DEFAULT_EMA_WINDOW_MS;

export const updateEmaSpeedSample: (
  prevState: EmaSpeedState | null | undefined,
  bytesTransferred: number,
  nowMs: number,
  windowMs?: number
) => EmaSpeedState = transferSpeedCjs.updateEmaSpeedSample;

export const formatTransferRate: (bytesPerSec: number) => string =
  transferSpeedCjs.formatTransferRate;

export const computeSmoothedEtaSeconds: (
  bytesRemaining: number,
  emaBps: number
) => number | null = transferSpeedCjs.computeSmoothedEtaSeconds;

export const formatSmoothedEta: (seconds: number | null | undefined) => string | null =
  transferSpeedCjs.formatSmoothedEta;
