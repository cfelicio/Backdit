/**
 * Type-safe TypeScript facade for transfer math and formatting utilities.
 * Single source of truth for runtime logic: `./transferMath.cjs` (tested offline via `node --test`).
 */
// @ts-expect-error - CommonJS runtime module import
import transferMathCjs from './transferMath.cjs';

export const formatBytes: (bytes: number) => string = transferMathCjs.formatBytes;
export const formatDuration: (seconds: number) => string = transferMathCjs.formatDuration;
export const calculatePercent: (current: number, total: number) => number = transferMathCjs.calculatePercent;
export const calculateEta: (bytesRemaining: number, bytesPerSec: number) => number | null = transferMathCjs.calculateEta;
export const calculateSpeed: (bytesDelta: number, timeDeltaSec: number) => number = transferMathCjs.calculateSpeed;
