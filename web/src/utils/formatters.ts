/**
 * Type-safe TypeScript facade for ID and bilateral ledger formatting utilities.
 * Single source of truth for runtime logic: `./formatters.cjs`.
 */
// @ts-expect-error - CommonJS runtime module import
import formattersCjs from './formatters.cjs';

export interface LedgerLike {
  bytes_hosted_for_peer: number;
  bytes_stored_by_peer: number;
  balance_byte_seconds: number;
  last_accrual_timestamp: number;
}

export const middleEllipsis: (value: string, head?: number, tail?: number) => string =
  formattersCjs.middleEllipsis;

export const formatAccountIdHex: (account: number[] | string) => string =
  formattersCjs.formatAccountIdHex;

export const formatAgeSeconds: (nowSeconds: number, timestampSeconds: number) => string =
  formattersCjs.formatAgeSeconds;

export const computeLedgerGibHours: (ledger: LedgerLike, nowSeconds: number) => number =
  formattersCjs.computeLedgerGibHours;
