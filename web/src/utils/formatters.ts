const BYTE_SECONDS_PER_GIB_HOUR = 1024 * 1024 * 1024 * 3600;

export interface LedgerLike {
  bytes_hosted_for_peer: number;
  bytes_stored_by_peer: number;
  balance_byte_seconds: number;
  last_accrual_timestamp: number;
}

/**
 * Truncates long PeerIds, AccountIds, and UUIDs with a middle ellipsis
 * so table layouts stay crisp without breaking identifiers mid-word.
 */
export function middleEllipsis(value: string, head = 8, tail = 8): string {
  if (typeof value !== 'string' || !value) return '-';
  if (value.length <= head + tail + 1) return value;
  return `${value.slice(0, head)}…${value.slice(-tail)}`;
}

/**
 * Converts a serialized AccountId ([u8; 32] JSON array or string) into raw 64-char hex.
 */
export function formatAccountIdHex(account: number[] | string): string {
  if (typeof account === 'string') {
    return account.startsWith('hex:') ? account.slice(4) : account;
  }
  if (!Array.isArray(account) || account.length === 0) return '';
  return account
    .map((b) => (Number(b) & 0xff).toString(16).padStart(2, '0'))
    .join('');
}

export function formatAgeSeconds(nowSeconds: number, timestampSeconds: number): string {
  if (!timestampSeconds || timestampSeconds <= 0) return '-';
  const delta = Math.max(0, Math.floor(nowSeconds - timestampSeconds));
  if (delta < 60) return `${delta}s ago`;
  const mins = Math.floor(delta / 60);
  if (mins < 60) return `${mins}m ago`;
  const hours = Math.floor(mins / 60);
  if (hours < 48) return `${hours}h ago`;
  const days = Math.floor(hours / 24);
  return `${days}d ago`;
}

/**
 * Computes net accrued storage balance in GiB-hours using the same piecewise
 * linear integral as BilateralAccountLedger::gib_hours(now) in Rust.
 */
export function computeLedgerGibHours(ledger: LedgerLike, nowSeconds: number): number {
  if (!ledger || typeof ledger.balance_byte_seconds !== 'number') return 0;
  const lastTs = Number(ledger.last_accrual_timestamp || 0);
  const dt = nowSeconds > lastTs ? nowSeconds - lastTs : 0;
  const hosted = Number(ledger.bytes_hosted_for_peer || 0);
  const stored = Number(ledger.bytes_stored_by_peer || 0);
  const accrued = Number(ledger.balance_byte_seconds) + (hosted - stored) * dt;
  return accrued / BYTE_SECONDS_PER_GIB_HOUR;
}
