const test = require('node:test');
const assert = require('node:assert/strict');
const {
  middleEllipsis,
  formatAccountIdHex,
  formatAgeSeconds,
  computeLedgerGibHours,
} = require('../src/utils/formatters.cjs');

test('middleEllipsis truncates long IDs cleanly and preserves short strings', () => {
  assert.equal(middleEllipsis('short-id', 8, 8), 'short-id');
  assert.equal(middleEllipsis('', 8, 8), '-');
  const peerId = '12D3KooWQv2xK8ExampleLongPeerIdentifierString1234567';
  const ellipsized = middleEllipsis(peerId, 8, 6);
  assert.equal(ellipsized, '12D3KooW…234567');
  assert.equal(ellipsized.length < peerId.length, true);
});

test('formatAccountIdHex decodes serialized [u8; 32] arrays and hex strings', () => {
  const bytes = Array.from({ length: 32 }, (_, i) => i);
  const hex = formatAccountIdHex(bytes);
  assert.equal(hex.length, 64);
  assert.equal(hex.startsWith('00010203'), true);
  assert.equal(formatAccountIdHex(`hex:${hex}`), hex);
  assert.equal(formatAccountIdHex([]), '');
});

test('formatAgeSeconds renders relative ages accurately', () => {
  assert.equal(formatAgeSeconds(1000, 0), '-');
  assert.equal(formatAgeSeconds(1000, 970), '30s ago');
  assert.equal(formatAgeSeconds(1000, 700), '5m ago');
  assert.equal(formatAgeSeconds(10000, 2800), '2h ago');
  assert.equal(formatAgeSeconds(500000, 100000), '4d ago');
});

test('computeLedgerGibHours integrates net hosted minus stored balance over elapsed time', () => {
  const gib = 1024 * 1024 * 1024;
  const gibHour = gib * 3600;
  const ledger = {
    bytes_hosted_for_peer: 2 * gib,
    bytes_stored_by_peer: 1 * gib,
    balance_byte_seconds: gibHour,
    last_accrual_timestamp: 1000,
  };
  assert.equal(computeLedgerGibHours(ledger, 1000), 1);
  assert.equal(computeLedgerGibHours(ledger, 4600), 2);
});
