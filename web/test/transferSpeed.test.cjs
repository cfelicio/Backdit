const test = require('node:test');
const assert = require('node:assert/strict');
const {
  updateEmaSpeedSample,
  formatTransferRate,
  computeSmoothedEtaSeconds,
  formatSmoothedEta,
} = require('../src/utils/transferSpeed.cjs');

test('EMA speed tracker smooths throughput across intervals and handles resets', () => {
  let state = updateEmaSpeedSample(null, 0, 1000);
  assert.equal(state.hasRate, false);

  // First progress jump sets initial EMA directly
  state = updateEmaSpeedSample(state, 1024 * 1024, 2000);
  assert.equal(state.hasRate, true);
  assert.ok(Math.abs(state.emaBps - 1024 * 1024) < 1);

  // Second interval with double throughput smoothly blends upward rather than snapping purely to 2 MiB/s
  state = updateEmaSpeedSample(state, 3 * 1024 * 1024, 3000);
  assert.ok(state.emaBps > 1024 * 1024);
  assert.ok(state.emaBps < 2 * 1024 * 1024);

  // Reusing same slot with lower byte count resets cleanly
  state = updateEmaSpeedSample(state, 512, 4000);
  assert.equal(state.hasRate, false);
  assert.equal(state.lastBytes, 512);
});

test('formatTransferRate and smoothed ETA helpers format cleanly', () => {
  assert.equal(formatTransferRate(0), '0 B/s');
  assert.equal(formatTransferRate(512), '512 B/s');
  assert.equal(formatTransferRate(1536), '1.5 KB/s');
  assert.equal(formatTransferRate(12.5 * 1024 * 1024), '12.5 MB/s');

  assert.equal(computeSmoothedEtaSeconds(0, 1000), 0);
  assert.equal(computeSmoothedEtaSeconds(1000, 0), null);
  assert.equal(computeSmoothedEtaSeconds(14_000, 1_000), 14);

  assert.equal(formatSmoothedEta(null), null);
  assert.equal(formatSmoothedEta(14), '~14s');
  assert.equal(formatSmoothedEta(130), '~2m 10s');
});
