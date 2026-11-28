const test = require('node:test');
const assert = require('node:assert/strict');
const {
  formatBytes,
  formatDuration,
  calculatePercent,
  calculateEta,
  calculateSpeed,
} = require('../src/utils/transferMath.cjs');

test('formatBytes handles zero, boundary, and large sizes', () => {
  assert.equal(formatBytes(0), '0 B');
  assert.equal(formatBytes(-100), '0 B');
  assert.equal(formatBytes(512), '512 B');
  assert.equal(formatBytes(1024), '1.0 KB');
  assert.equal(formatBytes(1048576), '1.0 MB');
  assert.equal(formatBytes(1073741824), '1.0 GB');
  assert.equal(formatBytes(1099511627776), '1.0 TB');
});

test('formatDuration formats seconds, minutes, and hours', () => {
  assert.equal(formatDuration(0), '0s');
  assert.equal(formatDuration(-10), '0s');
  assert.equal(formatDuration(45), '45s');
  assert.equal(formatDuration(65), '1m 5s');
  assert.equal(formatDuration(3665), '1h 1m');
  assert.equal(formatDuration(7200), '2h 0m');
});

test('calculatePercent computes bounded percentages', () => {
  assert.equal(calculatePercent(0, 100), 0);
  assert.equal(calculatePercent(50, 100), 50);
  assert.equal(calculatePercent(100, 100), 100);
  assert.equal(calculatePercent(150, 100), 100); // capped at 100
  assert.equal(calculatePercent(25, 0), 0); // division by zero
  assert.equal(calculatePercent(-10, 100), 0); // negative clamped
});

test('calculateEta estimates remaining seconds', () => {
  assert.equal(calculateEta(0, 100), 0);
  assert.equal(calculateEta(1000, 100), 10);
  assert.equal(calculateEta(500, 0), null); // zero speed returns null
  assert.equal(calculateEta(500, -10), null); // negative speed returns null
  assert.equal(calculateEta(-50, 100), 0);
});

test('calculateSpeed computes bytes per second', () => {
  assert.equal(calculateSpeed(1048576, 2), 524288);
  assert.equal(calculateSpeed(0, 10), 0);
  assert.equal(calculateSpeed(100, 0), 0); // zero time
  assert.equal(calculateSpeed(-100, 5), 0);
});
