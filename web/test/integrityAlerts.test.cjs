const test = require('node:test');
const assert = require('node:assert/strict');
const { summarizeIntegrityBanner } = require('../src/utils/integrityAlerts.cjs');

test('summarizeIntegrityBanner stays hidden when system is healthy', () => {
  const banner = summarizeIntegrityBanner({
    unavailableFiles: 0,
    degradedFiles: 0,
    failedTransfers: 0,
    auditFailures: 0,
    activeRepairs: 0,
  });
  assert.equal(banner.show, false);
});

test('summarizeIntegrityBanner surfaces warning for degraded files and queued repairs', () => {
  const banner = summarizeIntegrityBanner({
    unavailableFiles: 0,
    degradedFiles: 2,
    failedTransfers: 0,
    auditFailures: 1,
    activeRepairs: 2,
  });
  assert.equal(banner.show, true);
  assert.equal(banner.severity, 'warning');
  assert.match(banner.detail, /2 degraded files/);
  assert.match(banner.detail, /2 repairs queued/);
  assert.match(banner.detail, /1 peer audit failure/);
});

test('summarizeIntegrityBanner escalates to danger for unavailable files or failed transfers', () => {
  const critical = summarizeIntegrityBanner({
    unavailableFiles: 1,
    degradedFiles: 0,
    failedTransfers: 0,
    auditFailures: 0,
    activeRepairs: 1,
  });
  assert.equal(critical.show, true);
  assert.equal(critical.severity, 'danger');
  assert.match(critical.title, /critical/i);

  const failedTransfer = summarizeIntegrityBanner({
    unavailableFiles: 0,
    degradedFiles: 0,
    failedTransfers: 1,
    auditFailures: 0,
    activeRepairs: 0,
  });
  assert.equal(failedTransfer.show, true);
  assert.equal(failedTransfer.severity, 'danger');
  assert.match(failedTransfer.detail, /1 failed transfer/);
});
