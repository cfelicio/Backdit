const test = require('node:test');
const assert = require('node:assert/strict');
const {
  summarizeIntegrityBanner,
  countActivePeerAuditFailures,
  isNewerVersion,
} = require('../src/utils/integrityAlerts.cjs');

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

test('summarizeIntegrityBanner warns when hosts may soon delete our pieces', () => {
  const banner = summarizeIntegrityBanner({ expiringHosts: 3 });
  assert.equal(banner.show, true);
  assert.equal(banner.severity, 'warning');
  assert.match(banner.title, /stop keeping your backups/);
  assert.match(banner.detail, /3 hosts may soon delete your pieces/);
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

test('countActivePeerAuditFailures ignores recovered peers with historical lifetime failures', () => {
  const count = countActivePeerAuditFailures([
    // Recovered peers (score >= 0, unbanned): historical failures should not trigger Dashboard warning.
    { score: 0, ban_reason: null, merkle_audits_fail: 2, full_fetch_audits_fail: 0 },
    { score: 12, ban_reason: null, merkle_audits_fail: 3, full_fetch_audits_fail: 1 },
    // Actively degraded peer (score < 0): counted.
    { score: -5, ban_reason: null, merkle_audits_fail: 2, full_fetch_audits_fail: 1 },
    // Actively banned peer: counted.
    { score: 4, ban_reason: 'Soft ban', merkle_audits_fail: 1, full_fetch_audits_fail: 0 },
  ]);
  assert.equal(count, 4);
});

test('isNewerVersion compares SemVer triplets strictly and ignores malformed inputs', () => {
  assert.equal(isNewerVersion('0.1.2', '0.1.1'), true);
  assert.equal(isNewerVersion('0.2.0', '0.1.9'), true);
  assert.equal(isNewerVersion('1.0.0', '0.9.9'), true);
  assert.equal(isNewerVersion('v0.1.2', '0.1.1'), true);
  assert.equal(isNewerVersion('0.1.2', '0.1.2'), false);
  assert.equal(isNewerVersion('0.1.1', '0.1.2'), false);
  assert.equal(isNewerVersion('unknown', '0.1.1'), false);
  assert.equal(isNewerVersion(null, '0.1.1'), false);
});
