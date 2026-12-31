import test from 'node:test';
import assert from 'node:assert/strict';

import fs from 'node:fs';
import path from 'node:path';
import {
  MAX_QUOTA_GB,
  shouldMountTransferProvider,
  validateQuotaInput,
  resolveQuotaInputOnStatusPoll,
  resolveErrorsPageState,
  resolveSettingsSaveLabel,
  isQuotaEnvLocked,
  buildCompletedTransferHistoryItem,
  resolvePeerBanBanner,
} from '../src/utils/settingsState.ts';

test('TransferProvider mounts only after authentication and initialization complete (AUD-002)', () => {
  assert.equal(
    shouldMountTransferProvider({ needsAuth: true, ready: false, initialized: null }),
    false
  );
  assert.equal(
    shouldMountTransferProvider({ needsAuth: false, ready: false, initialized: null }),
    false
  );
  assert.equal(
    shouldMountTransferProvider({ needsAuth: false, ready: true, initialized: false }),
    false
  );
  assert.equal(
    shouldMountTransferProvider({ needsAuth: false, ready: true, initialized: true }),
    true
  );
});

test('Settings quota edits survive periodic status polls when dirty (AUD-011)', () => {
  const edited = resolveQuotaInputOnStatusPoll({
    currentInput: '42',
    quotaDirty: true,
    statusQuotaBytes: 10 * 1024 * 1024 * 1024,
  });
  assert.equal(edited, '42');

  const synced = resolveQuotaInputOnStatusPoll({
    currentInput: '10',
    quotaDirty: false,
    statusQuotaBytes: 25 * 1024 * 1024 * 1024,
  });
  assert.equal(synced, '25');
});

test('Quota validation permits >1000 GB up to 1 PB sanity ceiling (AUD-011)', () => {
  assert.equal(validateQuotaInput('2500'), true);
  assert.equal(validateQuotaInput(String(MAX_QUOTA_GB)), true);
  assert.equal(validateQuotaInput('0'), false);
  assert.equal(validateQuotaInput('-5'), false);
  assert.equal(validateQuotaInput(String(MAX_QUOTA_GB + 1)), false);
  assert.equal(validateQuotaInput('10.5'), false);
});

test('Errors & Settings states never mask fetch failures as healthy or saved (AUD-016)', () => {
  assert.equal(
    resolveErrorsPageState({ loading: false, fetchError: 'Daemon unreachable', activeIssueCount: 0 }),
    'error'
  );
  assert.equal(
    resolveErrorsPageState({ loading: true, fetchError: null, activeIssueCount: 0 }),
    'loading'
  );
  assert.equal(
    resolveErrorsPageState({ loading: false, fetchError: null, activeIssueCount: 0 }),
    'healthy'
  );
  assert.equal(
    resolveErrorsPageState({
      loading: false,
      fetchError: null,
      activeIssueCount: 0,
      expiringHostsCount: 2,
    }),
    'expiring_warning'
  );
  assert.equal(
    resolveErrorsPageState({
      loading: false,
      fetchError: null,
      activeIssueCount: 1,
      expiringHostsCount: 2,
    }),
    'issues'
  );
  assert.equal(
    resolveSettingsSaveLabel({
      saving: false,
      configLoading: false,
      configLoadError: 'Failed to load configuration',
      isDirty: false,
    }),
    'CONFIGURATION UNAVAILABLE'
  );
  assert.equal(
    resolveSettingsSaveLabel({
      saving: false,
      configLoading: false,
      configLoadError: null,
      isDirty: false,
    }),
    'ALL SETTINGS SAVED'
  );
});

test('Completed and failed transfer history preserves filename, size, started_at, destination, and stage (AUD-039)', () => {
  const existingDl = {
    id: 'dl-f1',
    file_id: 'f1',
    direction: 'download',
    file_name: 'photos.tar.zst',
    file_size: 4096,
    started_at: 1700000100000,
    destination: 'C:\\Restores\\photos.tar.zst',
  };
  const completedDl = buildCompletedTransferHistoryItem(
    existingDl,
    { id: 'dl-f1', fileId: 'f1', direction: 'download', status: 'completed', totalBytes: 4096, bytesTransferred: 4096 },
    1700000105000
  );
  assert.equal(completedDl.file_name, 'photos.tar.zst');
  assert.equal(completedDl.started_at, 1700000100000);
  assert.equal(completedDl.completed_at, 1700000105000);
  assert.equal(completedDl.destination, 'C:\\Restores\\photos.tar.zst');

  const existingUp = {
    id: 'up-1',
    file_id: null,
    direction: 'upload',
    file_name: 'archive.bin',
    file_size: 8192,
    started_at: 1700000200000,
    stage_label: 'Encrypting',
  };
  const failedUp = buildCompletedTransferHistoryItem(
    existingUp,
    { id: 'up-1', direction: 'upload', status: 'failed', bytesTransferred: 512, percent: 6, error: 'Disconnected' },
    1700000202000
  );
  assert.equal(failedUp.file_name, 'archive.bin');
  assert.equal(failedUp.file_size, 8192);
  assert.equal(failedUp.started_at, 1700000200000);
  assert.equal(failedUp.stage_label, 'Encrypting');
  assert.equal(failedUp.error, 'Disconnected');

  const transferSrc = fs.readFileSync(
    path.join(import.meta.dirname, '../src/context/TransferContext.tsx'),
    'utf8'
  );
  assert.match(transferSrc, /localDownloadsRef/);
  assert.match(transferSrc, /localUploadsRef/);
});

test('Env-locked storage quota disables controls and Nodes separates ban success notice from errors (AUD-044, AUD-045)', () => {
  assert.equal(isQuotaEnvLocked([]), false);
  assert.equal(isQuotaEnvLocked(['bootstrap_pool_basis_points']), false);
  assert.equal(isQuotaEnvLocked(['max_capacity_gb']), true);
  assert.equal(isQuotaEnvLocked(['offered_storage_gb']), true);

  assert.deepEqual(resolvePeerBanBanner({ notice: 'Peer banned (restart required)', error: null }), {
    kind: 'notice',
    role: 'status',
    text: 'Peer banned (restart required)',
  });
  assert.deepEqual(resolvePeerBanBanner({ notice: null, error: 'Request failed' }), {
    kind: 'error',
    role: 'alert',
    text: 'Request failed',
  });
  assert.equal(resolvePeerBanBanner({ notice: null, error: null }), null);

  const settingsSrc = fs.readFileSync(
    path.join(import.meta.dirname, '../src/components/settings/GeneralSettingsTab.tsx'),
    'utf8'
  );
  assert.match(settingsSrc, /const quotaLocked =/);
  assert.match(settingsSrc, /disabled=\{quotaLocked\}/);

  const nodesSrc = fs.readFileSync(
    path.join(import.meta.dirname, '../src/components/Nodes.tsx'),
    'utf8'
  );
  assert.match(nodesSrc, /setBanActionNotice\(res\.message\)/);
  assert.doesNotMatch(nodesSrc, /if \(res\?\.message\)\s*\{\s*setBanActionError/);
});
