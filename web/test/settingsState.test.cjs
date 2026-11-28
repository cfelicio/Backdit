const test = require('node:test');
const assert = require('node:assert/strict');

const {
  MAX_QUOTA_GB,
  shouldMountTransferProvider,
  validateQuotaInput,
  resolveQuotaInputOnStatusPoll,
  resolveErrorsPageState,
  resolveSettingsSaveLabel,
} = require('../src/utils/settingsState.cjs');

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
