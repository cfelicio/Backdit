// Shared pure state helpers for App auth/transfer gating, Settings quota/save state,
// and Errors & Integrity fetch state.

const MAX_QUOTA_GB = 1000000;

function shouldMountTransferProvider({ needsAuth, ready, initialized }) {
  return !needsAuth && Boolean(ready) && initialized === true;
}

function validateQuotaInput(value) {
  const trimmed = String(value ?? '').trim();
  if (!/^\d+$/.test(trimmed)) return false;
  const num = parseInt(trimmed, 10);
  return Number.isSafeInteger(num) && num >= 1 && num <= MAX_QUOTA_GB;
}

function resolveQuotaInputOnStatusPoll({ currentInput, quotaDirty, statusQuotaBytes }) {
  if (quotaDirty) {
    return currentInput;
  }
  if (typeof statusQuotaBytes !== 'number' || !Number.isFinite(statusQuotaBytes)) {
    return currentInput;
  }
  const currentQuotaGB = Math.round(statusQuotaBytes / (1024 * 1024 * 1024));
  return String(currentQuotaGB || 10);
}

function resolveErrorsPageState({ loading, fetchError, activeIssueCount }) {
  if (fetchError) return 'error';
  if (loading) return 'loading';
  if (activeIssueCount > 0) return 'issues';
  return 'healthy';
}

function resolveSettingsSaveLabel({ saving, configLoading, configLoadError, isDirty }) {
  if (saving) return 'SAVING CONFIGURATION...';
  if (configLoadError) return 'CONFIGURATION UNAVAILABLE';
  if (configLoading) return 'LOADING CONFIGURATION...';
  if (isDirty) return 'SAVE CONFIGURATION CHANGES';
  return 'ALL SETTINGS SAVED';
}

module.exports = {
  MAX_QUOTA_GB,
  shouldMountTransferProvider,
  validateQuotaInput,
  resolveQuotaInputOnStatusPoll,
  resolveErrorsPageState,
  resolveSettingsSaveLabel,
};
