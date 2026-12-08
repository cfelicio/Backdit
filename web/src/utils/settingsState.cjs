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

function isQuotaEnvLocked(envLockedFields) {
  if (!Array.isArray(envLockedFields)) return false;
  return (
    envLockedFields.includes('max_capacity_gb') ||
    envLockedFields.includes('offered_storage_gb')
  );
}

function buildCompletedTransferHistoryItem(existing, update, nowMs) {
  const direction = update.direction || existing?.direction || 'upload';
  const totalSize =
    update.totalBytes > 0
      ? update.totalBytes
      : (existing?.file_size ?? update.bytesTransferred ?? 0);
  const status = update.status;
  return {
    id: existing?.id ?? update.id,
    file_id: update.fileId ?? existing?.file_id ?? null,
    direction,
    status,
    file_name: existing?.file_name ?? (direction === 'download' ? 'Download' : 'Upload'),
    file_size: totalSize,
    bytes_transferred: status === 'completed' ? totalSize : (update.bytesTransferred ?? 0),
    percent_complete: status === 'completed' ? 100 : (update.percent ?? 0),
    eta_seconds: null,
    speed_bps: 0,
    started_at: existing?.started_at ?? nowMs,
    completed_at: nowMs,
    error: status === 'failed' ? (update.error ?? (direction === 'download' ? 'Download failed' : 'Upload failed')) : null,
    has_retained_source: false,
    destination: existing?.destination,
    stage_label: update.stageLabel !== undefined ? update.stageLabel : (existing?.stage_label ?? null),
  };
}

function resolvePeerBanBanner({ notice, error }) {
  if (error) return { kind: 'error', role: 'alert', text: error };
  if (notice) return { kind: 'notice', role: 'status', text: notice };
  return null;
}

module.exports = {
  MAX_QUOTA_GB,
  shouldMountTransferProvider,
  validateQuotaInput,
  resolveQuotaInputOnStatusPoll,
  resolveErrorsPageState,
  resolveSettingsSaveLabel,
  isQuotaEnvLocked,
  buildCompletedTransferHistoryItem,
  resolvePeerBanBanner,
};
