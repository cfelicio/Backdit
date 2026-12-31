// Shared pure state helpers for App auth/transfer gating, Settings quota/save state,
// and Errors & Integrity fetch state.

export const MAX_QUOTA_GB = 1000000;

export function shouldMountTransferProvider({
  needsAuth,
  ready,
  initialized,
}: {
  needsAuth: boolean;
  ready: boolean;
  initialized: boolean | null;
}): boolean {
  return !needsAuth && Boolean(ready) && initialized === true;
}

export function validateQuotaInput(value: string): boolean {
  const trimmed = String(value ?? '').trim();
  if (!/^\d+$/.test(trimmed)) return false;
  const num = parseInt(trimmed, 10);
  return Number.isSafeInteger(num) && num >= 1 && num <= MAX_QUOTA_GB;
}

export function resolveQuotaInputOnStatusPoll({
  currentInput,
  quotaDirty,
  statusQuotaBytes,
}: {
  currentInput: string;
  quotaDirty: boolean;
  statusQuotaBytes?: number;
}): string {
  if (quotaDirty) {
    return currentInput;
  }
  if (typeof statusQuotaBytes !== 'number' || !Number.isFinite(statusQuotaBytes)) {
    return currentInput;
  }
  const currentQuotaGB = Math.round(statusQuotaBytes / (1024 * 1024 * 1024));
  return String(currentQuotaGB || 10);
}

export function resolveErrorsPageState({
  loading,
  fetchError,
  activeIssueCount,
  expiringHostsCount = 0,
}: {
  loading: boolean;
  fetchError: string | null;
  activeIssueCount: number;
  expiringHostsCount?: number;
}): 'error' | 'loading' | 'issues' | 'expiring_warning' | 'healthy' {
  if (fetchError) return 'error';
  if (loading) return 'loading';
  if (activeIssueCount > 0) return 'issues';
  if (expiringHostsCount > 0) return 'expiring_warning';
  return 'healthy';
}

export function resolveSettingsSaveLabel({
  saving,
  configLoading,
  configLoadError,
  isDirty,
}: {
  saving: boolean;
  configLoading: boolean;
  configLoadError: string | null;
  isDirty: boolean;
}): string {
  if (saving) return 'SAVING CONFIGURATION...';
  if (configLoadError) return 'CONFIGURATION UNAVAILABLE';
  if (configLoading) return 'LOADING CONFIGURATION...';
  if (isDirty) return 'SAVE CONFIGURATION CHANGES';
  return 'ALL SETTINGS SAVED';
}

export function isQuotaEnvLocked(envLockedFields: string[] | null | undefined): boolean {
  if (!Array.isArray(envLockedFields)) return false;
  return (
    envLockedFields.includes('max_capacity_gb') ||
    envLockedFields.includes('offered_storage_gb')
  );
}

export interface CompletedTransferHistoryExisting {
  id: string;
  file_id?: string | null;
  direction?: 'upload' | 'download';
  file_name?: string;
  file_size?: number;
  started_at?: number;
  destination?: string;
  stage_label?: string | null;
}

export interface CompletedTransferHistoryUpdate {
  id: string;
  fileId?: string | null;
  direction?: 'upload' | 'download';
  status: 'completed' | 'failed';
  totalBytes?: number;
  bytesTransferred?: number;
  percent?: number;
  error?: string | null;
  stageLabel?: string | null;
}

export function buildCompletedTransferHistoryItem(
  existing: CompletedTransferHistoryExisting | null | undefined,
  update: CompletedTransferHistoryUpdate,
  nowMs: number
) {
  const direction = update.direction || existing?.direction || 'upload';
  const totalSize =
    (update.totalBytes ?? 0) > 0
      ? (update.totalBytes ?? 0)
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
    error:
      status === 'failed'
        ? (update.error ?? (direction === 'download' ? 'Download failed' : 'Upload failed'))
        : null,
    has_retained_source: false,
    destination: existing?.destination,
    stage_label:
      update.stageLabel !== undefined ? update.stageLabel : (existing?.stage_label ?? null),
  };
}

export function resolvePeerBanBanner({
  notice,
  error,
}: {
  notice: string | null;
  error: string | null;
}): { kind: 'error' | 'notice'; role: 'alert' | 'status'; text: string } | null {
  if (error) return { kind: 'error', role: 'alert', text: error };
  if (notice) return { kind: 'notice', role: 'status', text: notice };
  return null;
}
