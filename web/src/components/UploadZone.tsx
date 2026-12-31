import { useState } from 'react';
import { api, normalizeApiError } from '../hooks/api';
import { useStatus } from '../hooks/useApi';
import { useTransfers } from '../context/TransferContext';
import { FolderPickerModal } from './FolderPickerModal';
import { InfoTooltip } from './InfoTooltip';
import { LocalBackupCard } from './upload/LocalBackupCard';
import { formatBytes } from '../utils/transferMath';
import { formatSmoothedEta, formatTransferRate } from '../utils/transferSpeed';

export function UploadZone() {
  const [localPath, setLocalPath] = useState('');
  const [localPickerOpen, setLocalPickerOpen] = useState(false);
  const [localSubmitting, setLocalSubmitting] = useState(false);
  const [localNotice, setLocalNotice] = useState<string | null>(null);
  const [localSkipped, setLocalSkipped] = useState<{ count: number; items: string[] } | null>(null);
  const [localError, setLocalError] = useState<string | null>(null);
  const [resumingIds, setResumingIds] = useState<Set<string>>(() => new Set());
  const [cancellingIds, setCancellingIds] = useState<Set<string>>(() => new Set());
  const [transferActionErrors, setTransferActionErrors] = useState<Record<string, string>>({});
  const { transfers, resumeTransfer, cancelTransfer, dismissTransfer } = useTransfers();
  const { status } = useStatus(10000);
  const immediateCapacityBytes = status?.estimated_immediate_upload_bytes;
  const immediateCapacityHosts = status?.estimated_immediate_upload_hosts ?? 0;
  const offeredQuotaGib = status?.storage_quota_bytes
    ? Math.round(status.storage_quota_bytes / (1024 * 1024 * 1024))
    : 0;

  const handleLocalBackup = async () => {
    const trimmed = localPath.trim();
    if (!trimmed) {
      setLocalError('Enter or browse a local file or folder path first.');
      return;
    }
    setLocalSubmitting(true);
    setLocalNotice(null);
    setLocalSkipped(null);
    setLocalError(null);
    try {
      const res = await api.uploadLocal({ path: trimmed });
      setLocalNotice(
        `${res.message} Progress updates below automatically even if you switch tabs or close this browser.`
      );
      const skippedCount = res.skipped_count ?? res.skipped?.length ?? 0;
      if (skippedCount > 0) {
        setLocalSkipped({
          count: skippedCount,
          items: Array.isArray(res.skipped) ? res.skipped : [],
        });
      }
    } catch (err) {
      const norm = normalizeApiError(err);
      setLocalError(norm.message);
    } finally {
      setLocalSubmitting(false);
    }
  };

  const handleResumeUpload = async (id: string) => {
    if (resumingIds.has(id) || cancellingIds.has(id)) return;
    setResumingIds((prev) => new Set(prev).add(id));
    setTransferActionErrors((prev) => ({ ...prev, [id]: '' }));
    try {
      await resumeTransfer(id);
    } catch (err) {
      setTransferActionErrors((prev) => ({
        ...prev,
        [id]: normalizeApiError(err).message,
      }));
    } finally {
      setResumingIds((prev) => {
        const next = new Set(prev);
        next.delete(id);
        return next;
      });
    }
  };

  const handleCancelUpload = async (id: string) => {
    if (cancellingIds.has(id) || resumingIds.has(id)) return;
    setCancellingIds((prev) => new Set(prev).add(id));
    setTransferActionErrors((prev) => ({ ...prev, [id]: '' }));
    try {
      await cancelTransfer(id);
    } catch (err) {
      setTransferActionErrors((prev) => ({
        ...prev,
        [id]: normalizeApiError(err).message,
      }));
    } finally {
      setCancellingIds((prev) => {
        const next = new Set(prev);
        next.delete(id);
        return next;
      });
    }
  };

  const recentUploads = transfers.filter((t) => t.direction === 'upload');

  return (
    <div className="space-y-6">
      <div>
        <h1>Backup</h1>
        <p className="text-secondary mt-1">
          Back up any local file or folder straight from disk to your encrypted P2P network.
        </p>
        {immediateCapacityBytes != null && (
          <p className="text-xs text-[var(--text-muted)] mt-2 leading-relaxed">
            {immediateCapacityBytes === 0 && (immediateCapacityHosts ?? 0) < 14 ? (
              <>
                Estimated immediate capacity: ~0 B ({immediateCapacityHosts ?? 0} of 14 hosts have
                credit or open trial capacity). Keep your node online so peers store data with you
                and earn credit against your {offeredQuotaGib} GiB quota.
              </>
            ) : (
              <>
                Estimated immediate capacity: ~{formatBytes(immediateCapacityBytes)} across{' '}
                {immediateCapacityHosts} host{immediateCapacityHosts === 1 ? '' : 's'}. Keeping
                your node online grows this automatically as peers use your offered{' '}
                {offeredQuotaGib} GiB quota.
              </>
            )}
            <span className="inline-flex align-middle ml-1">
              <InfoTooltip
                label="Immediate upload capacity"
                text="Polled every 10s from live connected peers, 64 MiB open trial pools, and earned bilateral GiB-hour credit across the 14-host RS (8+6) requirement."
              />
            </span>
          </p>
        )}
      </div>

      <LocalBackupCard
        localPath={localPath}
        setLocalPath={setLocalPath}
        localSubmitting={localSubmitting}
        localNotice={localNotice}
        localSkipped={localSkipped}
        localError={localError}
        onOpenPicker={() => setLocalPickerOpen(true)}
        onStartBackup={handleLocalBackup}
      />

      {recentUploads.length > 0 && (
        <div className="card space-y-3">
          <div className="flex items-center justify-between">
            <span className="card-title">Backup Transfers</span>
            <span className="text-xs text-[var(--text-muted)] mono">
              {recentUploads.length} total
            </span>
          </div>
          <ul className="space-y-3">
            {recentUploads.map((item) => (
              <li
                key={item.id}
                className="p-3.5 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)] space-y-2"
              >
                <div className="flex items-center justify-between gap-3">
                  <div className="min-w-0">
                    <div className="text-sm font-medium text-[var(--text-primary)] truncate">
                      {item.file_name}
                    </div>
                    <div className="text-xs text-[var(--text-muted)] mono mt-0.5">
                      {formatBytes(item.bytes_transferred)} / {formatBytes(item.file_size)}
                      {item.status === 'in_progress' && item.speed_bps ? ` · ${formatTransferRate(item.speed_bps)}` : ''}
                      {item.status === 'in_progress' && item.eta_seconds ? ` · ETA ${formatSmoothedEta(item.eta_seconds)}` : ''}
                    </div>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    {item.status === 'paused' && item.has_retained_source && (
                      <button
                        type="button"
                        onClick={() => void handleResumeUpload(item.id)}
                        disabled={resumingIds.has(item.id) || cancellingIds.has(item.id)}
                        className="btn btn-secondary px-2.5 py-1 text-xs"
                      >
                        {resumingIds.has(item.id) ? 'Resuming…' : 'Resume'}
                      </button>
                    )}
                    {item.status === 'paused' && !item.has_retained_source && (
                      <span className="text-[11px] text-[var(--text-muted)]">Source unavailable</span>
                    )}
                    {(item.status === 'paused' || item.status === 'in_progress') && (
                      <button
                        type="button"
                        onClick={() => void handleCancelUpload(item.id)}
                        disabled={cancellingIds.has(item.id) || resumingIds.has(item.id)}
                        className="btn btn-ghost px-2.5 py-1 text-xs text-[var(--accent-danger)]"
                      >
                        {cancellingIds.has(item.id) ? 'Cancelling…' : 'Cancel'}
                      </button>
                    )}
                    {(item.status === 'completed' || item.status === 'failed') && (
                      <button
                        type="button"
                        onClick={() => void dismissTransfer(item.id)}
                        aria-label={`Dismiss transfer for ${item.file_name}`}
                        className="btn btn-ghost p-1 text-xs text-[var(--text-muted)] hover:text-[var(--accent-danger)]"
                      >
                        ✕
                      </button>
                    )}
                    <span
                      className={`badge ${
                        item.status === 'completed'
                          ? 'badge-success'
                          : item.status === 'failed'
                            ? 'badge-danger'
                            : 'badge-info'
                      }`}
                    >
                      {item.status === 'completed'
                        ? 'Protected'
                        : item.status === 'failed'
                          ? 'Failed'
                          : item.status === 'paused'
                            ? 'Paused'
                            : `${Math.round(item.percent_complete)}%`}
                    </span>
                  </div>
                </div>
                {item.status === 'in_progress' && (
                  <div className="progress-bar">
                    <div className="progress-fill" style={{ width: `${Math.min(100, item.percent_complete)}%` }} />
                  </div>
                )}
                {transferActionErrors[item.id] ? (
                  <p role="alert" className="text-xs text-[var(--accent-danger)]">
                    {transferActionErrors[item.id]}
                  </p>
                ) : (
                  item.error && <p className="text-xs text-[var(--accent-danger)]">{item.error}</p>
                )}
              </li>
            ))}
          </ul>
        </div>
      )}

      <FolderPickerModal
        open={localPickerOpen}
        title="Select Local File or Folder to Back Up"
        initialPath={localPath || undefined}
        includeFiles={true}
        confirmLabel="Use This Path"
        onSelect={(path) => {
          setLocalPath(path);
          setLocalPickerOpen(false);
          setLocalError(null);
        }}
        onClose={() => setLocalPickerOpen(false)}
      />
    </div>
  );
}
