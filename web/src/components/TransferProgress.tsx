import { useState, useEffect, useRef } from 'react';
import { useTransfers } from '../context/TransferContext';
import { formatBytes } from '../utils/transferMath';
import { formatSmoothedEta, formatTransferRate } from '../utils/transferSpeed';
import { classifyErrorOrigin, getErrorOriginBadgeClass } from '../utils/errors';
import { normalizeApiError } from '../hooks/api';

export function TransferProgress() {
  const { transfers, resumeTransfer, cancelTransfer, dismissTransfer } = useTransfers();
  const hasInProgress = transfers.some((t) => t.status === 'in_progress');
  const [isExpanded, setIsExpanded] = useState(hasInProgress);
  const prevHasInProgressRef = useRef(hasInProgress);
  const [hiddenCompleted, setHiddenCompleted] = useState<Set<string>>(() => new Set());
  const hideTimersRef = useRef<Record<string, number>>({});
  const [resuming, setResuming] = useState<Set<string>>(() => new Set());
  const [cancelling, setCancelling] = useState<Set<string>>(() => new Set());
  const [resumeErrors, setResumeErrors] = useState<Record<string, string>>({});

  useEffect(() => {
    if (hasInProgress && !prevHasInProgressRef.current) {
      setIsExpanded(true);
    }
    prevHasInProgressRef.current = hasInProgress;
  }, [hasInProgress]);

  const handleResume = async (id: string) => {
    if (resuming.has(id)) return;
    setResuming((prev) => new Set(prev).add(id));
    setResumeErrors((prev) => ({ ...prev, [id]: '' }));
    try {
      await resumeTransfer(id);
    } catch (error: unknown) {
      setResumeErrors((prev) => ({
        ...prev,
        [id]: normalizeApiError(error).message,
      }));
    } finally {
      setResuming((prev) => {
        const next = new Set(prev);
        next.delete(id);
        return next;
      });
    }
  };

  const handleCancel = async (id: string) => {
    if (cancelling.has(id)) return;
    setCancelling((prev) => new Set(prev).add(id));
    setResumeErrors((prev) => ({ ...prev, [id]: '' }));
    try {
      await cancelTransfer(id);
    } catch (error: unknown) {
      setResumeErrors((prev) => ({
        ...prev,
        [id]: normalizeApiError(error).message,
      }));
    } finally {
      setCancelling((prev) => {
        const next = new Set(prev);
        next.delete(id);
        return next;
      });
    }
  };

  const handleDismiss = async (id: string) => {
    try {
      await dismissTransfer(id);
    } catch (err) {
      console.warn('Failed to dismiss transfer:', err);
    }
  };

  useEffect(() => {
    for (const t of transfers) {
      if (t.status !== 'completed') continue;
      if (hiddenCompleted.has(t.id)) continue;
      if (hideTimersRef.current[t.id]) continue;

      hideTimersRef.current[t.id] = window.setTimeout(() => {
        setHiddenCompleted((prev) => new Set(prev).add(t.id));
        delete hideTimersRef.current[t.id];
      }, 5000);
    }
  }, [transfers, hiddenCompleted]);

  const visibleTransfers = transfers.filter((t) => {
    if (t.status === 'in_progress' || t.status === 'paused' || t.status === 'failed') return true;
    if (t.status === 'completed') return !hiddenCompleted.has(t.id);
    return false;
  });

  if (visibleTransfers.length === 0) return null;

  const hasUploads = visibleTransfers.some((t) => t.direction === 'upload');
  const headerLabel = `${visibleTransfers.length} Transfer${visibleTransfers.length !== 1 ? 's' : ''}`;

  return (
    <div
      role="region"
      aria-label="Active and recent transfers"
      className="no-print fixed bottom-4 right-4 w-[min(24rem,calc(100vw-2rem))] bg-[var(--bg-surface)] border border-[var(--border-default)] rounded-xl z-50 overflow-hidden"
      style={{ boxShadow: 'var(--shadow-elevated)' }}
    >
      <button
        type="button"
        onClick={() => setIsExpanded(!isExpanded)}
        aria-expanded={isExpanded}
        aria-controls="transfer-list"
        className="w-full flex items-center justify-between px-3.5 py-2.5 bg-[var(--bg-elevated)] hover:opacity-95 transition-opacity"
      >
        <div className="flex items-center gap-2 min-w-0">
          <span className="mono text-[var(--accent-primary)] font-bold" aria-hidden="true">
            {hasUploads ? '↑' : '↓'}
          </span>
          <span className="text-sm font-medium text-[var(--text-primary)] truncate">
            {headerLabel}
          </span>
        </div>
        <span className="text-xs text-[var(--text-muted)] shrink-0 ml-2" aria-hidden="true">
          {isExpanded ? '▼' : '▲'}
        </span>
      </button>

      {isExpanded && (
        <div id="transfer-list" className="border-t border-[var(--border-subtle)] max-h-80 overflow-auto">
          {visibleTransfers.map((transfer) => {
            const classification =
              transfer.status === 'failed'
                ? classifyErrorOrigin(transfer.error ?? 'Transfer failed')
                : null;
            const speedStr =
              transfer.status === 'in_progress' && transfer.speed_bps && transfer.speed_bps > 0
                ? formatTransferRate(transfer.speed_bps)
                : null;
            const etaStr =
              transfer.status === 'in_progress' ? formatSmoothedEta(transfer.eta_seconds) : null;

            return (
              <div
                key={transfer.id}
                className={`p-3 border-b border-[var(--border-subtle)] last:border-b-0 ${
                  transfer.status === 'failed' ? 'bg-[var(--accent-danger)]/5' : ''
                }`}
              >
                <div className="flex items-center justify-between gap-2 mb-1.5">
                  <div className="flex items-center gap-2 min-w-0">
                    <span
                      className={`text-xs mono font-bold ${
                        transfer.direction === 'upload'
                          ? 'text-[var(--accent-primary)]'
                          : 'text-[var(--accent-info)]'
                      }`}
                      aria-hidden="true"
                    >
                      {transfer.direction === 'upload' ? '↑' : '↓'}
                    </span>
                    <span className="text-xs font-medium text-[var(--text-primary)] truncate" title={transfer.file_name}>
                      {transfer.file_name}
                    </span>
                  </div>

                  {transfer.status === 'completed' && (
                    <span className="text-xs mono text-[var(--accent-success)] font-bold" aria-label="Completed">
                      ✓
                    </span>
                  )}

                  {transfer.direction === 'upload' &&
                    (transfer.status === 'paused' || transfer.status === 'in_progress') && (
                      <div className="flex items-center gap-1 shrink-0">
                        {transfer.status === 'paused' && (
                          <button
                            type="button"
                            onClick={() => handleResume(transfer.id)}
                            disabled={resuming.has(transfer.id) || cancelling.has(transfer.id)}
                            className="btn btn-ghost px-2 py-0.5 text-xs text-[var(--accent-primary)]"
                          >
                            {resuming.has(transfer.id) ? 'Resuming…' : 'Resume'}
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => handleCancel(transfer.id)}
                          disabled={cancelling.has(transfer.id) || resuming.has(transfer.id)}
                          aria-label={`Cancel transfer for ${transfer.file_name}`}
                          className="btn btn-ghost px-2 py-0.5 text-xs text-[var(--accent-danger)]"
                        >
                          {cancelling.has(transfer.id) ? 'Cancelling…' : 'Cancel'}
                        </button>
                      </div>
                    )}

                  {(transfer.status === 'failed' || transfer.status === 'completed') && (
                    <button
                      type="button"
                      onClick={() => handleDismiss(transfer.id)}
                      aria-label={`Dismiss transfer for ${transfer.file_name}`}
                      className="btn btn-ghost p-1 text-[var(--text-muted)] hover:text-[var(--accent-danger)] text-xs"
                    >
                      ✕
                    </button>
                  )}
                </div>

                {transfer.stage_label && transfer.status === 'in_progress' && (
                  <p className="text-[11px] text-[var(--accent-info)] mb-1.5">{transfer.stage_label}</p>
                )}

                {resumeErrors[transfer.id] && (
                  <p role="alert" className="text-xs text-[var(--accent-danger)] mb-1.5">
                    {resumeErrors[transfer.id]}
                  </p>
                )}

                {transfer.status === 'paused' && (
                  <div className="mb-1.5 space-y-0.5">
                    {transfer.error && (
                      <p className="text-xs text-[var(--accent-warning,var(--text-secondary))] break-words">
                        {transfer.error}
                      </p>
                    )}
                    <p className="text-[11px] text-[var(--text-muted)]">
                      {transfer.has_retained_source === false
                        ? 'Re-select the original source file to resume.'
                        : 'Source retained for resume or cancel.'}
                    </p>
                  </div>
                )}

                <div
                  role="progressbar"
                  aria-valuenow={Math.round(
                    transfer.status === 'completed' ? 100 : transfer.percent_complete
                  )}
                  aria-valuemin={0}
                  aria-valuemax={100}
                  aria-label={`Progress for ${transfer.file_name}`}
                  className="progress-bar mb-1.5"
                >
                  <div
                    className={`progress-fill ${
                      transfer.status === 'failed' ? 'danger' : ''
                    }`}
                    style={{
                      width: `${Math.min(
                        100,
                        transfer.status === 'completed' ? 100 : transfer.percent_complete
                      )}%`,
                    }}
                  />
                </div>

                <div className="flex items-center justify-between gap-2 text-[11px] text-[var(--text-secondary)] mono">
                  <span>
                    {(transfer.status === 'completed' ? 100 : transfer.percent_complete).toFixed(1)}%
                    {speedStr ? ` · ${speedStr}` : ''}
                  </span>
                  <span>
                    {formatBytes(transfer.bytes_transferred)} / {formatBytes(transfer.file_size)}
                  </span>
                  {etaStr && <span>ETA {etaStr}</span>}
                </div>

                {transfer.status === 'failed' && classification && (
                  <div className="mt-2 space-y-1" role="alert">
                    <span className={`badge ${getErrorOriginBadgeClass(classification.origin)}`}>
                      {classification.label}
                    </span>
                    {transfer.error && (
                      <p className="text-xs text-[var(--accent-danger)] break-words">
                        {transfer.error}
                      </p>
                    )}
                    <p className="text-[11px] text-[var(--text-muted)]">{classification.hint}</p>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
