import { useState, useEffect, useCallback } from 'react';
import { useErrors } from '../hooks/errors';
import {
  api,
  type IntegrityResponse,
  type DaemonIncident,
} from '../hooks/api';
import {
  classifyErrorOrigin,
  getErrorOriginBadgeClass,
  normalizeApiError,
} from '../utils/errors';
import { formatBytes } from '../utils/transferMath';
import { resolveErrorsPageState } from '../utils/settingsState';

interface TransferInfo {
  id: string;
  file_id: string | null;
  direction: 'upload' | 'download';
  status: 'in_progress' | 'paused' | 'completed' | 'failed';
  file_name: string;
  file_size: number;
  bytes_transferred: number;
  percent_complete: number;
  chunks_completed: number;
  total_chunks: number;
  eta_seconds: number | null;
  started_at: number;
  error: string | null;
}

function formatTimestamp(timestampMs: number): string {
  const date = new Date(timestampMs);
  return date.toLocaleString('en-US', {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

function formatRiskTierLabel(riskLevel: string): string {
  switch (riskLevel) {
    case 'Tenured':
      return 'Trusted';
    case 'Intern':
      return 'New Host';
    case 'Suspect':
      return 'Degraded';
    case 'Client':
      return 'Peer Client';
    default:
      return riskLevel || 'Trusted';
  }
}

function formatPeerShort(peerId: string): string {
  if (peerId.length <= 18) return peerId;
  return `${peerId.slice(0, 10)}…${peerId.slice(-6)}`;
}

function formatDueEta(dueAtSec: number): string {
  const nowSec = Math.floor(Date.now() / 1000);
  const delta = dueAtSec - nowSec;
  if (delta <= 5) return 'due now';
  if (delta < 60) return `in ${delta}s`;
  if (delta < 3600) return `in ${Math.ceil(delta / 60)}m`;
  return `in ${(delta / 3600).toFixed(1)}h`;
}

function getSeverityIcon(severity: 'error' | 'warning' | 'info'): string {
  switch (severity) {
    case 'error':
      return '✕';
    case 'warning':
      return '⚠';
    case 'info':
      return 'ℹ';
  }
}

function getSeverityClass(severity: 'error' | 'warning' | 'info'): string {
  switch (severity) {
    case 'error':
      return 'badge-danger';
    case 'warning':
      return 'badge-warning';
    case 'info':
      return 'badge-info';
  }
}

function getIncidentKindLabel(kind: DaemonIncident['kind']): string {
  switch (kind) {
    case 'audit_failed':
      return 'Audit Failed';
    case 'peer_banned':
      return 'Peer Banned';
    case 'repair_completed':
      return 'Auto-Heal';
    case 'repair_failed':
      return 'Repair Retry';
    case 'capsule_warning':
      return 'Recovery Capsule';
  }
}

export function Errors() {
  const { errors, dismissError, clearAll } = useErrors();
  const [failedTransfers, setFailedTransfers] = useState<TransferInfo[]>([]);
  const [integrity, setIntegrity] = useState<IntegrityResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [fetchError, setFetchError] = useState<string | null>(null);
  const [busyFileIds, setBusyFileIds] = useState<Record<string, 'audit' | 'repair'>>({});
  const [actionNotice, setActionNotice] = useState<string | null>(null);

  const fetchAll = useCallback(async () => {
    const [transfersRes, integrityRes] = await Promise.allSettled([
      api.getTransfers<TransferInfo[]>(),
      api.getIntegrity(),
    ]);

    if (transfersRes.status === 'fulfilled' && Array.isArray(transfersRes.value)) {
      setFailedTransfers(transfersRes.value.filter((t) => t.status === 'failed'));
    }
    if (integrityRes.status === 'fulfilled' && integrityRes.value) {
      setIntegrity(integrityRes.value);
      setFetchError(null);
    } else if (integrityRes.status === 'rejected') {
      const norm = normalizeApiError(integrityRes.reason);
      setFetchError(`${classifyErrorOrigin(norm).label}: ${norm.message}`);
    }
    setLoading(false);
  }, []);

  useEffect(() => {
    fetchAll();
    const interval = setInterval(fetchAll, 5000);
    return () => clearInterval(interval);
  }, [fetchAll]);

  const dismissFailedTransfer = async (id: string) => {
    try {
      await api.deleteTransfer(id);
      setFailedTransfers((prev) => prev.filter((t) => t.id !== id));
    } catch {
      // Silently ignore - daemon may not be running
    }
  };

  const clearFailedTransfers = async () => {
    await Promise.all(failedTransfers.map((t) => api.deleteTransfer(t.id).catch(() => null)));
    setFailedTransfers([]);
  };

  const handleClearEvents = async () => {
    try {
      await api.clearIntegrityEvents();
      setIntegrity((prev) => (prev ? { ...prev, recent_events: [] } : prev));
    } catch {
      // Silently ignore
    }
  };

  const handleVerifyFile = async (fileId: string, fileName: string) => {
    setBusyFileIds((prev) => ({ ...prev, [fileId]: 'audit' }));
    setActionNotice(null);
    try {
      const res = await api.auditFile(fileId);
      setActionNotice(
        `Verified ${fileName}: ${res.placements_passed}/${res.placements_audited} shard placements passed.`
      );
      await fetchAll();
    } catch (err) {
      setActionNotice(err instanceof Error ? err.message : `Verification failed for ${fileName}`);
    } finally {
      setBusyFileIds((prev) => {
        const next = { ...prev };
        delete next[fileId];
        return next;
      });
    }
  };

  const handleRepairFile = async (fileId: string, fileName: string) => {
    setBusyFileIds((prev) => ({ ...prev, [fileId]: 'repair' }));
    setActionNotice(null);
    try {
      const res = await api.repairFile(fileId);
      setActionNotice(
        `Repaired ${fileName}: regenerated ${res.shards_regenerated} shard(s) across ${res.chunks_repaired} chunk(s).`
      );
      await fetchAll();
    } catch (err) {
      setActionNotice(err instanceof Error ? err.message : `Repair failed for ${fileName}`);
    } finally {
      setBusyFileIds((prev) => {
        const next = { ...prev };
        delete next[fileId];
        return next;
      });
    }
  };

  const degradedFiles = integrity?.degraded_files ?? [];
  const activeRepairs = integrity?.active_repairs ?? [];
  const recentRepairs = integrity?.recent_repairs ?? [];
  const problemPeers = integrity?.problem_peers ?? [];
  const expiringHosts = integrity?.expiring_hosts ?? [];
  const recentEvents = integrity?.recent_events ?? [];

  const degradedFileIds = new Set(degradedFiles.map((f) => f.file_id));
  const untrackedActiveRepairs = activeRepairs.filter((r) => !degradedFileIds.has(r.file_id)).length;
  const activeIssueCount =
    errors.length + failedTransfers.length + degradedFiles.length + untrackedActiveRepairs;
  const pageState = resolveErrorsPageState({
    loading,
    fetchError,
    activeIssueCount,
    expiringHostsCount: expiringHosts.length,
  });

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1>Errors & Integrity</h1>
          <p className="text-secondary mt-1">
            {pageState === 'error'
              ? 'Unable to reach daemon integrity telemetry'
              : pageState === 'loading'
                ? 'Loading integrity status...'
                : pageState === 'expiring_warning'
                  ? `${expiringHosts.length} host${expiringHosts.length === 1 ? '' : 's'} may soon delete unreciprocated starter pieces`
                  : activeIssueCount === 0
                    ? 'All backups healthy · automatic shard integrity monitoring active'
                    : `${activeIssueCount} active issue${activeIssueCount !== 1 ? 's' : ''} requiring attention or repair`}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {failedTransfers.length > 0 && (
            <button type="button" onClick={clearFailedTransfers} className="btn btn-secondary">
              Clear Failed Transfers
            </button>
          )}
          {errors.length > 0 && (
            <button type="button" onClick={clearAll} className="btn btn-secondary">
              Clear Session Alerts
            </button>
          )}
        </div>
      </div>

      {actionNotice && (
        <div className="card p-3 text-sm bg-[var(--bg-secondary)] border border-[var(--border-default)] flex items-center justify-between gap-3">
          <span>{actionNotice}</span>
          <button
            type="button"
            onClick={() => setActionNotice(null)}
            className="btn btn-ghost px-2 py-1 text-xs"
            aria-label="Dismiss notice"
          >
            ✕
          </button>
        </div>
      )}

      {/* Active Status / Calm Healthy Card */}
      <div className="card">
        {pageState === 'error' ? (
          <div role="alert" className="py-10 text-center space-y-3">
            <div className="w-11 h-11 rounded-full bg-[var(--accent-danger)]/15 text-[var(--accent-danger)] flex items-center justify-center text-xl mx-auto">
              !
            </div>
            <h3 className="text-[var(--accent-danger)] font-semibold">Integrity Status Unavailable</h3>
            <p className="text-sm text-[var(--text-secondary)] max-w-md mx-auto">
              {fetchError}
            </p>
            <button type="button" onClick={fetchAll} className="btn btn-secondary">
              Retry
            </button>
          </div>
        ) : pageState === 'loading' ? (
          <div className="py-10 text-center text-sm text-[var(--text-secondary)]">
            Checking shard integrity and active transfers...
          </div>
        ) : pageState === 'expiring_warning' ? (
          <div className="py-8 text-center space-y-2">
            <div className="w-11 h-11 rounded-full bg-[var(--accent-warning)]/15 text-[var(--accent-warning)] flex items-center justify-center text-xl mx-auto">
              ⚠
            </div>
            <h3 className="text-[var(--accent-warning)] font-semibold">Starter Pieces Expiring Soon</h3>
            <p className="text-sm text-[var(--text-secondary)] max-w-lg mx-auto">
              No degraded files, queued repairs, or failed transfers right now, but {expiringHosts.length}{' '}
              host{expiringHosts.length === 1 ? '' : 's'} below may soon delete unreciprocated pieces.
            </p>
          </div>
        ) : activeIssueCount === 0 ? (
          <div className="py-10 text-center space-y-2">
            <div className="w-11 h-11 rounded-full bg-[var(--accent-primary-tint)] text-[var(--accent-primary)] flex items-center justify-center text-xl mx-auto">
              ✓
            </div>
            <h3 className="text-[var(--text-primary)] font-semibold">System Healthy</h3>
            <p className="text-sm text-[var(--text-secondary)]">
              No degraded files, queued repairs, or failed transfers right now
            </p>
          </div>
        ) : (
          <div className="space-y-4">
            {/* Active Degraded Files */}
            {degradedFiles.length > 0 && (
              <div className="space-y-2">
                <div className="card-title">DEGRADED FILES ({degradedFiles.length})</div>
                {degradedFiles.map((file) => {
                  const busy = busyFileIds[file.file_id];
                  const isCritical = file.health_status === 'critical';
                  return (
                    <div
                      key={file.file_id}
                      className="flex flex-wrap items-center justify-between gap-3 p-4 bg-[var(--bg-secondary)] rounded"
                    >
                      <div className="min-w-0 flex-1 space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className={`badge ${isCritical ? 'badge-danger' : 'badge-warning'}`}>
                            {isCritical ? 'Critical' : 'Degraded'} ({file.healthy_shards}/{file.total_shards})
                          </span>
                          <span className="text-sm font-medium truncate">{file.file_name}</span>
                          <span className="text-xs mono text-muted">{formatBytes(file.size_bytes)}</span>
                        </div>
                        {file.reason && (
                          <p className="text-xs text-[var(--text-secondary)]">{file.reason}</p>
                        )}
                      </div>
                      <div className="flex items-center gap-2 shrink-0">
                        <button
                          type="button"
                          disabled={Boolean(busy)}
                          onClick={() => handleVerifyFile(file.file_id, file.file_name)}
                          className="btn btn-secondary text-xs py-1.5 px-3"
                        >
                          {busy === 'audit' ? 'Verifying…' : 'Verify'}
                        </button>
                        <button
                          type="button"
                          disabled={Boolean(busy)}
                          onClick={() => handleRepairFile(file.file_id, file.file_name)}
                          className="btn btn-primary text-xs py-1.5 px-3"
                        >
                          {busy === 'repair' ? 'Repairing…' : 'Repair Now'}
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}

            {/* Queued Stripe Repairs */}
            {activeRepairs.length > 0 && (
              <div className="space-y-2">
                <div className="card-title">QUEUED AUTOMATIC REPAIRS ({activeRepairs.length})</div>
                {activeRepairs.map((job) => (
                  <div
                    key={`${job.file_id}-${job.stripe}`}
                    className="flex flex-wrap items-center justify-between gap-3 p-3 bg-[var(--bg-secondary)] rounded text-sm"
                  >
                    <div className="flex flex-wrap items-center gap-2 min-w-0">
                      <span
                        className={`badge ${
                          job.condition === 'critical' || job.condition === 'urgent'
                            ? 'badge-danger'
                            : job.condition === 'queued'
                              ? 'badge-info'
                              : 'badge-warning'
                        }`}
                      >
                        {job.condition}
                      </span>
                      <span className="font-medium truncate">{job.file_name ?? job.file_id}</span>
                      <span className="text-xs mono text-muted">stripe {job.stripe}</span>
                    </div>
                    <div className="flex flex-wrap items-center gap-3 text-xs mono text-muted">
                      <span>next run {formatDueEta(Math.max(job.due_at, job.retry_at))}</span>
                      {job.failed_attempts > 0 && (
                        <span className="text-[var(--accent-warning)]">
                          {job.failed_attempts} retry attempt{job.failed_attempts === 1 ? '' : 's'}
                        </span>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}

            {/* Failed transfers from backend */}
            {failedTransfers.length > 0 && (
              <div className="space-y-2">
                <div className="card-title">FAILED TRANSFERS ({failedTransfers.length})</div>
                {failedTransfers.map((transfer, index) => {
                  const classification = classifyErrorOrigin(transfer.error ?? 'Transfer failed');
                  return (
                    <div
                      key={`transfer-${transfer.id}`}
                      className="flex items-start gap-3 sm:gap-4 p-4 bg-[var(--bg-secondary)] rounded fade-in"
                      style={{ animationDelay: `${index * 50}ms` }}
                    >
                      <span className="badge badge-danger shrink-0">
                        {transfer.direction === 'upload' ? '↑' : '↓'}
                      </span>
                      <div className="flex-1 min-w-0 space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <p className="text-sm break-words">
                            <span className="font-medium">
                              {transfer.direction === 'upload' ? 'Upload' : 'Download'} failed:
                            </span>{' '}
                            {transfer.file_name}
                          </p>
                          <span className={`badge ${getErrorOriginBadgeClass(classification.origin)}`}>
                            {classification.label}
                          </span>
                        </div>
                        {transfer.error && (
                          <p className="text-sm text-[var(--accent-danger)] break-words">
                            {transfer.error}
                          </p>
                        )}
                        <p className="text-xs text-muted">{classification.hint}</p>
                        <div className="flex flex-wrap items-center gap-3 pt-1 text-xs text-muted">
                          <span className="mono">{formatTimestamp(transfer.started_at * 1000)}</span>
                          <span className="mono">Daemon Transfer</span>
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() => dismissFailedTransfer(transfer.id)}
                        className="btn btn-ghost p-2 text-muted hover:text-[var(--accent-danger)] shrink-0"
                        title="Dismiss"
                        aria-label={`Dismiss failed transfer ${transfer.file_name}`}
                      >
                        ✕
                      </button>
                    </div>
                  );
                })}
              </div>
            )}

            {/* Context errors (from useErrors hook) */}
            {errors.length > 0 && (
              <div className="space-y-2">
                <div className="card-title">SESSION ALERTS ({errors.length})</div>
                {errors.map((error, index) => {
                  const classification = classifyErrorOrigin(error.message);
                  return (
                    <div
                      key={error.id}
                      className="flex items-start gap-3 sm:gap-4 p-4 bg-[var(--bg-secondary)] rounded fade-in"
                      style={{ animationDelay: `${(failedTransfers.length + index) * 50}ms` }}
                    >
                      <span className={`badge shrink-0 ${getSeverityClass(error.severity)}`}>
                        {getSeverityIcon(error.severity)}
                      </span>
                      <div className="flex-1 min-w-0 space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className={`badge ${getErrorOriginBadgeClass(classification.origin)}`}>
                            {classification.label}
                          </span>
                          {error.source && <span className="text-xs mono text-muted">{error.source}</span>}
                        </div>
                        <p className="text-sm break-words">{error.message}</p>
                        <p className="text-xs text-muted">{classification.hint}</p>
                        <div className="flex items-center gap-3 pt-1 text-xs text-muted">
                          <span className="mono">{formatTimestamp(error.timestamp)}</span>
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() => dismissError(error.id)}
                        className="btn btn-ghost p-2 text-muted hover:text-[var(--accent-danger)] shrink-0"
                        title="Dismiss"
                        aria-label="Dismiss error"
                      >
                        ✕
                      </button>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        )}
      </div>

      {/* Hosts About to Expire Our Starter Pieces */}
      {expiringHosts.length > 0 && (
        <div className="card space-y-3">
          <div className="card-title">HOSTS THAT MAY SOON DELETE YOUR PIECES ({expiringHosts.length})</div>
          <p className="text-sm text-secondary">
            These hosts keep pieces of your backups, but your node stores nothing for them. Hosts delete such
            pieces after about 60 days, or 30 when they run short of space. Offer storage space and keep this node online and reachable so they can
            store data with you, or ask the host to add you as a trusted account.
          </p>
          <div className="space-y-2">
            {expiringHosts.map((host) => (
              <div
                key={host.account_id}
                className="flex flex-wrap items-center justify-between gap-3 p-3 bg-[var(--bg-secondary)] rounded text-sm"
              >
                <span className="mono text-xs" title={host.account_id}>
                  {formatPeerShort(host.account_id)}
                </span>
                <div className="flex flex-wrap items-center gap-3 text-xs mono text-muted">
                  <span>{formatBytes(host.bytes_stored)}</span>
                  <span>
                    {host.days_left === 0
                      ? 'any day now'
                      : `about ${host.days_left} day${host.days_left === 1 ? '' : 's'} left`}
                  </span>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Peers with Audit Failures or Bans */}
      {problemPeers.length > 0 && (
        <div className="card space-y-3">
          <div className="card-title">PEERS WITH AUDIT FAILURES OR BANS ({problemPeers.length})</div>
          <div className="space-y-2">
            {problemPeers.map((peer) => {
              const totalFails = peer.merkle_audits_fail + peer.full_fetch_audits_fail;
              return (
                <div
                  key={peer.peer_id}
                  className="flex flex-wrap items-center justify-between gap-3 p-3 bg-[var(--bg-secondary)] rounded text-sm"
                >
                  <div className="flex flex-wrap items-center gap-2 min-w-0">
                    <span
                      className={`badge ${
                        peer.ban_reason ? 'badge-danger' : 'badge-warning'
                      }`}
                    >
                      {formatRiskTierLabel(peer.risk_level)}
                    </span>
                    <span className="mono text-xs" title={peer.peer_id}>
                      {formatPeerShort(peer.peer_id)}
                    </span>
                    {peer.ban_reason && (
                      <span className="text-xs text-[var(--accent-danger)]">{peer.ban_reason}</span>
                    )}
                  </div>
                  <div className="flex flex-wrap items-center gap-3 text-xs mono text-muted">
                    <span>score {peer.score}</span>
                    <span>{totalFails} audit fail{totalFails === 1 ? '' : 's'}</span>
                    <span>{peer.shards_hosted} shard{peer.shards_hosted === 1 ? '' : 's'}</span>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* Quiet Recent Auto-Heals & Events Log */}
      <div className="card space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="card-title">RECENT AUTO-HEALS & INTEGRITY EVENTS</div>
          {recentEvents.length > 0 && (
            <button
              type="button"
              onClick={handleClearEvents}
              className="btn btn-ghost text-xs py-1 px-2 text-muted"
            >
              Clear Events
            </button>
          )}
        </div>

        {recentRepairs.length === 0 && recentEvents.length === 0 ? (
          <p className="text-sm text-[var(--text-secondary)]">
            No recent repair completions or integrity warnings recorded yet.
          </p>
        ) : (
          <div className="space-y-4">
            {recentRepairs.length > 0 && (
              <div className="space-y-2">
                <div className="text-xs font-medium text-[var(--text-muted)] uppercase tracking-wide">
                  Completed Repairs (Persisted)
                </div>
                <ul className="divide-y divide-[var(--border-subtle)]">
                  {recentRepairs.slice(0, 15).map((plan) => (
                    <li
                      key={plan.plan_id}
                      className="py-2 flex flex-wrap items-center justify-between gap-2 text-sm"
                    >
                      <div className="flex flex-wrap items-center gap-2 min-w-0">
                        <span
                          className={`badge ${
                            plan.published_shards > 0 ? 'badge-success' : 'badge-neutral'
                          }`}
                        >
                          {plan.published_shards > 0
                            ? `Healed ${plan.published_shards}/${plan.total_shards}`
                            : 'Abandoned'}
                        </span>
                        <span className="truncate font-medium">
                          {plan.file_name ?? plan.file_id}
                        </span>
                        <span className="text-xs mono text-muted">stripe {plan.stripe}</span>
                      </div>
                      <span className="text-xs mono text-muted">
                        {formatTimestamp(plan.updated_at * 1000)}
                      </span>
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {recentEvents.length > 0 && (
              <div className="space-y-2">
                <div className="text-xs font-medium text-[var(--text-muted)] uppercase tracking-wide">
                  Daemon Events (Current Session)
                </div>
                <ul className="divide-y divide-[var(--border-subtle)]">
                  {recentEvents.slice(0, 30).map((evt) => (
                    <li
                      key={evt.id}
                      className="py-2 flex flex-wrap items-center justify-between gap-2 text-sm"
                    >
                      <div className="flex flex-wrap items-center gap-2 min-w-0">
                        <span className={`badge ${getSeverityClass(evt.severity)}`}>
                          {getIncidentKindLabel(evt.kind)}
                        </span>
                        <span className="text-[var(--text-primary)]">{evt.summary}</span>
                        {evt.peer_id && (
                          <span className="text-xs mono text-muted" title={evt.peer_id}>
                            {formatPeerShort(evt.peer_id)}
                          </span>
                        )}
                      </div>
                      <span className="text-xs mono text-muted">
                        {formatTimestamp(evt.timestamp * 1000)}
                      </span>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
