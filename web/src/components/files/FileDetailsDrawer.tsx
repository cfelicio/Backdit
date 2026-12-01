import { createPortal } from 'react-dom';
import type { AuditFileResult, FileInfo, RepairFileResult } from '../../hooks/api';
import { CopyableId } from '../CopyableId';
import { HealthIndicator } from '../HealthIndicator';
import { InfoTooltip } from '../InfoTooltip';
import { formatAgeSeconds } from '../../utils/formatters';
import { formatBytes } from '../../utils/transferMath';

export function formatFileDate(dateStr: string | null): string {
    if (!dateStr) return '-';
    try {
        const trimmed = dateStr.trim();
        const ms = /^\d+$/.test(trimmed) ? parseInt(trimmed, 10) * 1000 : Date.parse(trimmed);
        if (isNaN(ms)) return dateStr;
        const date = new Date(ms);
        return date.toLocaleDateString('en-US', {
            month: 'short',
            day: 'numeric',
            year: 'numeric',
        });
    } catch {
        return dateStr;
    }
}

interface FileDetailsDrawerProps {
    inspectedFile: FileInfo;
    advancedMode: boolean;
    closeInspector: () => void;
    drawerError: string | null;
    drawerNotice: string | null;
    restoreBusy: boolean;
    openRestorePicker: (file: Pick<FileInfo, 'id' | 'name' | 'size_bytes'>) => void;
    handleDownloadOne: (file: Pick<FileInfo, 'id' | 'name' | 'size_bytes'>) => void;
    isDownloading: (fileId: string) => boolean;
    auditingFileId: string | null;
    repairBusy: boolean;
    handleAuditFile: (fileId: string, fileName?: string) => void;
    handleRepairFile: (fileId: string) => void;
    lastAuditResult: AuditFileResult | null;
    lastRepairResult: RepairFileResult | null;
    confirmDelete: boolean;
    setConfirmDelete: (val: boolean) => void;
    deleting: boolean;
    handleDelete: (id: string) => void;
}

export function FileDetailsDrawer({
    inspectedFile,
    advancedMode,
    closeInspector,
    drawerError,
    drawerNotice,
    restoreBusy,
    openRestorePicker,
    handleDownloadOne,
    isDownloading,
    auditingFileId,
    repairBusy,
    handleAuditFile,
    handleRepairFile,
    lastAuditResult,
    lastRepairResult,
    confirmDelete,
    setConfirmDelete,
    deleting,
    handleDelete,
}: FileDetailsDrawerProps) {
    return createPortal(
        <div className="fixed inset-0 z-50" role="dialog" aria-modal="true" aria-label={`File details for ${inspectedFile.name}`}>
            <div
                className="fixed inset-0 bg-black/60 backdrop-blur-sm"
                onClick={closeInspector}
                aria-hidden="true"
            />
            <aside className="fixed inset-y-0 right-0 z-50 w-full max-w-lg bg-[var(--bg-surface)] border-l border-[var(--border-default)] flex flex-col shadow-2xl">
                {/* Drawer Header */}
                <div className="shrink-0 flex items-start justify-between gap-3 p-5 border-b border-[var(--border-subtle)] bg-[var(--bg-surface)]">
                    <div className="min-w-0 flex-1 space-y-1">
                        <div className="card-title">FILE DETAILS</div>
                        <h2 className="text-base break-words">{inspectedFile.name}</h2>
                        <CopyableId value={inspectedFile.id} head={10} tail={8} />
                    </div>
                    <button
                        type="button"
                        onClick={closeInspector}
                        className="btn btn-secondary px-2.5 py-1.5 shrink-0"
                        aria-label="Close file details drawer"
                    >
                        ✕
                    </button>
                </div>

                {/* Drawer Body */}
                <div className="flex-1 overflow-y-auto overflow-x-hidden p-5 space-y-4">
                    {drawerError && (
                        <div role="alert" className="p-3 bg-[var(--accent-danger)]/10 border border-[var(--accent-danger)]/30 rounded text-[var(--accent-danger)] text-xs">
                            {drawerError}
                        </div>
                    )}
                    {drawerNotice && (
                        <div role="status" className="p-3 bg-[var(--accent-primary)]/10 border border-[var(--accent-primary)]/30 rounded text-[var(--accent-primary)] text-xs">
                            {drawerNotice}
                        </div>
                    )}

                    {/* Durability & Telemetry Summary */}
                    <div className="card p-4 space-y-3">
                        <div className="flex items-center justify-between gap-2 flex-wrap">
                            <span className="card-title inline-flex items-center gap-1">
                                DURABILITY &amp; PROTECTION
                                <InfoTooltip
                                    label="Reed-Solomon 8+6 protection"
                                    text="Every 64 MiB stripe is encrypted and split into 14 Reed-Solomon shards across distinct host accounts (8 data + 6 parity). Any 8 shards can restore your file, and up to 6 simultaneous peer losses are tolerated."
                                />
                            </span>
                            <HealthIndicator
                                healthStatus={inspectedFile.health_status}
                                healthyShards={inspectedFile.healthy_shards}
                                totalShards={inspectedFile.total_shards}
                                durability={inspectedFile.durability}
                                showLabel
                            />
                        </div>
                        <p className="text-xs text-muted">
                            {inspectedFile.durability?.reason ?? inspectedFile.health_details?.reason ?? 'No durability assessment recorded yet.'}
                        </p>
                        <dl className="grid grid-cols-2 gap-2 text-xs">
                            <div className="p-2 bg-[var(--bg-secondary)] rounded">
                                <dt className="text-muted">Size</dt>
                                <dd className="mono mt-0.5">{formatBytes(inspectedFile.size_bytes)}</dd>
                            </div>
                            <div className="p-2 bg-[var(--bg-secondary)] rounded">
                                <dt className="text-muted inline-flex items-center gap-1">
                                    Stripes / Pieces
                                    <InfoTooltip
                                        label="Stripes and shards"
                                        text="Large files are chunked into 64 MiB stripes with 14 Reed-Solomon shards each (8 required to restore)."
                                    />
                                </dt>
                                <dd className="mono mt-0.5">
                                    {inspectedFile.chunks_count} stripes · {inspectedFile.total_shards} pieces
                                </dd>
                            </div>
                            <div className="p-2 bg-[var(--bg-secondary)] rounded">
                                <dt className="text-muted">Last Checked</dt>
                                <dd className="mono mt-0.5">
                                    {inspectedFile.durability?.observed_at
                                        ? formatAgeSeconds(Math.floor(Date.now() / 1000), inspectedFile.durability.observed_at)
                                        : 'Pending'}
                                </dd>
                            </div>
                            <div className="p-2 bg-[var(--bg-secondary)] rounded">
                                <dt className="text-muted">Created</dt>
                                <dd className="mono mt-0.5">{formatFileDate(inspectedFile.created_at)}</dd>
                            </div>
                        </dl>

                        {/* Actions */}
                        {(() => {
                            const intentionalSmallSwarm =
                                inspectedFile.durability?.state === 'degraded' &&
                                (inspectedFile.durability?.min_reachable_shards ?? 0) >= 14 &&
                                (inspectedFile.durability?.policy === 'degraded_private' ||
                                    inspectedFile.durability?.policy === 'degraded_alpha');
                            const needsRepair =
                                !intentionalSmallSwarm &&
                                (inspectedFile.durability?.state === 'degraded' ||
                                    inspectedFile.durability?.state === 'unavailable' ||
                                    inspectedFile.health_status === 'at_risk' ||
                                    inspectedFile.health_status === 'critical');
                            return (
                                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 pt-3 border-t border-[var(--border-subtle)]">
                                    <button
                                        type="button"
                                        onClick={() => openRestorePicker(inspectedFile)}
                                        disabled={restoreBusy}
                                        className="btn btn-primary text-xs w-full"
                                    >
                                        {restoreBusy ? 'Restoring…' : 'Restore to Folder'}
                                    </button>
                                    <button
                                        type="button"
                                        onClick={() => handleDownloadOne(inspectedFile)}
                                        disabled={isDownloading(inspectedFile.id)}
                                        className="btn btn-secondary text-xs w-full"
                                        title="Download directly via your browser (useful when accessing Backdit remotely or in Docker)"
                                    >
                                        Browser Download
                                    </button>
                                    {(advancedMode || needsRepair) && (
                                        <button
                                            type="button"
                                            onClick={() => handleAuditFile(inspectedFile.id, inspectedFile.name)}
                                            disabled={auditingFileId !== null || repairBusy}
                                            className="btn btn-secondary text-xs w-full"
                                        >
                                            {auditingFileId === inspectedFile.id ? 'Verifying…' : 'Verify Audit'}
                                        </button>
                                    )}
                                    {(needsRepair || advancedMode) && (
                                        <button
                                            type="button"
                                            onClick={() => handleRepairFile(inspectedFile.id)}
                                            disabled={repairBusy || auditingFileId !== null}
                                            className={`btn btn-secondary text-xs w-full ${
                                                needsRepair
                                                    ? 'border-[var(--accent-warning)]/50 text-[var(--accent-warning)]'
                                                    : ''
                                            }`}
                                            title={
                                                needsRepair
                                                    ? 'Regenerate missing shards from healthy peers now'
                                                    : 'Run manual shard repair check'
                                            }
                                        >
                                            {repairBusy ? 'Repairing…' : needsRepair ? 'Repair Degraded' : 'Force Repair'}
                                        </button>
                                    )}
                                </div>
                            );
                        })()}

                        {(lastAuditResult || lastRepairResult) && (
                            <div className="text-xs mono text-muted bg-[var(--bg-secondary)] p-2.5 rounded space-y-1">
                                {lastAuditResult && (
                                    <div>
                                        AUDIT: {lastAuditResult.placements_passed}/{lastAuditResult.placements_audited} passed ({lastAuditResult.placements_failed} failed)
                                    </div>
                                )}
                                {lastRepairResult && (
                                    <div>
                                        REPAIR: {lastRepairResult.chunks_repaired} chunks · {lastRepairResult.shards_regenerated} shards · {lastRepairResult.new_peer_assignments} hosts
                                    </div>
                                )}
                            </div>
                        )}
                    </div>

                    {/* Delete Zone */}
                    <div className="card p-4 border-[var(--accent-danger)]/30 space-y-2">
                        <div className="card-title text-[var(--accent-danger)]">DELETE FILE</div>
                        <p className="text-xs text-muted">
                            Deletes local metadata and purges remote shard placements across the network immediately.
                        </p>
                        <div className="flex flex-wrap gap-2 pt-1">
                            {!confirmDelete ? (
                                <button
                                    type="button"
                                    onClick={() => setConfirmDelete(true)}
                                    disabled={deleting}
                                    className="btn btn-danger text-xs"
                                >
                                    Delete File…
                                </button>
                            ) : (
                                <>
                                    <button
                                        type="button"
                                        onClick={() => handleDelete(inspectedFile.id)}
                                        disabled={deleting}
                                        className="btn btn-danger text-xs"
                                    >
                                        {deleting ? 'DELETING…' : 'CONFIRM DELETE'}
                                    </button>
                                    <button
                                        type="button"
                                        onClick={() => setConfirmDelete(false)}
                                        disabled={deleting}
                                        className="btn btn-ghost text-xs"
                                    >
                                        Cancel
                                    </button>
                                </>
                            )}
                        </div>
                    </div>
                </div>
            </aside>
        </div>,
        document.body
    );
}
