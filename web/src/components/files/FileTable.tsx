import { Link } from 'react-router-dom';
import type { FileInfo } from '../../hooks/api';
import { CopyableId } from '../CopyableId';
import { HealthIndicator } from '../HealthIndicator';
import { formatFileDate } from './FileDetailsDrawer';
import { formatBytes } from '../../utils/transferMath';

export type DownloadJobStatus = 'queued' | 'downloading' | 'done' | 'error';

export interface DownloadJob {
    status: DownloadJobStatus;
    bytesReceived: number;
    totalBytes: number;
    error?: string;
    destination?: string;
}

export type DownloadTarget = Pick<FileInfo, 'id' | 'name' | 'size_bytes'>;

interface FileTableProps {
    files: FileInfo[];
    search: string;
    allSelectedOnPage: boolean;
    someSelectedOnPage: boolean;
    setSelectedForPage: (checked: boolean) => void;
    isSelectedOnPage: (fileId: string) => boolean;
    toggleSelected: (file: DownloadTarget, checked: boolean) => void;
    openInspector: (file: FileInfo) => void;
    downloadJobs: Record<string, DownloadJob>;
    auditingFileId: string | null;
    inspectedFileId: string | null;
    repairBusy: boolean;
    handleAuditFile: (fileId: string, fileName?: string) => void;
    preparingBatch: boolean;
    batchDownloading: boolean;
    openRestorePicker: (file: DownloadTarget) => void;
    restoreBusy: boolean;
    isDownloading: (fileId: string) => boolean;
    handleDownloadOne: (file: DownloadTarget) => void;
    requestDelete: (file: FileInfo) => void;
    deleting: boolean;
    deletingId: string | null;
}

export function FileTable({
    files,
    search,
    allSelectedOnPage,
    someSelectedOnPage,
    setSelectedForPage,
    isSelectedOnPage,
    toggleSelected,
    openInspector,
    downloadJobs,
    preparingBatch,
    batchDownloading,
    openRestorePicker,
    restoreBusy,
    requestDelete,
    deleting,
    deletingId,
}: FileTableProps) {
    return (
        <div className="card overflow-hidden p-0">
            {files.length === 0 ? (
                <div className="p-12 text-center">
                    <div className="text-4xl mb-4 opacity-30">{search ? '⌕' : '▤'}</div>
                    <h3>{search ? 'No results' : 'No backed-up files yet'}</h3>
                    <p className="text-muted mt-1">
                        {search ? `No files matching "${search}"` : 'Back up a local file or folder to protect it across your P2P network.'}
                    </p>
                    {!search && (
                        <Link to="/upload" className="btn btn-primary mt-4">
                            Back Up Files
                        </Link>
                    )}
                </div>
            ) : (
                <div className="table-scroll">
                    <table className="data-table">
                        <thead>
                            <tr>
                                <th className="w-[44px] min-w-[44px]">
                                    <input
                                        type="checkbox"
                                        checked={allSelectedOnPage}
                                        ref={(el) => {
                                            if (el) el.indeterminate = !allSelectedOnPage && someSelectedOnPage;
                                        }}
                                        onChange={(e) => setSelectedForPage(e.target.checked)}
                                        aria-label="Select all files on this page"
                                    />
                                </th>
                                <th className="min-w-[220px]">Name</th>
                                <th className="hide-mobile min-w-[96px]">Size</th>
                                <th className="min-w-[220px]">Health</th>
                                <th className="hide-mobile min-w-[116px]">Created</th>
                                <th className="min-w-[190px] text-right">Actions</th>
                            </tr>
                        </thead>
                        <tbody>
                            {files.map((file) => (
                                <tr key={file.id} className="fade-in">
                                    <td>
                                        <input
                                            type="checkbox"
                                            checked={isSelectedOnPage(file.id)}
                                            onChange={(e) =>
                                                toggleSelected(
                                                    { id: file.id, name: file.name, size_bytes: file.size_bytes },
                                                    e.target.checked
                                                )
                                            }
                                            aria-label={`Select ${file.name}`}
                                        />
                                    </td>
                                    <td>
                                        <div className="space-y-1">
                                            <button
                                                type="button"
                                                onClick={() => openInspector(file)}
                                                className="font-medium text-left break-words hover:text-[var(--accent-primary)] transition-colors focus-visible:underline focus-visible:outline-none"
                                            >
                                                {file.name}
                                            </button>
                                            <div>
                                                <CopyableId value={file.id} head={8} tail={4} />
                                            </div>

                                            {downloadJobs[file.id]?.status === 'queued' && (
                                                <div className="mt-2">
                                                    <span className="badge badge-info">QUEUED</span>
                                                </div>
                                            )}

                                            {downloadJobs[file.id]?.status === 'downloading' && (() => {
                                                const job = downloadJobs[file.id];
                                                const pct = job.totalBytes > 0 ? Math.min(100, (job.bytesReceived / job.totalBytes) * 100) : 0;
                                                return (
                                                    <div className="mt-2">
                                                        <div
                                                            role="progressbar"
                                                            aria-valuenow={Math.floor(pct)}
                                                            aria-valuemin={0}
                                                            aria-valuemax={100}
                                                            aria-label={`Downloading ${file.name}`}
                                                            className="progress-bar"
                                                        >
                                                            <div className="progress-fill" style={{ width: `${pct}%` }} />
                                                        </div>
                                                        <div className="text-xs text-muted mono mt-1">
                                                            {Math.floor(pct)}% · {formatBytes(job.bytesReceived)} / {formatBytes(job.totalBytes)}
                                                        </div>
                                                    </div>
                                                );
                                            })()}

                                            {downloadJobs[file.id]?.status === 'error' && (
                                                <div className="mt-2">
                                                    <span className="badge badge-danger">FAILED</span>
                                                    <div className="text-xs text-muted mono mt-1">
                                                        {downloadJobs[file.id]?.error ?? 'Download failed'}
                                                    </div>
                                                </div>
                                            )}

                                            {downloadJobs[file.id]?.status === 'done' && (
                                                <div className="mt-2">
                                                    <span className="badge badge-success">SAVED</span>
                                                </div>
                                            )}
                                        </div>
                                    </td>
                                    <td className="hide-mobile whitespace-nowrap">
                                        <span className="mono text-sm">{formatBytes(file.size_bytes)}</span>
                                    </td>
                                    <td className="whitespace-nowrap">
                                        <HealthIndicator
                                            healthStatus={file.health_status}
                                            healthyShards={file.healthy_shards}
                                            totalShards={file.total_shards}
                                            healthDetails={file.health_details}
                                            durability={file.durability}
                                            showLabel
                                        />
                                    </td>
                                    <td className="hide-mobile whitespace-nowrap">
                                        <span className="text-sm text-muted">{formatFileDate(file.created_at)}</span>
                                    </td>
                                    <td className="whitespace-nowrap">
                                        <div className="flex items-center gap-1.5 justify-end">
                                            <button
                                                type="button"
                                                className="btn btn-secondary px-2.5 py-1 text-xs"
                                                title="Restore straight to a local folder on this host"
                                                aria-label={`Restore ${file.name}`}
                                                onClick={() => openRestorePicker({ id: file.id, name: file.name, size_bytes: file.size_bytes })}
                                                disabled={restoreBusy}
                                            >
                                                Restore
                                            </button>
                                            <button
                                                type="button"
                                                onClick={() => openInspector(file)}
                                                className="btn btn-secondary px-2.5 py-1 text-xs"
                                                title="Inspect details, verify live shards, or repair"
                                                aria-label={`Details for ${file.name}`}
                                            >
                                                Details
                                            </button>
                                            <button
                                                type="button"
                                                className="btn btn-ghost px-2 py-1 text-[var(--accent-danger)]"
                                                title="Delete file and purge remote shards"
                                                aria-label={`Delete ${file.name}`}
                                                onClick={() => requestDelete(file)}
                                                disabled={
                                                    (deleting && deletingId === file.id) ||
                                                    preparingBatch ||
                                                    batchDownloading ||
                                                    downloadJobs[file.id]?.status === 'queued' ||
                                                    downloadJobs[file.id]?.status === 'downloading'
                                                }
                                            >
                                                {deleting && deletingId === file.id ? '...' : '✕'}
                                            </button>
                                        </div>
                                    </td>
                                </tr>
                            ))}
                        </tbody>
                    </table>
                </div>
            )}
        </div>
    );
}
