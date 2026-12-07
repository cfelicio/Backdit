import { useState, useEffect, useCallback, useRef } from 'react';
import { createPortal } from 'react-dom';

import {
    api,
    classifyErrorOrigin,
    downloadFileBrowserStream,
    normalizeApiError,
    type AuditFileResult,
    type FileInfo,
    type FilesResponse,
    type RepairFileResult,
} from '../hooks/api';
import { FolderPickerModal } from './FolderPickerModal';
import { FileDetailsDrawer } from './files/FileDetailsDrawer';
import { FileTable, type DownloadJob, type DownloadTarget } from './files/FileTable';
import { Pagination } from './files/Pagination';
import { useTransfers } from '../context/TransferContext';
import { useAdvancedMode } from '../context/AdvancedModeContext';
import { DELETE_CONFIRM_COPY } from '../utils/deleteConfirm';
import { formatBytes } from '../utils/transferMath';

function formatUnknownError(err: unknown): string {
    return normalizeApiError(err).message;
}

export function FileManager() {
    const { advancedMode } = useAdvancedMode();
    const { trackLocalDownload, updateLocalDownloadProgress, isDownloading } = useTransfers();
    const [files, setFiles] = useState<FileInfo[]>([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<string | null>(null);
    const [deleting, setDeleting] = useState(false);
    const [deletingId, setDeletingId] = useState<string | null>(null);

    const completedClearTimers = useRef<Record<string, number>>({});

    const [selectedFiles, setSelectedFiles] = useState<Record<string, DownloadTarget>>({});
    const [downloadJobs, setDownloadJobs] = useState<Record<string, DownloadJob>>({});
    const [batchDownloading, setBatchDownloading] = useState(false);
    const [preparingBatch, setPreparingBatch] = useState(false);

    const [page, setPage] = useState(1);
    const [totalPages, setTotalPages] = useState(1);
    const [total, setTotal] = useState(0);
    const [limit] = useState(50);

    const [searchInput, setSearchInput] = useState('');
    const [search, setSearch] = useState('');

    // Drawer & maintenance state
    const [inspectedFile, setInspectedFile] = useState<FileInfo | null>(null);
    const [drawerError, setDrawerError] = useState<string | null>(null);
    const [drawerNotice, setDrawerNotice] = useState<string | null>(null);
    const [tableNotice, setTableNotice] = useState<string | null>(null);
    const [auditingFileId, setAuditingFileId] = useState<string | null>(null);
    const [repairBusy, setRepairBusy] = useState(false);
    const [confirmDelete, setConfirmDelete] = useState(false);
    const [pendingDeleteFile, setPendingDeleteFile] = useState<FileInfo | null>(null);
    const [lastAuditResult, setLastAuditResult] = useState<AuditFileResult | null>(null);
    const [lastRepairResult, setLastRepairResult] = useState<RepairFileResult | null>(null);
    const [restoreTarget, setRestoreTarget] = useState<DownloadTarget | null>(null);
    const [restorePickerOpen, setRestorePickerOpen] = useState(false);
    const [restoreOverwrite, setRestoreOverwrite] = useState(false);
    const [restoreBusy, setRestoreBusy] = useState(false);

    const openRestorePicker = (file: DownloadTarget) => {
        setRestoreTarget(file);
        setRestoreOverwrite(false);
        setRestorePickerOpen(true);
    };

    const handleRestoreToLocalDir = async (destDir: string) => {
        if (!restoreTarget) return;
        const target = restoreTarget;
        setRestorePickerOpen(false);
        setRestoreBusy(true);
        setDrawerError(null);
        setTableNotice(null);
        try {
            const res = await api.downloadLocal(target.id, {
                dest_dir: destDir,
                overwrite: restoreOverwrite,
            });
            const notice = `${res.message} -> ${res.destination_path}`;
            if (inspectedFile?.id === target.id) {
                setDrawerNotice(notice);
            } else {
                setTableNotice(notice);
            }
        } catch (err) {
            const norm = normalizeApiError(err);
            const cls = classifyErrorOrigin(norm);
            const msg = `${cls.label}: ${norm.message}`;
            if (inspectedFile?.id === target.id) {
                setDrawerError(msg);
            } else {
                setError(msg);
            }
        } finally {
            setRestoreBusy(false);
        }
    };

    const fetchFiles = useCallback(async () => {
        try {
            setLoading(true);
            const data: FilesResponse = await api.getFiles({ page, limit, search: search || undefined });
            setFiles(data.files);
            setTotal(data.total);
            setTotalPages(data.total_pages);
            setError(null);
            setInspectedFile((prev) =>
                prev ? data.files.find((f) => f.id === prev.id) ?? prev : null
            );
        } catch (err) {
            setError(err instanceof Error ? err.message : 'Failed to fetch files');
        } finally {
            setLoading(false);
        }
    }, [page, limit, search]);

    useEffect(() => {
        fetchFiles();
        const interval = setInterval(fetchFiles, 30000);
        return () => clearInterval(interval);
    }, [fetchFiles]);

    useEffect(() => {
        const timer = setTimeout(() => {
            setSearch(searchInput);
            setPage(1);
        }, 300);
        return () => clearTimeout(timer);
    }, [searchInput]);

    const openInspector = (file: FileInfo) => {
        setInspectedFile(file);
        setConfirmDelete(false);
        setDrawerNotice(null);
        setDrawerError(null);
        setLastAuditResult(null);
        setLastRepairResult(null);
    };

    const closeInspector = () => {
        setInspectedFile(null);
        setConfirmDelete(false);
        setDrawerError(null);
        setDrawerNotice(null);
    };

    useEffect(() => {
        if (!inspectedFile) return;
        const onKeyDown = (e: KeyboardEvent) => {
            if (e.key === 'Escape') closeInspector();
        };
        window.addEventListener('keydown', onKeyDown);
        return () => window.removeEventListener('keydown', onKeyDown);
    }, [inspectedFile]);

    const scheduleClearCompleted = (fileId: string) => {
        if (completedClearTimers.current[fileId]) return;
        completedClearTimers.current[fileId] = window.setTimeout(() => {
            setDownloadJobs((prev) => {
                const job = prev[fileId];
                if (!job || job.status !== 'done') return prev;
                const next = { ...prev };
                delete next[fileId];
                return next;
            });
            delete completedClearTimers.current[fileId];
        }, 30_000);
    };

    useEffect(() => {
        return () => {
            for (const id of Object.values(completedClearTimers.current)) {
                clearTimeout(id);
            }
            completedClearTimers.current = {};
        };
    }, []);

    const handleDelete = async (id: string) => {
        setDeletingId(id);
        setDeleting(true);
        setDrawerError(null);
        try {
            await api.deleteFile(id);
            if (inspectedFile?.id === id) {
                closeInspector();
            }
            await fetchFiles();
        } catch (err) {
            const norm = normalizeApiError(err);
            const cls = classifyErrorOrigin(norm);
            if (inspectedFile?.id === id) {
                setDrawerError(`${cls.label}: ${norm.message}`);
            } else {
                setError(`${cls.label}: ${norm.message}`);
            }
        } finally {
            setDeleting(false);
            setDeletingId(null);
            setPendingDeleteFile(null);
        }
    };

    useEffect(() => {
        if (!pendingDeleteFile || deleting) return;
        const onKeyDown = (e: KeyboardEvent) => {
            if (e.key === 'Escape') {
                setPendingDeleteFile(null);
            }
        };
        window.addEventListener('keydown', onKeyDown);
        return () => window.removeEventListener('keydown', onKeyDown);
    }, [pendingDeleteFile, deleting]);

    const handleAuditFile = async (fileId: string, fileName?: string) => {
        setAuditingFileId(fileId);
        setError(null);
        setTableNotice(null);
        const inDrawer = inspectedFile?.id === fileId;
        if (inDrawer) {
            setDrawerError(null);
            setDrawerNotice(null);
        }
        try {
            const res = await api.auditFile(fileId);
            const summary = `Audit finished${fileName ? ` for ${fileName}` : ''}: ${res.placements_passed}/${res.placements_audited} placements passed (${res.placements_failed} failed).`;
            if (inDrawer) {
                setLastAuditResult(res);
                setDrawerNotice(summary);
                const fresh = await api.getFile(fileId);
                setInspectedFile(fresh);
            } else {
                setTableNotice(summary);
            }
            await fetchFiles();
        } catch (err) {
            const norm = normalizeApiError(err);
            const cls = classifyErrorOrigin(norm);
            const msg = `${cls.label}: ${norm.message}`;
            if (inDrawer) {
                setDrawerError(msg);
            } else {
                setError(msg);
            }
        } finally {
            setAuditingFileId(null);
        }
    };

    const handleRepairFile = async (fileId: string) => {
        setRepairBusy(true);
        setDrawerError(null);
        setDrawerNotice(null);
        try {
            const res = await api.repairFile(fileId);
            setLastRepairResult(res);
            setDrawerNotice(
                `Repair complete: ${res.chunks_repaired} chunk(s) repaired, ${res.shards_regenerated} shards regenerated across ${res.new_peer_assignments} new peer assignment(s).`
            );
            const fresh = await api.getFile(fileId);
            setInspectedFile(fresh);
            await fetchFiles();
        } catch (err) {
            const norm = normalizeApiError(err);
            const cls = classifyErrorOrigin(norm);
            setDrawerError(`${cls.label}: ${norm.message}`);
        } finally {
            setRepairBusy(false);
        }
    };

    const selectedCount = Object.keys(selectedFiles).length;
    const isSelectedOnPage = (fileId: string) => Object.prototype.hasOwnProperty.call(selectedFiles, fileId);
    const allSelectedOnPage = files.length > 0 && files.every((f) => isSelectedOnPage(f.id));
    const someSelectedOnPage = files.some((f) => isSelectedOnPage(f.id));

    const toggleSelected = (file: DownloadTarget, checked: boolean) => {
        setSelectedFiles((prev) => {
            const next = { ...prev };
            if (checked) {
                next[file.id] = file;
            } else {
                delete next[file.id];
            }
            return next;
        });
    };

    const setSelectedForPage = (checked: boolean) => {
        setSelectedFiles((prev) => {
            const next = { ...prev };
            if (checked) {
                for (const f of files) {
                    next[f.id] = { id: f.id, name: f.name, size_bytes: f.size_bytes };
                }
            } else {
                for (const f of files) {
                    delete next[f.id];
                }
            }
            return next;
        });
    };

    const clearSelection = () => setSelectedFiles({});

    const updateDownloadJob = (fileId: string, patch: Partial<DownloadJob>) => {
        setDownloadJobs((prev) => {
            const existing = prev[fileId];
            if (!existing) {
                return {
                    ...prev,
                    [fileId]: {
                        status: 'queued',
                        bytesReceived: 0,
                        totalBytes: 0,
                        ...patch,
                    },
                };
            }
            return {
                ...prev,
                [fileId]: { ...existing, ...patch },
            };
        });
    };

    const handleDownloadSelected = async () => {
        const targets = Object.values(selectedFiles);
        if (targets.length === 0) return;

        setBatchDownloading(true);
        try {
            for (const target of targets) {
                await handleDownloadOne(target);
            }
        } finally {
            setBatchDownloading(false);
        }
    };

    const handleDownloadAll = async () => {
        if (preparingBatch || batchDownloading) return;
        if (total === 0) return;

        setPreparingBatch(true);
        try {
            const targets: DownloadTarget[] = [];
            let p = 1;
            let tp = 1;
            while (p <= tp) {
                const data: FilesResponse = await api.getFiles({ page: p, limit, search: search || undefined });
                tp = data.total_pages;
                for (const f of data.files) {
                    targets.push({ id: f.id, name: f.name, size_bytes: f.size_bytes });
                }
                p += 1;
            }
            setBatchDownloading(true);
            try {
                for (const target of targets) {
                    await handleDownloadOne(target);
                }
            } finally {
                setBatchDownloading(false);
            }
        } finally {
            setPreparingBatch(false);
        }
    };

    const handleDownloadOne = async (file: DownloadTarget) => {
        trackLocalDownload(file.id, file.name, file.size_bytes);
        updateDownloadJob(file.id, {
            status: 'downloading',
            bytesReceived: 0,
            totalBytes: file.size_bytes,
            error: undefined,
        });
        try {
            await downloadFileBrowserStream(file.id, file.name, (received, totalBytes) => {
                updateLocalDownloadProgress(file.id, received, totalBytes, 'in_progress');
                updateDownloadJob(file.id, {
                    status: 'downloading',
                    bytesReceived: received,
                    totalBytes: totalBytes || file.size_bytes,
                });
            });
            updateLocalDownloadProgress(file.id, file.size_bytes, file.size_bytes, 'completed');
            updateDownloadJob(file.id, {
                status: 'done',
                bytesReceived: file.size_bytes,
                totalBytes: file.size_bytes,
            });
            scheduleClearCompleted(file.id);
        } catch (err) {
            const msg = formatUnknownError(err);
            updateLocalDownloadProgress(file.id, 0, file.size_bytes, 'failed', msg);
            updateDownloadJob(file.id, { status: 'error', error: msg });
        }
    };

    if (loading && files.length === 0) {
        return (
            <div className="flex items-center justify-center h-64">
                <div className="text-center">
                    <div className="text-[var(--accent-primary)] text-2xl mb-2">◈</div>
                    <p className="text-muted mono text-sm">LOADING FILES...</p>
                </div>
            </div>
        );
    }

    if (error && files.length === 0) {
        return (
            <div className="card p-8 text-center">
                <div className="text-4xl mb-4 text-[var(--accent-danger)]">✕</div>
                <h2 className="text-lg mb-2">Error</h2>
                <p className="text-muted mb-4">{error}</p>
                <button onClick={fetchFiles} className="btn btn-secondary">Retry</button>
            </div>
        );
    }

    return (
        <div className="space-y-6">
            {/* Header */}
            <div className="flex items-center justify-between flex-wrap gap-3">
                <div>
                    <h1>Files</h1>
                    <p className="text-xs text-muted mt-0.5">
                        Browse backed-up files, restore to a local folder, or inspect shard durability details.
                    </p>
                </div>
                <div className="flex items-center gap-2 flex-wrap">
                    <button
                        onClick={handleDownloadSelected}
                        className="btn btn-secondary"
                        disabled={selectedCount === 0 || batchDownloading || preparingBatch}
                        title={selectedCount === 0 ? 'Select files to enable batch download' : 'Download selected files'}
                    >
                        ↓ Selected {selectedCount > 0 ? `(${selectedCount})` : ''}
                    </button>
                    <button
                        onClick={handleDownloadAll}
                        className="btn btn-secondary"
                        disabled={total === 0 || batchDownloading || preparingBatch}
                        title={search ? 'Download all files matching the current search' : 'Download all files'}
                    >
                        ↓ All {total > 0 ? `(${total})` : ''}
                    </button>
                    {selectedCount > 0 && (
                        <button
                            onClick={clearSelection}
                            className="btn btn-ghost"
                            disabled={batchDownloading || preparingBatch}
                            title="Clear selection"
                        >
                            Clear
                        </button>
                    )}
                    <div className="relative">
                        <input
                            type="text"
                            value={searchInput}
                            onChange={(e) => setSearchInput(e.target.value)}
                            placeholder="Search..."
                            aria-label="Search files"
                            className="input pl-8 w-44 sm:w-52"
                        />
                        <span className="absolute left-3 top-1/2 -translate-y-1/2 text-muted" aria-hidden="true">⌕</span>
                    </div>
                    <button onClick={fetchFiles} className="btn btn-secondary" aria-label="Refresh files">
                        ↻
                    </button>
                </div>
            </div>

            {error && (
                <div role="alert" className="p-3 bg-[var(--accent-danger)]/10 border border-[var(--accent-danger)]/30 rounded text-[var(--accent-danger)] text-sm">
                    {error}
                </div>
            )}

            {tableNotice && (
                <div role="status" className="p-3 bg-[var(--accent-primary)]/10 border border-[var(--accent-primary)]/30 rounded text-[var(--accent-primary)] text-sm flex items-center justify-between gap-2">
                    <span>{tableNotice}</span>
                    <button type="button" onClick={() => setTableNotice(null)} className="btn btn-ghost px-2 py-0.5 text-xs" aria-label="Dismiss notification">
                        ✕
                    </button>
                </div>
            )}

            {/* File Table */}
            <FileTable
                files={files}
                search={search}
                allSelectedOnPage={allSelectedOnPage}
                someSelectedOnPage={someSelectedOnPage}
                setSelectedForPage={setSelectedForPage}
                isSelectedOnPage={isSelectedOnPage}
                toggleSelected={toggleSelected}
                openInspector={openInspector}
                downloadJobs={downloadJobs}
                auditingFileId={auditingFileId}
                inspectedFileId={inspectedFile?.id ?? null}
                repairBusy={repairBusy}
                handleAuditFile={handleAuditFile}
                preparingBatch={preparingBatch}
                batchDownloading={batchDownloading}
                openRestorePicker={openRestorePicker}
                restoreBusy={restoreBusy}
                isDownloading={isDownloading}
                handleDownloadOne={handleDownloadOne}
                requestDelete={(file) => setPendingDeleteFile(file)}
                deleting={deleting}
                deletingId={deletingId}
            />

            {/* Pagination */}
            {totalPages > 1 && (
                <Pagination page={page} totalPages={totalPages} onPageChange={setPage} />
            )}

            {/* Summary */}
            {total > 0 && (
                <div className="text-sm text-muted text-center mono">
                    {search && `${total} MATCHES · `}
                    PAGE {page}/{totalPages}
                </div>
            )}

            {/* File Details Drawer */}
            {inspectedFile && (
                <FileDetailsDrawer
                    inspectedFile={inspectedFile}
                    advancedMode={advancedMode}
                    closeInspector={closeInspector}
                    drawerError={drawerError}
                    drawerNotice={drawerNotice}
                    restoreBusy={restoreBusy}
                    openRestorePicker={openRestorePicker}
                    handleDownloadOne={handleDownloadOne}
                    isDownloading={isDownloading}
                    auditingFileId={auditingFileId}
                    repairBusy={repairBusy}
                    handleAuditFile={handleAuditFile}
                    handleRepairFile={handleRepairFile}
                    lastAuditResult={lastAuditResult}
                    lastRepairResult={lastRepairResult}
                    confirmDelete={confirmDelete}
                    setConfirmDelete={setConfirmDelete}
                    deleting={deleting}
                    handleDelete={handleDelete}
                />
            )}
            <FolderPickerModal
                open={restorePickerOpen}
                title={restoreTarget ? `Restore "${restoreTarget.name}" to Local Folder` : 'Select Destination Folder'}
                includeFiles={false}
                confirmLabel={restoreOverwrite ? 'Restore (Overwrite Allowed)' : 'Restore Here'}
                footerExtra={
                    <label className="flex items-center gap-2 text-xs text-[var(--text-secondary)] cursor-pointer select-none">
                        <input
                            type="checkbox"
                            className="checkbox"
                            checked={restoreOverwrite}
                            onChange={(e) => setRestoreOverwrite(e.target.checked)}
                        />
                        <span>Allow overwriting an existing file with the same name in this folder</span>
                    </label>
                }
                onSelect={(dir) => void handleRestoreToLocalDir(dir)}
                onClose={() => setRestorePickerOpen(false)}
            />
            {pendingDeleteFile && createPortal(
                <div
                    className="fixed inset-0 z-50 bg-black/60 backdrop-blur-sm flex items-center justify-center p-4"
                    role="dialog"
                    aria-modal="true"
                    aria-labelledby="confirm-delete-title"
                    onClick={() => !deleting && setPendingDeleteFile(null)}
                >
                    <div
                        className="card max-w-md w-full p-5 space-y-4 border border-[var(--accent-danger)]/40"
                        onClick={(e) => e.stopPropagation()}
                    >
                        <div className="space-y-1">
                            <h3
                                id="confirm-delete-title"
                                className="text-base font-semibold text-[var(--accent-danger)]"
                            >
                                Confirm Backup Deletion
                            </h3>
                            <p className="text-sm font-medium text-[var(--text-primary)] break-all">
                                {pendingDeleteFile.name}{' '}
                                <span className="text-xs text-muted mono">
                                    ({formatBytes(pendingDeleteFile.size_bytes)})
                                </span>
                            </p>
                        </div>
                        <p className="text-sm text-muted">
                            {DELETE_CONFIRM_COPY}
                        </p>
                        <div className="flex justify-end gap-2 pt-2">
                            <button
                                type="button"
                                className="btn btn-secondary text-sm"
                                disabled={deleting}
                                onClick={() => setPendingDeleteFile(null)}
                            >
                                Cancel
                            </button>
                            <button
                                type="button"
                                className="btn btn-danger text-sm"
                                disabled={deleting}
                                onClick={() => void handleDelete(pendingDeleteFile.id)}
                            >
                                {deleting && deletingId === pendingDeleteFile.id ? 'Deleting…' : 'Delete Permanently'}
                            </button>
                        </div>
                    </div>
                </div>,
                document.body
            )}
        </div>
    );
}
