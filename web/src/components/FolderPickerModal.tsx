import { useEffect, useState, useCallback, useRef } from 'react';
import { createPortal } from 'react-dom';
import { api, normalizeApiError, type FsListResponse } from '../hooks/api';
import { formatBytes } from '../utils/transferMath';
import {
  isNotDirectoryError,
  parentDirForFileFallback,
  stripExtendedPrefix,
} from '../utils/fsPicker';

interface FolderPickerModalProps {
  open: boolean;
  title: string;
  initialPath?: string;
  includeFiles?: boolean;
  confirmLabel?: string;
  footerExtra?: React.ReactNode;
  onSelect: (path: string) => void;
  onClose: () => void;
}

export function FolderPickerModal({
  open,
  title,
  initialPath,
  includeFiles = false,
  confirmLabel,
  footerExtra,
  onSelect,
  onClose,
}: FolderPickerModalProps) {
  const [listing, setListing] = useState<FsListResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [manualPath, setManualPath] = useState(initialPath ?? '');
  const [selectedIsFile, setSelectedIsFile] = useState(false);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const loadSeqRef = useRef(0);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  const loadPath = useCallback(async (target?: string) => {
    const seq = ++loadSeqRef.current;
    setLoading(true);
    setError(null);
    setSelectedIsFile(false);
    const trimmed = target?.trim() || undefined;
    try {
      const res = await api.listFs(trimmed, includeFiles);
      if (seq !== loadSeqRef.current) return;
      setListing(res);
      setManualPath(res.current_path ?? '');
    } catch (err) {
      if (seq !== loadSeqRef.current) return;
      const normalized = normalizeApiError(err);
      const fallbackDir =
        trimmed && isNotDirectoryError(normalized) ? parentDirForFileFallback(trimmed) : null;
      if (trimmed && fallbackDir && fallbackDir !== trimmed) {
        try {
          const res = await api.listFs(fallbackDir, includeFiles);
          if (seq !== loadSeqRef.current) return;
          setListing(res);
          const cleanTarget = stripExtendedPrefix(trimmed).toLowerCase();
          const matchedFile = includeFiles
            ? res.entries.find(
                (entry) =>
                  !entry.is_dir && stripExtendedPrefix(entry.path).toLowerCase() === cleanTarget
              )
            : undefined;
          if (matchedFile) {
            setManualPath(matchedFile.path);
            setSelectedIsFile(true);
          } else {
            setManualPath(res.current_path ?? '');
          }
          return;
        } catch (fallbackErr) {
          if (seq !== loadSeqRef.current) return;
          setError(normalizeApiError(fallbackErr).message);
          return;
        }
      }
      setError(normalized.message);
    } finally {
      if (seq === loadSeqRef.current) setLoading(false);
    }
  }, [includeFiles]);

  useEffect(() => {
    if (!open) return;
    const opener = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    inputRef.current?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onCloseRef.current();
    };
    window.addEventListener('keydown', onKey);
    return () => {
      window.removeEventListener('keydown', onKey);
      opener?.focus();
    };
  }, [open]);

  useEffect(() => {
    if (!open) return;
    void loadPath(initialPath?.trim() || undefined);
  }, [open, initialPath, loadPath]);

  if (!open) return null;

  return createPortal(
    <div
      className="no-print fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/55 backdrop-blur-[1px]"
      role="dialog"
      aria-modal="true"
      aria-label={title}
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="bg-[var(--bg-surface)] border border-[var(--border-default)] rounded-xl max-w-lg w-full p-5 space-y-4 fade-in shadow-2xl">
        <div className="flex items-center justify-between gap-2">
          <h3 className="text-base font-semibold">{title}</h3>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close dialog"
            className="btn btn-ghost px-2 py-1 text-xs"
          >
            ✕
          </button>
        </div>

        <div className="flex gap-2">
          <input
            ref={inputRef}
            type="text"
            aria-label="Path"
            value={manualPath}
            onChange={(e) => setManualPath(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter') void loadPath(manualPath.trim() || undefined);
            }}
            placeholder="Enter path or pick below…"
            className="input input-mono text-xs flex-1"
          />
          <button
            type="button"
            onClick={() => void loadPath(manualPath.trim() || undefined)}
            className="btn btn-secondary text-xs"
            disabled={loading}
          >
            Go
          </button>
        </div>

        <div className="flex items-center justify-between text-xs text-muted">
          <span className="mono truncate">
            {listing?.current_path ?? 'Drives / Root'}
          </span>
          {listing?.current_path && (
            <button
              type="button"
              onClick={() => void loadPath(listing.parent_path ?? undefined)}
              className="btn btn-ghost px-2 py-1 text-xs shrink-0"
              disabled={loading}
            >
              ↑ Up
            </button>
          )}
        </div>

        {error && (
          <div
            role="alert"
            className="p-2.5 rounded bg-[var(--accent-danger)]/10 border border-[var(--accent-danger)]/30 text-xs text-[var(--accent-danger)]"
          >
            {error}
          </div>
        )}

        <div className="border border-[var(--border-subtle)] rounded-lg bg-[var(--bg-elevated)] max-h-64 overflow-y-auto divide-y divide-[var(--border-subtle)]">
          {loading ? (
            <div className="p-6 text-center text-xs text-muted mono">LOADING…</div>
          ) : !listing || listing.entries.length === 0 ? (
            <div className="p-6 text-center text-xs text-muted">
              {includeFiles ? 'No files or subfolders found' : 'No subfolders found'}
            </div>
          ) : (
            listing.entries.map((entry) => {
              const isSelected = manualPath.trim() === entry.path;
              return (
                <button
                  key={entry.path}
                  type="button"
                  onClick={() => {
                    if (entry.is_dir) {
                      void loadPath(entry.path);
                    } else {
                      setManualPath(entry.path);
                      setSelectedIsFile(true);
                    }
                  }}
                  onDoubleClick={() => {
                    if (!entry.is_dir) {
                      onSelect(entry.path);
                      onClose();
                    }
                  }}
                  className={`w-full text-left px-3 py-2 text-xs hover:bg-[var(--bg-surface)] flex items-center justify-between gap-2 transition-colors ${
                    isSelected ? 'bg-[var(--accent-primary)]/15 text-[var(--accent-primary)]' : ''
                  }`}
                >
                  <span className="flex items-center gap-2 min-w-0">
                    <span aria-hidden="true" className={entry.is_dir ? 'text-[var(--accent-primary)]' : 'text-[var(--text-muted)]'}>
                      {entry.is_dir ? '▸' : '•'}
                    </span>
                    <span className="mono truncate">{entry.name}</span>
                  </span>
                  {!entry.is_dir && entry.size_bytes != null && (
                    <span className="mono text-[10px] text-[var(--text-muted)] shrink-0">
                      {formatBytes(entry.size_bytes)}
                    </span>
                  )}
                </button>
              );
            })
          )}
        </div>

        {footerExtra && <div className="pt-1">{footerExtra}</div>}

        <div className="flex justify-end gap-2 pt-1">
          <button type="button" onClick={onClose} className="btn btn-secondary text-xs">
            Cancel
          </button>
          <button
            type="button"
            onClick={() => {
              const chosen = (manualPath.trim() || listing?.current_path || '').trim();
              if (chosen) {
                onSelect(chosen);
                onClose();
              }
            }}
            disabled={!manualPath.trim() && !listing?.current_path}
            className="btn btn-primary text-xs"
          >
            {confirmLabel ?? (selectedIsFile ? 'Select File' : 'Select Folder')}
          </button>
        </div>
      </div>
    </div>,
    document.body
  );
}
