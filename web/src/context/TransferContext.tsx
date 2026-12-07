import {
  createContext,
  useContext,
  useEffect,
  useRef,
  useState,
  useCallback,
  type ReactNode,
} from 'react';
import { api, normalizeApiError } from '../hooks/api';
import { calculatePercent } from '../utils/transferMath';
import {
  computeSmoothedEtaSeconds,
  updateEmaSpeedSample,
  type EmaSpeedState,
} from '../utils/transferSpeed';

export interface TransferItem {
  id: string;
  file_id: string | null;
  direction: 'upload' | 'download';
  status: 'in_progress' | 'paused' | 'completed' | 'failed';
  file_name: string;
  file_size: number;
  bytes_transferred: number;
  percent_complete: number;
  chunks_completed?: number;
  total_chunks?: number;
  eta_seconds: number | null;
  speed_bps?: number;
  started_at: number;
  completed_at?: number;
  error: string | null;
  has_retained_source: boolean;
  destination?: string | null;
  stage_label?: string | null;
}

interface TransferContextValue {
  transfers: TransferItem[];
  activeCount: number;
  isDownloading: (fileId: string) => boolean;
  resumeTransfer: (id: string) => Promise<void>;
  cancelTransfer: (id: string) => Promise<void>;
  dismissTransfer: (id: string) => Promise<void>;
  clearCompleted: () => void;
  trackLocalDownload: (fileId: string, fileName: string, totalBytes: number, destination?: string) => void;
  updateLocalDownloadProgress: (
    fileId: string,
    bytesReceived: number,
    totalBytes: number,
    status: 'in_progress' | 'completed' | 'failed',
    error?: string
  ) => void;
  trackLocalUpload: (id: string, fileName: string, totalBytes: number, stageLabel?: string) => void;
  updateLocalUploadProgress: (
    id: string,
    percent: number,
    bytesTransferred: number,
    status: 'in_progress' | 'completed' | 'failed',
    error?: string,
    fileId?: string | null,
    stageLabel?: string | null
  ) => void;
}

const TransferContext = createContext<TransferContextValue | null>(null);

const STORAGE_KEY = 'backdit_completed_transfers';
const MAX_HISTORY = 50;

function loadHistory(): TransferItem[] {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.slice(0, MAX_HISTORY) : [];
  } catch {
    return [];
  }
}

function saveHistory(items: TransferItem[]) {
  try {
    const completed = items
      .filter((t) => t.status === 'completed' || t.status === 'failed')
      .slice(0, MAX_HISTORY);
    localStorage.setItem(STORAGE_KEY, JSON.stringify(completed));
  } catch {
    // Ignore storage quota errors
  }
}

export function TransferProvider({ children }: { children: ReactNode }) {
  const [localDownloads, setLocalDownloads] = useState<Map<string, TransferItem>>(new Map());
  const [localUploads, setLocalUploads] = useState<Map<string, TransferItem>>(new Map());
  const [daemonTransfers, setDaemonTransfers] = useState<TransferItem[]>([]);
  const [history, setHistory] = useState<TransferItem[]>(() => loadHistory());
  const [dismissedIds, setDismissedIds] = useState<Set<string>>(() => new Set());

  useEffect(() => {
    saveHistory(history);
  }, [history]);

  // Rolling 3-5s EMA rate tracker per transfer ID
  const speedMapRef = useRef<Map<string, EmaSpeedState>>(new Map());

  const applyEmaRate = useCallback(
    (key: string, bytesTransferred: number, totalBytes: number, status: TransferItem['status']) => {
      const nowMs = Date.now();
      if (status === 'completed' || status === 'failed') {
        speedMapRef.current.delete(key);
        return {
          speed_bps: status === 'completed' ? 0 : undefined,
          eta_seconds: status === 'completed' ? 0 : null,
        };
      }
      const nextSample = updateEmaSpeedSample(
        speedMapRef.current.get(key),
        bytesTransferred,
        nowMs
      );
      speedMapRef.current.set(key, nextSample);
      const speed = nextSample.hasRate ? nextSample.emaBps : 0;
      const remaining = Math.max(0, totalBytes - bytesTransferred);
      const eta = computeSmoothedEtaSeconds(remaining, speed);
      return { speed_bps: speed, eta_seconds: eta };
    },
    []
  );

  const trackLocalDownload = useCallback(
    (fileId: string, fileName: string, totalBytes: number, destination?: string) => {
      speedMapRef.current.set(`dl-${fileId}`, {
        lastBytes: 0,
        lastTimeMs: Date.now(),
        emaBps: 0,
        hasRate: false,
      });
      setLocalDownloads((prev) => {
        const next = new Map(prev);
        next.set(fileId, {
          id: `dl-${fileId}`,
          file_id: fileId,
          direction: 'download',
          status: 'in_progress',
          file_name: fileName,
          file_size: totalBytes,
          bytes_transferred: 0,
          percent_complete: 0,
          eta_seconds: null,
          speed_bps: 0,
          started_at: Date.now(),
          error: null,
          has_retained_source: false,
          destination,
        });
        return next;
      });
    },
    []
  );

  const updateLocalDownloadProgress = useCallback(
    (
      fileId: string,
      bytesReceived: number,
      totalBytes: number,
      status: 'in_progress' | 'completed' | 'failed',
      error?: string
    ) => {
      setLocalDownloads((prev) => {
        const next = new Map(prev);
        const existing = next.get(fileId);
        const size = totalBytes > 0 ? totalBytes : existing?.file_size ?? bytesReceived;
        const pct = status === 'completed' ? 100 : calculatePercent(bytesReceived, size);
        const { speed_bps, eta_seconds } = applyEmaRate(
          `dl-${fileId}`,
          status === 'completed' ? size : bytesReceived,
          size,
          status
        );
        const item: TransferItem = {
          id: existing?.id ?? `dl-${fileId}`,
          file_id: fileId,
          direction: 'download',
          status,
          file_name: existing?.file_name ?? 'Download',
          file_size: size,
          bytes_transferred: status === 'completed' ? size : bytesReceived,
          percent_complete: pct,
          eta_seconds,
          speed_bps,
          started_at: existing?.started_at ?? Date.now(),
          completed_at: status === 'completed' || status === 'failed' ? Date.now() : undefined,
          error: status === 'failed' ? (error ?? 'Download failed') : null,
          has_retained_source: false,
          destination: existing?.destination,
        };
        next.set(fileId, item);
        return next;
      });
      if (status === 'completed' || status === 'failed') {
        const size = totalBytes > 0 ? totalBytes : bytesReceived;
        const pct = status === 'completed' ? 100 : calculatePercent(bytesReceived, size);
        const completedItem: TransferItem = {
          id: `dl-${fileId}`,
          file_id: fileId,
          direction: 'download',
          status,
          file_name: 'Download',
          file_size: size,
          bytes_transferred: status === 'completed' ? size : bytesReceived,
          percent_complete: pct,
          eta_seconds: null,
          speed_bps: 0,
          started_at: Date.now(),
          completed_at: Date.now(),
          error: status === 'failed' ? (error ?? 'Download failed') : null,
          has_retained_source: false,
        };
        setHistory((prevHist) =>
          [completedItem, ...prevHist.filter((h) => h.id !== completedItem.id)].slice(
            0,
            MAX_HISTORY
          )
        );
      }
    },
    [applyEmaRate]
  );

  const trackLocalUpload = useCallback(
    (id: string, fileName: string, totalBytes: number, stageLabel?: string) => {
      speedMapRef.current.set(id, {
        lastBytes: 0,
        lastTimeMs: Date.now(),
        emaBps: 0,
        hasRate: false,
      });
      setLocalUploads((prev) => {
        const next = new Map(prev);
        next.set(id, {
          id,
          file_id: null,
          direction: 'upload',
          status: 'in_progress',
          file_name: fileName,
          file_size: totalBytes,
          bytes_transferred: 0,
          percent_complete: 0,
          eta_seconds: null,
          speed_bps: 0,
          started_at: Date.now(),
          error: null,
          has_retained_source: false,
          stage_label: stageLabel ?? null,
        });
        return next;
      });
    },
    []
  );

  const updateLocalUploadProgress = useCallback(
    (
      id: string,
      percent: number,
      bytesTransferred: number,
      status: 'in_progress' | 'completed' | 'failed',
      error?: string,
      fileId?: string | null,
      stageLabel?: string | null
    ) => {
      setLocalUploads((prev) => {
        const next = new Map(prev);
        const existing = next.get(id);
        const totalSize = existing?.file_size ?? bytesTransferred;
        const effectiveBytes = status === 'completed' ? totalSize : bytesTransferred;
        const { speed_bps, eta_seconds } = applyEmaRate(id, effectiveBytes, totalSize, status);
        const item: TransferItem = {
          id,
          file_id: fileId ?? existing?.file_id ?? null,
          direction: 'upload',
          status,
          file_name: existing?.file_name ?? 'Upload',
          file_size: totalSize,
          bytes_transferred: effectiveBytes,
          percent_complete: status === 'completed' ? 100 : percent,
          eta_seconds,
          speed_bps,
          started_at: existing?.started_at ?? Date.now(),
          completed_at: status === 'completed' || status === 'failed' ? Date.now() : undefined,
          error: status === 'failed' ? (error ?? 'Upload failed') : null,
          has_retained_source: false,
          stage_label:
            stageLabel !== undefined ? stageLabel : (existing?.stage_label ?? null),
        };
        next.set(id, item);
        return next;
      });
      if (status === 'completed' || status === 'failed') {
        const completedItem: TransferItem = {
          id,
          file_id: fileId ?? null,
          direction: 'upload',
          status,
          file_name: 'Upload',
          file_size: bytesTransferred,
          bytes_transferred: bytesTransferred,
          percent_complete: status === 'completed' ? 100 : percent,
          eta_seconds: null,
          speed_bps: 0,
          started_at: Date.now(),
          completed_at: Date.now(),
          error: status === 'failed' ? (error ?? 'Upload failed') : null,
          has_retained_source: false,
          stage_label: stageLabel ?? null,
        };
        setHistory((prevHist) => [completedItem, ...prevHist.filter((h) => h.id !== id)].slice(0, MAX_HISTORY));
      }
    },
    [applyEmaRate]
  );

  useEffect(() => {
    let mounted = true;

    const poll = async () => {
      try {
        const response = await api.getTransfers<TransferItem[]>();
        if (mounted && Array.isArray(response)) {
          const enriched = response.map((t) => {
            const { speed_bps, eta_seconds } = applyEmaRate(
              `daemon-${t.id}`,
              t.bytes_transferred,
              t.file_size,
              t.status
            );
            const percent_complete =
              t.file_size > 0
                ? Math.min(100, Math.max(0, (t.bytes_transferred / t.file_size) * 100))
                : t.percent_complete;
            return {
              ...t,
              percent_complete,
              speed_bps,
              eta_seconds: t.eta_seconds ?? eta_seconds,
            };
          });
          setDaemonTransfers(enriched);
        }
      } catch {
        // Transient offline poll
      }
    };

    poll();
    const transferInterval = setInterval(poll, 1000);
    return () => {
      mounted = false;
      clearInterval(transferInterval);
    };
  }, [applyEmaRate]);

  const resumeTransfer = useCallback(async (id: string) => {
    try {
      await api.resumeTransfer(id);
      const response = await api.getTransfers<TransferItem[]>();
      setDaemonTransfers(response);
    } catch (err) {
      throw normalizeApiError(err);
    }
  }, []);

  const removeLocalTransferEntry = useCallback((id: string) => {
    setDismissedIds((prev) => new Set(prev).add(id));
    setDaemonTransfers((prev) => prev.filter((t) => t.id !== id));
    setLocalDownloads((prev) => {
      const next = new Map(prev);
      for (const [k, v] of next.entries()) {
        if (v.id === id) {
          next.delete(k);
          break;
        }
      }
      return next;
    });
    setLocalUploads((prev) => {
      const next = new Map(prev);
      for (const [k, v] of next.entries()) {
        if (v.id === id) {
          next.delete(k);
          break;
        }
      }
      return next;
    });
    setHistory((prev) => {
      const updated = prev.filter((t) => t.id !== id);
      saveHistory(updated);
      return updated;
    });
  }, []);

  const cancelTransfer = useCallback(
    async (id: string) => {
      if (!id.startsWith('dl-') && !id.startsWith('up-')) {
        try {
          await api.deleteTransfer(id);
        } catch (err) {
          throw normalizeApiError(err);
        }
      }
      removeLocalTransferEntry(id);
    },
    [removeLocalTransferEntry]
  );

  const dismissTransfer = useCallback(
    async (id: string) => {
      if (!id.startsWith('dl-') && !id.startsWith('up-')) {
        try {
          await api.deleteTransfer(id);
        } catch {
          // Best effort
        }
      }
      removeLocalTransferEntry(id);
    },
    [removeLocalTransferEntry]
  );

  const clearCompleted = useCallback(() => {
    setLocalDownloads((prev) => {
      const next = new Map(prev);
      for (const [k, v] of next.entries()) {
        if (v.status === 'completed' || v.status === 'failed') next.delete(k);
      }
      return next;
    });
    setLocalUploads((prev) => {
      const next = new Map(prev);
      for (const [k, v] of next.entries()) {
        if (v.status === 'completed' || v.status === 'failed') next.delete(k);
      }
      return next;
    });
    setHistory([]);
    try {
      localStorage.removeItem(STORAGE_KEY);
    } catch {
      // Ignore
    }
  }, []);

  const isDownloading = useCallback(
    (fileId: string): boolean => localDownloads.get(fileId)?.status === 'in_progress',
    [localDownloads]
  );

  const combinedTransfers: TransferItem[] = [];
  const seenIds = new Set<string>();

  for (const item of localUploads.values()) {
    if (!dismissedIds.has(item.id) && !seenIds.has(item.id)) {
      seenIds.add(item.id);
      combinedTransfers.push(item);
    }
  }
  for (const item of localDownloads.values()) {
    if (!dismissedIds.has(item.id) && !seenIds.has(item.id)) {
      seenIds.add(item.id);
      combinedTransfers.push(item);
    }
  }
  for (const item of daemonTransfers) {
    if (!dismissedIds.has(item.id) && !seenIds.has(item.id)) {
      seenIds.add(item.id);
      combinedTransfers.push(item);
    }
  }
  for (const item of history) {
    if (!dismissedIds.has(item.id) && !seenIds.has(item.id)) {
      seenIds.add(item.id);
      combinedTransfers.push(item);
    }
  }

  const activeCount = combinedTransfers.filter((t) => t.status === 'in_progress').length;

  return (
    <TransferContext.Provider
      value={{
        transfers: combinedTransfers,
        activeCount,
        isDownloading,
        resumeTransfer,
        cancelTransfer,
        dismissTransfer,
        clearCompleted,
        trackLocalDownload,
        updateLocalDownloadProgress,
        trackLocalUpload,
        updateLocalUploadProgress,
      }}
    >
      {children}
    </TransferContext.Provider>
  );
}

export function useTransfers(): TransferContextValue {
  const ctx = useContext(TransferContext);
  if (!ctx) throw new Error('useTransfers must be used within a TransferProvider');
  return ctx;
}
