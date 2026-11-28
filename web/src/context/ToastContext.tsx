import {
  createContext,
  useCallback,
  useContext,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react';

export type ToastKind = 'success' | 'info' | 'warning' | 'error';

export interface ToastItem {
  id: string;
  kind: ToastKind;
  title: string;
  description?: string;
}

export interface ConfirmOptions {
  title: string;
  message: string;
  confirmLabel?: string;
  cancelLabel?: string;
  destructive?: boolean;
}

interface PendingConfirm extends ConfirmOptions {
  resolve: (accepted: boolean) => void;
}

interface ToastContextValue {
  toast: (kind: ToastKind, title: string, description?: string, durationMs?: number) => void;
  confirm: (options: ConfirmOptions) => Promise<boolean>;
}

const ToastContext = createContext<ToastContextValue | null>(null);

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const [pendingConfirm, setPendingConfirm] = useState<PendingConfirm | null>(null);
  const seqRef = useRef(0);

  const dismissToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const toast = useCallback(
    (kind: ToastKind, title: string, description?: string, durationMs = 4500) => {
      seqRef.current += 1;
      const id = `toast-${seqRef.current}-${Date.now()}`;
      setToasts((prev) => [...prev.slice(-4), { id, kind, title, description }]);
      if (durationMs > 0) {
        window.setTimeout(() => {
          dismissToast(id);
        }, durationMs);
      }
    },
    [dismissToast]
  );

  const confirm = useCallback((options: ConfirmOptions) => {
    return new Promise<boolean>((resolve) => {
      setPendingConfirm({ ...options, resolve });
    });
  }, []);

  const finishConfirm = (accepted: boolean) => {
    if (pendingConfirm) {
      pendingConfirm.resolve(accepted);
      setPendingConfirm(null);
    }
  };

  const value = useMemo(() => ({ toast, confirm }), [toast, confirm]);

  return (
    <ToastContext.Provider value={value}>
      {children}

      {/* Top-right Toast Stack */}
      {toasts.length > 0 && (
        <div
          aria-live="polite"
          className="no-print fixed top-4 right-4 z-50 flex flex-col gap-2 w-[min(23rem,calc(100vw-2rem))]"
        >
          {toasts.map((item) => {
            const borderClass =
              item.kind === 'error'
                ? 'border-[var(--accent-danger)]/50'
                : item.kind === 'warning'
                  ? 'border-[var(--accent-warning)]/50'
                  : item.kind === 'success'
                    ? 'border-[var(--accent-primary)]/45'
                    : 'border-[var(--accent-info)]/45';
            const dotClass =
              item.kind === 'error'
                ? 'bad'
                : item.kind === 'warning'
                  ? 'warn'
                  : item.kind === 'success'
                    ? 'good'
                    : 'neutral';
            return (
              <div
                key={item.id}
                role="status"
                className={`bg-[var(--bg-surface)] border ${borderClass} rounded-lg p-3 shadow-lg flex items-start gap-2.5 fade-in`}
                style={{ boxShadow: 'var(--shadow-elevated)' }}
              >
                <span className={`status-dot ${dotClass} mt-1.5`} aria-hidden="true" />
                <div className="min-w-0 flex-1">
                  <p className="text-sm font-medium text-[var(--text-primary)]">{item.title}</p>
                  {item.description && (
                    <p className="text-xs text-[var(--text-secondary)] mt-0.5 break-words">
                      {item.description}
                    </p>
                  )}
                </div>
                <button
                  type="button"
                  onClick={() => dismissToast(item.id)}
                  className="btn btn-ghost p-1 text-xs"
                  aria-label="Dismiss notification"
                >
                  ✕
                </button>
              </div>
            );
          })}
        </div>
      )}

      {/* Accessible In-App Confirmation Modal */}
      {pendingConfirm && (
        <div
          className="no-print fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/55 backdrop-blur-[1px]"
          role="dialog"
          aria-modal="true"
          aria-labelledby="backdit-confirm-title"
        >
          <div
            className="bg-[var(--bg-surface)] border border-[var(--border-default)] rounded-xl max-w-md w-full p-5 space-y-4 fade-in"
            style={{ boxShadow: 'var(--shadow-elevated)' }}
          >
            <h3 id="backdit-confirm-title" className="text-base font-semibold">
              {pendingConfirm.title}
            </h3>
            <p className="text-sm text-[var(--text-secondary)] whitespace-pre-line">
              {pendingConfirm.message}
            </p>
            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => finishConfirm(false)}
                className="btn btn-secondary"
              >
                {pendingConfirm.cancelLabel || 'Cancel'}
              </button>
              <button
                type="button"
                onClick={() => finishConfirm(true)}
                className={`btn ${pendingConfirm.destructive ? 'btn-danger' : 'btn-primary'}`}
              >
                {pendingConfirm.confirmLabel || 'Confirm'}
              </button>
            </div>
          </div>
        </div>
      )}
    </ToastContext.Provider>
  );
}

export function useToast(): ToastContextValue {
  const ctx = useContext(ToastContext);
  if (!ctx) throw new Error('useToast must be used inside ToastProvider');
  return ctx;
}
