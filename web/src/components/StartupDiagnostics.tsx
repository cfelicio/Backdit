import { useState, useEffect, useCallback, useRef } from 'react';
import { api, exchangeLaunchCode, normalizeApiError } from '../hooks/api';
import { extractLaunchCodeFromHash, getStoredBrowserToken } from '../lib/platform';

export type DiagnosticStage = 'token' | 'status';

export interface StageInfo {
  id: DiagnosticStage;
  label: string;
  description: string;
}

const STAGES: StageInfo[] = [
  {
    id: 'token',
    label: 'Session Authentication',
    description: 'Verifying API bearer token against daemon',
  },
  {
    id: 'status',
    label: 'Node Connection',
    description: 'Checking initialization & daemon readiness',
  },
];

interface StartupDiagnosticsProps {
  onReady: (initialized: boolean) => void;
  onNeedsAuth?: (reason?: string) => void;
}

const inFlightLaunchExchanges = new Map<string, Promise<void>>();

function exchangeLaunchCodeOnce(code: string): Promise<void> {
  const existing = inFlightLaunchExchanges.get(code);
  if (existing) return existing;
  const promise = exchangeLaunchCode(code)
    .then(() => undefined)
    .finally(() => {
      inFlightLaunchExchanges.delete(code);
    });
  inFlightLaunchExchanges.set(code, promise);
  return promise;
}

export function StartupDiagnostics({ onReady, onNeedsAuth }: StartupDiagnosticsProps) {
  const [currentStage, setCurrentStage] = useState<DiagnosticStage>('token');
  const [stageStatus, setStageStatus] = useState<
    Record<DiagnosticStage, 'pending' | 'running' | 'success' | 'failed'>
  >({
    token: 'pending',
    status: 'pending',
  });
  const [attempt, setAttempt] = useState(1);
  const [fatalError, setFatalError] = useState<string | null>(null);
  const mountedRef = useRef(true);
  const activeLaunchCodeRef = useRef<string | null>(null);

  const maxAttempts = 12;

  const runStartupSequence = useCallback(async () => {
    setFatalError(null);

    const launchCode =
      extractLaunchCodeFromHash(window.location.hash) ?? activeLaunchCodeRef.current;
    if (launchCode) {
      activeLaunchCodeRef.current = launchCode;
      if (window.location.hash) {
        window.history.replaceState(null, '', window.location.pathname + window.location.search);
      }
      setCurrentStage('token');
      setStageStatus((prev) => ({ ...prev, token: 'running' }));
      try {
        await exchangeLaunchCodeOnce(launchCode);
        activeLaunchCodeRef.current = null;
      } catch (err) {
        activeLaunchCodeRef.current = null;
        if (!mountedRef.current) return;
        const norm = normalizeApiError(err);
        setStageStatus((prev) => ({ ...prev, token: 'failed' }));
        onNeedsAuth?.(norm.message);
        return;
      }
    }

    const existingToken = getStoredBrowserToken();
    if (!existingToken) {
      onNeedsAuth?.();
      return;
    }

    for (let currentAttempt = 1; currentAttempt <= maxAttempts; currentAttempt++) {
      if (!mountedRef.current) return;
      setAttempt(currentAttempt);

      setCurrentStage('token');
      setStageStatus((prev) => ({ ...prev, token: 'running' }));
      let configStatus: { initialized: boolean };
      try {
        configStatus = await api.getConfigStatus();
        if (!mountedRef.current) return;
        setStageStatus((prev) => ({ ...prev, token: 'success' }));
      } catch (err) {
        if (!mountedRef.current) return;
        const norm = normalizeApiError(err);
        if (norm.code === 'authentication_required') {
          onNeedsAuth?.(norm.message);
          return;
        }
        setStageStatus((prev) => ({ ...prev, token: 'failed' }));
        if (currentAttempt === maxAttempts) {
          setFatalError(`Unable to connect to Backdit node API: ${norm.message}`);
          return;
        }
        await new Promise((r) => setTimeout(r, 1000));
        continue;
      }

      setCurrentStage('status');
      setStageStatus((prev) => ({ ...prev, status: 'running' }));
      try {
        if (configStatus.initialized) {
          await api.getStatus();
        }
        if (!mountedRef.current) return;
        setStageStatus((prev) => ({ ...prev, status: 'success' }));
        onReady(configStatus.initialized);
        return;
      } catch (err) {
        if (!mountedRef.current) return;
        const norm = normalizeApiError(err);
        if (norm.code === 'authentication_required') {
          onNeedsAuth?.(norm.message);
          return;
        }
        setStageStatus((prev) => ({ ...prev, status: 'failed' }));
        if (currentAttempt === maxAttempts) {
          setFatalError(`Node status verification failed: ${norm.message}`);
          return;
        }
        await new Promise((r) => setTimeout(r, 1000));
      }
    }
  }, [maxAttempts, onReady, onNeedsAuth]);

  useEffect(() => {
    mountedRef.current = true;
    void runStartupSequence();
    return () => {
      mountedRef.current = false;
    };
  }, [runStartupSequence]);

  const handleRetry = () => {
    setStageStatus({
      token: 'pending',
      status: 'pending',
    });
    void runStartupSequence();
  };

  return (
    <div
      className="min-h-screen flex items-center justify-center p-6 bg-[var(--bg-canvas)]"
      role="region"
      aria-label="Application Startup Diagnostics"
    >
      <div className="card p-7 max-w-lg w-full space-y-6 fade-in">
        <div className="flex items-center gap-3">
          <span
            className={`flex items-center justify-center w-10 h-10 rounded-lg font-bold text-lg ${
              fatalError
                ? 'bg-[var(--accent-danger)]/15 text-[var(--accent-danger)]'
                : 'bg-[var(--accent-primary-tint)] text-[var(--accent-primary)] animate-pulse'
            }`}
            aria-hidden="true"
          >
            {fatalError ? '!' : '◈'}
          </span>
          <div>
            <h1 className="text-lg font-semibold text-[var(--text-primary)]">
              {fatalError ? 'Connection Failed' : 'Connecting to Backdit Node'}
            </h1>
            <p className="text-xs text-[var(--text-secondary)]">
              {fatalError
                ? 'The node service could not reach readiness.'
                : `Stage check (Attempt ${attempt} of ${maxAttempts})`}
            </p>
          </div>
        </div>

        <div className="space-y-2.5" role="list">
          {STAGES.map((s) => {
            const status = stageStatus[s.id];
            const isCurrent = currentStage === s.id && !fatalError;

            let badge = '○';
            let badgeClass = 'text-[var(--text-muted)]';
            if (status === 'success') {
              badge = '✓';
              badgeClass = 'text-[var(--accent-success)] font-bold';
            } else if (status === 'running') {
              badge = '◌';
              badgeClass = 'text-[var(--accent-primary)] animate-spin font-bold';
            } else if (status === 'failed') {
              badge = '✕';
              badgeClass = 'text-[var(--accent-danger)] font-bold';
            }

            return (
              <div
                key={s.id}
                role="listitem"
                className={`p-3 rounded-lg border transition-colors ${
                  isCurrent
                    ? 'border-[var(--accent-primary)] bg-[var(--bg-elevated)]'
                    : 'border-[var(--border-subtle)] bg-[var(--bg-elevated)]/60'
                }`}
              >
                <div className="flex items-center justify-between mb-0.5">
                  <span className="text-sm font-medium text-[var(--text-primary)]">{s.label}</span>
                  <span className={`mono text-sm ${badgeClass}`} aria-label={status}>
                    {badge}
                  </span>
                </div>
                <p className="text-xs text-[var(--text-secondary)]">{s.description}</p>
              </div>
            );
          })}
        </div>

        {fatalError && (
          <div
            className="p-3.5 rounded-lg bg-[var(--accent-danger)]/10 border border-[var(--accent-danger)]/30 text-xs text-[var(--accent-danger)]"
            role="alert"
          >
            <div className="font-semibold mb-1">Diagnostic Details</div>
            <p className="whitespace-pre-wrap">{fatalError}</p>
          </div>
        )}

        <div className="flex items-center gap-3">
          {fatalError ? (
            <>
              <button
                type="button"
                onClick={handleRetry}
                className="btn btn-primary flex-1"
              >
                Retry Connection
              </button>
              <button
                type="button"
                onClick={() => onNeedsAuth?.()}
                className="btn btn-secondary flex-1"
              >
                Change API Token
              </button>
            </>
          ) : (
            <div className="w-full flex items-center justify-center text-xs text-[var(--text-muted)] mono py-1">
              Waiting for daemon readiness…
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
