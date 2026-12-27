import {
  createContext,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import { api, type StatusResponse } from '../hooks/api';

export interface StatusContextValue {
  status: StatusResponse | null;
  loading: boolean;
  error: string | null;
  refetch: () => Promise<void>;
}

export const StatusContext = createContext<StatusContextValue | null>(null);

interface StatusProviderProps {
  refreshInterval?: number;
  children: ReactNode;
}

/**
 * Shared polling provider for `/api/v1/status` so Layout and active route pages
 * (Dashboard, Nodes, Settings, Metrics, Backup) share one interval and instant refetch state.
 */
export function StatusProvider({ refreshInterval = 5000, children }: StatusProviderProps) {
  const [status, setStatus] = useState<StatusResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const mountedRef = useRef(true);
  const seqRef = useRef(0);

  const refetch = useCallback(async () => {
    const seq = ++seqRef.current;
    try {
      const data = await api.getStatus();
      if (!mountedRef.current || seq !== seqRef.current) return;
      setStatus(data);
      setError(null);
    } catch (err) {
      if (!mountedRef.current || seq !== seqRef.current) return;
      setError(err instanceof Error ? err.message : 'Failed to fetch status');
    } finally {
      if (mountedRef.current && seq === seqRef.current) setLoading(false);
    }
  }, []);

  useEffect(() => {
    mountedRef.current = true;
    void refetch();
    const interval = setInterval(() => void refetch(), refreshInterval);
    return () => {
      mountedRef.current = false;
      clearInterval(interval);
    };
  }, [refetch, refreshInterval]);

  const value = useMemo<StatusContextValue>(
    () => ({ status, loading, error, refetch }),
    [status, loading, error, refetch]
  );

  return <StatusContext.Provider value={value}>{children}</StatusContext.Provider>;
}
