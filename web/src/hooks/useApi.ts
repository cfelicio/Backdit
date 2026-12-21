import { useState, useEffect, useCallback, useRef } from 'react';
import {
    api,
    StatusResponse,
    FileInfo,
    MetricsResponse,
    IntegrityResponse,
} from './api';

/**
 * Hook for fetching node status with auto-refresh
 */
export function useStatus(refreshInterval = 5000) {
    const [status, setStatus] = useState<StatusResponse | null>(null);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<string | null>(null);
    const mountedRef = useRef(true);
    const seqRef = useRef(0);

    const fetchStatus = useCallback(async () => {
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
        void fetchStatus();
        const interval = setInterval(() => void fetchStatus(), refreshInterval);
        return () => {
            mountedRef.current = false;
            clearInterval(interval);
        };
    }, [fetchStatus, refreshInterval]);

    return { status, loading, error, refetch: fetchStatus };
}

/**
 * Hook for fetching live telemetry metrics & 1H/24H series
 */
export function useMetrics(refreshInterval = 15000) {
    const [metrics, setMetrics] = useState<MetricsResponse | null>(null);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<string | null>(null);
    const mountedRef = useRef(true);
    const seqRef = useRef(0);

    const fetchMetrics = useCallback(async () => {
        const seq = ++seqRef.current;
        try {
            const data = await api.getMetrics();
            if (!mountedRef.current || seq !== seqRef.current) return;
            setMetrics(data);
            setError(null);
        } catch (err) {
            if (!mountedRef.current || seq !== seqRef.current) return;
            setError(err instanceof Error ? err.message : 'Failed to fetch telemetry metrics');
        } finally {
            if (mountedRef.current && seq === seqRef.current) setLoading(false);
        }
    }, []);

    useEffect(() => {
        mountedRef.current = true;
        void fetchMetrics();
        const interval = setInterval(() => void fetchMetrics(), refreshInterval);
        return () => {
            mountedRef.current = false;
            clearInterval(interval);
        };
    }, [fetchMetrics, refreshInterval]);

    return { metrics, loading, error, refetch: fetchMetrics };
}

/**
 * Hook for fetching file list with auto-refresh
 */
export function useFiles(refreshInterval = 10000) {
    const [files, setFiles] = useState<FileInfo[]>([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<string | null>(null);
    const mountedRef = useRef(true);
    const seqRef = useRef(0);

    const fetchFiles = useCallback(async () => {
        const seq = ++seqRef.current;
        try {
            const data = await api.getFiles();
            if (!mountedRef.current || seq !== seqRef.current) return;
            setFiles(data.files);
            setError(null);
        } catch (err) {
            if (!mountedRef.current || seq !== seqRef.current) return;
            setError(err instanceof Error ? err.message : 'Failed to fetch files');
        } finally {
            if (mountedRef.current && seq === seqRef.current) setLoading(false);
        }
    }, []);

    useEffect(() => {
        mountedRef.current = true;
        void fetchFiles();
        const interval = setInterval(() => void fetchFiles(), refreshInterval);
        return () => {
            mountedRef.current = false;
            clearInterval(interval);
        };
    }, [fetchFiles, refreshInterval]);

    return { files, loading, error, refetch: fetchFiles };
}

/**
 * Hook for deleting files
 */
export function useDeleteFile() {
    const [deleting, setDeleting] = useState(false);
    const [error, setError] = useState<string | null>(null);

    const deleteFile = useCallback(async (id: string): Promise<boolean> => {
        setDeleting(true);
        setError(null);

        try {
            await api.deleteFile(id);
            return true;
        } catch (err) {
            setError(err instanceof Error ? err.message : 'Delete failed');
            return false;
        } finally {
            setDeleting(false);
        }
    }, []);

    return { deleteFile, deleting, error };
}

/**
 * Hook for fetching integrity, repair queue, and recent auto-heal events
 */
export function useIntegrity(refreshInterval = 10000) {
    const [integrity, setIntegrity] = useState<IntegrityResponse | null>(null);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<string | null>(null);
    const mountedRef = useRef(true);
    const seqRef = useRef(0);

    const fetchIntegrity = useCallback(async () => {
        const seq = ++seqRef.current;
        try {
            const data = await api.getIntegrity();
            if (!mountedRef.current || seq !== seqRef.current) return;
            setIntegrity(data);
            setError(null);
        } catch (err) {
            if (!mountedRef.current || seq !== seqRef.current) return;
            setError(err instanceof Error ? err.message : 'Failed to fetch integrity status');
        } finally {
            if (mountedRef.current && seq === seqRef.current) setLoading(false);
        }
    }, []);

    useEffect(() => {
        mountedRef.current = true;
        void fetchIntegrity();
        const interval = setInterval(() => void fetchIntegrity(), refreshInterval);
        return () => {
            mountedRef.current = false;
            clearInterval(interval);
        };
    }, [fetchIntegrity, refreshInterval]);

    return { integrity, loading, error, refetch: fetchIntegrity };
}
