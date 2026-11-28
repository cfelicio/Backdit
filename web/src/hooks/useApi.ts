import { useState, useEffect, useCallback } from 'react';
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

    const fetchStatus = useCallback(async () => {
        try {
            const data = await api.getStatus();
            setStatus(data);
            setError(null);
        } catch (err) {
            setError(err instanceof Error ? err.message : 'Failed to fetch status');
        } finally {
            setLoading(false);
        }
    }, []);

    useEffect(() => {
        fetchStatus();
        const interval = setInterval(fetchStatus, refreshInterval);
        return () => clearInterval(interval);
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

    const fetchMetrics = useCallback(async () => {
        try {
            const data = await api.getMetrics();
            setMetrics(data);
            setError(null);
        } catch (err) {
            setError(err instanceof Error ? err.message : 'Failed to fetch telemetry metrics');
        } finally {
            setLoading(false);
        }
    }, []);

    useEffect(() => {
        fetchMetrics();
        const interval = setInterval(fetchMetrics, refreshInterval);
        return () => clearInterval(interval);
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

    const fetchFiles = useCallback(async () => {
        try {
            const data = await api.getFiles();
            setFiles(data.files);
            setError(null);
        } catch (err) {
            setError(err instanceof Error ? err.message : 'Failed to fetch files');
        } finally {
            setLoading(false);
        }
    }, []);

    useEffect(() => {
        fetchFiles();
        const interval = setInterval(fetchFiles, refreshInterval);
        return () => clearInterval(interval);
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

    const fetchIntegrity = useCallback(async () => {
        try {
            const data = await api.getIntegrity();
            setIntegrity(data);
            setError(null);
        } catch (err) {
            setError(err instanceof Error ? err.message : 'Failed to fetch integrity status');
        } finally {
            setLoading(false);
        }
    }, []);

    useEffect(() => {
        fetchIntegrity();
        const interval = setInterval(fetchIntegrity, refreshInterval);
        return () => clearInterval(interval);
    }, [fetchIntegrity, refreshInterval]);

    return { integrity, loading, error, refetch: fetchIntegrity };
}
