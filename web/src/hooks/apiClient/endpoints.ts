import { apiFetch, LONG_TIMEOUT_MS } from './transport';
import {
    type AuditFileResult,
    type AutostartStatusResponse,
    type BanPeerRequest,
    type BanPeerResponse,
    type BilateralAccountLedger,
    type CheckStorageResponse,
    type ConfigStatusResponse,
    type DiscoverRecoveryResponse,
    type DiskInfoResponse,
    type FileInfo,
    type FilesResponse,
    type FsListResponse,
    type FullConfigResponse,
    type InitRequest,
    type InitResponse,
    type IntegrityResponse,
    type ListFilesParams,
    type ListPeersParams,
    type LocalDownloadRequest,
    type LocalDownloadResponse,
    type LocalUploadRequest,
    type LocalUploadResponse,
    type MetricsResponse,
    type PublishRecoveryResponse,
    type RecoverRequest,
    type RecoverResponse,
    type RepairFileResult,
    type StatusResponse,
    type UpdateConfigRequest,
    type UpdateConfigResponse,
    type UploadResponse,
} from './types';

function buildPeerQuery(params?: ListPeersParams): string {
    const qs = new URLSearchParams();
    if (params?.page) qs.set('page', String(params.page));
    if (params?.limit) qs.set('limit', String(params.limit));
    if (params?.search) qs.set('search', params.search);
    if (params?.sort) qs.set('sort', params.sort);
    if (params?.filter) qs.set('filter', params.filter);
    return qs.toString() ? `?${qs.toString()}` : '';
}

export const api = {
    getStatus: (): Promise<StatusResponse> => apiFetch('/status'),

    getMetrics: (): Promise<MetricsResponse> => apiFetch('/metrics'),

    getIntegrity: (): Promise<IntegrityResponse> => apiFetch('/integrity'),

    clearIntegrityEvents: (): Promise<{ status: string }> =>
        apiFetch('/integrity/clear-events', { method: 'POST' }),

    getFiles: (params?: ListFilesParams): Promise<FilesResponse> => {
        const searchParams = new URLSearchParams();
        if (params?.page) searchParams.set('page', params.page.toString());
        if (params?.limit) searchParams.set('limit', params.limit.toString());
        if (params?.search) searchParams.set('search', params.search);
        const queryString = searchParams.toString();
        return apiFetch(`/files${queryString ? `?${queryString}` : ''}`);
    },

    getFile: (id: string): Promise<FileInfo> => apiFetch(`/files/${encodeURIComponent(id)}`),

    uploadLocal: (request: LocalUploadRequest): Promise<LocalUploadResponse> =>
        apiFetch('/files/upload-local', {
            method: 'POST',
            body: JSON.stringify(request),
        }),

    downloadLocal: (fileId: string, request: LocalDownloadRequest): Promise<LocalDownloadResponse> =>
        apiFetch(`/files/${encodeURIComponent(fileId)}/download-local`, {
            method: 'POST',
            body: JSON.stringify(request),
        }),

    deleteFile: async (id: string): Promise<{ status: string; file_id: string }> =>
        apiFetch(`/files/${encodeURIComponent(id)}`, { method: 'DELETE' }, LONG_TIMEOUT_MS),

    auditFile: (id: string): Promise<AuditFileResult> =>
        apiFetch(`/files/${encodeURIComponent(id)}/audit`, { method: 'POST' }, LONG_TIMEOUT_MS),

    repairFile: (id: string): Promise<RepairFileResult> =>
        apiFetch(`/files/${encodeURIComponent(id)}/repair`, { method: 'POST' }, LONG_TIMEOUT_MS),

    publishRecovery: (): Promise<PublishRecoveryResponse> =>
        apiFetch('/recovery/publish', { method: 'POST' }, LONG_TIMEOUT_MS),

    getLedgers: (): Promise<BilateralAccountLedger[]> => apiFetch('/ledgers'),

    updateQuota: async (
        quotaGB: number
    ): Promise<{
        success: boolean;
        message: string;
        quota_gb: number;
        restart_required?: boolean;
        pending_fields?: string[];
        revision?: number;
    }> =>
        apiFetch('/config/quota', {
            method: 'POST',
            body: JSON.stringify({ quota_gb: quotaGB }),
        }),

    getConfigStatus: (): Promise<ConfigStatusResponse> => apiFetch('/config/status'),

    getDiskInfo: (): Promise<DiskInfoResponse> => apiFetch('/system/disk-info'),

    checkStoragePaths: (dataDir: string, chunksDir?: string): Promise<CheckStorageResponse> =>
        apiFetch('/system/check-storage', {
            method: 'POST',
            body: JSON.stringify({
                data_dir: dataDir,
                chunks_dir: chunksDir && chunksDir.trim() ? chunksDir.trim() : undefined,
            }),
        }),

    listFs: (path?: string, includeFiles = false): Promise<FsListResponse> => {
        const qs = new URLSearchParams();
        if (path && path.trim()) qs.set('path', path.trim());
        qs.set('include_files', includeFiles ? 'true' : 'false');
        return apiFetch(`/fs/list?${qs.toString()}`);
    },

    getAutostart: (): Promise<AutostartStatusResponse> => apiFetch('/autostart'),

    setAutostart: (enabled: boolean): Promise<AutostartStatusResponse> =>
        apiFetch('/autostart', {
            method: 'POST',
            body: JSON.stringify({ enabled }),
        }),

    initNode: async (request: InitRequest): Promise<InitResponse> =>
        apiFetch('/init', {
            method: 'POST',
            body: JSON.stringify(request),
        }),

    recoverNode: async (request: RecoverRequest): Promise<RecoverResponse> =>
        apiFetch('/recover', {
            method: 'POST',
            body: JSON.stringify(request),
        }),

    discoverRecoveryCapsule: async (
        mnemonic: string[],
        bootnodes?: string[]
    ): Promise<DiscoverRecoveryResponse> =>
        apiFetch(
            '/recover/discover',
            {
                method: 'POST',
                body: JSON.stringify({
                    mnemonic,
                    bootnodes: bootnodes && bootnodes.length > 0 ? bootnodes : undefined,
                }),
            },
            LONG_TIMEOUT_MS
        ),

    getTransfers: <T>(): Promise<T> => apiFetch('/transfers'),

    resumeTransfer: (id: string): Promise<UploadResponse & { file_ids: string[] }> =>
        apiFetch(`/transfers/${encodeURIComponent(id)}/resume`, { method: 'POST' }, Infinity),

    deleteTransfer: (id: string): Promise<{ success: boolean; message: string }> =>
        apiFetch(`/transfers/${encodeURIComponent(id)}`, { method: 'DELETE' }),

    getHostedPeers: <T>(params?: ListPeersParams): Promise<T> =>
        apiFetch(`/peers/hosting${buildPeerQuery(params)}`),

    banHostedPeer: (peerId: string, request: BanPeerRequest = {}): Promise<BanPeerResponse> =>
        apiFetch(`/peers/hosting/${encodeURIComponent(peerId)}/ban`, {
            method: 'POST',
            body: JSON.stringify(request),
        }),

    getMyDataHosts: <T>(params?: ListPeersParams): Promise<T> =>
        apiFetch(`/peers/hosting-my-data${buildPeerQuery(params)}`),
};

export const configApi = {
    getConfig: (): Promise<FullConfigResponse> => apiFetch('/config'),

    updateConfig: async (update: UpdateConfigRequest): Promise<UpdateConfigResponse> =>
        apiFetch('/config', {
            method: 'POST',
            body: JSON.stringify(update),
        }),
};
