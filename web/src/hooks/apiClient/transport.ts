import {
    clearStoredBrowserToken,
    getStoredBrowserToken,
    storeBrowserToken,
} from '../../lib/platform';
import { sanitizeFilename } from '../../utils/pathSanitizer';
import {
    ApiError,
    errorEnvelope,
    localFailure,
    type ConfigStatusResponse,
    type LaunchExchangeResponse,
} from './types';

export const DEFAULT_TIMEOUT_MS = 10_000;
export const LONG_TIMEOUT_MS = 60_000;

export class TimeoutError extends ApiError {
    constructor(endpoint: string, _timeoutMs: number) {
        super({
            ...localFailure(
                'timeout',
                'The operation timed out.',
                'Check connectivity and retry. Check transfer progress before restarting an upload.',
                true
            ),
            context: endpoint,
        });
        this.name = 'TimeoutError';
    }
}

function notifyAuthRequired(): void {
    if (typeof window !== 'undefined') {
        clearStoredBrowserToken();
        window.dispatchEvent(new CustomEvent('backdit:auth-required'));
    }
}

export async function apiFetch<T>(
    endpoint: string,
    options?: RequestInit,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    overrideToken?: string
): Promise<T> {
    const token = overrideToken ?? getStoredBrowserToken();
    if (!token) {
        notifyAuthRequired();
        throw new ApiError(
            localFailure(
                'authentication_required',
                'Sign in with your Backdit node API token.',
                'Enter the api_token from your node configuration directory.'
            ),
            401
        );
    }

    const headers = new Headers(options?.headers);
    headers.set('Authorization', `Bearer ${token}`);
    if (typeof options?.body === 'string' && !headers.has('Content-Type')) {
        headers.set('Content-Type', 'application/json');
    }

    const controller = Number.isFinite(timeoutMs) ? new AbortController() : null;
    const timer = controller
        ? window.setTimeout(() => controller.abort(), timeoutMs)
        : null;

    let res: Response;
    try {
        res = await fetch(`/api/v1${endpoint}`, {
            ...options,
            headers,
            signal: controller?.signal,
        });
    } catch (error) {
        if (timer !== null) window.clearTimeout(timer);
        if (error instanceof DOMException && error.name === 'AbortError') {
            throw new TimeoutError(endpoint, timeoutMs);
        }
        throw new ApiError(
            localFailure(
                'daemon_unavailable',
                'Cannot reach Backdit node API.',
                'Verify the daemon is running and reachable, then retry.',
                true
            )
        );
    } finally {
        if (timer !== null) window.clearTimeout(timer);
    }

    const text = await res.text();
    let parsed: unknown = null;
    try {
        parsed = text ? JSON.parse(text) : null;
    } catch {
        throw new ApiError(
            localFailure(
                'version_mismatch',
                'Invalid JSON response from node API.',
                'Refresh the page or verify node version.'
            ),
            res.status
        );
    }

    if (res.status === 401) {
        if (!overrideToken) {
            notifyAuthRequired();
        }
        throw new ApiError(
            errorEnvelope(parsed) ??
                localFailure(
                    'authentication_required',
                    'API token rejected or expired.',
                    'Enter the valid api_token from your node configuration directory.'
                ),
            401
        );
    }

    if (!res.ok) {
        throw new ApiError(
            errorEnvelope(parsed) ??
                localFailure(
                    'internal_error',
                    `Request failed with status ${res.status}.`,
                    'Check daemon logs and retry.'
                ),
            res.status
        );
    }

    return parsed as T;
}

/**
 * Authenticates an explicit token from the Browser/Docker login screen and inspects config status.
 */
export async function authenticateBrowserSession(
    token: string,
    remember: boolean
): Promise<ConfigStatusResponse> {
    const clean = token.trim();
    const status = await apiFetch<ConfigStatusResponse>('/config/status', undefined, DEFAULT_TIMEOUT_MS, clean);
    storeBrowserToken(clean, remember);
    return status;
}

/**
 * Exchanges a one-time `#code=` local browser launch code for the active session token.
 */
export async function exchangeLaunchCode(code: string): Promise<LaunchExchangeResponse> {
    const res = await fetch('/api/v1/auth/exchange', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ code: code.trim() }),
    });
    const text = await res.text();
    let parsed: unknown = null;
    try {
        parsed = text ? JSON.parse(text) : null;
    } catch {
        // Ignore parse failure; handled below
    }
    if (!res.ok) {
        throw new ApiError(
            errorEnvelope(parsed) ??
                localFailure(
                    'authentication_required',
                    'Launch code invalid or expired.',
                    'Run "backdit web" again or paste your node API token.'
                ),
            res.status
        );
    }
    const payload = parsed as LaunchExchangeResponse;
    if (!payload || typeof payload.token !== 'string' || !payload.token.trim()) {
        throw new ApiError(
            localFailure(
                'authentication_required',
                'Invalid launch exchange response from node API.',
                'Paste your node API token to sign in.'
            ),
            500
        );
    }
    storeBrowserToken(payload.token.trim(), false);
    return payload;
}

/**
 * Browser / Docker streaming file download using `fetch` + `ReadableStream` (`getReader()`),
 * saving directly as a browser download.
 */
export async function downloadFileBrowserStream(
    fileId: string,
    fallbackFileName: string,
    onProgress?: (receivedBytes: number, totalBytes: number) => void
): Promise<void> {
    const token = getStoredBrowserToken();
    if (!token) {
        notifyAuthRequired();
        throw new ApiError(
            localFailure(
                'authentication_required',
                'Sign in with your Backdit node API token.',
                'Enter api_token before downloading.'
            ),
            401
        );
    }

    const response = await fetch(`/api/v1/files/${encodeURIComponent(fileId)}/download`, {
        method: 'GET',
        headers: {
            Authorization: `Bearer ${token}`,
        },
    });

    if (response.status === 401) {
        notifyAuthRequired();
        throw new ApiError(
            localFailure(
                'authentication_required',
                'API token rejected or expired.',
                'Sign in again with your api_token.'
            ),
            401
        );
    }

    if (!response.ok) {
        let parsed: unknown = null;
        try {
            parsed = await response.json();
        } catch {
            // Non-JSON error body
        }
        throw new ApiError(
            errorEnvelope(parsed) ??
                localFailure(
                    'internal_error',
                    `Download failed with status ${response.status}.`,
                    'Verify file availability and retry.'
                ),
            response.status
        );
    }

    const totalHeader = response.headers.get('Content-Length');
    const totalBytes = totalHeader ? Number.parseInt(totalHeader, 10) || 0 : 0;

    // Parse filename safely from Content-Disposition if provided
    let filename = sanitizeFilename(fallbackFileName);
    const cd = response.headers.get('Content-Disposition');
    if (cd) {
        const match = /filename="([^"]+)"/i.exec(cd);
        if (match?.[1]) {
            filename = sanitizeFilename(match[1]);
        }
    }

    const reader = response.body?.getReader();
    const chunks: BlobPart[] = [];
    let receivedBytes = 0;

    if (reader) {
        while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            if (value) {
                chunks.push(new Uint8Array(value));
                receivedBytes += value.byteLength;
                onProgress?.(receivedBytes, totalBytes || receivedBytes);
            }
        }
    } else {
        const buf = await response.arrayBuffer();
        chunks.push(buf);
        receivedBytes = buf.byteLength;
        onProgress?.(receivedBytes, totalBytes || receivedBytes);
    }

    const blob = new Blob(chunks, { type: 'application/octet-stream' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = filename;
    document.body.appendChild(anchor);
    anchor.click();
    document.body.removeChild(anchor);
    window.setTimeout(() => URL.revokeObjectURL(url), 10_000);
}
