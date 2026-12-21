import { useState } from 'react';
import { api, normalizeApiError, type FullConfigResponse, type StatusResponse } from '../../hooks/api';
import { capabilities, clearStoredBrowserToken } from '../../lib/platform';
import { useTheme } from '../../context/ThemeContext';
import type { ThemePreference } from '../../utils/theme';
import { CopyableId } from '../CopyableId';
import { InfoTooltip } from '../InfoTooltip';
import { formatBytes } from '../../utils/transferMath';

interface GeneralSettingsTabProps {
    status: StatusResponse | null | undefined;
    config: FullConfigResponse | null;
    advancedMode: boolean;
    envLockedFields: string[];
    quotaGB: string;
    setQuotaGB: (val: string) => void;
    validateQuota: (val: string) => boolean;
    handleSaveQuota: () => void;
    saving: boolean;
    bootstrapPoolBps: string;
    setBootstrapPoolBps: (val: string) => void;
    usablePoolPreviewBytes: number;
    autostartSupported: boolean;
    autostartEnabled: boolean;
    setAutostartEnabled: (val: boolean) => void;
    autostartExecutablePath: string;
    autostartTempWarning: string | null;
    autostartLoading: boolean;
    setAutostartLoading: (val: boolean) => void;
    logLevel: string;
    setLogLevel: (val: string) => void;
    recoveryBusy: boolean;
    recoveryResult: string | null;
    handlePublishRecovery: () => void;
    onSignOut?: () => void;
    setError: (msg: string | null) => void;
}

export function GeneralSettingsTab({
    status,
    config,
    advancedMode,
    envLockedFields,
    quotaGB,
    setQuotaGB,
    validateQuota,
    handleSaveQuota,
    saving,
    bootstrapPoolBps,
    setBootstrapPoolBps,
    usablePoolPreviewBytes,
    autostartSupported,
    autostartEnabled,
    setAutostartEnabled,
    autostartExecutablePath,
    autostartTempWarning,
    autostartLoading,
    setAutostartLoading,
    logLevel,
    setLogLevel,
    recoveryBusy,
    recoveryResult,
    handlePublishRecovery,
    onSignOut,
    setError,
}: GeneralSettingsTabProps) {
    const { preference: themePreference, setTheme } = useTheme();
    const [copiedKey, setCopiedKey] = useState<string | null>(null);
    const quotaLocked =
        envLockedFields.includes('max_capacity_gb') || envLockedFields.includes('offered_storage_gb');
    const poolLocked = envLockedFields.includes('bootstrap_pool_basis_points');
    const logLocked = envLockedFields.includes('log_level');

    const copyPath = async (key: string, value: string | undefined) => {
        if (!value) return;
        try {
            await navigator.clipboard.writeText(value);
            setCopiedKey(key);
            window.setTimeout(() => setCopiedKey((prev) => (prev === key ? null : prev)), 1500);
        } catch {
            // Clipboard may be restricted in headless browser contexts.
        }
    };

    const handleSignOut = () => {
        clearStoredBrowserToken();
        if (onSignOut) {
            onSignOut();
        } else {
            window.location.reload();
        }
    };

    const pathRows = [
        { key: 'config', label: 'Config Dir', value: config?.config_dir },
        { key: 'logs', label: 'Logs Dir', value: config?.logs_dir },
        { key: 'data', label: 'Database & Metadata Dir', value: config?.storage.data_dir },
        { key: 'chunks', label: 'Hosted Shards Dir', value: config?.storage.chunks_dir },
    ];

    return (
        <div className="space-y-6">
            {/* Appearance */}
            <div className="card space-y-3">
                <div className="card-title">APPEARANCE</div>
                <div className="flex items-center justify-between flex-wrap gap-3">
                    <div>
                        <p className="text-sm font-medium text-[var(--text-primary)]">Theme Preference</p>
                        <p className="text-xs text-[var(--text-secondary)]">
                            Follows your OS setting automatically or overrides with Light / Dark mode cleanly.
                        </p>
                    </div>
                    <div className="inline-flex rounded-lg border border-[var(--border-default)] bg-[var(--bg-elevated)] p-0.5">
                        {(['system', 'light', 'dark'] as ThemePreference[]).map((opt) => (
                            <button
                                key={opt}
                                type="button"
                                aria-pressed={themePreference === opt}
                                onClick={() => setTheme(opt)}
                                className={`px-3.5 py-1.5 rounded-md text-xs font-medium capitalize transition-colors ${
                                    themePreference === opt
                                        ? 'bg-[var(--accent-primary)] text-[var(--accent-primary-contrast)]'
                                        : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                                }`}
                            >
                                {opt === 'system' ? 'System' : opt === 'light' ? 'Light' : 'Dark'}
                            </button>
                        ))}
                    </div>
                </div>
            </div>

            {/* Storage Quota */}
            <div className="card space-y-4">
                <div className="card-title">STORAGE QUOTA</div>
                <div className={`grid grid-cols-1 ${advancedMode ? 'md:grid-cols-2' : ''} gap-4`}>
                    <div>
                        <label htmlFor="settings-quota-gb" className="text-sm mb-2 flex items-center gap-1.5 flex-wrap">
                            <span>Offered Storage Quota (GB, Live)</span>
                            <InfoTooltip
                                label="Offered Storage Quota"
                                text="Rule of thumb: offer ~2.2-2.5x your target backup volume (for example, 2.2-2.5 TB offered per 1 TB backed up) to cover 1.75x RS (8+6) redundancy plus repair headroom."
                            />
                            {quotaLocked && <span className="badge badge-warning">Managed by Docker / env</span>}
                        </label>
                        <div className="flex items-center gap-3">
                            <input
                                id="settings-quota-gb"
                                aria-label="Offered Storage Quota (GB, Live)"
                                type="number"
                                min="1"
                                max="1000000"
                                disabled={quotaLocked}
                                value={quotaGB}
                                onChange={(e) => setQuotaGB(e.target.value)}
                                className={`input input-mono w-28 text-center disabled:opacity-60 ${!validateQuota(quotaGB) ? 'border-[var(--accent-danger)]' : ''}`}
                            />
                            <button
                                type="button"
                                onClick={handleSaveQuota}
                                disabled={quotaLocked || saving || !validateQuota(quotaGB)}
                                className="btn btn-primary"
                            >
                                APPLY QUOTA
                            </button>
                        </div>
                        {status && (
                            <p className="text-xs text-muted mt-2 mono">
                                Used: {formatBytes(status.shard_storage_used_bytes)} hosted / {formatBytes(status.storage_usable_bytes)} usable ({Math.round((config?.storage.reserve_basis_points ?? 2000) / 100)}% reserve)
                            </p>
                        )}
                    </div>

                    {advancedMode && (
                        <div>
                            <label htmlFor="settings-bootstrap-pool" className="text-sm mb-2 flex items-center gap-1.5 flex-wrap">
                                <span>Bootstrap Pool (% of Usable Quota, 0% - 50%)</span>
                                <InfoTooltip
                                    label="Bootstrap Debt Pool"
                                    text="Fraction of your usable quota (5% default) lent temporarily to new peers before they host shards back, subject to the 64 MiB per-peer debt cap."
                                />
                                {poolLocked && <span className="badge badge-warning">Managed by Docker / env</span>}
                            </label>
                            <div className="flex items-center gap-3">
                                <input
                                    id="settings-bootstrap-pool"
                                    aria-label="Bootstrap Pool (% of Usable Quota)"
                                    type="number"
                                    min="0"
                                    max="50"
                                    step="0.5"
                                    disabled={poolLocked}
                                    value={((Number(bootstrapPoolBps) || 0) / 100).toString()}
                                    onChange={(e) => {
                                        const pct = Number(e.target.value);
                                        if (Number.isFinite(pct)) {
                                            setBootstrapPoolBps(String(Math.round(Math.max(0, Math.min(50, pct)) * 100)));
                                        }
                                    }}
                                    className="input input-mono w-28 text-center disabled:opacity-60"
                                />
                                <span className="text-xs mono text-muted">
                                    % (~{formatBytes(usablePoolPreviewBytes)})
                                </span>
                            </div>
                            <p className="text-xs text-muted mt-2">
                                Per-peer cap: {formatBytes(config?.storage.max_bootstrap_debt_bytes ?? 64 * 1024 * 1024)}. Requires restart.
                            </p>
                        </div>
                    )}
                </div>
            </div>

            {/* Autostart & Logging */}
            <div className={`grid grid-cols-1 ${advancedMode ? 'md:grid-cols-2' : ''} gap-4`}>
                {capabilities.canManageAutostart && autostartSupported ? (
                    <div className="card space-y-3">
                        <div className="card-title">START ON BOOT</div>
                        <div className="flex items-center justify-between gap-3 p-3 bg-[var(--bg-elevated)] rounded-lg border border-[var(--border-subtle)]">
                            <div>
                                <div className="text-sm font-medium">Enable OS Autostart</div>
                                <p className="text-xs text-[var(--text-secondary)]">
                                    Starts Backdit silently in the system tray when you sign in.
                                </p>
                            </div>
                            <button
                                type="button"
                                onClick={async () => {
                                    const newValue = !autostartEnabled;
                                    setAutostartLoading(true);
                                    setError(null);
                                    try {
                                        const res = await api.setAutostart(newValue);
                                        setAutostartEnabled(Boolean(res.enabled));
                                    } catch (err) {
                                        setError(normalizeApiError(err).message);
                                    } finally {
                                        setAutostartLoading(false);
                                    }
                                }}
                                disabled={autostartLoading}
                                className={`toggle shrink-0 ${autostartEnabled ? 'active' : ''} ${autostartLoading ? 'opacity-50' : ''}`}
                                role="switch"
                                aria-checked={autostartEnabled}
                                aria-label="Enable OS Autostart"
                            />
                        </div>
                        {autostartExecutablePath && (
                            <div className="p-2.5 bg-[var(--bg-elevated)] rounded text-xs space-y-1">
                                <div className="text-muted">Registered Binary Path</div>
                                <div className="mono break-all text-[11px]">{autostartExecutablePath}</div>
                            </div>
                        )}
                        {autostartTempWarning && (
                            <div className="p-2.5 bg-[var(--accent-warning)]/10 border border-[var(--accent-warning)]/30 rounded-lg text-xs text-[var(--accent-warning)]">
                                {autostartTempWarning} Move <span className="mono">backdit</span> to a permanent folder before enabling autostart.
                            </div>
                        )}
                    </div>
                ) : config?.is_container ? (
                    <div className="card">
                        <div className="card-title mb-2">RUNTIME MODE</div>
                        <p className="text-xs text-[var(--text-secondary)]">
                            Running in <strong>Container / Headless Web UI</strong> mode. Container lifecycle and autostart (<code className="mono">restart: unless-stopped</code>) are managed on your host.
                        </p>
                    </div>
                ) : (
                    <div className="card">
                        <div className="card-title mb-2">START ON BOOT</div>
                        <p className="text-xs text-[var(--text-secondary)]">
                            {autostartLoading
                                ? 'Checking system autostart availability…'
                                : 'Automatic login startup is unavailable in this environment.'}
                        </p>
                    </div>
                )}

                {advancedMode && (
                    <div className="card space-y-3">
                        <div className="flex items-center justify-between gap-2">
                            <div className="card-title">LOG LEVEL</div>
                            {logLocked && <span className="badge badge-warning">Managed by Docker / env</span>}
                        </div>
                        <div className="flex items-center gap-3">
                            <select
                                value={logLevel}
                                disabled={logLocked}
                                onChange={(e) => setLogLevel(e.target.value)}
                                className="input input-mono disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--accent-primary)]"
                                aria-label="Daemon log level"
                            >
                                <option value="">default (info)</option>
                                <option value="error">error</option>
                                <option value="warn">warn</option>
                                <option value="info">info</option>
                                <option value="debug">debug</option>
                                <option value="trace">trace</option>
                            </select>
                            <span className="text-xs text-muted whitespace-nowrap">Requires restart</span>
                        </div>
                    </div>
                )}
            </div>

            {/* Node Identity & Paths */}
            <div className="card space-y-3">
                <div className="card-title">NODE IDENTITY &amp; PATHS</div>
                <div className="p-3 bg-[var(--bg-elevated)] rounded space-y-1">
                    <div className="text-xs text-muted">Peer ID</div>
                    {status?.peer_id ? (
                        <CopyableId value={status.peer_id} head={12} tail={10} />
                    ) : (
                        <span className="mono text-xs text-muted">Loading...</span>
                    )}
                </div>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                    {pathRows.map((row) => (
                        <div
                            key={row.key}
                            className="flex items-center justify-between gap-2 p-2.5 bg-[var(--bg-elevated)] border border-[var(--border-subtle)] rounded text-xs min-w-0"
                        >
                            <div className="min-w-0">
                                <div className="text-[var(--text-muted)] text-[11px]">{row.label}</div>
                                <div className="mono truncate text-[var(--text-primary)]" title={row.value}>
                                    {row.value || 'Unavailable'}
                                </div>
                            </div>
                            <button
                                type="button"
                                onClick={() => void copyPath(row.key, row.value)}
                                disabled={!row.value}
                                aria-label={copiedKey === row.key ? `${row.label} copied` : `Copy ${row.label}`}
                                className="btn btn-ghost px-2 py-1 text-xs shrink-0"
                            >
                                {copiedKey === row.key ? 'Copied' : 'Copy'}
                            </button>
                        </div>
                    ))}
                </div>
            </div>

            {/* Session Security (always visible) & Advanced Recovery Index Sync */}
            <div className={`grid grid-cols-1 ${advancedMode ? 'md:grid-cols-2' : ''} gap-4`}>
                <div className="card space-y-3">
                    <div className="card-title">SESSION SECURITY</div>
                    <p className="text-xs text-[var(--text-secondary)]">
                        Clear the active browser session token from this tab or local browser storage and return to the login prompt.
                    </p>
                    <button
                        type="button"
                        onClick={handleSignOut}
                        className="btn btn-secondary text-xs"
                    >
                        Lock / Sign Out
                    </button>
                </div>

                {advancedMode && (
                    <div className="card space-y-3">
                        <div className="card-title">RECOVERY INDEX SYNC</div>
                        <p className="text-xs text-[var(--text-secondary)]">
                            Sync your encrypted metadata index across peer hosts now so your 24-word recovery phrase can rebuild file listings on a new device.
                        </p>
                        <button
                            type="button"
                            onClick={handlePublishRecovery}
                            disabled={recoveryBusy}
                            className="btn btn-secondary text-xs"
                        >
                            {recoveryBusy ? 'Syncing Recovery Index…' : 'Sync Recovery Index Now'}
                        </button>
                        {recoveryResult && (
                            <p role="status" className="text-xs text-[var(--accent-primary)]">
                                {recoveryResult}
                            </p>
                        )}
                    </div>
                )}
            </div>
        </div>
    );
}
