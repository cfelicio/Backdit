import { useState, useEffect, useCallback, useMemo } from 'react';
import { useSearchParams } from 'react-router-dom';
import { useStatus } from '../hooks/useApi';
import { useAdvancedMode } from '../context/AdvancedModeContext';
import {
    api,
    classifyErrorOrigin,
    configApi,
    normalizeApiError,
    type BackgroundSchedule,
    type BuildHashPolicy,
    type FullConfigResponse,
    type NetworkMode,
    type TrustedAccountQuota,
    type UpdateConfigRequest,
} from '../hooks/api';
import { GeneralSettingsTab } from './settings/GeneralSettingsTab';
import { NetworkSettingsTab } from './settings/NetworkSettingsTab';
import { BandwidthSettingsTab } from './settings/BandwidthSettingsTab';
import {
    MAX_QUOTA_GB,
    resolveQuotaInputOnStatusPoll,
    resolveSettingsSaveLabel,
    validateQuotaInput,
} from '../utils/settingsState';

type SettingsTab = 'general' | 'network' | 'bandwidth';

const VALID_TABS: SettingsTab[] = ['general', 'network', 'bandwidth'];

interface SettingsProps {
    onSignOut?: () => void;
}

export function Settings({ onSignOut }: SettingsProps) {
    const { advancedMode } = useAdvancedMode();
    const [searchParams, setSearchParams] = useSearchParams();
    const initialTab = searchParams.get('tab') as SettingsTab | null;
    const [activeTab, setActiveTab] = useState<SettingsTab>(
        initialTab && VALID_TABS.includes(initialTab) ? initialTab : 'general'
    );

    const { status, refetch } = useStatus();
    const [quotaGB, setQuotaGB] = useState<string>('10');
    const [quotaDirty, setQuotaDirty] = useState(false);
    const [saving, setSaving] = useState(false);
    const [savedMessage, setSavedMessage] = useState<string | null>(null);
    const [error, setError] = useState<string | null>(null);

    const [config, setConfig] = useState<FullConfigResponse | null>(null);
    const [configLoading, setConfigLoading] = useState(true);
    const [configLoadError, setConfigLoadError] = useState<string | null>(null);
    const [restartRequired, setRestartRequired] = useState(false);

    // General & Storage
    const [bootstrapPoolBps, setBootstrapPoolBps] = useState<string>('500');
    const [logLevel, setLogLevel] = useState<string>('');
    const [autostartSupported, setAutostartSupported] = useState(false);
    const [autostartEnabled, setAutostartEnabled] = useState(false);
    const [autostartExecutablePath, setAutostartExecutablePath] = useState('');
    const [autostartTempWarning, setAutostartTempWarning] = useState<string | null>(null);
    const [autostartLoading, setAutostartLoading] = useState(true);

    // Network & Peers
    const [networkMode, setNetworkMode] = useState<NetworkMode>('open');
    const [allowDegradedBackups, setAllowDegradedBackups] = useState(false);
    const [allowDegradedOpenMesh, setAllowDegradedOpenMesh] = useState(true);
    const [port, setPort] = useState(9010);
    const [apiPort, setApiPort] = useState(9011);
    const [enableIpv6, setEnableIpv6] = useState(true);
    const [enableUpnp, setEnableUpnp] = useState(true);
    const [bootnodes, setBootnodes] = useState<string[]>([]);
    const [friends, setFriends] = useState<string[]>([]);
    const [bannedPeers, setBannedPeers] = useState<string[]>([]);
    const [buildHashPolicy, setBuildHashPolicy] = useState<BuildHashPolicy>('off');
    const [trustedBuildHashes, setTrustedBuildHashes] = useState<string[]>([]);
    const [newBuildHash, setNewBuildHash] = useState('');
    const [directBootnodeMultiaddr, setDirectBootnodeMultiaddr] = useState('');
    const [newBootnodeIp, setNewBootnodeIp] = useState('');
    const [newBootnodePort, setNewBootnodePort] = useState<string>('9010');
    const [newBootnodePeerId, setNewBootnodePeerId] = useState('');
    const [newFriendPeerId, setNewFriendPeerId] = useState('');
    const [newBannedPeerId, setNewBannedPeerId] = useState('');
    const [trustedAccounts, setTrustedAccounts] = useState<TrustedAccountQuota[]>([]);
    const [newTrustedAccountId, setNewTrustedAccountId] = useState('');
    const [newTrustedLabel, setNewTrustedLabel] = useState('');
    const [newTrustedMaxGb, setNewTrustedMaxGb] = useState('100');
    const [newTrustedGcExempt, setNewTrustedGcExempt] = useState(true);

    // Bandwidth & Metered Mode (live without restart)
    const [meteredMode, setMeteredMode] = useState(false);
    const [maxUploadMbps, setMaxUploadMbps] = useState<string>('');
    const [maxDownloadMbps, setMaxDownloadMbps] = useState<string>('');
    const [maxDailyGib, setMaxDailyGib] = useState<string>('');
    const [maxMonthlyGib, setMaxMonthlyGib] = useState<string>('');
    const [repairBwKbps, setRepairBwKbps] = useState<string>('2048');
    const [auditBwKbps, setAuditBwKbps] = useState<string>('512');
    const [scheduleEnabled, setScheduleEnabled] = useState(false);
    const [windowStartHour, setWindowStartHour] = useState<string>('0');
    const [windowEndHour, setWindowEndHour] = useState<string>('6');
    const [offWindowBps, setOffWindowBps] = useState<string>('2000');

    // Recovery Index Sync
    const [recoveryBusy, setRecoveryBusy] = useState(false);
    const [recoveryResult, setRecoveryResult] = useState<string | null>(null);

    useEffect(() => {
        const param = searchParams.get('tab') as SettingsTab | null;
        if (param && VALID_TABS.includes(param) && param !== activeTab) {
            setActiveTab(param);
        }
    }, [searchParams, activeTab]);

    const selectTab = (tab: SettingsTab) => {
        setActiveTab(tab);
        setSearchParams({ tab });
        setError(null);
        setSavedMessage(null);
    };

    const hydrateConfig = useCallback((cfg: FullConfigResponse) => {
        setConfig(cfg);
        setRestartRequired(cfg.restart_required ?? false);
        setNetworkMode(cfg.network.mode || 'open');
        setAllowDegradedBackups(cfg.network.allow_degraded_backups ?? false);
        setAllowDegradedOpenMesh(cfg.network.allow_degraded_open_mesh ?? true);
        setPort(cfg.network.port);
        setApiPort(cfg.network.api_port ?? 9011);
        setEnableIpv6(cfg.network.enable_ipv6 ?? true);
        setEnableUpnp(cfg.network.enable_upnp ?? true);
        setBootnodes(cfg.network.bootnodes);
        setFriends(cfg.network.friends || []);
        setBannedPeers(cfg.network.banned_peers || []);
        setBuildHashPolicy(cfg.network.build_hash_policy || 'off');
        setTrustedBuildHashes(cfg.network.trusted_build_hashes || []);
        setTrustedAccounts(cfg.economy?.trusted_accounts || []);
        setBootstrapPoolBps(String(cfg.storage.bootstrap_pool_basis_points ?? 500));
        setLogLevel(cfg.log_level ?? '');

        const bw = cfg.bandwidth;
        if (bw) {
            setMeteredMode(Boolean(bw.metered_mode));
            setMaxUploadMbps(bw.max_upload_mbps != null ? String(bw.max_upload_mbps) : '');
            setMaxDownloadMbps(bw.max_download_mbps != null ? String(bw.max_download_mbps) : '');
            setMaxDailyGib(bw.max_daily_transfer_gib != null ? String(bw.max_daily_transfer_gib) : '');
            setMaxMonthlyGib(bw.max_monthly_transfer_gib != null ? String(bw.max_monthly_transfer_gib) : '');
            setRepairBwKbps(String(Math.max(1, Math.round(bw.repair_bandwidth_bytes_per_sec / 1024))));
            setAuditBwKbps(String(Math.max(1, Math.round(bw.audit_bandwidth_bytes_per_sec / 1024))));
            if (bw.background_schedule) {
                setScheduleEnabled(true);
                setWindowStartHour(String(bw.background_schedule.window_start_hour ?? 0));
                setWindowEndHour(String(bw.background_schedule.window_end_hour ?? 6));
                setOffWindowBps(String(bw.background_schedule.off_window_throttle_basis_points ?? 2000));
            } else {
                setScheduleEnabled(false);
            }
        }
    }, []);

    const loadConfig = useCallback(async () => {
        setConfigLoading(true);
        setConfigLoadError(null);
        try {
            const loaded = await configApi.getConfig();
            hydrateConfig(loaded);
        } catch (err) {
            const norm = normalizeApiError(err);
            setConfigLoadError(`${classifyErrorOrigin(norm).label}: ${norm.message}`);
        } finally {
            setConfigLoading(false);
        }
    }, [hydrateConfig]);

    useEffect(() => {
        loadConfig();

        api.getAutostart()
            .then((res) => {
                setAutostartSupported(Boolean(res.supported));
                setAutostartEnabled(Boolean(res.enabled));
                setAutostartExecutablePath(res.executable_path ?? '');
                setAutostartTempWarning(res.temporary_location_warning ?? null);
            })
            .catch((err) => {
                console.error('Failed to check autostart:', err);
                setAutostartSupported(false);
            })
            .finally(() => {
                setAutostartLoading(false);
            });
    }, [loadConfig]);

    useEffect(() => {
        if (status) {
            setQuotaGB((prev) =>
                resolveQuotaInputOnStatusPoll({
                    currentInput: prev,
                    quotaDirty,
                    statusQuotaBytes: status.storage_quota_bytes,
                })
            );
        }
    }, [status, quotaDirty]);

    const handleQuotaChange = useCallback((value: string) => {
        setQuotaDirty(true);
        setQuotaGB(value);
    }, []);

    const validateQuota = (value: string): boolean => validateQuotaInput(value);

    const parseOptionalPositiveInt = (raw: string, label: string): number | null => {
        const trimmed = raw.trim();
        if (!trimmed) return null;
        const n = Number(trimmed);
        if (!Number.isInteger(n) || n <= 0) {
            throw new Error(`${label} must be a whole number greater than 0 (or blank for unlimited).`);
        }
        return n;
    };

    const isDirty = useMemo(() => {
        if (!config) return false;
        const bw = config.bandwidth;
        const savedUp = bw?.max_upload_mbps != null ? String(bw.max_upload_mbps) : '';
        const savedDown = bw?.max_download_mbps != null ? String(bw.max_download_mbps) : '';
        const savedDaily = bw?.max_daily_transfer_gib != null ? String(bw.max_daily_transfer_gib) : '';
        const savedMonthly = bw?.max_monthly_transfer_gib != null ? String(bw.max_monthly_transfer_gib) : '';
        const savedRepair = String(Math.max(1, Math.round((bw?.repair_bandwidth_bytes_per_sec ?? 2097152) / 1024)));
        const savedAudit = String(Math.max(1, Math.round((bw?.audit_bandwidth_bytes_per_sec ?? 524288) / 1024)));
        const savedSched = bw?.background_schedule ?? null;
        const schedChanged = scheduleEnabled !== Boolean(savedSched)
            || (scheduleEnabled && savedSched && (
                Number(windowStartHour) !== savedSched.window_start_hour ||
                Number(windowEndHour) !== savedSched.window_end_hour ||
                Number(offWindowBps) !== savedSched.off_window_throttle_basis_points
            ));

        return (
            Number(bootstrapPoolBps.trim()) !== config.storage.bootstrap_pool_basis_points ||
            port !== config.network.port ||
            apiPort !== (config.network.api_port ?? 9011) ||
            enableIpv6 !== config.network.enable_ipv6 ||
            enableUpnp !== config.network.enable_upnp ||
            networkMode !== (config.network.mode || 'open') ||
            allowDegradedBackups !== (config.network.allow_degraded_backups ?? false) ||
            allowDegradedOpenMesh !== (config.network.allow_degraded_open_mesh ?? true) ||
            buildHashPolicy !== (config.network.build_hash_policy || 'off') ||
            JSON.stringify(bootnodes) !== JSON.stringify(config.network.bootnodes) ||
            JSON.stringify(friends) !== JSON.stringify(config.network.friends || []) ||
            JSON.stringify(bannedPeers) !== JSON.stringify(config.network.banned_peers || []) ||
            JSON.stringify(trustedBuildHashes) !== JSON.stringify(config.network.trusted_build_hashes || []) ||
            JSON.stringify(trustedAccounts) !== JSON.stringify(config.economy?.trusted_accounts || []) ||
            logLevel !== (config.log_level ?? '') ||
            meteredMode !== Boolean(bw?.metered_mode) ||
            maxUploadMbps.trim() !== savedUp ||
            maxDownloadMbps.trim() !== savedDown ||
            maxDailyGib.trim() !== savedDaily ||
            maxMonthlyGib.trim() !== savedMonthly ||
            repairBwKbps.trim() !== savedRepair ||
            auditBwKbps.trim() !== savedAudit ||
            Boolean(schedChanged)
        );
    }, [
        config,
        bootstrapPoolBps,
        port,
        apiPort,
        enableIpv6,
        enableUpnp,
        networkMode,
        allowDegradedBackups,
        allowDegradedOpenMesh,
        buildHashPolicy,
        bootnodes,
        friends,
        bannedPeers,
        trustedBuildHashes,
        trustedAccounts,
        logLevel,
        meteredMode,
        maxUploadMbps,
        maxDownloadMbps,
        maxDailyGib,
        maxMonthlyGib,
        repairBwKbps,
        auditBwKbps,
        scheduleEnabled,
        windowStartHour,
        windowEndHour,
        offWindowBps,
    ]);

    const handleSaveQuota = async () => {
        if (!validateQuota(quotaGB)) {
            setError(`Storage quota must be between 1 and ${MAX_QUOTA_GB.toLocaleString()} GB.`);
            return;
        }
        setSaving(true);
        setError(null);
        setSavedMessage(null);
        try {
            await api.updateQuota(parseInt(quotaGB, 10));
            setQuotaDirty(false);
            setSavedMessage('Storage quota updated and applied live.');
            refetch();
            const refreshed = await configApi.getConfig();
            hydrateConfig(refreshed);
        } catch (err) {
            const norm = normalizeApiError(err);
            setError(`${classifyErrorOrigin(norm).label}: ${norm.message}`);
        } finally {
            setSaving(false);
        }
    };

    const handleSaveAllConfig = async () => {
        if (!config) return;
        setSaving(true);
        setError(null);
        setSavedMessage(null);

        try {
            const update: UpdateConfigRequest = {};

            const bps = Number(bootstrapPoolBps.trim());
            if (!Number.isInteger(bps) || bps < 0 || bps > 5000) {
                throw new Error('Bootstrap pool allocation must be between 0% and 50%.');
            }
            if (bps !== config.storage.bootstrap_pool_basis_points) {
                update.bootstrap_pool_basis_points = bps;
            }

            if (!Number.isInteger(port) || port < 1025 || port > 65535) {
                throw new Error('P2P listen port must be between 1025 and 65535.');
            }
            if (!Number.isInteger(apiPort) || apiPort < 1025 || apiPort > 65535) {
                throw new Error('Web UI / API port must be between 1025 and 65535.');
            }
            if (apiPort === port) {
                throw new Error('Web UI / API port cannot match the P2P listen port.');
            }

            if (port !== config.network.port) update.port = port;
            if (apiPort !== (config.network.api_port ?? 9011)) update.api_port = apiPort;
            if (enableIpv6 !== config.network.enable_ipv6) update.enable_ipv6 = enableIpv6;
            if (enableUpnp !== config.network.enable_upnp) update.enable_upnp = enableUpnp;
            if (JSON.stringify(bootnodes) !== JSON.stringify(config.network.bootnodes)) {
                update.bootnodes = bootnodes;
            }
            if (JSON.stringify(friends) !== JSON.stringify(config.network.friends || [])) {
                update.friends = friends;
            }
            if (JSON.stringify(bannedPeers) !== JSON.stringify(config.network.banned_peers || [])) {
                update.banned_peers = bannedPeers;
            }
            if (networkMode !== (config.network.mode || 'open')) {
                update.network_mode = networkMode;
            }
            if (allowDegradedBackups !== (config.network.allow_degraded_backups ?? false)) {
                update.allow_degraded_backups = allowDegradedBackups;
            }
            if (allowDegradedOpenMesh !== (config.network.allow_degraded_open_mesh ?? true)) {
                update.allow_degraded_open_mesh = allowDegradedOpenMesh;
            }
            if (buildHashPolicy !== (config.network.build_hash_policy || 'off')) {
                update.build_hash_policy = buildHashPolicy;
            }
            if (JSON.stringify(trustedBuildHashes) !== JSON.stringify(config.network.trusted_build_hashes || [])) {
                update.trusted_build_hashes = trustedBuildHashes;
            }
            if (JSON.stringify(trustedAccounts) !== JSON.stringify(config.economy?.trusted_accounts || [])) {
                update.trusted_accounts = trustedAccounts;
            }

            const bw = config.bandwidth;
            if (meteredMode !== bw.metered_mode) {
                update.metered_mode = meteredMode;
            }
            const upVal = parseOptionalPositiveInt(maxUploadMbps, 'Max Upload Rate (Mbps)');
            if (upVal !== bw.max_upload_mbps) {
                update.max_upload_mbps = upVal;
            }
            const downVal = parseOptionalPositiveInt(maxDownloadMbps, 'Max Download Rate (Mbps)');
            if (downVal !== bw.max_download_mbps) {
                update.max_download_mbps = downVal;
            }
            const dailyVal = parseOptionalPositiveInt(maxDailyGib, 'Daily Transfer Cap (GiB)');
            if (dailyVal !== bw.max_daily_transfer_gib) {
                update.max_daily_transfer_gib = dailyVal;
            }
            const monthlyVal = parseOptionalPositiveInt(maxMonthlyGib, 'Monthly Transfer Cap (GiB)');
            if (monthlyVal !== bw.max_monthly_transfer_gib) {
                update.max_monthly_transfer_gib = monthlyVal;
            }

            const repairBytes = Number(repairBwKbps.trim()) * 1024;
            if (!Number.isFinite(repairBytes) || repairBytes < 1024) {
                throw new Error('Background repair bandwidth must be at least 1 KiB/s.');
            }
            if (Math.round(repairBytes) !== bw.repair_bandwidth_bytes_per_sec) {
                update.repair_bandwidth_bytes_per_sec = Math.round(repairBytes);
            }

            const auditBytes = Number(auditBwKbps.trim()) * 1024;
            if (!Number.isFinite(auditBytes) || auditBytes < 1024) {
                throw new Error('Background audit bandwidth must be at least 1 KiB/s.');
            }
            if (Math.round(auditBytes) !== bw.audit_bandwidth_bytes_per_sec) {
                update.audit_bandwidth_bytes_per_sec = Math.round(auditBytes);
            }

            let nextSchedule: BackgroundSchedule | null = null;
            if (scheduleEnabled) {
                const startH = Number(windowStartHour);
                const endH = Number(windowEndHour);
                const throttle = Number(offWindowBps);
                if (!Number.isInteger(startH) || startH < 0 || startH > 23) {
                    throw new Error('Maintenance window start hour must be between 0 and 23 UTC.');
                }
                if (!Number.isInteger(endH) || endH < 0 || endH > 23) {
                    throw new Error('Maintenance window end hour must be between 0 and 23 UTC.');
                }
                if (!Number.isInteger(throttle) || throttle < 0 || throttle > 10_000) {
                    throw new Error('Off-window throttle basis points must be between 0 and 10000.');
                }
                nextSchedule = {
                    window_start_hour: startH,
                    window_end_hour: endH,
                    off_window_throttle_basis_points: throttle,
                };
            }
            if (JSON.stringify(nextSchedule) !== JSON.stringify(bw.background_schedule ?? null)) {
                update.background_schedule = nextSchedule;
            }

            if (logLevel !== (config.log_level ?? '')) {
                update.log_level = logLevel;
            }

            if (Object.keys(update).length === 0) {
                setSavedMessage('Settings already match saved configuration.');
                return;
            }

            const result = await configApi.updateConfig(update);
            const refreshed = await configApi.getConfig();
            hydrateConfig(refreshed);
            setRestartRequired(refreshed.restart_required ?? result.restart_required);
            refetch();
            setSavedMessage(result.message);
        } catch (err) {
            if (err instanceof Error && !('code' in err)) {
                setError(err.message);
            } else {
                const norm = normalizeApiError(err);
                setError(`${classifyErrorOrigin(norm).label}: ${norm.message}`);
            }
        } finally {
            setSaving(false);
        }
    };

    const handleAddDirectBootnode = () => {
        const clean = directBootnodeMultiaddr.trim();
        if (!clean) return;
        if (!clean.startsWith('/') || !clean.includes('/p2p/')) {
            setError('Bootnode multiaddr must start with / and include /p2p/<peer_id> (e.g. /ip4/1.2.3.4/tcp/9010/p2p/12D3KooW...).');
            return;
        }
        setError(null);
        if (!bootnodes.includes(clean)) {
            setBootnodes([...bootnodes, clean]);
        }
        setDirectBootnodeMultiaddr('');
    };

    const handleAddBootnode = () => {
        const ip = newBootnodeIp.trim();
        const peerId = newBootnodePeerId.trim();
        const bootPort = newBootnodePort.trim() || '9010';
        if (!ip || !peerId) return;
        const multiaddr = `/ip4/${ip}/tcp/${bootPort}/p2p/${peerId}`;
        if (!bootnodes.includes(multiaddr)) {
            setBootnodes([...bootnodes, multiaddr]);
            setNewBootnodeIp('');
            setNewBootnodePeerId('');
            setNewBootnodePort('9010');
        }
    };

    const handleAddFriend = () => {
        const peerId = newFriendPeerId.trim();
        if (!peerId) return;
        if (!friends.includes(peerId)) setFriends([...friends, peerId]);
        setNewFriendPeerId('');
    };

    const handleAddBannedPeer = () => {
        const peerId = newBannedPeerId.trim();
        if (!peerId) return;
        if (!bannedPeers.includes(peerId)) setBannedPeers([...bannedPeers, peerId]);
        setNewBannedPeerId('');
    };

    const handleAddTrustedAccount = () => {
        const accountId = newTrustedAccountId.trim().toLowerCase();
        if (!/^[0-9a-f]{64}$/.test(accountId)) {
            setError('Trusted account ID must be a 64-character lowercase hex AccountId.');
            return;
        }
        const maxGb = Number(newTrustedMaxGb.trim());
        if (!Number.isInteger(maxGb) || maxGb < 1) {
            setError('Trusted account max hosted quota must be an integer >= 1 GiB.');
            return;
        }
        if (trustedAccounts.some((entry) => entry.account_id.toLowerCase() === accountId)) {
            setError('That AccountId is already listed under Trusted Account Quotas.');
            return;
        }
        setError(null);
        setTrustedAccounts([
            ...trustedAccounts,
            {
                account_id: accountId,
                label: newTrustedLabel.trim(),
                max_hosted_gb: maxGb,
                gc_exempt: newTrustedGcExempt,
            },
        ]);
        setNewTrustedAccountId('');
        setNewTrustedLabel('');
        setNewTrustedMaxGb('100');
        setNewTrustedGcExempt(true);
    };

    const handleAddBuildHash = () => {
        const hash = newBuildHash.trim().toLowerCase();
        if (!hash) return;
        if (!trustedBuildHashes.includes(hash)) setTrustedBuildHashes([...trustedBuildHashes, hash]);
        setNewBuildHash('');
    };

    const handlePublishRecovery = async () => {
        setRecoveryBusy(true);
        setRecoveryResult(null);
        setError(null);
        try {
            const res = await api.publishRecovery();
            setRecoveryResult(`Synced encrypted recovery index (sequence #${res.sequence}).`);
        } catch (err) {
            const norm = normalizeApiError(err);
            setError(`${classifyErrorOrigin(norm).label}: ${norm.message}`);
        } finally {
            setRecoveryBusy(false);
        }
    };

    const usablePoolPreviewBytes =
        ((Number(quotaGB) || config?.storage.max_capacity_gb || 10) *
            1024 *
            1024 *
            1024 *
            (10_000 - (config?.storage.reserve_basis_points ?? 2000)) /
            10_000) *
        ((Number(bootstrapPoolBps) || 0) / 10_000);

    const envLockedFields = config?.env_locked_fields ?? [];

    return (
        <div className="space-y-6 pb-8">
            <div className="flex items-center justify-between flex-wrap gap-3">
                <div>
                    <h1>Settings</h1>
                    <p className="text-xs text-muted mt-0.5">
                        Configure storage quotas, ports, peer policy, and bandwidth limits.
                    </p>
                </div>
                {config?.pending_fields && config.pending_fields.length > 0 && (
                    <span className="badge badge-warning">
                        Pending restart: {config.pending_fields.join(', ')}
                    </span>
                )}
            </div>

            {config?.active?.network.mode === 'friends_only' && (
                <div className="p-3 bg-[var(--accent-primary)]/10 border border-[var(--accent-primary)]/30 rounded text-xs">
                    <span className="mono text-[var(--accent-primary)] font-semibold">
                        🔒 Active network: friends-only
                    </span>
                    <span className="text-muted ml-2">
                        Only peer IDs listed under Friends Nodes can connect or exchange shards.
                    </span>
                </div>
            )}

            {restartRequired && (
                <div className="p-3 bg-[var(--accent-warning)]/10 border border-[var(--accent-warning)]/30 rounded text-xs">
                    <span className="mono text-[var(--accent-warning)] font-semibold">
                        RESTART REQUIRED:
                    </span>
                    <span className="text-muted ml-2">
                        Port, peer policy, bootstrap pool, or log level edits require restarting the daemon. Quota, bandwidth, and metered mode changes apply immediately.
                    </span>
                </div>
            )}

            {/* Section Tabs */}
            <div className="flex flex-wrap gap-2 border-b border-[var(--border-subtle)] pb-2" role="tablist">
                {[
                    { id: 'general' as const, label: 'General & Storage' },
                    { id: 'network' as const, label: 'Network & Peers' },
                    { id: 'bandwidth' as const, label: 'Bandwidth & Metered' },
                ].map((tab) => (
                    <button
                        key={tab.id}
                        type="button"
                        role="tab"
                        aria-selected={activeTab === tab.id}
                        onClick={() => selectTab(tab.id)}
                        className={`px-4 py-2 text-sm rounded-t transition-colors inline-flex items-center gap-2 ${
                            activeTab === tab.id
                                ? 'bg-[var(--bg-elevated)] text-[var(--text-primary)] border border-b-0 border-[var(--border-subtle)] font-medium'
                                : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                        }`}
                    >
                        <span>{tab.label}</span>
                    </button>
                ))}
            </div>

            {configLoadError && (
                <div role="alert" className="p-3 bg-[var(--accent-danger)]/10 border border-[var(--accent-danger)]/30 rounded text-[var(--accent-danger)] text-sm flex items-center justify-between gap-3">
                    <span>Unable to load daemon configuration: {configLoadError}</span>
                    <button type="button" onClick={loadConfig} className="btn btn-secondary px-3 py-1 text-xs">
                        Retry
                    </button>
                </div>
            )}
            {error && (
                <div role="alert" className="p-3 bg-[var(--accent-danger)]/10 border border-[var(--accent-danger)]/30 rounded text-[var(--accent-danger)] text-sm">
                    {error}
                </div>
            )}
            {savedMessage && (
                <div role="status" className="p-3 bg-[var(--accent-primary)]/10 border border-[var(--accent-primary)]/30 rounded text-[var(--accent-primary)] text-sm">
                    {savedMessage}
                </div>
            )}

            {/* TAB 1: GENERAL & STORAGE */}
            {activeTab === 'general' && (
                <GeneralSettingsTab
                    status={status}
                    config={config}
                    advancedMode={advancedMode}
                    envLockedFields={envLockedFields}
                    quotaGB={quotaGB}
                    setQuotaGB={handleQuotaChange}
                    validateQuota={validateQuota}
                    handleSaveQuota={handleSaveQuota}
                    saving={saving}
                    bootstrapPoolBps={bootstrapPoolBps}
                    setBootstrapPoolBps={setBootstrapPoolBps}
                    usablePoolPreviewBytes={usablePoolPreviewBytes}
                    autostartSupported={autostartSupported}
                    autostartEnabled={autostartEnabled}
                    setAutostartEnabled={setAutostartEnabled}
                    autostartExecutablePath={autostartExecutablePath}
                    autostartTempWarning={autostartTempWarning}
                    autostartLoading={autostartLoading}
                    setAutostartLoading={setAutostartLoading}
                    logLevel={logLevel}
                    setLogLevel={setLogLevel}
                    recoveryBusy={recoveryBusy}
                    recoveryResult={recoveryResult}
                    handlePublishRecovery={handlePublishRecovery}
                    onSignOut={onSignOut}
                    setError={setError}
                />
            )}

            {/* TAB 2: NETWORK & PEERS */}
            {activeTab === 'network' && (
                <NetworkSettingsTab
                    advancedMode={advancedMode}
                    envLockedFields={envLockedFields}
                    networkMode={networkMode}
                    setNetworkMode={setNetworkMode}
                    allowDegradedBackups={allowDegradedBackups}
                    setAllowDegradedBackups={setAllowDegradedBackups}
                    allowDegradedOpenMesh={allowDegradedOpenMesh}
                    setAllowDegradedOpenMesh={setAllowDegradedOpenMesh}
                    enableIpv6={enableIpv6}
                    setEnableIpv6={setEnableIpv6}
                    enableUpnp={enableUpnp}
                    setEnableUpnp={setEnableUpnp}
                    port={port}
                    setPort={setPort}
                    apiPort={apiPort}
                    setApiPort={setApiPort}
                    buildHashPolicy={buildHashPolicy}
                    setBuildHashPolicy={setBuildHashPolicy}
                    trustedBuildHashes={trustedBuildHashes}
                    setTrustedBuildHashes={setTrustedBuildHashes}
                    newBuildHash={newBuildHash}
                    setNewBuildHash={setNewBuildHash}
                    handleAddBuildHash={handleAddBuildHash}
                    bootnodes={bootnodes}
                    setBootnodes={setBootnodes}
                    directBootnodeMultiaddr={directBootnodeMultiaddr}
                    setDirectBootnodeMultiaddr={setDirectBootnodeMultiaddr}
                    handleAddDirectBootnode={handleAddDirectBootnode}
                    newBootnodeIp={newBootnodeIp}
                    setNewBootnodeIp={setNewBootnodeIp}
                    newBootnodePort={newBootnodePort}
                    setNewBootnodePort={setNewBootnodePort}
                    newBootnodePeerId={newBootnodePeerId}
                    setNewBootnodePeerId={setNewBootnodePeerId}
                    handleAddBootnode={handleAddBootnode}
                    friends={friends}
                    setFriends={setFriends}
                    newFriendPeerId={newFriendPeerId}
                    setNewFriendPeerId={setNewFriendPeerId}
                    handleAddFriend={handleAddFriend}
                    bannedPeers={bannedPeers}
                    setBannedPeers={setBannedPeers}
                    newBannedPeerId={newBannedPeerId}
                    setNewBannedPeerId={setNewBannedPeerId}
                    handleAddBannedPeer={handleAddBannedPeer}
                    trustedAccounts={trustedAccounts}
                    setTrustedAccounts={setTrustedAccounts}
                    newTrustedAccountId={newTrustedAccountId}
                    setNewTrustedAccountId={setNewTrustedAccountId}
                    newTrustedLabel={newTrustedLabel}
                    setNewTrustedLabel={setNewTrustedLabel}
                    newTrustedMaxGb={newTrustedMaxGb}
                    setNewTrustedMaxGb={setNewTrustedMaxGb}
                    newTrustedGcExempt={newTrustedGcExempt}
                    setNewTrustedGcExempt={setNewTrustedGcExempt}
                    handleAddTrustedAccount={handleAddTrustedAccount}
                />
            )}

            {/* TAB 3: BANDWIDTH & METERED MODE */}
            {activeTab === 'bandwidth' && (
                <BandwidthSettingsTab
                    status={status}
                    config={config}
                    meteredMode={meteredMode}
                    setMeteredMode={setMeteredMode}
                    maxUploadMbps={maxUploadMbps}
                    setMaxUploadMbps={setMaxUploadMbps}
                    maxDownloadMbps={maxDownloadMbps}
                    setMaxDownloadMbps={setMaxDownloadMbps}
                    maxDailyGib={maxDailyGib}
                    setMaxDailyGib={setMaxDailyGib}
                    maxMonthlyGib={maxMonthlyGib}
                    setMaxMonthlyGib={setMaxMonthlyGib}
                    repairBwKbps={repairBwKbps}
                    setRepairBwKbps={setRepairBwKbps}
                    auditBwKbps={auditBwKbps}
                    setAuditBwKbps={setAuditBwKbps}
                    scheduleEnabled={scheduleEnabled}
                    setScheduleEnabled={setScheduleEnabled}
                    windowStartHour={windowStartHour}
                    setWindowStartHour={setWindowStartHour}
                    windowEndHour={windowEndHour}
                    setWindowEndHour={setWindowEndHour}
                    offWindowBps={offWindowBps}
                    setOffWindowBps={setOffWindowBps}
                />
            )}

            {/* Save Bar */}
            <div className="card">
                <button
                    type="button"
                    onClick={handleSaveAllConfig}
                    disabled={saving || !config || !isDirty}
                    className="w-full btn btn-primary py-3 disabled:opacity-50"
                >
                    {resolveSettingsSaveLabel({
                        saving,
                        configLoading,
                        configLoadError,
                        isDirty,
                    })}
                </button>
            </div>
        </div>
    );
}
