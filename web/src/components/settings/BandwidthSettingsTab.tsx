import type { FullConfigResponse, StatusResponse } from '../../hooks/api';
import { InfoTooltip } from '../InfoTooltip';
import { formatBytes } from '../../utils/transferMath';

interface BandwidthSettingsTabProps {
    status: StatusResponse | null | undefined;
    config: FullConfigResponse | null;
    meteredMode: boolean;
    setMeteredMode: (val: boolean | ((prev: boolean) => boolean)) => void;
    maxUploadMbps: string;
    setMaxUploadMbps: (val: string) => void;
    maxDownloadMbps: string;
    setMaxDownloadMbps: (val: string) => void;
    maxDailyGib: string;
    setMaxDailyGib: (val: string) => void;
    maxMonthlyGib: string;
    setMaxMonthlyGib: (val: string) => void;
    repairBwKbps: string;
    setRepairBwKbps: (val: string) => void;
    auditBwKbps: string;
    setAuditBwKbps: (val: string) => void;
    scheduleEnabled: boolean;
    setScheduleEnabled: (val: boolean | ((prev: boolean) => boolean)) => void;
    windowStartHour: string;
    setWindowStartHour: (val: string) => void;
    windowEndHour: string;
    setWindowEndHour: (val: string) => void;
    offWindowBps: string;
    setOffWindowBps: (val: string) => void;
}

export function BandwidthSettingsTab({
    status,
    config,
    meteredMode,
    setMeteredMode,
    maxUploadMbps,
    setMaxUploadMbps,
    maxDownloadMbps,
    setMaxDownloadMbps,
    maxDailyGib,
    setMaxDailyGib,
    maxMonthlyGib,
    setMaxMonthlyGib,
    repairBwKbps,
    setRepairBwKbps,
    auditBwKbps,
    setAuditBwKbps,
    scheduleEnabled,
    setScheduleEnabled,
    windowStartHour,
    setWindowStartHour,
    windowEndHour,
    setWindowEndHour,
    offWindowBps,
    setOffWindowBps,
}: BandwidthSettingsTabProps) {
    return (
        <div className="space-y-4">
            <div className="card space-y-4">
                <div className="flex items-center justify-between flex-wrap gap-2">
                    <div className="card-title">BANDWIDTH & METERED MODE (APPLIES LIVE)</div>
                    <span className="badge badge-success">No restart required</span>
                </div>

                {status && (
                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 p-3 bg-[var(--bg-secondary)] rounded text-xs mono">
                        <div>
                            <span className="text-muted">Daily Used: </span>
                            <span>{formatBytes(status.daily_transfer_bytes ?? 0)}</span>
                            {config?.bandwidth.max_daily_transfer_gib && (
                                <span className="text-muted"> / {config.bandwidth.max_daily_transfer_gib} GiB</span>
                            )}
                        </div>
                        <div>
                            <span className="text-muted">Monthly Used: </span>
                            <span>{formatBytes(status.monthly_transfer_bytes ?? 0)}</span>
                            {config?.bandwidth.max_monthly_transfer_gib && (
                                <span className="text-muted"> / {config.bandwidth.max_monthly_transfer_gib} GiB</span>
                            )}
                        </div>
                        <div>
                            <span className="text-muted">Background Schedule: </span>
                            <span>
                                {!config?.bandwidth.background_schedule
                                    ? 'Full Speed (24/7)'
                                    : status.is_in_maintenance_window
                                      ? 'In Maintenance Window'
                                      : 'Throttled Hours'}
                            </span>
                        </div>
                    </div>
                )}

                {/* Metered Mode */}
                <div className="flex items-center justify-between gap-4 p-3 bg-[var(--bg-secondary)] rounded">
                    <div>
                        <div className="text-sm font-medium">Metered Network Mode</div>
                        <p className="text-xs text-muted mt-0.5">
                            Pauses routine background durability audits and non-critical repairs to conserve metered/cellular data while preserving user uploads/downloads and emergency restores.
                        </p>
                    </div>
                    <button
                        type="button"
                        onClick={() => setMeteredMode((m) => !m)}
                        className={`toggle shrink-0 ${meteredMode ? 'active' : ''}`}
                        role="switch"
                        aria-checked={meteredMode}
                        aria-label="Metered Network Mode"
                    />
                </div>

                {/* Rate Limits & Volume Caps */}
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
                    <div>
                        <label htmlFor="bw-max-upload-mbps" className="text-xs text-muted mb-1 flex items-center gap-1">
                            <span>Max Upload Rate (Mbps)</span>
                            <InfoTooltip
                                label="Max Upload Rate"
                                text="Caps total outbound P2P upload bandwidth (new shard pushes, serving downloads, and repairs) live without restart."
                            />
                        </label>
                        <input
                            id="bw-max-upload-mbps"
                            type="number"
                            min="1"
                            value={maxUploadMbps}
                            onChange={(e) => setMaxUploadMbps(e.target.value)}
                            placeholder="Unlimited"
                            className="input input-mono"
                        />
                    </div>
                    <div>
                        <label htmlFor="bw-max-download-mbps" className="text-xs text-muted mb-1 flex items-center gap-1">
                            <span>Max Download Rate (Mbps)</span>
                            <InfoTooltip
                                label="Max Download Rate"
                                text="Caps inbound P2P fetch rate for restores, shard repairs, and hosting transfers."
                            />
                        </label>
                        <input
                            id="bw-max-download-mbps"
                            type="number"
                            min="1"
                            value={maxDownloadMbps}
                            onChange={(e) => setMaxDownloadMbps(e.target.value)}
                            placeholder="Unlimited"
                            className="input input-mono"
                        />
                    </div>
                    <div>
                        <label htmlFor="bw-max-daily-gib" className="block text-xs text-muted mb-1">Daily Transfer Cap (GiB)</label>
                        <input
                            id="bw-max-daily-gib"
                            type="number"
                            min="1"
                            value={maxDailyGib}
                            onChange={(e) => setMaxDailyGib(e.target.value)}
                            placeholder="Unlimited"
                            className="input input-mono"
                        />
                    </div>
                    <div>
                        <label htmlFor="bw-max-monthly-gib" className="text-xs text-muted mb-1 flex items-center gap-1">
                            <span>Monthly Transfer Cap (GiB)</span>
                            <InfoTooltip
                                label="Monthly Transfer Cap"
                                text="Hard rolling 30-day data budget to protect ISP monthly data caps; leaves local-source shard validation running offline."
                            />
                        </label>
                        <input
                            id="bw-max-monthly-gib"
                            type="number"
                            min="1"
                            value={maxMonthlyGib}
                            onChange={(e) => setMaxMonthlyGib(e.target.value)}
                            placeholder="Unlimited"
                            className="input input-mono"
                        />
                    </div>
                    <div>
                        <label htmlFor="bw-repair-kbps" className="text-xs text-muted mb-1 flex items-center gap-1">
                            <span>Background Repair Budget (KiB/s)</span>
                            <InfoTooltip
                                label="Repair Bandwidth Cap"
                                text="Background Sentinel repair rate cap (2 MiB/s = 2048 KiB/s default) so self-healing stays invisible to foreground traffic."
                            />
                        </label>
                        <input
                            id="bw-repair-kbps"
                            type="number"
                            min="1"
                            value={repairBwKbps}
                            onChange={(e) => setRepairBwKbps(e.target.value)}
                            className="input input-mono"
                        />
                    </div>
                    <div>
                        <label htmlFor="bw-audit-kbps" className="text-xs text-muted mb-1 flex items-center gap-1">
                            <span>Background Audit Budget (KiB/s)</span>
                            <InfoTooltip
                                label="Audit Bandwidth Cap"
                                text="Rate cap for periodic Merkle durability challenges (512 KiB/s default) across hosted stripes."
                            />
                        </label>
                        <input
                            id="bw-audit-kbps"
                            type="number"
                            min="1"
                            value={auditBwKbps}
                            onChange={(e) => setAuditBwKbps(e.target.value)}
                            className="input input-mono"
                        />
                    </div>
                </div>

                {/* Maintenance Window Schedule */}
                <div className="p-3 bg-[var(--bg-secondary)] rounded space-y-3">
                    <div className="flex items-center justify-between gap-3">
                        <div>
                            <div className="text-sm font-medium">Quiet-Hours Maintenance Schedule (UTC)</div>
                            <p className="text-xs text-muted">
                                Throttle background repair/audit traffic outside your preferred UTC maintenance window (supports overnight wrap-around, e.g. 22 → 6).
                            </p>
                        </div>
                        <button
                            type="button"
                            onClick={() => setScheduleEnabled((v) => !v)}
                            className={`toggle shrink-0 ${scheduleEnabled ? 'active' : ''}`}
                            role="switch"
                            aria-checked={scheduleEnabled}
                            aria-label="Enable Quiet-Hours Maintenance Schedule"
                        />
                    </div>
                    {scheduleEnabled && (
                        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-2 border-t border-[var(--border-subtle)]">
                            <div>
                                <label htmlFor="bw-window-start" className="block text-xs text-muted mb-1">Window Start (UTC 0-23)</label>
                                <input
                                    id="bw-window-start"
                                    type="number"
                                    min="0"
                                    max="23"
                                    value={windowStartHour}
                                    onChange={(e) => setWindowStartHour(e.target.value)}
                                    className="input input-mono"
                                />
                            </div>
                            <div>
                                <label htmlFor="bw-window-end" className="block text-xs text-muted mb-1">Window End (UTC 0-23)</label>
                                <input
                                    id="bw-window-end"
                                    type="number"
                                    min="0"
                                    max="23"
                                    value={windowEndHour}
                                    onChange={(e) => setWindowEndHour(e.target.value)}
                                    className="input input-mono"
                                />
                            </div>
                            <div>
                                <label htmlFor="bw-off-window-bps" className="block text-xs text-muted mb-1">
                                    Off-Window Throttle ({((Number(offWindowBps) || 0) / 100).toFixed(0)}%)
                                </label>
                                <input
                                    id="bw-off-window-bps"
                                    type="number"
                                    min="0"
                                    max="10000"
                                    step="100"
                                    value={offWindowBps}
                                    onChange={(e) => setOffWindowBps(e.target.value)}
                                    className="input input-mono"
                                />
                            </div>
                        </div>
                    )}
                </div>
            </div>
        </div>
    );
}
