import type { RemoteHostPeerInfo } from '../../hooks/api';
import { CopyableId } from '../CopyableId';
import { InfoTooltip } from '../InfoTooltip';
import { formatAgeSeconds } from '../../utils/formatters';
import { formatBytes } from '../../utils/transferMath';
import { getStatusBadge } from './statusBadge';

interface HostedByTabProps {
    hosts: RemoteHostPeerInfo[];
    error: string | null;
    friendPeerIds: Set<string>;
    nowSeconds: number;
    advancedMode: boolean;
}

export function HostedByTab({ hosts, error, friendPeerIds, nowSeconds, advancedMode }: HostedByTabProps) {
    return (
        <>
            <div className="text-sm text-muted mb-4">
                Remote host peers holding Reed-Solomon shards for your backups, audited by Sentinel.
            </div>

            {error && (
                <div className="p-3 bg-[var(--accent-danger)]/10 border border-[var(--accent-danger)]/30 rounded text-[var(--accent-danger)] text-sm mb-4">
                    {error}
                </div>
            )}

            {hosts.length === 0 ? (
                <div className="py-12 text-center">
                    <div className="text-4xl mb-4 opacity-30">☁</div>
                    <h3 className="text-secondary">No Remote Hosts</h3>
                    <p className="text-muted mt-1">Upload files to see which peers store your shards.</p>
                </div>
            ) : (
                <div className="table-scroll">
                    <table className="data-table text-sm">
                        <thead>
                            <tr>
                                <th className="min-w-[160px]">
                                    <span className="inline-flex items-center gap-1">
                                        Host Peer
                                        <InfoTooltip label="Host Peer" text="Remote node storing encrypted shards of your backups." />
                                    </span>
                                </th>
                                <th className="min-w-[104px]">
                                    <span className="inline-flex items-center gap-1">
                                        Shards Hosted
                                        <InfoTooltip label="Shards Stored" text="Number and size of your encrypted backup shards stored on this peer." />
                                    </span>
                                </th>
                                <th className="min-w-[170px]">
                                    <span className="inline-flex items-center gap-1">
                                        {advancedMode ? 'Outbound Audits' : 'Verification'}
                                        <InfoTooltip label="Merkle Audits vs Full Verified Fetches" text="Merkle Audits challenge one random 64 KiB block + hash proof (every 30m/4h/12h). Full Verified Fetches download the entire sealed shard to verify its full hash (100% for Degraded, 20% for New Host, 5% for Trusted, capped at 10 per cycle)." />
                                    </span>
                                </th>
                                {advancedMode && (
                                    <>
                                        <th className="min-w-[96px]">
                                            <span className="inline-flex items-center gap-1">
                                                Peer Status
                                                <InfoTooltip label="Peer Status Tier" text="New Host (<20 audits passed, 4h interval), Trusted (20+ audits passed, 12h interval), or Degraded (negative score, 30m interval)." />
                                            </span>
                                        </th>
                                        <th className="min-w-[60px]">
                                            <span className="inline-flex items-center gap-1">
                                                Score
                                                <InfoTooltip label="Trust Score" text="Numeric peer reliability score." />
                                            </span>
                                        </th>
                                        <th className="min-w-[96px]">
                                            <span className="inline-flex items-center gap-1">
                                                Ban State
                                                <InfoTooltip label="Ban State" text="Active, soft-banned, or hard-banned status." />
                                            </span>
                                        </th>
                                    </>
                                )}
                            </tr>
                        </thead>
                        <tbody>
                            {hosts.map((h) => {
                                const nowSecs = Math.floor(Date.now() / 1000);
                                const isHardBanned = Boolean(h.hard_banned_until && h.hard_banned_until > nowSecs);
                                const banLabel = isHardBanned
                                    ? 'Hard'
                                    : h.soft_banned
                                        ? 'Soft'
                                        : 'Active';

                                const isFriend = friendPeerIds.has(h.peer_id);
                                const totalAudits = h.quick_check_pass + h.quick_check_fail +
                                    h.data_proof_pass + h.data_proof_fail;
                                const passRate = totalAudits > 0
                                    ? Math.round(((h.quick_check_pass + h.data_proof_pass) / totalAudits) * 100)
                                    : 0;

                                return (
                                    <tr key={h.peer_id}>
                                        <td>
                                            <CopyableId value={h.peer_id} head={8} tail={6} />
                                            <div className="flex items-center gap-2 mt-1 text-xs text-muted">
                                                {isFriend && <span className="badge badge-success">Friend</span>}
                                                <span>seen {formatAgeSeconds(nowSeconds, h.last_seen)}</span>
                                            </div>
                                        </td>
                                        <td className="mono text-xs whitespace-nowrap">
                                            <div>{h.shards_hosted} shards</div>
                                            <div className="text-muted">~{formatBytes(h.bytes_hosted)}</div>
                                        </td>
                                        <td className="text-xs whitespace-nowrap">
                                            <div className={`font-medium ${totalAudits === 0 ? 'text-muted' : passRate >= 90 ? 'text-[var(--accent-success)]' :
                                                passRate >= 50 ? 'text-[var(--accent-warning)]' :
                                                    'text-[var(--accent-danger)]'
                                                }`}>
                                                {totalAudits > 0 ? `${passRate}% pass` : 'No Sentinel audits yet'}
                                            </div>
                                            <div className="text-muted">
                                                Merkle Audits: {h.quick_check_pass} ✓ / {h.quick_check_fail} ✗
                                            </div>
                                            <div className="text-muted">
                                                Full Verified Fetches: {h.data_proof_pass} ✓ / {h.data_proof_fail} ✗
                                            </div>
                                            {h.last_audit_timestamp > 0 && (
                                                <div className="text-muted text-[10px]">
                                                    Last audit: {formatAgeSeconds(nowSeconds, h.last_audit_timestamp)}
                                                </div>
                                            )}
                                        </td>
                                        {advancedMode && (
                                            <>
                                                <td className="text-xs whitespace-nowrap">
                                                    {(() => {
                                                        const badge = getStatusBadge(
                                                            h.risk_level,
                                                            h.soft_banned,
                                                            h.hard_banned_until,
                                                            nowSeconds
                                                        );
                                                        return (
                                                            <span className={`px-1.5 py-0.5 rounded text-[10px] ${badge.className}`}>
                                                                {badge.label}
                                                            </span>
                                                        );
                                                    })()}
                                                </td>
                                                <td className="mono text-xs whitespace-nowrap">{h.score}</td>
                                                <td className="mono text-xs whitespace-nowrap">
                                                    <span>{banLabel}</span>
                                                    {h.ban_reason && (
                                                        <div className="text-muted text-[11px]">{h.ban_reason}</div>
                                                    )}
                                                </td>
                                            </>
                                        )}
                                    </tr>
                                );
                            })}
                        </tbody>
                    </table>
                </div>
            )}
        </>
    );
}
