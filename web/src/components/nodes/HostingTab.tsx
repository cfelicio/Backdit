import type { BilateralAccountLedger, HostedPeerInfo } from '../../hooks/api';
import { CopyableId } from '../CopyableId';
import { InfoTooltip } from '../InfoTooltip';
import { computeLedgerGibHours, formatAccountIdHex, formatAgeSeconds } from '../../utils/formatters';
import { formatBytes } from '../../utils/transferMath';
import { getStatusBadge } from './statusBadge';

interface HostingTabProps {
    peers: HostedPeerInfo[];
    error: string | null;
    friendPeerIds: Set<string>;
    ledgerByAccountHex: Map<string, BilateralAccountLedger>;
    nowSeconds: number;
    banInFlightPeerId: string | null;
    onBanPeer: (peerId: string) => void;
    advancedMode: boolean;
}

export function HostingTab({
    peers,
    error,
    friendPeerIds,
    ledgerByAccountHex,
    nowSeconds,
    banInFlightPeerId,
    onBanPeer,
    advancedMode,
}: HostingTabProps) {
    return (
        <>
            <div className="text-sm text-muted mb-4">
                Owner accounts and peers whose encrypted shard objects you host locally. Passing inbound audits earns bilateral credit.
            </div>

            {error && (
                <div className="p-3 bg-[var(--accent-danger)]/10 border border-[var(--accent-danger)]/30 rounded text-[var(--accent-danger)] text-sm mb-4">
                    {error}
                </div>
            )}

            {peers.length === 0 ? (
                <div className="py-12 text-center">
                    <div className="text-4xl mb-4 opacity-30">◎</div>
                    <h3 className="text-secondary">No Hosted Peers</h3>
                    <p className="text-muted mt-1">This node isn&apos;t hosting any shards yet.</p>
                </div>
            ) : (
                <div className="table-scroll">
                    <table className="data-table text-sm">
                        <thead>
                            <tr>
                                <th className="min-w-[160px]">
                                    <span className="inline-flex items-center gap-1">
                                        Account / Peer
                                        <InfoTooltip label="Account or Peer ID" text="Remote Backdit node whose encrypted shards are stored on your disk." />
                                    </span>
                                </th>
                                <th className="min-w-[92px]">
                                    <span className="inline-flex items-center gap-1">
                                        Hosted
                                        <InfoTooltip label="Hosted Volume" text="Amount of encrypted peer data currently stored on your host drive." />
                                    </span>
                                </th>
                                <th className="min-w-[120px]">
                                    <span className="inline-flex items-center gap-1">
                                        {advancedMode ? 'Bilateral Ledger' : 'Credit Earned'}
                                        <InfoTooltip label="Reciprocal Storage Credit" text="Net storage balance earned by hosting shards for this peer compared with what they store for you." />
                                    </span>
                                </th>
                                <th className="min-w-[112px]">
                                    <span className="inline-flex items-center gap-1">
                                        Object Sealing
                                        <InfoTooltip label="Object Sealing" text="Confirms stored shard blocks pass cryptographic commitment checks." />
                                    </span>
                                </th>
                                <th className="min-w-[100px]">
                                    <span className="inline-flex items-center gap-1">
                                        Activity
                                        <InfoTooltip label="Activity Pass Rate" text="Inbound challenge checks and shard reads successfully served to this peer." />
                                    </span>
                                </th>
                                {advancedMode && (
                                    <>
                                        <th className="min-w-[100px]">
                                            <span className="inline-flex items-center gap-1">
                                                Peer Status
                                                <InfoTooltip label="Peer Status Tier" text="Audit trust tier: New Host (<20 passed audits, checked every 4h), Trusted (20+ passed audits, checked every 12h), Degraded (negative score, checked every 30m), or Peer Client (only stores shards on you)." />
                                            </span>
                                        </th>
                                        <th className="min-w-[60px]">
                                            <span className="inline-flex items-center gap-1">
                                                Score
                                                <InfoTooltip label="Reputation Score" text="Numeric trust score adjusted by audit passes and connection reliability." />
                                            </span>
                                        </th>
                                        <th className="min-w-[96px] text-right">Actions</th>
                                    </>
                                )}
                            </tr>
                        </thead>
                        <tbody>
                            {peers.map((p) => {
                                const accountHex = (p.account_id ?? formatAccountIdHex(p.peer_id)).toLowerCase();
                                const ledger = ledgerByAccountHex.get(accountHex);
                                const ledgerGibHrs = ledger ? computeLedgerGibHours(ledger, nowSeconds) : null;
                                const isFriend = friendPeerIds.has(p.peer_id);
                                const isHexAccount = p.peer_id.startsWith('hex:');
                                const isBanned = p.soft_banned || (!!p.hard_banned_until && p.hard_banned_until > nowSeconds);
                                const isClientOnly = !isBanned && ((p.bytes_stored_by_peer ?? 0) === 0 || p.risk_level === 'Client');

                                return (
                                    <tr key={p.peer_id}>
                                        <td>
                                            <CopyableId value={p.peer_id} head={8} tail={6} />
                                            <div className="flex flex-wrap gap-1.5 mt-1">
                                                {isFriend && <span className="badge badge-success">Friend</span>}
                                                {isHexAccount && <span className="badge badge-info">Account</span>}
                                                {!p.has_stats && !ledger && (
                                                    <span className="text-[11px] text-muted">No stats yet</span>
                                                )}
                                            </div>
                                        </td>
                                        <td className="mono text-xs whitespace-nowrap">
                                            <div>{formatBytes(p.hosted_bytes)}</div>
                                            <div className="text-muted">{p.hosted_shards} objects</div>
                                        </td>
                                        <td className="mono text-xs whitespace-nowrap">
                                            {ledger && ledgerGibHrs != null ? (
                                                <div>
                                                    <div className={ledgerGibHrs >= 0 ? 'text-[var(--accent-primary)]' : 'text-[var(--accent-warning)]'}>
                                                        {ledgerGibHrs >= 0 ? '+' : ''}{ledgerGibHrs.toFixed(2)} GiB-hrs
                                                    </div>
                                                    {ledger.bootstrap_debt_bytes > 0 && (
                                                        <div className="text-[10px] text-muted">
                                                            Debt {formatBytes(ledger.bootstrap_debt_bytes)}
                                                        </div>
                                                    )}
                                                </div>
                                            ) : (
                                                <span className="text-muted">
                                                    {p.retention_credit_hours > 0 ? `${p.retention_credit_hours}h` : '-'}
                                                </span>
                                            )}
                                        </td>
                                        <td className="text-xs whitespace-nowrap">
                                            {p.verified_shards > 0 ? (
                                                <span className="text-[var(--accent-success)]">
                                                    ✓ Verified ({p.verified_shards})
                                                </span>
                                            ) : (
                                                <span className="text-[var(--accent-warning)]">⋯ Pending</span>
                                            )}
                                        </td>
                                        <td
                                            className="text-xs whitespace-nowrap"
                                            title={`Served Gets: ${p.shards_served_ok} ✓ / ${p.shards_served_missing} ✗\nInbound Audits: ${p.inbound_audits_pass} ✓ / ${p.inbound_audits_fail} ✗\nLast: ${formatAgeSeconds(nowSeconds, p.last_shard_served)}`}
                                        >
                                            {(() => {
                                                const total = p.shards_served_ok + p.shards_served_missing + p.inbound_audits_pass + p.inbound_audits_fail;
                                                const success = p.shards_served_ok + p.inbound_audits_pass;
                                                if (total === 0) return <span className="text-muted">No requests</span>;
                                                const rate = Math.round((success / total) * 100);
                                                const color = rate >= 90 ? 'text-[var(--accent-success)]'
                                                    : rate >= 50 ? 'text-[var(--accent-warning)]'
                                                        : 'text-[var(--accent-danger)]';
                                                return (
                                                    <div>
                                                        <span className={color}>{rate}% pass</span>
                                                        <div className="text-muted text-[10px]">{total} total</div>
                                                    </div>
                                                );
                                            })()}
                                        </td>
                                        {advancedMode && (
                                            <>
                                                <td className="text-xs whitespace-nowrap">
                                                    {(() => {
                                                        const displayRisk = isClientOnly ? 'Client' : p.risk_level;
                                                        const badge = getStatusBadge(
                                                            displayRisk,
                                                            p.soft_banned,
                                                            p.hard_banned_until,
                                                            nowSeconds
                                                        );
                                                        if (isClientOnly) {
                                                            const tooltip = 'Peer Client: this peer stores encrypted shards on your node and audits you, but does not hold your backups (outbound Sentinel scores apply only to peers hosting your files).';
                                                            return (
                                                                <span className="inline-flex items-center gap-1" title={tooltip}>
                                                                    <span className={`px-1.5 py-0.5 rounded text-[10px] ${badge.className}`}>
                                                                        {badge.label}
                                                                    </span>
                                                                    <InfoTooltip label="Peer Client" text={tooltip} />
                                                                </span>
                                                            );
                                                        }
                                                        return (
                                                            <span className={`px-1.5 py-0.5 rounded text-[10px] ${badge.className}`}>
                                                                {badge.label}
                                                            </span>
                                                        );
                                                    })()}
                                                    {!isClientOnly && p.is_mature && (
                                                        <div className="text-muted text-[10px] mt-0.5">20+ audits passed</div>
                                                    )}
                                                </td>
                                                <td className="mono text-xs whitespace-nowrap">{isClientOnly ? '-' : p.score}</td>
                                                <td className="text-xs text-right whitespace-nowrap">
                                                    {p.ban_reason && (
                                                        <div className="text-muted text-[11px] mb-1">{p.ban_reason}</div>
                                                    )}
                                                    <button
                                                        type="button"
                                                        className="btn btn-danger px-2.5 py-1 text-xs"
                                                        disabled={!!banInFlightPeerId || isHexAccount}
                                                        onClick={() => onBanPeer(p.peer_id)}
                                                        title={
                                                            isHexAccount
                                                                ? 'Device peer ID required to apply P2P network ban'
                                                                : 'Ban this peer: disconnect, remove from friends, and block connections'
                                                        }
                                                    >
                                                        {banInFlightPeerId === p.peer_id ? 'Banning…' : 'Ban Peer'}
                                                    </button>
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
