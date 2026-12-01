import { useMemo } from 'react';
import type { BilateralAccountLedger } from '../../hooks/api';
import { CopyableId } from '../CopyableId';
import { InfoTooltip } from '../InfoTooltip';
import { computeLedgerGibHours, formatAccountIdHex, formatAgeSeconds } from '../../utils/formatters';
import { formatBytes } from '../../utils/transferMath';

export interface LedgersTabProps {
    ledgers: BilateralAccountLedger[];
    error: string | null;
    nowSeconds: number;
    search: string;
    onSearchChange: (value: string) => void;
    sort: 'balance_desc' | 'hosted_desc' | 'stored_desc' | 'debt_desc';
    onSortChange: (value: 'balance_desc' | 'hosted_desc' | 'stored_desc' | 'debt_desc') => void;
}

export function LedgersTab({
    ledgers,
    error,
    nowSeconds,
    search,
    onSearchChange,
    sort,
    onSortChange,
}: LedgersTabProps) {
    const filtered = useMemo(() => {
        const q = search.trim().toLowerCase();
        const list = ledgers
            .map((ledger) => ({
                ledger,
                hex: formatAccountIdHex(ledger.remote_account),
                gibHours: computeLedgerGibHours(ledger, nowSeconds),
            }))
            .filter((item) => !q || item.hex.toLowerCase().includes(q));

        list.sort((a, b) => {
            switch (sort) {
                case 'hosted_desc':
                    return b.ledger.bytes_hosted_for_peer - a.ledger.bytes_hosted_for_peer;
                case 'stored_desc':
                    return b.ledger.bytes_stored_by_peer - a.ledger.bytes_stored_by_peer;
                case 'debt_desc':
                    return b.ledger.bootstrap_debt_bytes - a.ledger.bootstrap_debt_bytes;
                case 'balance_desc':
                default:
                    return b.gibHours - a.gibHours;
            }
        });
        return list;
    }, [ledgers, nowSeconds, search, sort]);

    return (
        <div className="space-y-4">
            <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                <p className="text-sm text-muted">
                    Per-account storage-time accounting: positive balances mean peers owe you reciprocal storage credit.
                </p>
                <div className="flex flex-wrap gap-2">
                    <input
                        className="input w-full sm:w-56"
                        placeholder="Filter account hex…"
                        value={search}
                        onChange={(e) => onSearchChange(e.target.value)}
                    />
                    <select
                        className="input w-auto"
                        value={sort}
                        onChange={(e) => onSortChange(e.target.value as LedgersTabProps['sort'])}
                        aria-label="Sort ledgers"
                    >
                        <option value="balance_desc">Net Balance (GiB-hrs)</option>
                        <option value="hosted_desc">Hosted For Peer</option>
                        <option value="stored_desc">Stored By Peer</option>
                        <option value="debt_desc">Bootstrap Debt</option>
                    </select>
                </div>
            </div>

            {error && (
                <div className="p-3 bg-[var(--accent-danger)]/10 border border-[var(--accent-danger)]/30 rounded text-[var(--accent-danger)] text-sm">
                    {error}
                </div>
            )}

            {filtered.length === 0 ? (
                <div className="py-12 text-center">
                    <div className="text-4xl mb-4 opacity-30">⚖</div>
                    <h3 className="text-secondary">No Bilateral Ledgers</h3>
                    <p className="text-muted mt-1">Bilateral ledgers appear after exchanging shards with remote accounts.</p>
                </div>
            ) : (
                <div className="table-scroll">
                    <table className="data-table text-sm">
                        <thead>
                            <tr>
                                <th className="min-w-[170px]">Remote Account</th>
                                <th className="min-w-[116px]">Hosted For Peer</th>
                                <th className="min-w-[116px]">Stored By Peer</th>
                                <th className="min-w-[124px]">
                                    <span className="inline-flex items-center gap-1">
                                        Net Balance
                                        <InfoTooltip label="Net Balance" text="Time-integrated storage balance in GiB-hours: positive means this peer owes you reciprocal storage credit." />
                                    </span>
                                </th>
                                <th className="min-w-[108px]">
                                    <span className="inline-flex items-center gap-1">
                                        Bootstrap Debt
                                        <InfoTooltip label="Bootstrap Debt" text="Unbacked shard space currently used from your 5% starter pool (capped at 64 MiB per peer and /24 subnet)." />
                                    </span>
                                </th>
                                <th className="min-w-[120px]">
                                    <span className="inline-flex items-center gap-1">
                                        Uptime / Elastic
                                        <InfoTooltip label="Uptime & Elastic Multiplier" text="Rolling 30-audit availability and active uptime-gated elastic surplus multiplier (1.0x–3.5x, tapering from 40% to 75% host disk)." />
                                    </span>
                                </th>
                                <th className="min-w-[130px]">
                                    <span className="inline-flex items-center gap-1">
                                        Lifetime Traffic
                                        <InfoTooltip label="Lifetime Peer Traffic" text="Cumulative bytes uploaded/served to and downloaded/received from this account across shards, audits, and restores (flushed periodically to metadata DB)." />
                                    </span>
                                </th>
                                <th className="min-w-[96px]">Last Accrual</th>
                            </tr>
                        </thead>
                        <tbody>
                            {filtered.map(({ ledger, hex, gibHours }) => {
                                const availPct = Math.round((ledger.availability ?? 1) * 100);
                                const mult = ledger.elastic_multiplier ?? 1;
                                const draining = ledger.draining_shards ?? 0;
                                return (
                                <tr key={hex}>
                                    <td>
                                        <CopyableId value={hex} head={10} tail={8} />
                                        <div className="flex flex-wrap gap-1 mt-1">
                                            {draining > 0 && (
                                                <span className="badge badge-warning text-[10px]">
                                                    Draining ({draining})
                                                </span>
                                            )}
                                            {ledger.evicted_for_non_recip && (
                                                <span className="badge badge-danger text-[10px]">
                                                    Evicted Cooldown
                                                </span>
                                            )}
                                        </div>
                                    </td>
                                    <td className="mono text-xs whitespace-nowrap">
                                        {formatBytes(ledger.bytes_hosted_for_peer)}
                                    </td>
                                    <td className="mono text-xs whitespace-nowrap">
                                        {formatBytes(ledger.bytes_stored_by_peer)}
                                    </td>
                                    <td className="mono text-xs whitespace-nowrap">
                                        <span className={gibHours >= 0 ? 'text-[var(--accent-primary)] font-semibold' : 'text-[var(--accent-warning)] font-semibold'}>
                                            {gibHours >= 0 ? '+' : ''}{gibHours.toFixed(3)} GiB-hrs
                                        </span>
                                        <div className="text-muted text-[10px]">
                                            {gibHours >= 0 ? '+' : ''}{(gibHours / 24).toFixed(3)} GiB-days
                                        </div>
                                    </td>
                                    <td className="mono text-xs whitespace-nowrap">
                                        {ledger.bootstrap_debt_bytes > 0 ? (
                                            <span className="text-[var(--accent-warning)]">
                                                {formatBytes(ledger.bootstrap_debt_bytes)}
                                            </span>
                                        ) : (
                                            <span className="text-muted">0 B</span>
                                        )}
                                    </td>
                                    <td className="mono text-xs whitespace-nowrap">
                                        <div className={availPct < 70 ? 'text-[var(--accent-danger)] font-semibold' : availPct < 80 ? 'text-[var(--accent-warning)]' : 'text-[var(--accent-primary)]'}>
                                            {availPct}%{ledger.availability_samples ? ` (${ledger.availability_samples}/30)` : ''}
                                        </div>
                                        <div className="text-muted text-[10px]">
                                            {mult.toFixed(2)}x elastic
                                        </div>
                                    </td>
                                    <td className="mono text-xs whitespace-nowrap">
                                        <div>↑ {formatBytes(ledger.total_bytes_served)} served</div>
                                        <div className="text-muted">↓ {formatBytes(ledger.total_bytes_received)} recv</div>
                                    </td>
                                    <td className="mono text-xs text-muted whitespace-nowrap">
                                        {formatAgeSeconds(nowSeconds, ledger.last_accrual_timestamp)}
                                    </td>
                                </tr>
                                );
                            })}
                        </tbody>
                    </table>
                </div>
            )}
        </div>
    );
}
