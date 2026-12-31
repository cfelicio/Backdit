import { useState, useEffect, useMemo } from 'react';
import { Link } from 'react-router-dom';
import {
    api,
    configApi,
    type BilateralAccountLedger,
    type HostedPeerInfo,
    type PaginatedResponse,
    type RemoteHostPeerInfo,
} from '../hooks/api';
import { useStatus } from '../hooks/useApi';
import { useAdvancedMode } from '../context/AdvancedModeContext';
import { InfoTooltip } from './InfoTooltip';
import { HostingTab } from './nodes/HostingTab';
import { HostedByTab } from './nodes/HostedByTab';
import { LedgersTab } from './nodes/LedgersTab';
import { computeLedgerGibHours, formatAccountIdHex } from '../utils/formatters';
import { formatBytes } from '../utils/transferMath';

type TabId = 'hosting' | 'hosted-by' | 'ledgers';

export function Nodes() {
    const { status: nodeStatus } = useStatus(5000);
    const { advancedMode } = useAdvancedMode();
    const [activeTab, setActiveTab] = useState<TabId>('hosting');

    useEffect(() => {
        if (!advancedMode && activeTab === 'ledgers') {
            setActiveTab('hosting');
        }
    }, [advancedMode, activeTab]);

    const [hostingPage, setHostingPage] = useState(1);
    const [hostingSearch, setHostingSearch] = useState('');
    const [hostingTotal, setHostingTotal] = useState(0);

    const [hostedByPage, setHostedByPage] = useState(1);
    const [hostedBySearch, setHostedBySearch] = useState('');
    const [hostedByTotal, setHostedByTotal] = useState(0);

    const [hostingSort, setHostingSort] = useState('hosted_bytes_desc');
    const [hostingFilter, setHostingFilter] = useState('all');

    const [hostedBySort, setHostedBySort] = useState('shards_hosted_desc');
    const [hostedByFilter, setHostedByFilter] = useState('all');

    const [ledgerSearch, setLedgerSearch] = useState('');
    const [ledgerSort, setLedgerSort] = useState<'balance_desc' | 'hosted_desc' | 'stored_desc' | 'debt_desc'>('balance_desc');

    const limit = 20;

    const [hostedPeers, setHostedPeers] = useState<HostedPeerInfo[]>([]);
    const [hostedPeersError, setHostedPeersError] = useState<string | null>(null);

    const [myDataHosts, setMyDataHosts] = useState<RemoteHostPeerInfo[]>([]);
    const [myDataHostsError, setMyDataHostsError] = useState<string | null>(null);

    const [ledgers, setLedgers] = useState<BilateralAccountLedger[]>([]);
    const [ledgersError, setLedgersError] = useState<string | null>(null);

    const [friendPeerIds, setFriendPeerIds] = useState<Set<string>>(new Set());

    const [banActionError, setBanActionError] = useState<string | null>(null);
    const [banActionNotice, setBanActionNotice] = useState<string | null>(null);
    const [banInFlightPeerId, setBanInFlightPeerId] = useState<string | null>(null);
    const [refreshNonce, setRefreshNonce] = useState(0);

    useEffect(() => {
        void refreshNonce;
        let cancelled = false;
        const fetchData = async () => {
            try {
                const cfg = await configApi.getConfig();
                const friends = new Set((cfg.network.friends || []).map((s) => s.trim()).filter(Boolean));
                if (!cancelled) {
                    setFriendPeerIds(friends);
                }

                const [peersResult, hostsResult, ledgersResult] = await Promise.allSettled([
                    api.getHostedPeers<PaginatedResponse<HostedPeerInfo>>({
                        page: hostingPage,
                        limit,
                        search: hostingSearch.trim() || undefined,
                        sort: hostingSort,
                        filter: hostingFilter,
                    }),
                    api.getMyDataHosts<PaginatedResponse<RemoteHostPeerInfo>>({
                        page: hostedByPage,
                        limit,
                        search: hostedBySearch.trim() || undefined,
                        sort: hostedBySort,
                        filter: hostedByFilter,
                    }),
                    api.getLedgers(),
                ]);

                if (cancelled) return;

                if (peersResult.status === 'fulfilled') {
                    setHostedPeers(peersResult.value.peers);
                    setHostingTotal(peersResult.value.total);
                    setHostedPeersError(null);
                } else {
                    setHostedPeersError('Failed to load hosted peers');
                }

                if (hostsResult.status === 'fulfilled') {
                    setMyDataHosts(hostsResult.value.peers);
                    setHostedByTotal(hostsResult.value.total);
                    setMyDataHostsError(null);
                } else {
                    setMyDataHostsError('Failed to load peers hosting your data');
                }

                if (ledgersResult.status === 'fulfilled') {
                    setLedgers(ledgersResult.value);
                    setLedgersError(null);
                } else {
                    setLedgersError('Failed to load bilateral ledgers');
                }
            } catch {
                if (cancelled) return;
                setHostedPeersError('Failed to load data (daemon may not be running)');
            }
        };

        void fetchData();
        const interval = window.setInterval(fetchData, 5000);
        return () => {
            cancelled = true;
            window.clearInterval(interval);
        };
    }, [
        hostingPage,
        hostingSearch,
        hostingSort,
        hostingFilter,
        hostedByPage,
        hostedBySearch,
        hostedBySort,
        hostedByFilter,
        refreshNonce,
    ]);

    const nowSeconds = Math.floor(Date.now() / 1000);
    const hostingTotalPages = Math.max(1, Math.ceil(hostingTotal / limit));
    const hostedByTotalPages = Math.max(1, Math.ceil(hostedByTotal / limit));

    const ledgerByAccountHex = useMemo(() => {
        const map = new Map<string, BilateralAccountLedger>();
        for (const l of ledgers) {
            const hex = formatAccountIdHex(l.remote_account);
            if (hex) map.set(hex.toLowerCase(), l);
        }
        return map;
    }, [ledgers]);

    const economyTotals = useMemo(() => {
        let totalHosted = 0;
        let totalStored = 0;
        let netGibHours = 0;
        let totalDebt = 0;
        for (const l of ledgers) {
            totalHosted += l.bytes_hosted_for_peer;
            totalStored += l.bytes_stored_by_peer;
            netGibHours += computeLedgerGibHours(l, nowSeconds);
            totalDebt += l.bootstrap_debt_bytes;
        }
        return { totalHosted, totalStored, netGibHours, totalDebt };
    }, [ledgers, nowSeconds]);

    const handleBanHostedPeer = async (peerId: string) => {
        if (
            typeof window !== 'undefined' &&
            !window.confirm(
                `Ban peer ${peerId}? This adds the peer to config.toml banned_peers and rejects future connections.`
            )
        ) {
            return;
        }
        setBanActionError(null);
        setBanActionNotice(null);
        setBanInFlightPeerId(peerId);
        try {
            const res = await api.banHostedPeer(peerId);
            if (res?.message) {
                setBanActionNotice(res.message);
            }
            setRefreshNonce((n) => n + 1);
        } catch (e) {
            const msg = e instanceof Error ? e.message : 'Ban failed';
            setBanActionError(msg);
        } finally {
            setBanInFlightPeerId(null);
        }
    };

    return (
        <div className="space-y-6">
            {/* Header */}
            <div>
                <h1>Network</h1>
                <p className="text-secondary mt-1">
                    {advancedMode
                        ? 'Inspect remote peers, sealed-object Merkle verification results, and bilateral GiB-hour credit balances.'
                        : 'See connected peers sharing disk space with your node and verifying your backups.'}
                </p>
            </div>

            {/* Economy Summary Strip */}
            {!advancedMode ? (
                <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
                    <div className="card p-4">
                        <div className="card-title inline-flex items-center gap-1">
                            CONNECTED PEERS
                            <InfoTooltip label="Connected Peers" text="Active P2P nodes currently reachable from your daemon." />
                        </div>
                        <div className="mt-1.5 text-xl mono font-semibold text-[var(--accent-primary)]">
                            {nodeStatus?.connected_peers ?? 0}
                        </div>
                    </div>
                    <div className="card p-4">
                        <div className="card-title inline-flex items-center gap-1">
                            HOSTING FOR PEERS
                            <InfoTooltip label="Hosting For Peers" text="Encrypted peer shard volume stored on your local disk." />
                        </div>
                        <div className="mt-1.5 text-xl mono font-semibold text-[var(--accent-primary)]">
                            {formatBytes(nodeStatus?.shard_storage_used_bytes ?? economyTotals.totalHosted)}
                        </div>
                    </div>
                    <div className="card p-4">
                        <div className="card-title inline-flex items-center gap-1">
                            STORING YOUR BACKUPS
                            <InfoTooltip label="Storing Your Backups" text="Encrypted volume of your backup shards currently held across remote peers." />
                        </div>
                        <div className="mt-1.5 text-xl mono font-semibold text-[var(--text-primary)]">
                            {formatBytes(economyTotals.totalStored)}
                        </div>
                    </div>
                    <div className="card p-4">
                        <div className="card-title inline-flex items-center gap-1">
                            RECIPROCAL BALANCE
                            <InfoTooltip label="Reciprocal Balance" text="Net storage credit earned by hosting shards minus storage used by your backups." />
                        </div>
                        <div
                            className={`mt-1.5 text-xl mono font-semibold ${
                                economyTotals.netGibHours >= 0
                                    ? 'text-[var(--accent-primary)]'
                                    : 'text-[var(--accent-warning)]'
                            }`}
                        >
                            {economyTotals.netGibHours >= 0 ? '+' : ''}
                            {economyTotals.netGibHours.toFixed(2)}{' '}
                            <span className="text-xs text-muted">GiB-hrs</span>
                        </div>
                    </div>
                </div>
            ) : (
                <>
                    <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
                        <div className="card p-4">
                            <div className="card-title inline-flex items-center gap-1">
                                BILATERAL ACCOUNTS
                                <InfoTooltip
                                    label="Bilateral Accounts"
                                    text="Peer identities maintaining a live reciprocal storage ledger with your node."
                                />
                            </div>
                            <div className="mt-1.5 text-xl mono font-semibold text-[var(--accent-primary)]">
                                {ledgers.length}
                            </div>
                        </div>
                        <div className="card p-4">
                            <div className="card-title inline-flex items-center gap-1">
                                NET CREDIT BALANCE
                                <InfoTooltip
                                    label="Net Credit Balance"
                                    text="Total GiB-hours earned by hosting peer shards minus GiB-hours consumed storing yours across all peers."
                                />
                            </div>
                            <div
                                className={`mt-1.5 text-xl mono font-semibold ${
                                    economyTotals.netGibHours >= 0
                                        ? 'text-[var(--accent-primary)]'
                                        : 'text-[var(--accent-warning)]'
                                }`}
                            >
                                {economyTotals.netGibHours >= 0 ? '+' : ''}
                                {economyTotals.netGibHours.toFixed(2)}{' '}
                                <span className="text-xs text-muted">GiB-hrs</span>
                            </div>
                        </div>
                        <div className="card p-4">
                            <div className="card-title inline-flex items-center gap-1">
                                MUTUAL STORAGE
                                <InfoTooltip
                                    label="Mutual Storage"
                                    text="Peer shard volume you currently store on this host vs. encrypted shard volume peers store for you."
                                />
                            </div>
                            <div className="mt-1.5 text-sm mono">
                                <span className="text-[var(--accent-primary)]">{formatBytes(economyTotals.totalHosted)}</span>
                                <span className="text-muted"> hosted / </span>
                                <span>{formatBytes(economyTotals.totalStored)}</span>
                                <span className="text-muted"> stored</span>
                            </div>
                        </div>
                        <div className="card p-4">
                            <div className="card-title inline-flex items-center gap-1">
                                BOOTSTRAP DEBT
                                <InfoTooltip
                                    label="Bootstrap Debt"
                                    text="Temporary unbacked shard allowance from peers' 5% bootstrap pool (capped at 64 MiB per peer) until mutual hosting catches up."
                                />
                            </div>
                            <div className="mt-1.5 text-xl mono font-semibold text-[var(--text-primary)]">
                                {formatBytes(economyTotals.totalDebt)}
                            </div>
                        </div>
                    </div>

                    {/* Cohort Affinity & Connection Headroom Strip */}
                    {nodeStatus && (
                        <div className="card p-4 flex flex-wrap items-center justify-between gap-4">
                            <div className="flex flex-wrap items-center gap-6 text-sm">
                                <div>
                                    <div className="text-xs text-[var(--text-muted)] inline-flex items-center gap-1">
                                        Cohort Affinity (Sticky)
                                        <InfoTooltip
                                            label="Sticky Partners"
                                            text="Long-term bilateral partners kept connected and saved in the Reliable Peer Cache to reduce shard churn."
                                        />
                                    </div>
                                    <div className="mono font-semibold text-[var(--accent-primary)] mt-0.5">
                                        Sticky {nodeStatus.sticky_partners_connected ?? 0} /{' '}
                                        {Math.max(nodeStatus.sticky_partners_total ?? 48, 48)}
                                    </div>
                                </div>
                                <div>
                                    <div className="text-xs text-[var(--text-muted)] inline-flex items-center gap-1">
                                        Connection Headroom
                                        <InfoTooltip
                                            label="Connection Headroom"
                                            text="Live P2P sockets compared against the 75% soft limit (72 in / 72 out / 144 total on desktop). Above 75%, Backdit closes idle non-partner connections while keeping your Sticky storage partners, Friends, and bootnodes connected."
                                        />
                                    </div>
                                    <div className="mono font-medium mt-0.5">
                                        {nodeStatus.connections_in ?? 0} in / {nodeStatus.connections_out ?? 0} out /{' '}
                                        {nodeStatus.connections_total ?? nodeStatus.connected_peers} total
                                        {nodeStatus.soft_watermark_total ? (
                                            <span className="text-xs text-[var(--text-muted)] ml-1.5">
                                                (75% watermark {nodeStatus.soft_watermark_in ?? 0}/
                                                {nodeStatus.soft_watermark_out ?? 0}/{nodeStatus.soft_watermark_total})
                                            </span>
                                        ) : null}
                                    </div>
                                </div>
                            </div>
                            <Link to="/metrics" className="btn btn-secondary text-xs">
                                View Cohort Telemetry →
                            </Link>
                        </div>
                    )}
                </>
            )}

            {/* Tab Buttons */}
            <div className="flex flex-wrap gap-2 border-b border-[var(--border-subtle)] pb-2" role="tablist">
                <button
                    type="button"
                    role="tab"
                    aria-selected={activeTab === 'hosting'}
                    className={`px-4 py-2 text-sm rounded-t transition-colors ${activeTab === 'hosting'
                        ? 'bg-[var(--bg-elevated)] text-[var(--text-primary)] border border-b-0 border-[var(--border-subtle)] font-medium'
                        : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                        }`}
                    onClick={() => setActiveTab('hosting')}
                >
                    Hosting For Peers
                    {hostingTotal > 0 && (
                        <span className="ml-2 badge badge-neutral">{hostingTotal}</span>
                    )}
                </button>
                <button
                    type="button"
                    role="tab"
                    aria-selected={activeTab === 'hosted-by'}
                    className={`px-4 py-2 text-sm rounded-t transition-colors ${activeTab === 'hosted-by'
                        ? 'bg-[var(--bg-elevated)] text-[var(--text-primary)] border border-b-0 border-[var(--border-subtle)] font-medium'
                        : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                        }`}
                    onClick={() => setActiveTab('hosted-by')}
                >
                    Storing Your Backups
                    {hostedByTotal > 0 && (
                        <span className="ml-2 badge badge-neutral">{hostedByTotal}</span>
                    )}
                </button>
                {advancedMode && (
                    <button
                        type="button"
                        role="tab"
                        aria-selected={activeTab === 'ledgers'}
                        className={`px-4 py-2 text-sm rounded-t transition-colors ${activeTab === 'ledgers'
                            ? 'bg-[var(--bg-elevated)] text-[var(--text-primary)] border border-b-0 border-[var(--border-subtle)] font-medium'
                            : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                            }`}
                        onClick={() => setActiveTab('ledgers')}
                    >
                        Bilateral Ledgers
                        {ledgers.length > 0 && (
                            <span className="ml-2 badge badge-neutral">{ledgers.length}</span>
                        )}
                    </button>
                )}
            </div>

            {/* Tab Content */}
            <div className="card">
                {activeTab === 'hosting' ? (
                    <div className="space-y-4">
                        {banActionNotice && (
                            <div
                                role="status"
                                className="p-3 bg-[var(--accent-primary)]/10 border border-[var(--accent-primary)]/30 rounded text-[var(--text-primary)] text-sm"
                            >
                                {banActionNotice}
                            </div>
                        )}
                        {banActionError && (
                            <div
                                role="alert"
                                className="p-3 bg-[var(--accent-danger)]/10 border border-[var(--accent-danger)]/30 rounded text-[var(--accent-danger)] text-sm"
                            >
                                {banActionError}
                            </div>
                        )}
                        <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
                            <div className="flex flex-wrap items-center gap-2">
                                <input
                                    className="input w-full sm:w-64"
                                    placeholder="Search peer or account ID…"
                                    value={hostingSearch}
                                    onChange={(e) => {
                                        setHostingSearch(e.target.value);
                                        setHostingPage(1);
                                    }}
                                />
                                <select
                                    className="input w-auto"
                                    value={hostingFilter}
                                    onChange={(e) => {
                                        setHostingFilter(e.target.value);
                                        setHostingPage(1);
                                    }}
                                    title="Filter"
                                >
                                    <option value="all">All</option>
                                    <option value="banned">Banned</option>
                                    <option value="suspect">Degraded</option>
                                    <option value="intern">New Host</option>
                                    <option value="tenured">Trusted</option>
                                </select>
                                <select
                                    className="input w-auto"
                                    value={hostingSort}
                                    onChange={(e) => {
                                        setHostingSort(e.target.value);
                                        setHostingPage(1);
                                    }}
                                    title="Sort"
                                >
                                    <option value="hosted_bytes_desc">Hosted bytes</option>
                                    <option value="hosted_shards_desc">Hosted shards</option>
                                    <option value="last_seen_desc">Last seen</option>
                                    <option value="score_desc">Score</option>
                                    <option value="peer_id_asc">Peer ID</option>
                                </select>
                            </div>
                            <div className="flex items-center gap-2 text-xs text-[var(--text-secondary)]">
                                <span>
                                    Page {hostingPage} / {hostingTotalPages} · {hostedPeers.length} of {hostingTotal}
                                </span>
                                <button
                                    type="button"
                                    className="btn btn-secondary"
                                    disabled={hostingPage <= 1}
                                    onClick={() => setHostingPage((p) => Math.max(1, p - 1))}
                                >
                                    Prev
                                </button>
                                <button
                                    type="button"
                                    className="btn btn-secondary"
                                    disabled={hostingPage >= hostingTotalPages}
                                    onClick={() => setHostingPage((p) => Math.min(hostingTotalPages, p + 1))}
                                >
                                    Next
                                </button>
                            </div>
                        </div>

                        <HostingTab
                            peers={hostedPeers}
                            error={hostedPeersError}
                            friendPeerIds={friendPeerIds}
                            ledgerByAccountHex={ledgerByAccountHex}
                            nowSeconds={nowSeconds}
                            banInFlightPeerId={banInFlightPeerId}
                            onBanPeer={handleBanHostedPeer}
                            advancedMode={advancedMode}
                        />
                    </div>
                ) : activeTab === 'hosted-by' ? (
                    <div className="space-y-4">
                        <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
                            <div className="flex flex-wrap items-center gap-2">
                                <input
                                    className="input w-full sm:w-64"
                                    placeholder="Search peer ID…"
                                    value={hostedBySearch}
                                    onChange={(e) => {
                                        setHostedBySearch(e.target.value);
                                        setHostedByPage(1);
                                    }}
                                />
                                <select
                                    className="input w-auto"
                                    value={hostedByFilter}
                                    onChange={(e) => {
                                        setHostedByFilter(e.target.value);
                                        setHostedByPage(1);
                                    }}
                                    title="Filter"
                                >
                                    <option value="all">All</option>
                                    <option value="banned">Banned</option>
                                    <option value="suspect">Degraded</option>
                                    <option value="intern">New Host</option>
                                    <option value="tenured">Trusted</option>
                                </select>
                                <select
                                    className="input w-auto"
                                    value={hostedBySort}
                                    onChange={(e) => {
                                        setHostedBySort(e.target.value);
                                        setHostedByPage(1);
                                    }}
                                    title="Sort"
                                >
                                    <option value="shards_hosted_desc">Shards hosted</option>
                                    <option value="bytes_hosted_desc">Bytes hosted</option>
                                    <option value="last_seen_desc">Last seen</option>
                                    <option value="score_desc">Score</option>
                                    <option value="peer_id_asc">Peer ID</option>
                                </select>
                            </div>
                            <div className="flex items-center gap-2 text-xs text-[var(--text-secondary)]">
                                <span>
                                    Page {hostedByPage} / {hostedByTotalPages} · {myDataHosts.length} of {hostedByTotal}
                                </span>
                                <button
                                    type="button"
                                    className="btn btn-secondary"
                                    disabled={hostedByPage <= 1}
                                    onClick={() => setHostedByPage((p) => Math.max(1, p - 1))}
                                >
                                    Prev
                                </button>
                                <button
                                    type="button"
                                    className="btn btn-secondary"
                                    disabled={hostedByPage >= hostedByTotalPages}
                                    onClick={() => setHostedByPage((p) => Math.min(hostedByTotalPages, p + 1))}
                                >
                                    Next
                                </button>
                            </div>
                        </div>

                        <HostedByTab
                            hosts={myDataHosts}
                            error={myDataHostsError}
                            friendPeerIds={friendPeerIds}
                            nowSeconds={nowSeconds}
                            advancedMode={advancedMode}
                        />
                    </div>
                ) : (
                    <LedgersTab
                        ledgers={ledgers}
                        error={ledgersError}
                        nowSeconds={nowSeconds}
                        search={ledgerSearch}
                        onSearchChange={setLedgerSearch}
                        sort={ledgerSort}
                        onSortChange={setLedgerSort}
                    />
                )}
            </div>
        </div>
    );
}
