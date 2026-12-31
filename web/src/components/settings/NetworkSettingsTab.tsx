import type { BuildHashPolicy, NetworkMode, TrustedAccountQuota } from '../../hooks/api';
import { CopyableId } from '../CopyableId';
import { InfoTooltip } from '../InfoTooltip';

interface NetworkSettingsTabProps {
    advancedMode: boolean;
    envLockedFields: string[];
    networkMode: NetworkMode;
    setNetworkMode: (val: NetworkMode) => void;
    allowDegradedBackups: boolean;
    setAllowDegradedBackups: (val: boolean) => void;
    allowDegradedOpenMesh: boolean;
    setAllowDegradedOpenMesh: (val: boolean) => void;
    enableIpv6: boolean;
    setEnableIpv6: (val: boolean) => void;
    enableUpnp: boolean;
    setEnableUpnp: (val: boolean) => void;
    port: number;
    setPort: (val: number) => void;
    apiPort: number;
    setApiPort: (val: number) => void;
    buildHashPolicy: BuildHashPolicy;
    setBuildHashPolicy: (val: BuildHashPolicy) => void;
    trustedBuildHashes: string[];
    setTrustedBuildHashes: (val: string[]) => void;
    newBuildHash: string;
    setNewBuildHash: (val: string) => void;
    handleAddBuildHash: () => void;
    bootnodes: string[];
    setBootnodes: (val: string[]) => void;
    directBootnodeMultiaddr: string;
    setDirectBootnodeMultiaddr: (val: string) => void;
    handleAddDirectBootnode: () => void;
    newBootnodeIp: string;
    setNewBootnodeIp: (val: string) => void;
    newBootnodePort: string;
    setNewBootnodePort: (val: string) => void;
    newBootnodePeerId: string;
    setNewBootnodePeerId: (val: string) => void;
    handleAddBootnode: () => void;
    friends: string[];
    setFriends: (val: string[]) => void;
    newFriendPeerId: string;
    setNewFriendPeerId: (val: string) => void;
    handleAddFriend: () => void;
    bannedPeers: string[];
    setBannedPeers: (val: string[]) => void;
    newBannedPeerId: string;
    setNewBannedPeerId: (val: string) => void;
    handleAddBannedPeer: () => void;
    trustedAccounts: TrustedAccountQuota[];
    setTrustedAccounts: (val: TrustedAccountQuota[]) => void;
    newTrustedAccountId: string;
    setNewTrustedAccountId: (val: string) => void;
    newTrustedLabel: string;
    setNewTrustedLabel: (val: string) => void;
    newTrustedMaxGb: string;
    setNewTrustedMaxGb: (val: string) => void;
    newTrustedGcExempt: boolean;
    setNewTrustedGcExempt: (val: boolean) => void;
    handleAddTrustedAccount: () => void;
}

function EnvBadge() {
    return <span className="badge badge-warning">Managed by Docker / env</span>;
}

export function NetworkSettingsTab({
    advancedMode,
    envLockedFields,
    networkMode,
    setNetworkMode,
    allowDegradedBackups,
    setAllowDegradedBackups,
    allowDegradedOpenMesh,
    setAllowDegradedOpenMesh,
    enableIpv6,
    setEnableIpv6,
    enableUpnp,
    setEnableUpnp,
    port,
    setPort,
    apiPort,
    setApiPort,
    buildHashPolicy,
    setBuildHashPolicy,
    trustedBuildHashes,
    setTrustedBuildHashes,
    newBuildHash,
    setNewBuildHash,
    handleAddBuildHash,
    bootnodes,
    setBootnodes,
    directBootnodeMultiaddr,
    setDirectBootnodeMultiaddr,
    handleAddDirectBootnode,
    newBootnodeIp,
    setNewBootnodeIp,
    newBootnodePort,
    setNewBootnodePort,
    newBootnodePeerId,
    setNewBootnodePeerId,
    handleAddBootnode,
    friends,
    setFriends,
    newFriendPeerId,
    setNewFriendPeerId,
    handleAddFriend,
    bannedPeers,
    setBannedPeers,
    newBannedPeerId,
    setNewBannedPeerId,
    handleAddBannedPeer,
    trustedAccounts,
    setTrustedAccounts,
    newTrustedAccountId,
    setNewTrustedAccountId,
    newTrustedLabel,
    setNewTrustedLabel,
    newTrustedMaxGb,
    setNewTrustedMaxGb,
    newTrustedGcExempt,
    setNewTrustedGcExempt,
    handleAddTrustedAccount,
}: NetworkSettingsTabProps) {
    const isLocked = (field: string) => envLockedFields.includes(field);

    return (
        <div className="card space-y-6">
            <div className="card-title">NETWORK &amp; PEERING POLICY (REQUIRES RESTART)</div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className="p-3 bg-[var(--bg-elevated)] border border-[var(--border-subtle)] rounded-lg space-y-2">
                    <div className="flex items-center justify-between gap-3">
                        <span className="text-sm font-medium inline-flex items-center gap-1.5 flex-wrap">
                            Friends-only mode
                            <InfoTooltip
                                label="Friends-only vs Open mode"
                                text="Friends-only restricts dialing, hosting, and backups to explicitly trusted Peer IDs; Public/Open mode participates in the global DHT and reciprocal bilateral exchange."
                            />
                            {isLocked('network_mode') && <EnvBadge />}
                        </span>
                        <button
                            type="button"
                            disabled={isLocked('network_mode')}
                            onClick={() => {
                                const next = networkMode === 'friends_only' ? 'open' : 'friends_only';
                                setNetworkMode(next);
                                if (next === 'open') setAllowDegradedBackups(false);
                            }}
                            className={`toggle ${networkMode === 'friends_only' ? 'active' : ''} ${isLocked('network_mode') ? 'opacity-50' : ''}`}
                            role="switch"
                            aria-checked={networkMode === 'friends_only'}
                            aria-label="Friends-only mode"
                        />
                    </div>
                    <p className="text-xs text-muted">
                        Only connect, store, and serve shards to peer IDs in your Friends Nodes list.
                    </p>
                </div>

                <div className="p-3 bg-[var(--bg-elevated)] border border-[var(--border-subtle)] rounded-lg space-y-2">
                    <label className="flex items-center gap-2 text-sm font-medium flex-wrap">
                        <input
                            type="checkbox"
                            checked={allowDegradedBackups}
                            disabled={networkMode !== 'friends_only' || isLocked('allow_degraded_backups')}
                            onChange={(e) => setAllowDegradedBackups(e.target.checked)}
                        />
                        <span>Allow degraded backups in private cluster</span>
                        {isLocked('allow_degraded_backups') && <EnvBadge />}
                    </label>
                    <p className="text-xs text-muted">
                        Requires friends-only mode. Allows backups with fewer than 14 distinct hosts.
                    </p>
                </div>
            </div>

            <div className="p-3.5 bg-amber-500/10 border border-amber-500/30 rounded-lg space-y-2">
                <div className="flex items-center justify-between gap-3">
                    <span className="text-sm font-medium inline-flex items-center gap-1.5 flex-wrap">
                        Allow Degraded Public Uploads (Alpha)
                        {isLocked('allow_degraded_open_mesh') && <EnvBadge />}
                    </span>
                    <button
                        type="button"
                        disabled={networkMode !== 'open' || isLocked('allow_degraded_open_mesh')}
                        onClick={() => setAllowDegradedOpenMesh(!allowDegradedOpenMesh)}
                        className={`toggle ${allowDegradedOpenMesh && networkMode === 'open' ? 'active' : ''} ${networkMode !== 'open' || isLocked('allow_degraded_open_mesh') ? 'opacity-50' : ''}`}
                        role="switch"
                        aria-checked={allowDegradedOpenMesh && networkMode === 'open'}
                        aria-label="Allow Degraded Public Uploads (Alpha)"
                    />
                </div>
                <p className="text-xs text-[var(--text-secondary)]">
                    Alpha convenience while the public mesh grows past 14 nodes: maximizes distinct hosts and subnets first, then wraps round-robin across available eligible peers and rebalances in the background as new peers join. Disable for strict 14-host fault isolation.
                </p>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className="p-3.5 bg-[var(--bg-elevated)] border border-[var(--border-subtle)] rounded-lg space-y-2">
                    <div className="flex items-center justify-between gap-3">
                        <span className="text-sm font-medium inline-flex items-center gap-1.5 flex-wrap">
                            Dual-Stack IPv6 Listeners
                            {isLocked('enable_ipv6') && <EnvBadge />}
                        </span>
                        <button
                            type="button"
                            disabled={isLocked('enable_ipv6')}
                            onClick={() => setEnableIpv6(!enableIpv6)}
                            className={`toggle ${enableIpv6 ? 'active' : ''} ${isLocked('enable_ipv6') ? 'opacity-50' : ''}`}
                            role="switch"
                            aria-checked={enableIpv6}
                            aria-label="Dual-Stack IPv6 Listeners"
                        />
                    </div>
                    <p className="text-xs text-[var(--text-secondary)]">
                        Binds /ip6/::/tcp and /ip6/::/udp/quic-v1 alongside IPv4 (best-effort fallback on IPv4-only hosts).
                    </p>
                </div>

                <div className="p-3.5 bg-[var(--bg-elevated)] border border-[var(--border-subtle)] rounded-lg space-y-2">
                    <div className="flex items-center justify-between gap-3">
                        <span className="text-sm font-medium inline-flex items-center gap-1.5 flex-wrap">
                            UPnP Router Port Mapping
                            <InfoTooltip
                                label="AutoNAT, UPnP, and Circuit Relay v2"
                                text="UPnP opens an inbound router port automatically so AutoNAT sees you as publicly reachable. When router traversal fails, Circuit Relay v2 punches or relays connections."
                            />
                            {isLocked('enable_upnp') && <EnvBadge />}
                        </span>
                        <button
                            type="button"
                            disabled={isLocked('enable_upnp')}
                            onClick={() => setEnableUpnp(!enableUpnp)}
                            className={`toggle ${enableUpnp ? 'active' : ''} ${isLocked('enable_upnp') ? 'opacity-50' : ''}`}
                            role="switch"
                            aria-checked={enableUpnp}
                            aria-label="UPnP Router Port Mapping"
                        />
                    </div>
                    <p className="text-xs text-[var(--text-secondary)]">
                        Automatically requests NAT port mapping on home routers. Disable on VPS/cloud servers.
                    </p>
                </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                    <label htmlFor="settings-p2p-port" className="text-sm mb-2 flex items-center gap-2 flex-wrap">
                        <span>P2P Listen Port</span>
                        {isLocked('port') && <EnvBadge />}
                    </label>
                    <input
                        id="settings-p2p-port"
                        type="number"
                        min="1025"
                        max="65535"
                        disabled={isLocked('port')}
                        value={port}
                        onChange={(e) => setPort(Number(e.target.value))}
                        className="input input-mono w-32 disabled:opacity-60"
                    />
                </div>
                <div>
                    <label htmlFor="settings-api-port" className="text-sm mb-2 flex items-center gap-2 flex-wrap">
                        <span>Web UI / API Port</span>
                        {isLocked('api_port') && <EnvBadge />}
                    </label>
                    <input
                        id="settings-api-port"
                        type="number"
                        min="1025"
                        max="65535"
                        disabled={isLocked('api_port')}
                        value={apiPort}
                        onChange={(e) => setApiPort(Number(e.target.value))}
                        className="input input-mono w-32 disabled:opacity-60"
                    />
                </div>
            </div>

            {advancedMode && (
                <div>
                    <label htmlFor="settings-build-hash-policy" className="block text-sm mb-2">Build Hash Policy</label>
                    <select
                        id="settings-build-hash-policy"
                        value={buildHashPolicy}
                        onChange={(e) => setBuildHashPolicy(e.target.value as BuildHashPolicy)}
                        className="input input-mono w-full sm:w-72"
                    >
                        <option value="off">off (no enforcement)</option>
                        <option value="allowlist">allowlist (trusted hashes)</option>
                        <option value="friends_majority">friends majority</option>
                    </select>
                </div>
            )}

            {advancedMode && buildHashPolicy === 'allowlist' && (
                <div className="p-3 bg-[var(--bg-elevated)] rounded space-y-2">
                    <div className="text-xs text-muted">Trusted Build Hashes (lowercase hex)</div>
                    {trustedBuildHashes.map((hash, idx) => (
                        <div key={hash} className="flex items-center justify-between gap-2 bg-[var(--bg-canvas)] px-2.5 py-1.5 rounded">
                            <CopyableId value={hash} head={12} tail={10} />
                            <button
                                type="button"
                                onClick={() => setTrustedBuildHashes(trustedBuildHashes.filter((_, i) => i !== idx))}
                                className="btn btn-ghost px-2 py-1 text-[var(--accent-danger)]"
                                aria-label={`Remove trusted build hash ${hash}`}
                            >
                                ✕
                            </button>
                        </div>
                    ))}
                    <div className="flex gap-2">
                        <input
                            type="text"
                            value={newBuildHash}
                            onChange={(e) => setNewBuildHash(e.target.value)}
                            placeholder="Build hash (hex)"
                            aria-label="New trusted build hash"
                            className="input mono text-sm flex-1"
                            onKeyDown={(e) => e.key === 'Enter' && handleAddBuildHash()}
                        />
                        <button type="button" onClick={handleAddBuildHash} className="btn btn-secondary" disabled={!newBuildHash.trim()}>
                            ADD
                        </button>
                    </div>
                </div>
            )}

            {/* Bootnodes */}
            <div className="space-y-2">
                <div className="text-sm flex items-center gap-1.5 flex-wrap">
                    <span>Bootnodes</span>
                    <InfoTooltip
                        label="Bootnodes & Reliable Peer Cache"
                        text="Initial DHT entry peers dialed on startup alongside your local Reliable Peer Cache of previously proven sticky partners."
                    />
                    {isLocked('bootnodes') && <EnvBadge />}
                </div>
                {bootnodes.length === 0 ? (
                    <p className="text-xs text-muted p-3 bg-[var(--bg-elevated)] rounded">Using built-in bootstrap nodes</p>
                ) : (
                    bootnodes.map((node, idx) => (
                        <div key={node} className="flex items-center gap-2 p-2.5 bg-[var(--bg-elevated)] rounded">
                            <code className="flex-1 text-xs truncate mono">{node}</code>
                            <button
                                type="button"
                                disabled={isLocked('bootnodes')}
                                onClick={() => setBootnodes(bootnodes.filter((_, i) => i !== idx))}
                                className="btn btn-ghost px-2 py-1 text-[var(--accent-danger)] disabled:opacity-40"
                                aria-label={`Remove bootnode ${node}`}
                            >
                                ✕
                            </button>
                        </div>
                    ))
                )}
                {!isLocked('bootnodes') && (
                    <>
                        <div className="p-3 bg-[var(--bg-elevated)] border border-[var(--border-subtle)] rounded-lg space-y-2">
                            <label
                                htmlFor="settings-direct-bootnode-multiaddr"
                                className="block text-xs text-[var(--text-secondary)] font-medium"
                            >
                                Paste Full Multiaddr (IPv4 / IPv6 / DNS)
                            </label>
                            <div className="flex gap-2">
                                <input
                                    id="settings-direct-bootnode-multiaddr"
                                    type="text"
                                    value={directBootnodeMultiaddr}
                                    onChange={(e) => setDirectBootnodeMultiaddr(e.target.value)}
                                    placeholder="/ip4/140.238.220.15/tcp/9010/p2p/12D3KooW... or /ip6/..."
                                    className="input input-mono text-xs flex-1"
                                    onKeyDown={(e) => e.key === 'Enter' && handleAddDirectBootnode()}
                                />
                                <button
                                    type="button"
                                    onClick={handleAddDirectBootnode}
                                    className="btn btn-secondary text-xs"
                                    disabled={!directBootnodeMultiaddr.trim()}
                                >
                                    Add Multiaddr
                                </button>
                            </div>
                        </div>

                        <div className="p-3 bg-[var(--bg-elevated)] rounded grid grid-cols-1 sm:grid-cols-12 gap-2">
                            <input
                                type="text"
                                value={newBootnodeIp}
                                onChange={(e) => setNewBootnodeIp(e.target.value)}
                                placeholder="IP (e.g. 127.0.0.1)"
                                aria-label="Bootnode IP address"
                                className="input mono text-sm sm:col-span-4"
                            />
                            <input
                                type="text"
                                value={newBootnodePort}
                                onChange={(e) => setNewBootnodePort(e.target.value)}
                                placeholder="Port"
                                aria-label="Bootnode port"
                                className="input mono text-sm sm:col-span-2"
                            />
                            <input
                                type="text"
                                value={newBootnodePeerId}
                                onChange={(e) => setNewBootnodePeerId(e.target.value)}
                                placeholder="Peer ID (12D3KooW...)"
                                aria-label="Bootnode Peer ID"
                                className="input mono text-sm sm:col-span-4"
                                onKeyDown={(e) => e.key === 'Enter' && handleAddBootnode()}
                            />
                            <button
                                type="button"
                                onClick={handleAddBootnode}
                                className="btn btn-secondary sm:col-span-2"
                                disabled={!newBootnodeIp.trim() || !newBootnodePeerId.trim()}
                            >
                                ADD
                            </button>
                        </div>
                    </>
                )}
            </div>

            {/* Friends & (Advanced) Banned Peers */}
            <div className={`grid grid-cols-1 ${advancedMode ? 'md:grid-cols-2' : ''} gap-4`}>
                <div className="space-y-2">
                    <label htmlFor="settings-new-friend-peer" className="block text-sm">Friends Nodes</label>
                    {friends.map((peerId, idx) => (
                        <div key={peerId} className="flex items-center justify-between gap-2 p-2 bg-[var(--bg-elevated)] rounded">
                            <CopyableId value={peerId} head={10} tail={8} />
                            <button
                                type="button"
                                onClick={() => setFriends(friends.filter((_, i) => i !== idx))}
                                className="btn btn-ghost px-2 py-1 text-[var(--accent-danger)]"
                                aria-label={`Remove friend ${peerId}`}
                            >
                                ✕
                            </button>
                        </div>
                    ))}
                    <div className="flex gap-2">
                        <input
                            id="settings-new-friend-peer"
                            type="text"
                            value={newFriendPeerId}
                            onChange={(e) => setNewFriendPeerId(e.target.value)}
                            placeholder="Add friend Peer ID…"
                            className="input mono text-sm flex-1"
                            onKeyDown={(e) => e.key === 'Enter' && handleAddFriend()}
                        />
                        <button type="button" onClick={handleAddFriend} className="btn btn-secondary" disabled={!newFriendPeerId.trim()}>
                            ADD
                        </button>
                    </div>
                </div>

                {advancedMode && (
                    <div className="space-y-2">
                        <label htmlFor="settings-new-banned-peer" className="block text-sm">Banned Peers</label>
                        {bannedPeers.map((peerId, idx) => (
                            <div key={peerId} className="flex items-center justify-between gap-2 p-2 bg-[var(--bg-elevated)] rounded">
                                <CopyableId value={peerId} head={10} tail={8} />
                                <button
                                    type="button"
                                    onClick={() => setBannedPeers(bannedPeers.filter((_, i) => i !== idx))}
                                    className="btn btn-ghost px-2 py-1 text-[var(--accent-danger)]"
                                    aria-label={`Remove banned peer ${peerId}`}
                                >
                                    ✕
                                </button>
                            </div>
                        ))}
                        <div className="flex gap-2">
                            <input
                                id="settings-new-banned-peer"
                                type="text"
                                value={newBannedPeerId}
                                onChange={(e) => setNewBannedPeerId(e.target.value)}
                                placeholder="Ban Peer ID…"
                                className="input mono text-sm flex-1"
                                onKeyDown={(e) => e.key === 'Enter' && handleAddBannedPeer()}
                            />
                            <button type="button" onClick={handleAddBannedPeer} className="btn btn-secondary" disabled={!newBannedPeerId.trim()}>
                                ADD
                            </button>
                        </div>
                    </div>
                )}
            </div>

            {/* Trusted Account Quotas (AccountId) */}
            <div className="space-y-3 pt-2 border-t border-[var(--border-subtle)]">
                <div>
                    <label htmlFor="settings-trusted-account-id" className="block text-sm font-medium">
                        Trusted Account Quotas (<code>AccountId</code>)
                    </label>
                    <p className="text-xs text-muted mt-1">
                        Explicit asymmetric hosting limits keyed by canonical 64-hex Account ID (separate from Friends Peer IDs, off by default). Under IndependentHosts durability, each trusted account holds at most 1 of 14 shards per stripe unless degraded private cluster mode is enabled.
                    </p>
                </div>

                {trustedAccounts.map((entry, idx) => (
                    <div
                        key={entry.account_id}
                        className="flex items-center justify-between gap-3 p-2.5 bg-[var(--bg-elevated)] rounded border border-[var(--border-subtle)] flex-wrap"
                    >
                        <div className="flex items-center gap-2 min-w-0 flex-wrap">
                            <CopyableId value={entry.account_id} head={10} tail={8} />
                            {entry.label && (
                                <span className="text-xs text-[var(--text-primary)] font-medium">
                                    {entry.label}
                                </span>
                            )}
                            <span className="badge badge-info">{entry.max_hosted_gb} GiB max</span>
                            <span className={`badge ${entry.gc_exempt ? 'badge-success' : 'badge-neutral'}`}>
                                {entry.gc_exempt ? 'GC exempt' : 'GC subject'}
                            </span>
                        </div>
                        <button
                            type="button"
                            onClick={() =>
                                setTrustedAccounts(trustedAccounts.filter((_, i) => i !== idx))
                            }
                            className="btn btn-ghost px-2 py-1 text-[var(--accent-danger)]"
                            aria-label={`Remove trusted account ${entry.label || entry.account_id}`}
                        >
                            ✕
                        </button>
                    </div>
                ))}

                <div className="p-3 bg-[var(--bg-elevated)] rounded grid grid-cols-1 sm:grid-cols-12 gap-2 items-center">
                    <input
                        id="settings-trusted-account-id"
                        type="text"
                        value={newTrustedAccountId}
                        onChange={(e) => setNewTrustedAccountId(e.target.value)}
                        placeholder="64-hex AccountId"
                        aria-label="Trusted account 64-hex AccountId"
                        className="input mono text-sm sm:col-span-5"
                    />
                    <input
                        type="text"
                        value={newTrustedLabel}
                        onChange={(e) => setNewTrustedLabel(e.target.value)}
                        placeholder="Label (optional)"
                        aria-label="Trusted account label (optional)"
                        className="input text-sm sm:col-span-3"
                    />
                    <input
                        type="number"
                        min={1}
                        value={newTrustedMaxGb}
                        onChange={(e) => setNewTrustedMaxGb(e.target.value)}
                        placeholder="GiB"
                        aria-label="Trusted account max hosted storage in GiB"
                        className="input mono text-sm sm:col-span-2"
                    />
                    <label className="flex items-center gap-1.5 text-xs sm:col-span-2">
                        <input
                            type="checkbox"
                            checked={newTrustedGcExempt}
                            onChange={(e) => setNewTrustedGcExempt(e.target.checked)}
                        />
                        <span>GC exempt</span>
                    </label>
                    <button
                        type="button"
                        onClick={handleAddTrustedAccount}
                        className="btn btn-secondary sm:col-span-12 sm:justify-self-end"
                        disabled={!newTrustedAccountId.trim()}
                    >
                        ADD TRUSTED ACCOUNT
                    </button>
                </div>
            </div>
        </div>
    );
}
