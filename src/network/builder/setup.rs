use super::event_loop::{KAD_INITIAL_DISCOVERY_DELAY, KAD_RECOVERY_MIN_BACKOFF};
use super::*;
use crate::network::address_hygiene;
use crate::network::ip_family;
use crate::network::relay_addr::RelayDirectory;
use libp2p::swarm::dial_opts::{DialOpts, PeerCondition};

pub(super) fn prune_headroom(
    swarm: &mut Swarm<BackditBehaviour>,
    placements: &mut PlacementRuntime,
    routes: &crate::network::placement_routes::PlacementRoutes,
    headroom: &mut ConnectionHeadroom,
    watermarks: &Watermarks,
    trusted_peers: &HashSet<libp2p::PeerId>,
    bootnode_peers: &HashSet<libp2p::PeerId>,
) {
    let now = Instant::now();
    let redundant = headroom.select_redundant_connections(
        now,
        crate::network::headroom::REDUNDANT_CONN_GRACE,
        |peer| placements.is_peer_busy(peer) || routes.has_active_flight(&peer),
    );
    for (peer, conn_id) in redundant {
        if swarm.close_connection(conn_id) {
            headroom.mark_closing(conn_id);
            tracing::debug!(
                peer_id = %peer,
                connection_id = ?conn_id,
                "Pruned redundant auxiliary connection for peer"
            );
        } else {
            headroom.on_closed(conn_id);
        }
    }

    if !headroom.exceeds_watermarks(watermarks) {
        return;
    }
    let candidates = headroom.select_eviction_candidates(
        now,
        watermarks,
        trusted_peers,
        bootnode_peers,
        |peer| placements.is_peer_busy(peer) || routes.has_active_flight(&peer),
    );
    for peer in candidates {
        placements.disconnect(peer);
        let _ = swarm.disconnect_peer_id(peer);
        tracing::debug!(
            peer_id = %peer,
            "Pruned idle non-partner connection to restore headroom"
        );
    }
}

/// Request a Circuit Relay v2 reservation from one connected, hop-capable peer.
///
/// `relay::client::Transport::listen_on` needs the relay's full dialable transport address
/// before `/p2p/<relay>/p2p-circuit` (a bare `/p2p/<relay>/p2p-circuit` fails locally with
/// `MissingRelayAddr` before a single packet is sent), so the address is built from the relay's
/// Identify listen addresses / dialed endpoints and only for peers that advertised
/// `/libp2p/circuit/relay/0.2.0/hop`.
/// Read-only inputs for relay candidate selection.
pub(in crate::network) struct RelayPolicy<'a> {
    pub(in crate::network) bootnode_peers: &'a HashSet<PeerId>,
    pub(in crate::network) banned_peers: &'a HashSet<PeerId>,
    pub(in crate::network) relays: &'a RelayDirectory,
    pub(in crate::network) allow_local_addrs: bool,
}

pub(in crate::network) fn try_reserve_relay(
    swarm: &mut Swarm<BackditBehaviour>,
    headroom: &mut ConnectionHeadroom,
    relay_listeners: &mut std::collections::HashMap<ListenerId, PeerId>,
    failed_relay_peers: &mut std::collections::HashMap<PeerId, Instant>,
    policy: RelayPolicy<'_>,
) {
    let RelayPolicy {
        bootnode_peers,
        banned_peers,
        relays,
        allow_local_addrs,
    } = policy;
    if !relay_listeners.is_empty() {
        return;
    }
    let now = Instant::now();
    failed_relay_peers.retain(|_, exp| *exp > now);
    let mut candidates: Vec<PeerId> = swarm
        .connected_peers()
        .copied()
        .filter(|p| {
            !banned_peers.contains(p)
                && !failed_relay_peers.contains_key(p)
                && !relay_listeners.values().any(|active| active == p)
                && relays.is_hop_capable(p)
        })
        .collect();
    // Prefer non-bootnode public hop-capable peers once discovered, falling back to configured
    // bootnodes only for initial signaling.
    candidates.sort_by_key(|p| bootnode_peers.contains(p));
    let local_peer = *swarm.local_peer_id();
    for relay_peer in candidates {
        let Some(relay_addr) = relays.circuit_listen_addr(
            relay_peer,
            crate::network::ip_family::global(),
            allow_local_addrs,
            now,
        ) else {
            tracing::debug!(
                relay_peer = %relay_peer,
                "Relay advertises hop support but has no dialable address in a reachable IP family"
            );
            continue;
        };
        match swarm.listen_on(relay_addr.clone()) {
            Ok(listener_id) => {
                relay_listeners.insert(listener_id, relay_peer);
                headroom.add_relay_reservation(relay_peer);
                // Active reservations hold a control stream, but pin the relay anyway so a quiet
                // period can never idle the connection out from under the reservation.
                swarm.behaviour().keep_alive.pin(relay_peer);
                info!(
                    relay_peer = %relay_peer,
                    relay_addr = %relay_addr,
                    circuit = %format!("{relay_addr}/p2p/{local_peer}"),
                    "Requested relay reservation (listening via circuit relay v2)"
                );
                break;
            }
            Err(error) => {
                failed_relay_peers.insert(relay_peer, now + Duration::from_secs(60));
                // `TransportError`'s `Display` can be empty for wrapped relay errors; always Debug.
                warn!(
                    relay_peer = %relay_peer,
                    relay_addr = %relay_addr,
                    error = ?error,
                    "Relay listen attempt failed"
                );
            }
        }
    }
}

/// Proactively migrates a `PRIVATE` node off a bootnode relay onto a discovered healthy,
/// publicly reachable, non-bootnode relay-capable peer.
///
/// Reserves on the non-bootnode relay FIRST while keeping the bootnode reservation active;
/// once `ReservationReqAccepted` confirms the non-bootnode reservation, call
/// [`drop_bootnode_relays_after_migration`] to release the bootnode slot.
pub(in crate::network) fn try_migrate_bootnode_relay(
    swarm: &mut Swarm<BackditBehaviour>,
    headroom: &mut ConnectionHeadroom,
    relay_listeners: &mut std::collections::HashMap<ListenerId, PeerId>,
    failed_relay_peers: &mut std::collections::HashMap<PeerId, Instant>,
    policy: RelayPolicy<'_>,
) {
    let RelayPolicy {
        bootnode_peers,
        banned_peers,
        relays,
        allow_local_addrs,
    } = policy;
    // Only migrate when we currently hold at least one bootnode reservation AND have no
    // active/pending non-bootnode relay reservation yet.
    if relay_listeners.is_empty()
        || relay_listeners
            .values()
            .any(|p| !bootnode_peers.contains(p))
    {
        return;
    }
    let now = Instant::now();
    failed_relay_peers.retain(|_, exp| *exp > now);
    let candidates: Vec<PeerId> = swarm
        .connected_peers()
        .copied()
        .filter(|p| {
            !bootnode_peers.contains(p)
                && !banned_peers.contains(p)
                && !failed_relay_peers.contains_key(p)
                && relays.is_hop_capable(p)
        })
        .collect();
    let local_peer = *swarm.local_peer_id();
    for relay_peer in candidates {
        let Some(relay_addr) = relays.circuit_listen_addr(
            relay_peer,
            crate::network::ip_family::global(),
            allow_local_addrs,
            now,
        ) else {
            continue;
        };
        match swarm.listen_on(relay_addr.clone()) {
            Ok(listener_id) => {
                relay_listeners.insert(listener_id, relay_peer);
                headroom.add_relay_reservation(relay_peer);
                swarm.behaviour().keep_alive.pin(relay_peer);
                info!(
                    relay_peer = %relay_peer,
                    relay_addr = %relay_addr,
                    circuit = %format!("{relay_addr}/p2p/{local_peer}"),
                    "Initiating relay migration from bootnode to public community relay"
                );
                break;
            }
            Err(error) => {
                failed_relay_peers.insert(relay_peer, now + Duration::from_secs(60));
                warn!(
                    relay_peer = %relay_peer,
                    relay_addr = %relay_addr,
                    error = ?error,
                    "Community relay migration listen attempt failed"
                );
            }
        }
    }
}

/// Drops any active `/p2p-circuit` listener(s) and external circuit addresses associated with
/// `dead_relay` (after `ListenerClosed`, `ListenerError`, or an Identify update that drops
/// `/libp2p/circuit/relay/0.2.0/hop`), puts `dead_relay` on a short cooldown, and immediately
/// requests a replacement reservation when `should_failover` is `true` (`PRIVATE` NAT mode).
pub(in crate::network) fn drop_stale_relay_and_failover(
    swarm: &mut Swarm<BackditBehaviour>,
    headroom: &mut ConnectionHeadroom,
    relay_listeners: &mut std::collections::HashMap<ListenerId, PeerId>,
    failed_relay_peers: &mut std::collections::HashMap<PeerId, Instant>,
    policy: RelayPolicy<'_>,
    dead_relay: PeerId,
    should_failover: bool,
) {
    let stale_lids: Vec<ListenerId> = relay_listeners
        .iter()
        .filter(|(_, peer)| **peer == dead_relay)
        .map(|(lid, _)| *lid)
        .collect();
    for lid in stale_lids {
        let _ = swarm.remove_listener(lid);
        relay_listeners.remove(&lid);
    }
    let stale_external: Vec<Multiaddr> = swarm
        .external_addresses()
        .filter(|addr| {
            addr.iter().any(|p| p == Protocol::P2pCircuit)
                && crate::network::relay_addr::relay_peer_id(addr) == Some(dead_relay)
        })
        .cloned()
        .collect();
    for addr in stale_external {
        swarm.remove_external_address(&addr);
    }
    failed_relay_peers.insert(dead_relay, Instant::now() + Duration::from_secs(60));
    if !policy.bootnode_peers.contains(&dead_relay) {
        swarm.behaviour().keep_alive.unpin(&dead_relay);
    }
    headroom.remove_relay_reservation(&dead_relay);
    if should_failover {
        try_reserve_relay(swarm, headroom, relay_listeners, failed_relay_peers, policy);
    }
}

/// Drops any active bootnode relay reservations once a non-bootnode community relay reservation
/// has been confirmed active via `ReservationReqAccepted`.
pub(in crate::network) fn drop_bootnode_relays_after_migration(
    swarm: &mut Swarm<BackditBehaviour>,
    headroom: &mut ConnectionHeadroom,
    relay_listeners: &mut std::collections::HashMap<ListenerId, PeerId>,
    bootnode_peers: &HashSet<PeerId>,
    confirmed_relay: PeerId,
) {
    if bootnode_peers.contains(&confirmed_relay) {
        return;
    }
    let to_drop: Vec<(ListenerId, PeerId)> = relay_listeners
        .iter()
        .filter(|(_, peer)| bootnode_peers.contains(peer))
        .map(|(lid, peer)| (*lid, *peer))
        .collect();
    for (lid, boot_peer) in to_drop {
        let _ = swarm.remove_listener(lid);
        relay_listeners.remove(&lid);
        headroom.remove_relay_reservation(&boot_peer);
        info!(
            from_bootnode = %boot_peer,
            to_relay = %confirmed_relay,
            "Migrated Circuit Relay v2 reservation off bootnode to public community relay"
        );
    }
}

/// Drops all active relay client listeners and evicts stale `/p2p-circuit` external addresses
/// after promoting `PRIVATE -> PUBLIC` so direct public peers stop advertising relay circuits.
pub(in crate::network) fn drop_all_relay_reservations(
    swarm: &mut Swarm<BackditBehaviour>,
    headroom: &mut ConnectionHeadroom,
    relay_listeners: &mut std::collections::HashMap<ListenerId, PeerId>,
    nat_hysteresis: &mut crate::network::events::NatHysteresis,
    bootnode_peers: &HashSet<PeerId>,
) -> bool {
    let to_drop: Vec<(ListenerId, PeerId)> = relay_listeners.drain().collect();
    let evicted_listeners = to_drop.len();
    for (lid, relay_peer) in to_drop {
        let _ = swarm.remove_listener(lid);
        if !bootnode_peers.contains(&relay_peer) {
            swarm.behaviour().keep_alive.unpin(&relay_peer);
        }
        headroom.remove_relay_reservation(&relay_peer);
    }
    let stale_external: Vec<Multiaddr> = swarm
        .external_addresses()
        .filter(|addr| addr.iter().any(|p| p == Protocol::P2pCircuit))
        .cloned()
        .collect();
    let evicted_external = stale_external.len();
    for addr in &stale_external {
        swarm.remove_external_address(addr);
    }
    if evicted_listeners > 0 || evicted_external > 0 {
        nat_hysteresis.clear_logged_circuit_externals();
        info!(
            evicted_listeners,
            evicted_external,
            "Evicted stale Circuit Relay v2 reservations after PRIVATE -> PUBLIC promotion"
        );
        true
    } else {
        false
    }
}
pub(super) struct ListenerSetup<'a> {
    pub(super) config: &'a NetworkConfig,
    pub(super) effective_bootnodes: &'a [String],
    pub(super) allow_local_addrs: bool,
    pub(super) banned_peers: &'a HashSet<PeerId>,
    pub(super) ipv4_listeners: &'a mut HashSet<ListenerId>,
    pub(super) ipv6_listeners: &'a mut HashSet<ListenerId>,
}

pub(super) fn bind_listeners_and_bootnodes(
    swarm: &mut Swarm<BackditBehaviour>,
    ctx: ListenerSetup<'_>,
) -> Result<(bool, std::time::Duration, tokio::time::Sleep), NetworkError> {
    let ListenerSetup {
        config,
        effective_bootnodes,
        allow_local_addrs,
        banned_peers,
        ipv4_listeners,
        ipv6_listeners,
    } = ctx;
    let peer_id_from_multiaddr = |addr: &libp2p::Multiaddr| -> Option<libp2p::PeerId> {
        addr.iter().find_map(|p| match p {
            libp2p::multiaddr::Protocol::P2p(peer_id) => Some(peer_id),
            _ => None,
        })
    };
    // Listen on configured port (IPv4 QUIC + TCP)
    let listen_addr: Multiaddr = match format!("/ip4/0.0.0.0/udp/{}/quic-v1", config.port).parse() {
        Ok(addr) => addr,
        Err(e) => {
            // Should be impossible (we control the format), but never panic in runtime paths.
            warn!(error = %e, port = config.port, "Failed to build QUIC listen multiaddr; shutting down network loop");
            return Err(NetworkError::Transport(e.to_string()));
        }
    };

    match swarm.listen_on(listen_addr.clone()) {
        Ok(id) => {
            ipv4_listeners.insert(id);
        }
        Err(e) => {
            warn!("Failed to listen on IPv4 QUIC: {}", e);
        }
    }

    // Also listen on IPv4 TCP
    let tcp_addr: Multiaddr = match format!("/ip4/0.0.0.0/tcp/{}", config.port).parse() {
        Ok(addr) => addr,
        Err(e) => {
            // Should be impossible (we control the format), but never panic in runtime paths.
            warn!(error = %e, port = config.port, "Failed to build TCP listen multiaddr; shutting down network loop");
            return Err(NetworkError::Transport(e.to_string()));
        }
    };

    match swarm.listen_on(tcp_addr.clone()) {
        Ok(id) => {
            ipv4_listeners.insert(id);
        }
        Err(e) => {
            warn!("Failed to listen on IPv4 TCP: {}", e);
        }
    }

    // Best-effort dual-stack IPv6 listeners (QUIC + TCP). Missing OS/Docker IPv6 support falls
    // back cleanly to IPv4 without aborting daemon startup.
    if config.enable_ipv6 {
        if let Ok(ip6_quic) = format!("/ip6/::/udp/{}/quic-v1", config.port).parse::<Multiaddr>() {
            match swarm.listen_on(ip6_quic.clone()) {
                Ok(id) => {
                    ipv6_listeners.insert(id);
                }
                Err(e) => {
                    warn!(error = %e, addr = %ip6_quic, "IPv6 QUIC listener unavailable; continuing on IPv4");
                }
            }
        }
        if let Ok(ip6_tcp) = format!("/ip6/::/tcp/{}", config.port).parse::<Multiaddr>() {
            match swarm.listen_on(ip6_tcp.clone()) {
                Ok(id) => {
                    ipv6_listeners.insert(id);
                }
                Err(e) => {
                    warn!(error = %e, addr = %ip6_tcp, "IPv6 TCP listener unavailable; continuing on IPv4");
                }
            }
        }
    }

    // Periodic Kademlia bootstrap + random-walk peer discovery recovery when connected peers < 20
    // (Open mode with configured bootnodes, initial fast probe 2-5s then backoff 15s -> 60s when
    // isolated or up to 30m when partially connected, with +/-15% jitter).
    let kad_recovery_enabled =
        config.mode == crate::config::NetworkMode::Open && !effective_bootnodes.is_empty();
    let kad_recovery_backoff = KAD_RECOVERY_MIN_BACKOFF;
    let initial_kad_jitter = Duration::from_millis(rand::random::<u64>() % 3_000);
    let kad_recovery_sleep = tokio::time::sleep(KAD_INITIAL_DISCOVERY_DELAY + initial_kad_jitter);

    // Register routable bootnodes as AutoNAT servers. Dialing itself is owned by `BootnodeDialer`
    // (concurrent A+AAAA resolution, IP-family filtering, single QUIC-first connection per peer).
    for bootnode in effective_bootnodes {
        if let Ok(addr) = bootnode.parse::<Multiaddr>()
            && let Some(peer_id) = peer_id_from_multiaddr(&addr)
        {
            if banned_peers.contains(&peer_id) {
                warn!(peer_id = %peer_id, addr = %addr, "Skipping dial to banned bootnode");
                continue;
            }
            // libp2p-autonat's `is_global_ip()` rejects `/dns/...` connection endpoints under
            // `use_connected`; explicitly registering routable bootnodes ensures AutoNAT
            // dial-back probes actually execute against DNS bootnodes.
            if address_hygiene::is_routable_external_addr(&addr) {
                swarm
                    .behaviour_mut()
                    .autonat
                    .add_server(peer_id, Some(addr.clone()));
            }
        }
    }
    // Explicit external multiaddresses to announce to the swarm (filtered against non-routable junk)
    for ext in &config.external_addresses {
        if let Ok(addr) = ext.parse::<Multiaddr>() {
            if address_hygiene::is_dialable_addr_with_policy(&addr, allow_local_addrs) {
                info!("Announcing configured external multiaddress: {}", addr);
                swarm.add_external_address(addr);
            } else {
                warn!(addr = %ext, "Non-routable external multiaddress in config ignored");
            }
        } else {
            warn!(addr = %ext, "Invalid external multiaddress in config (ignored)");
        }
    }

    Ok((
        kad_recovery_enabled,
        kad_recovery_backoff,
        kad_recovery_sleep,
    ))
}

/// One bootnode peer with all configured transport endpoints (without `/p2p/<id>` suffixes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct BootnodeTarget {
    pub(super) peer: PeerId,
    pub(super) quic: Vec<Multiaddr>,
    pub(super) tcp: Vec<Multiaddr>,
}

/// Bootnode endpoints after resolving every `/dns*` hostname to both A and AAAA records.
#[derive(Debug)]
pub(super) struct ResolvedBootnode {
    pub(super) peer: PeerId,
    pub(super) quic: Vec<Multiaddr>,
    pub(super) tcp: Vec<Multiaddr>,
    /// Original unresolved addresses, used only if resolution produced nothing.
    pub(super) unresolved: Vec<Multiaddr>,
}

/// Delay before the TCP fallback dial starts when QUIC endpoints were tried first.
const TCP_FALLBACK_DELAY: Duration = Duration::from_secs(3);
const DNS_RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_PENDING_TCP_FALLBACKS: usize = 16;

/// Group configured bootnode multiaddrs per peer into QUIC and TCP endpoint lists.
pub(super) fn parse_bootnode_targets(bootnodes: &[String]) -> Vec<BootnodeTarget> {
    let mut targets: Vec<BootnodeTarget> = Vec::new();
    for raw in bootnodes {
        let Ok(mut addr) = raw.parse::<Multiaddr>() else {
            continue;
        };
        let Some(peer) = addr.iter().find_map(|p| match p {
            Protocol::P2p(peer) => Some(peer),
            _ => None,
        }) else {
            continue;
        };
        while matches!(addr.iter().last(), Some(Protocol::P2p(_))) {
            addr.pop();
        }
        let is_quic = addr.iter().any(|p| p == Protocol::QuicV1);
        let idx = targets
            .iter()
            .position(|t| t.peer == peer)
            .unwrap_or_else(|| {
                targets.push(BootnodeTarget {
                    peer,
                    quic: Vec::new(),
                    tcp: Vec::new(),
                });
                targets.len() - 1
            });
        let list = if is_quic {
            &mut targets[idx].quic
        } else {
            &mut targets[idx].tcp
        };
        if !list.contains(&addr) {
            list.push(addr);
        }
    }
    targets
}

/// Replace the leading `/dns*/<host>` component of `addr` by each resolved IP (family-matched
/// for `/dns4` / `/dns6`). Literal-IP addresses are returned unchanged.
pub(super) fn expand_dns_addr(addr: &Multiaddr, ips: &[std::net::IpAddr]) -> Vec<Multiaddr> {
    let mut protocols = addr.iter();
    let Some(first) = protocols.next() else {
        return Vec::new();
    };
    let wants = |ip: &std::net::IpAddr| match first {
        Protocol::Dns4(_) => ip.is_ipv4(),
        Protocol::Dns6(_) => ip.is_ipv6(),
        _ => true,
    };
    if !matches!(
        first,
        Protocol::Dns(_) | Protocol::Dns4(_) | Protocol::Dns6(_)
    ) {
        return vec![addr.clone()];
    }
    let rest: Multiaddr = protocols.collect();
    ips.iter()
        .filter(|ip| wants(ip))
        .map(|ip| {
            let head = match ip {
                std::net::IpAddr::V4(v4) => Protocol::Ip4(*v4),
                std::net::IpAddr::V6(v6) => Protocol::Ip6(*v6),
            };
            Multiaddr::empty().with(head).with_multiaddr(&rest)
        })
        .collect()
}

trait WithMultiaddr {
    fn with_multiaddr(self, tail: &Multiaddr) -> Multiaddr;
}

impl WithMultiaddr for Multiaddr {
    fn with_multiaddr(mut self, tail: &Multiaddr) -> Multiaddr {
        for p in tail.iter() {
            self.push(p);
        }
        self
    }
}

fn dns_host_and_port(addr: &Multiaddr) -> Option<(String, u16)> {
    let mut host = None;
    let mut port = None;
    for p in addr.iter() {
        match p {
            Protocol::Dns(h) | Protocol::Dns4(h) | Protocol::Dns6(h) => {
                host.get_or_insert_with(|| h.to_string());
            }
            Protocol::Tcp(p) | Protocol::Udp(p) => {
                port.get_or_insert(p);
            }
            _ => {}
        }
    }
    Some((host?, port?))
}

async fn resolve_endpoints(addrs: &[Multiaddr]) -> Vec<Multiaddr> {
    let mut out = Vec::new();
    for addr in addrs {
        let Some((host, port)) = dns_host_and_port(addr) else {
            out.push(addr.clone());
            continue;
        };
        // `lookup_host` (getaddrinfo) returns A and AAAA records together, so both families are
        // raced by the swarm instead of the sequential IPv4-then-IPv6 libp2p-dns behaviour.
        match tokio::time::timeout(
            DNS_RESOLVE_TIMEOUT,
            tokio::net::lookup_host((host.as_str(), port)),
        )
        .await
        {
            Ok(Ok(resolved)) => {
                let ips: Vec<std::net::IpAddr> = resolved.map(|sa| sa.ip()).collect();
                out.extend(expand_dns_addr(addr, &ips));
            }
            Ok(Err(error)) => {
                tracing::debug!(host = %host, error = ?error, "Bootnode DNS resolution failed");
            }
            Err(_) => tracing::debug!(host = %host, "Bootnode DNS resolution timed out"),
        }
    }
    out
}

/// Dials bootnodes with concurrent dual-stack resolution and a single preferred connection.
pub(super) struct BootnodeDialer {
    targets: Vec<BootnodeTarget>,
    tx: mpsc::Sender<ResolvedBootnode>,
    in_flight: HashSet<PeerId>,
    fallbacks: Vec<(Instant, PeerId, Vec<Multiaddr>)>,
}

impl BootnodeDialer {
    pub(super) fn new(bootnodes: &[String]) -> (Self, mpsc::Receiver<ResolvedBootnode>) {
        let (tx, rx) = mpsc::channel(64);
        (
            Self {
                targets: parse_bootnode_targets(bootnodes),
                tx,
                in_flight: HashSet::new(),
                fallbacks: Vec::new(),
            },
            rx,
        )
    }

    /// Start resolving every bootnode that is neither connected nor banned. Results arrive on the
    /// receiver returned by [`BootnodeDialer::new`] and are dialed via [`Self::dial_resolved`].
    pub(super) fn request(
        &mut self,
        is_connected: impl Fn(&PeerId) -> bool,
        banned: &HashSet<PeerId>,
    ) {
        for target in &self.targets {
            if banned.contains(&target.peer)
                || is_connected(&target.peer)
                || self.in_flight.contains(&target.peer)
            {
                continue;
            }
            self.in_flight.insert(target.peer);
            let target = target.clone();
            let tx = self.tx.clone();
            tokio::spawn(async move {
                let (quic, tcp) = tokio::join!(
                    resolve_endpoints(&target.quic),
                    resolve_endpoints(&target.tcp)
                );
                let unresolved = target.quic.iter().chain(&target.tcp).cloned().collect();
                let _ = tx
                    .send(ResolvedBootnode {
                        peer: target.peer,
                        quic,
                        tcp,
                        unresolved,
                    })
                    .await;
            });
        }
    }

    pub(super) fn dial_resolved(
        &mut self,
        swarm: &mut Swarm<BackditBehaviour>,
        resolved: ResolvedBootnode,
        banned: &HashSet<PeerId>,
    ) {
        self.in_flight.remove(&resolved.peer);
        if banned.contains(&resolved.peer) || swarm.is_connected(&resolved.peer) {
            return;
        }
        let now = Instant::now();
        // Exempt resolved direct bootnode endpoints from direct-dial backoff so bootnode
        // reconnection stays responsive across transient WAN outages.
        let policy = swarm.behaviour().keep_alive.dial_policy().clone();
        policy.register_bootnode_peer(resolved.peer);
        for addr in resolved.quic.iter().chain(&resolved.tcp) {
            policy.register_bootnode_addr(addr);
        }
        let gate = ip_family::global();
        let mut quic = gate.filter_dial_addrs(resolved.quic, now).addrs;
        let mut tcp = gate.filter_dial_addrs(resolved.tcp, now).addrs;
        if quic.is_empty() {
            // No usable QUIC endpoint: go straight to TCP instead of waiting on a fallback.
            quic = std::mem::take(&mut tcp);
        }
        if quic.is_empty() {
            // Resolution yielded nothing usable (e.g. offline resolver): let libp2p-dns try.
            quic = resolved.unresolved;
        }
        if quic.is_empty() {
            return;
        }
        info!(
            peer_id = %resolved.peer,
            addrs = quic.len(),
            "Dialing bootnode (concurrent dual-stack, QUIC first)"
        );
        Self::dial(
            swarm,
            resolved.peer,
            quic,
            PeerCondition::DisconnectedAndNotDialing,
        );
        if !tcp.is_empty() && self.fallbacks.len() < MAX_PENDING_TCP_FALLBACKS {
            self.fallbacks
                .push((now + TCP_FALLBACK_DELAY, resolved.peer, tcp));
        }
    }

    /// Start TCP fallback dials for peers that did not connect over QUIC in time.
    pub(super) fn run_fallbacks(&mut self, swarm: &mut Swarm<BackditBehaviour>) {
        if self.fallbacks.is_empty() {
            return;
        }
        let now = Instant::now();
        let mut due = Vec::new();
        self.fallbacks.retain(|(at, peer, addrs)| {
            if *at <= now {
                due.push((*peer, addrs.clone()));
                false
            } else {
                true
            }
        });
        for (peer, addrs) in due {
            if !swarm.is_connected(&peer) {
                tracing::debug!(peer_id = %peer, "QUIC bootnode dial pending; starting TCP fallback");
                Self::dial(swarm, peer, addrs, Self::fallback_dial_condition());
            }
        }
    }

    const fn fallback_dial_condition() -> PeerCondition {
        PeerCondition::Disconnected
    }

    fn dial(
        swarm: &mut Swarm<BackditBehaviour>,
        peer: PeerId,
        addrs: Vec<Multiaddr>,
        condition: PeerCondition,
    ) {
        let opts = DialOpts::peer_id(peer)
            .addresses(addrs)
            .condition(condition)
            .build();
        if let Err(error) = swarm.dial(opts) {
            tracing::debug!(peer_id = %peer, error = ?error, "Bootnode dial not started");
        }
    }
}

#[cfg(test)]
mod bootnode_tests {
    use super::*;
    use crate::network::ip_family::IpFamily;

    fn count_family(addrs: &[Multiaddr], family: IpFamily) -> usize {
        addrs
            .iter()
            .filter(|a| ip_family::dial_family(a) == Some(family))
            .count()
    }

    #[test]
    fn groups_default_bootnodes_per_peer_and_strips_p2p() {
        let targets = parse_bootnode_targets(
            &crate::config::DEFAULT_BOOTNODES
                .iter()
                .map(|s| s.to_string())
                .collect::<Vec<_>>(),
        );
        assert_eq!(targets.len(), 2);
        for t in &targets {
            assert_eq!(t.quic.len(), 1);
            assert_eq!(t.tcp.len(), 1);
            assert!(t.quic[0].to_string().ends_with("/quic-v1"));
            assert!(t.tcp[0].to_string().ends_with("/tcp/9010"));
        }
    }

    #[test]
    fn dns_expansion_yields_both_families_for_dns_and_one_for_dns4() {
        let ips: Vec<std::net::IpAddr> = vec![
            "35.210.2.3".parse().unwrap(),
            "2600:1900::7".parse().unwrap(),
        ];
        let any: Multiaddr = "/dns/boot1.backdit.org/udp/9010/quic-v1".parse().unwrap();
        let out = expand_dns_addr(&any, &ips);
        assert_eq!(
            out.iter().map(|a| a.to_string()).collect::<Vec<_>>(),
            vec![
                "/ip4/35.210.2.3/udp/9010/quic-v1",
                "/ip6/2600:1900::7/udp/9010/quic-v1"
            ]
        );
        assert_eq!(count_family(&out, IpFamily::V6), 1);
        let v4: Multiaddr = "/dns4/boot1.backdit.org/tcp/9010".parse().unwrap();
        assert_eq!(expand_dns_addr(&v4, &ips).len(), 1);
        let literal: Multiaddr = "/ip4/1.2.3.4/tcp/9010".parse().unwrap();
        assert_eq!(expand_dns_addr(&literal, &ips), vec![literal]);
    }

    #[test]
    fn bootnode_tcp_fallback_uses_disconnected_condition_while_quic_dials() {
        assert!(matches!(
            BootnodeDialer::fallback_dial_condition(),
            PeerCondition::Disconnected
        ));
    }
}
