use super::event_loop::{KAD_INITIAL_DISCOVERY_DELAY, KAD_RECOVERY_MIN_BACKOFF};
use super::*;
use crate::network::address_hygiene;

pub(super) fn prune_headroom(
    swarm: &mut Swarm<BackditBehaviour>,
    placements: &mut PlacementRuntime,
    routes: &crate::network::placement_routes::PlacementRoutes,
    headroom: &ConnectionHeadroom,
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
            tracing::debug!(
                peer_id = %peer,
                connection_id = ?conn_id,
                "Pruned redundant auxiliary connection for peer"
            );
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

pub(super) fn try_reserve_relay(
    swarm: &mut Swarm<BackditBehaviour>,
    headroom: &mut ConnectionHeadroom,
    relay_listeners: &mut std::collections::HashMap<ListenerId, PeerId>,
    failed_relay_peers: &mut std::collections::HashMap<PeerId, Instant>,
    bootnode_peers: &HashSet<PeerId>,
    banned_peers: &HashSet<PeerId>,
) {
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
        })
        .collect();
    // Prefer configured bootnodes first since they run signaling-only relay servers.
    candidates.sort_by_key(|p| !bootnode_peers.contains(p));
    let local_peer = *swarm.local_peer_id();
    for relay_peer in candidates {
        let Ok(relay_addr) = format!("/p2p/{relay_peer}/p2p-circuit").parse::<Multiaddr>() else {
            continue;
        };
        match swarm.listen_on(relay_addr) {
            Ok(listener_id) => {
                relay_listeners.insert(listener_id, relay_peer);
                headroom.add_relay_reservation(relay_peer);
                info!(
                    relay_peer = %relay_peer,
                    circuit = %format!("/p2p/{relay_peer}/p2p-circuit/p2p/{local_peer}"),
                    "Listening via signaling relay fallback"
                );
                break;
            }
            Err(e) => {
                failed_relay_peers.insert(relay_peer, now + Duration::from_secs(60));
                tracing::debug!(relay_peer = %relay_peer, error = %e, "Relay listen attempt failed");
            }
        }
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

    // Connect to bootnodes
    for bootnode in effective_bootnodes {
        if let Ok(addr) = bootnode.parse::<Multiaddr>() {
            if let Some(peer_id) = peer_id_from_multiaddr(&addr) {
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
            info!("Dialing bootnode: {}", addr);
            let _ = swarm.dial(addr);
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
