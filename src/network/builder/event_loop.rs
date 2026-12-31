use super::loop_handlers::NetworkLoopState;
use super::setup::{BootnodeDialer, ListenerSetup, bind_listeners_and_bootnodes, prune_headroom};
use super::*;
use crate::network::ip_family::{self, CAPABILITY_REFRESH_INTERVAL, IpFamily};
use crate::network::relay_addr::RelayDirectory;

/// Retry cadence while Kademlia is still empty but a bootnode connection exists (Identify has not
/// populated the routing table yet).
const KAD_EMPTY_RETRY: Duration = Duration::from_secs(3);

pub(super) fn peer_id_from_multiaddr(addr: &libp2p::Multiaddr) -> Option<libp2p::PeerId> {
    addr.iter().find_map(|p| match p {
        libp2p::multiaddr::Protocol::P2p(peer_id) => Some(peer_id),
        _ => None,
    })
}

pub(super) fn kad_has_peers(swarm: &mut Swarm<BackditBehaviour>) -> bool {
    swarm
        .behaviour_mut()
        .kademlia
        .kbuckets()
        .any(|bucket| bucket.num_entries() > 0)
}

/// Drop routing-table addresses of `family` after it was suppressed so Kademlia stops dialing it.
pub(super) fn purge_kad_family(swarm: &mut Swarm<BackditBehaviour>, family: IpFamily) {
    let doomed: Vec<(PeerId, Multiaddr)> = swarm
        .behaviour_mut()
        .kademlia
        .kbuckets()
        .flat_map(|bucket| {
            bucket
                .iter()
                .flat_map(|entry| {
                    let peer = *entry.node.key.preimage();
                    entry
                        .node
                        .value
                        .iter()
                        .filter(|addr| {
                            ip_family::dial_family(addr) == Some(family)
                                && !addr.iter().any(|p| p == Protocol::P2pCircuit)
                        })
                        .map(move |addr| (peer, addr.clone()))
                        .collect::<Vec<_>>()
                })
                .collect::<Vec<_>>()
        })
        .collect();
    for (peer, addr) in doomed {
        swarm.behaviour_mut().kademlia.remove_address(&peer, &addr);
    }
}

/// Main network event loop.
pub async fn run_network_loop(
    swarm: Swarm<BackditBehaviour>,
    cmd_rx: mpsc::Receiver<NetworkCommand>,
    runtime_config: Arc<RuntimeConfig>,
    metadata_db: Option<Arc<MetadataDb>>,
    cancel: tokio_util::sync::CancellationToken,
) -> Result<(), NetworkError> {
    run_network_loop_with_host(swarm, cmd_rx, runtime_config, metadata_db, cancel, None).await
}

pub(in crate::network) async fn run_network_loop_with_host(
    swarm: Swarm<BackditBehaviour>,
    cmd_rx: mpsc::Receiver<NetworkCommand>,
    runtime_config: Arc<RuntimeConfig>,
    metadata_db: Option<Arc<MetadataDb>>,
    cancel: tokio_util::sync::CancellationToken,
    host: Option<Arc<HostService>>,
) -> Result<(), NetworkError> {
    let watermarks = Watermarks::from_network_config(&runtime_config.active().network);
    run_network_loop_with_options(
        swarm,
        cmd_rx,
        runtime_config,
        metadata_db,
        cancel,
        host,
        watermarks,
    )
    .await
}

const KAD_HEALTHY_PEERS_THRESHOLD: usize = 20;
pub(super) const KAD_INITIAL_DISCOVERY_DELAY: Duration = Duration::from_secs(2);
pub(super) const KAD_RECOVERY_MIN_BACKOFF: Duration = Duration::from_secs(15);
const KAD_ISOLATED_MAX_BACKOFF: Duration = Duration::from_secs(60);
const KAD_RECOVERY_MAX_BACKOFF: Duration = Duration::from_secs(300);
const KAD_HEALTHY_RECHECK: Duration = Duration::from_secs(300);

/// Compute the next Kademlia discovery backoff and timer delay.
/// Completely isolated nodes (`connected_peers == 0`) stay capped at 60s so they
/// reconnect promptly when a bootnode comes back online, while partially connected
/// nodes back off up to 5m so small alpha swarms discover newly joined peers promptly.
pub(in crate::network) fn advance_kad_recovery_backoff(
    current: Duration,
    connected_peers: usize,
    passive_discovery_allowed: bool,
) -> (Duration, Duration) {
    if passive_discovery_allowed && connected_peers < KAD_HEALTHY_PEERS_THRESHOLD {
        let cap = if connected_peers == 0 {
            KAD_ISOLATED_MAX_BACKOFF
        } else {
            KAD_RECOVERY_MAX_BACKOFF
        };
        let next = current
            .saturating_mul(2)
            .clamp(KAD_RECOVERY_MIN_BACKOFF, cap);
        (next, next)
    } else {
        (KAD_RECOVERY_MIN_BACKOFF, KAD_HEALTHY_RECHECK)
    }
}

pub(in crate::network) async fn run_network_loop_with_options(
    mut swarm: Swarm<BackditBehaviour>,
    mut cmd_rx: mpsc::Receiver<NetworkCommand>,
    runtime_config: Arc<RuntimeConfig>,
    metadata_db: Option<Arc<MetadataDb>>,
    cancel: tokio_util::sync::CancellationToken,
    host: Option<Arc<HostService>>,
    watermarks: Watermarks,
) -> Result<(), NetworkError> {
    let workers = WorkerSet::new(cancel.clone());
    let cpu = host.as_ref().map_or_else(
        || crate::workers::PlacementCpu::with_workers(workers.clone()),
        |host| host.cpu(),
    );
    let mut placements =
        PlacementRuntime::new(host, swarm.behaviour().placement_streams.new_control(), cpu)
            .map_err(|_| NetworkError::Protocol("Placement stream registration failed".into()))?;
    let mut placement_incoming = placements.streams.take_incoming();
    let mut placement_expiry = tokio::time::interval(Duration::from_secs(5));
    let dial_policy = swarm.behaviour().keep_alive.dial_policy().clone();
    let mut routes =
        crate::network::placement_routes::PlacementRoutes::with_dial_policy(dial_policy.clone());
    let mut route_expiry = tokio::time::interval(Duration::from_secs(1));
    // Network settings are immutable during this runtime; updates require restart.
    let config = runtime_config.active().network;

    // Pre-parse trusted peer IDs (friends) once (supports bare PeerId or multiaddr).
    let trusted_peers: HashSet<PeerId> = config
        .friends
        .iter()
        .filter_map(|s| {
            let parsed = crate::config::NetworkConfig::parse_friend_peer_id(s);
            if parsed.is_none() {
                warn!(peer_id = %s, "Invalid friends peer id in config (ignored)");
            }
            parsed
        })
        .collect();

    // Pre-parse trusted build hashes once (lowercase for matching).
    let trusted_build_hashes: HashSet<String> = config
        .trusted_build_hashes
        .iter()
        .map(|hash| hash.trim().to_ascii_lowercase())
        .filter(|hash| !hash.is_empty())
        .collect();

    let effective_bootnodes = config.effective_bootnodes();
    let bootnode_peers: HashSet<PeerId> = effective_bootnodes
        .iter()
        .filter_map(|s| {
            s.parse::<Multiaddr>()
                .ok()
                .and_then(|a| peer_id_from_multiaddr(&a))
        })
        .collect();
    let mut headroom = ConnectionHeadroom::default();
    if let Some(db) = metadata_db.as_ref() {
        let db = db.clone();
        let initial_partners = tokio::task::spawn_blocking(move || {
            let now = crate::common::time::unix_timestamp().unwrap_or(0);
            db.list_sticky_bilateral_partners(now, crate::metadata::MAX_STICKY_PARTNERS)
                .map(|list| list.into_iter().map(|c| c.peer_id).collect::<HashSet<_>>())
                .unwrap_or_default()
        })
        .await
        .unwrap_or_default();
        headroom.set_active_partners(initial_partners);
    }
    let mut headroom_expiry = tokio::time::interval(Duration::from_secs(5));
    headroom_expiry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    // Pre-parse banned peer IDs once; this can be updated at runtime via NetworkCommand.
    let banned_peers: HashSet<PeerId> = config
        .banned_peers
        .iter()
        .filter_map(|s| match PeerId::from_str(s) {
            Ok(id) => Some(id),
            Err(_) => {
                warn!(peer_id = %s, "Invalid banned peer id in config (ignored)");
                None
            }
        })
        .collect();

    let allow_local_addrs = crate::network::address_hygiene::allow_local_network(&config);
    let has_explicit_routable_external = config
        .external_addresses
        .iter()
        .filter_map(|s| s.parse::<Multiaddr>().ok())
        .any(|a| crate::network::address_hygiene::is_routable_external_addr(&a));
    let has_configured_global_anchor = effective_bootnodes
        .iter()
        .chain(config.external_addresses.iter())
        .filter_map(|s| s.parse::<Multiaddr>().ok())
        .any(|a| crate::network::address_hygiene::is_routable_external_addr(&a));
    let nat_hysteresis =
        crate::network::events::NatHysteresis::new(config.profile, has_explicit_routable_external)
            .with_listen_port(config.port)
            .with_dial_policy(dial_policy);
    nat_hysteresis
        .dial_policy()
        .set_allow_local_network(allow_local_addrs || cfg!(test));

    let ip_gate = ip_family::global();
    ip_gate.refresh(config.enable_ipv6);
    let mut capability_refresh = tokio::time::interval(CAPABILITY_REFRESH_INTERVAL);
    capability_refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    capability_refresh.reset();
    // Periodically re-probe confirmed direct external addresses while PUBLIC so closing a
    // router port forward triggers prompt PUBLIC -> PRIVATE demotion (every 2.5 minutes).
    const PUBLIC_REPROBE_INTERVAL: Duration = Duration::from_secs(150);
    let mut public_reprobe = tokio::time::interval(PUBLIC_REPROBE_INTERVAL);
    public_reprobe.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    public_reprobe.reset();
    info!(
        ipv4_routable = ip_gate.is_routable(IpFamily::V4),
        ipv6_routable = ip_gate.is_routable(IpFamily::V6),
        "Local IP-family capabilities (global IPv6 required for direct /ip6/ dials)"
    );

    let mut state = NetworkLoopState {
        config,
        workers,
        metadata_db,
        watermarks,
        pending: PendingRequests::default(),
        trusted_peers,
        trusted_build_hashes,
        build_hash_state: BuildHashState::default(),
        bootnode_peers,
        headroom,
        banned_peers,
        allow_local_addrs,
        has_configured_global_anchor,
        nat_hysteresis,
        loopback_conns: std::collections::HashMap::new(),
        loopback_peers: HashSet::new(),
        inbound_subnet_guard: InboundConnectionSubnetGuard::default(),
        kad_subnet_guard: KademliaSubnetGuard::default(),
        pow_verified_peers: HashSet::new(),
        unverified_connected_at: std::collections::HashMap::new(),
        pending_inbound_streams: Vec::new(),
        peer_conn_addrs: std::collections::HashMap::new(),
        relayed_only_since: std::collections::HashMap::new(),
        dcutr_failed_this_session: HashSet::new(),
        pending_direct_placements: Vec::new(),
        upnp_unavailable_logged: false,
        ipv4_listeners: HashSet::new(),
        ipv6_listeners: HashSet::new(),
        relay_listeners: std::collections::HashMap::new(),
        failed_relay_peers: std::collections::HashMap::new(),
        server_relay_reservations: 0,
        relay_directory: RelayDirectory::default(),
        kad_bootstrapped: false,
        ip_gate,
    };

    let (kad_recovery_enabled, mut kad_recovery_backoff, kad_recovery_sleep) =
        bind_listeners_and_bootnodes(
            &mut swarm,
            ListenerSetup {
                config: &state.config,
                effective_bootnodes: &effective_bootnodes,
                allow_local_addrs: state.allow_local_addrs,
                banned_peers: &state.banned_peers,
                ipv4_listeners: &mut state.ipv4_listeners,
                ipv6_listeners: &mut state.ipv6_listeners,
            },
        )?;
    tokio::pin!(kad_recovery_sleep);

    // Bootnodes are pinned so their (single, QUIC-preferred) connection never idles out,
    // exempted from long direct-dial backoff (both PeerId and configured direct addresses), and
    // dialed through concurrent A+AAAA resolution instead of a sequential `/dns/` dial.
    for peer in &state.bootnode_peers {
        swarm.behaviour().keep_alive.pin(*peer);
        state
            .nat_hysteresis
            .dial_policy()
            .register_bootnode_peer(*peer);
    }
    for raw_bootnode in &effective_bootnodes {
        if let Ok(addr) = raw_bootnode.parse::<Multiaddr>() {
            state
                .nat_hysteresis
                .dial_policy()
                .register_bootnode_addr(&addr);
        }
    }
    let (mut bootnode_dialer, mut bootnode_rx) = BootnodeDialer::new(&effective_bootnodes);
    bootnode_dialer.request(|peer| swarm.is_connected(peer), &state.banned_peers);

    loop {
        let stream_jobs = placements.streams.has_jobs();
        tokio::select! {
            biased;
            // Check for shutdown signal
            _ = cancel.cancelled() => {
                info!("Network loop shutting down");
                break;
            }
            _ = placement_expiry.tick() => { placements.streams.expire_idle(); }
            _ = capability_refresh.tick() => {
                let prev_v4 = state.ip_gate.is_routable(IpFamily::V4);
                let prev_v6 = state.ip_gate.is_routable(IpFamily::V6);
                state.ip_gate.refresh(state.config.enable_ipv6);
                if state.ip_gate.is_routable(IpFamily::V4) != prev_v4
                    || state.ip_gate.is_routable(IpFamily::V6) != prev_v6
                {
                    routes.clear_circuit_backoff();
                    info!(
                        ipv4_routable = state.ip_gate.is_routable(IpFamily::V4),
                        ipv6_routable = state.ip_gate.is_routable(IpFamily::V6),
                        "Local IP-family capabilities changed; cleared per-peer circuit backoff"
                    );
                }
            }
            _ = public_reprobe.tick() => {
                state.handle_public_reprobe_tick(&mut swarm);
            }
            Some(resolved) = bootnode_rx.recv() => {
                bootnode_dialer.dial_resolved(&mut swarm, resolved, &state.banned_peers);
            }
            _ = route_expiry.tick() => {
                state.handle_route_expiry_tick(
                    &mut swarm,
                    &mut placements,
                    &mut routes,
                    &mut bootnode_dialer,
                );
            }
            _ = headroom_expiry.tick() => {
                prune_headroom(
                    &mut swarm,
                    &mut placements,
                    &routes,
                    &mut state.headroom,
                    &state.watermarks,
                    &state.trusted_peers,
                    &state.bootnode_peers,
                );
            }
            _ = async {
                if kad_recovery_enabled {
                    (&mut kad_recovery_sleep).await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                let connected = swarm.connected_peers().count();
                let passive_allowed = should_run_passive_discovery(connected, &state.config);
                let kad_populated = kad_has_peers(&mut swarm);
                if passive_allowed && connected < KAD_HEALTHY_PEERS_THRESHOLD {
                    bootnode_dialer.request(|peer| swarm.is_connected(peer), &state.banned_peers);
                    // `bootstrap()` fails with `NoKnownPeers` on an empty routing table; the
                    // event-driven trigger after the first bootnode Identify covers that case.
                    if kad_populated {
                        let _ = swarm.behaviour_mut().kademlia.bootstrap();
                    }
                    swarm.behaviour_mut().kademlia.get_closest_peers(PeerId::random());
                }
                let (next_backoff, base_delay) =
                    advance_kad_recovery_backoff(kad_recovery_backoff, connected, passive_allowed);
                kad_recovery_backoff = next_backoff;
                // Connected to a bootnode but Kademlia still empty: retry quickly until Identify
                // populates it instead of waiting out the multi-second backoff.
                let base_delay = if !kad_populated && connected > 0 {
                    base_delay.min(KAD_EMPTY_RETRY)
                } else {
                    base_delay
                };
                let jitter_factor = 0.85 + (rand::random::<f64>() * 0.30);
                let next_delay = Duration::from_secs_f64(base_delay.as_secs_f64() * jitter_factor);
                kad_recovery_sleep
                    .as_mut()
                    .reset(tokio::time::Instant::now() + next_delay);
            }
            Some(completion) = placements.streams.completed(), if stream_jobs => {
                state.headroom.touch(completion.peer(), Instant::now());
                placements.streams.finish(completion, |peer| {
                    state.peer_is_allowed_for_placement(&peer)
                });
            }
            Some((peer, stream)) = async {
                match &mut placement_incoming {
                    Some(incoming) => incoming.next().await,
                    None => std::future::pending().await,
                }
            } => {
                state.handle_inbound_placement_stream(peer, stream, &mut placements);
            }
            // Handle incoming commands
            Some(cmd) = cmd_rx.recv() => {
                state.handle_network_command(cmd, &mut swarm, &mut placements, &mut routes);
            }
            // Handle swarm events
            event = swarm.select_next_some() => {
                state.handle_swarm_event_inner(event, &mut swarm, &mut placements, &mut routes);
            }
        }
    }
    // Stop admission and release reply channels before joining disk/metadata work.
    cmd_rx.close();
    drop(cmd_rx);
    drop(state.pending);
    drop(placement_incoming);
    drop(routes);
    drop(swarm);
    placements.shutdown().await?;
    state.workers.drain(Duration::from_secs(30)).await?;
    Ok(())
}

#[derive(Clone, Debug)]
pub(crate) struct PeerConnEntry {
    pub(crate) id: libp2p::swarm::ConnectionId,
    pub(crate) is_inbound: bool,
    pub(crate) is_relayed: bool,
    pub(crate) addr: Multiaddr,
}

pub(crate) fn endpoint_is_relayed(endpoint: &libp2p::core::ConnectedPoint) -> bool {
    endpoint.is_relayed()
        || endpoint
            .get_remote_address()
            .iter()
            .any(|p| matches!(p, libp2p::multiaddr::Protocol::P2pCircuit))
}

/// Select the observed direct (non-`/p2p-circuit`) address for an inbound direct-only placement
/// stream, preferring the most recent direct inbound connection and falling back to any direct
/// connection (e.g. a DCUtR-upgraded outbound direct connection coexisting with an inbound relay).
pub(crate) fn select_direct_observed_addr(conns: &[PeerConnEntry]) -> Option<Multiaddr> {
    let is_direct = |conn: &PeerConnEntry| {
        !conn.is_relayed
            && !conn
                .addr
                .iter()
                .any(|p| matches!(p, libp2p::multiaddr::Protocol::P2pCircuit))
    };
    conns
        .iter()
        .rev()
        .find(|conn| conn.is_inbound && is_direct(conn))
        .or_else(|| conns.iter().rev().find(|conn| is_direct(conn)))
        .map(|conn| conn.addr.clone())
}

#[cfg(test)]
mod direct_addr_tests {
    use super::{PeerConnEntry, endpoint_is_relayed, select_direct_observed_addr};
    use libp2p::core::ConnectedPoint;
    use libp2p::swarm::ConnectionId;
    use libp2p::{Multiaddr, PeerId};

    #[test]
    fn select_direct_observed_addr_ignores_coexisting_inbound_circuit() {
        let peer = PeerId::random();
        let relayed_local: Multiaddr =
            "/ip4/198.51.100.1/udp/9010/quic-v1/p2p/12D3KooWBbeiX8C7E2wNUvdEWSHHYHCUqZaZ87iBCQBMJKziz45d/p2p-circuit"
                .parse()
                .unwrap();
        let bare_peer: Multiaddr = format!("/p2p/{peer}").parse().unwrap();
        let inbound_relayed_ep = ConnectedPoint::Listener {
            local_addr: relayed_local,
            send_back_addr: bare_peer.clone(),
        };
        assert!(endpoint_is_relayed(&inbound_relayed_ep));

        let direct_out: Multiaddr = "/ip4/203.0.113.42/udp/9010/quic-v1".parse().unwrap();
        let conns = vec![
            PeerConnEntry {
                id: ConnectionId::new_unchecked(1),
                is_inbound: true,
                is_relayed: true,
                addr: bare_peer.clone(),
            },
            PeerConnEntry {
                id: ConnectionId::new_unchecked(2),
                is_inbound: false,
                is_relayed: false,
                addr: direct_out.clone(),
            },
        ];
        assert_eq!(select_direct_observed_addr(&conns), Some(direct_out));

        // If only an inbound relayed connection exists (bare `/p2p/<peer>` send_back_addr),
        // return None (never tag a direct-only stream with a relayed endpoint).
        let only_relayed = vec![PeerConnEntry {
            id: ConnectionId::new_unchecked(1),
            is_inbound: true,
            is_relayed: true,
            addr: bare_peer,
        }];
        assert_eq!(select_direct_observed_addr(&only_relayed), None);
    }
}
