use super::setup::{
    BootnodeDialer, ListenerSetup, RelayPolicy, bind_listeners_and_bootnodes,
    drop_bootnode_relays_after_migration, drop_stale_relay_and_failover, prune_headroom,
    try_migrate_bootnode_relay, try_reserve_relay,
};
use super::*;
use crate::network::ip_family::{self, CAPABILITY_REFRESH_INTERVAL, IpFamily};
use crate::network::relay_addr::RelayDirectory;

/// Retry cadence while Kademlia is still empty but a bootnode connection exists (Identify has not
/// populated the routing table yet).
const KAD_EMPTY_RETRY: Duration = Duration::from_secs(3);

fn kad_has_peers(swarm: &mut Swarm<BackditBehaviour>) -> bool {
    swarm
        .behaviour_mut()
        .kademlia
        .kbuckets()
        .any(|bucket| bucket.num_entries() > 0)
}

/// Drop routing-table addresses of `family` after it was suppressed so Kademlia stops dialing it.
fn purge_kad_family(swarm: &mut Swarm<BackditBehaviour>, family: IpFamily) {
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
    fn peer_id_from_multiaddr(addr: &libp2p::Multiaddr) -> Option<libp2p::PeerId> {
        addr.iter().find_map(|p| match p {
            libp2p::multiaddr::Protocol::P2p(peer_id) => Some(peer_id),
            _ => None,
        })
    }

    // Track pending outbound requests
    let mut pending = PendingRequests::default();

    // Pre-parse trusted peer IDs (friends) once (supports bare PeerId or multiaddr).
    let trusted_peers: std::collections::HashSet<libp2p::PeerId> = config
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
    let trusted_build_hashes: std::collections::HashSet<String> = config
        .trusted_build_hashes
        .iter()
        .map(|hash| hash.trim().to_ascii_lowercase())
        .filter(|hash| !hash.is_empty())
        .collect();

    let mut build_hash_state = BuildHashState::default();

    let effective_bootnodes = config.effective_bootnodes();
    let bootnode_peers: HashSet<libp2p::PeerId> = effective_bootnodes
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
    let mut banned_peers: std::collections::HashSet<libp2p::PeerId> = config
        .banned_peers
        .iter()
        .filter_map(|s| match libp2p::PeerId::from_str(s) {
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
    let mut nat_hysteresis =
        crate::network::events::NatHysteresis::new(config.profile, has_explicit_routable_external)
            .with_listen_port(config.port)
            .with_dial_policy(dial_policy);
    nat_hysteresis
        .dial_policy()
        .set_allow_local_network(allow_local_addrs || cfg!(test));
    let mut loopback_conns: std::collections::HashMap<
        PeerId,
        HashSet<libp2p::swarm::ConnectionId>,
    > = std::collections::HashMap::new();
    let mut loopback_peers: HashSet<PeerId> = HashSet::new();
    let mut inbound_subnet_guard = InboundConnectionSubnetGuard::default();
    let mut kad_subnet_guard = KademliaSubnetGuard::default();
    let mut pow_verified_peers: HashSet<PeerId> = HashSet::new();
    let mut unverified_connected_at: std::collections::HashMap<PeerId, Instant> =
        std::collections::HashMap::new();
    let mut pending_inbound_streams: Vec<(PeerId, libp2p::Stream, Instant)> = Vec::new();
    let mut peer_conn_addrs: std::collections::HashMap<
        PeerId,
        Vec<(libp2p::swarm::ConnectionId, bool, Multiaddr)>,
    > = std::collections::HashMap::new();
    let mut relayed_only_since: std::collections::HashMap<PeerId, Instant> =
        std::collections::HashMap::new();
    // Tracks peers whose current relayed session already recorded a DCUtR failure so
    // `ConnectionClosed` does not double-strike `CircuitDialBackoff`.
    let mut dcutr_failed_this_session: HashSet<PeerId> = HashSet::new();
    struct PendingDirectPlacement {
        peer: PeerId,
        request: crate::network::protocol::Request,
        host_revocations: Vec<crate::device::DeviceRevocation>,
        response:
            tokio::sync::oneshot::Sender<Result<crate::network::protocol::Response, NetworkError>>,
        deadline: Instant,
    }
    const DCUTR_UPGRADE_GRACE: Duration = Duration::from_secs(3);
    const MAX_PENDING_DIRECT_PLACEMENTS: usize = 64;
    let mut pending_direct_placements: Vec<PendingDirectPlacement> = Vec::new();
    let mut upnp_unavailable_logged = false;
    let mut ipv4_listeners: HashSet<ListenerId> = HashSet::new();
    let mut ipv6_listeners: HashSet<ListenerId> = HashSet::new();
    let mut relay_listeners: std::collections::HashMap<ListenerId, PeerId> =
        std::collections::HashMap::new();
    let mut failed_relay_peers: std::collections::HashMap<PeerId, Instant> =
        std::collections::HashMap::new();
    let mut server_relay_reservations: usize = 0;
    let mut relay_directory = RelayDirectory::default();
    let mut kad_bootstrapped = false;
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
    macro_rules! relay_policy {
        () => {
            RelayPolicy {
                bootnode_peers: &bootnode_peers,
                banned_peers: &banned_peers,
                relays: &relay_directory,
                allow_local_addrs,
            }
        };
    }

    let (kad_recovery_enabled, mut kad_recovery_backoff, kad_recovery_sleep) =
        bind_listeners_and_bootnodes(
            &mut swarm,
            ListenerSetup {
                config: &config,
                effective_bootnodes: &effective_bootnodes,
                allow_local_addrs,
                banned_peers: &banned_peers,
                ipv4_listeners: &mut ipv4_listeners,
                ipv6_listeners: &mut ipv6_listeners,
            },
        )?;
    tokio::pin!(kad_recovery_sleep);

    // Bootnodes are pinned so their (single, QUIC-preferred) connection never idles out,
    // exempted from long direct-dial backoff (both PeerId and configured direct addresses), and
    // dialed through concurrent A+AAAA resolution instead of a sequential `/dns/` dial.
    for peer in &bootnode_peers {
        swarm.behaviour().keep_alive.pin(*peer);
        nat_hysteresis.dial_policy().register_bootnode_peer(*peer);
    }
    for raw_bootnode in &effective_bootnodes {
        if let Ok(addr) = raw_bootnode.parse::<Multiaddr>() {
            nat_hysteresis.dial_policy().register_bootnode_addr(&addr);
        }
    }
    let (mut bootnode_dialer, mut bootnode_rx) = BootnodeDialer::new(&effective_bootnodes);
    bootnode_dialer.request(|peer| swarm.is_connected(peer), &banned_peers);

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
                let prev_v4 = ip_gate.is_routable(IpFamily::V4);
                let prev_v6 = ip_gate.is_routable(IpFamily::V6);
                ip_gate.refresh(config.enable_ipv6);
                if ip_gate.is_routable(IpFamily::V4) != prev_v4
                    || ip_gate.is_routable(IpFamily::V6) != prev_v6
                {
                    routes.clear_circuit_backoff();
                    info!(
                        ipv4_routable = ip_gate.is_routable(IpFamily::V4),
                        ipv6_routable = ip_gate.is_routable(IpFamily::V6),
                        "Local IP-family capabilities changed; cleared per-peer circuit backoff"
                    );
                }
            }
            _ = public_reprobe.tick() => {
                if !nat_hysteresis.is_bootstrap()
                    && nat_hysteresis.effective_status()
                        == crate::network::events::EffectiveNatStatus::Public
                {
                    let confirmed = nat_hysteresis.confirmed_addrs();
                    for addr in confirmed {
                        swarm.behaviour_mut().autonat.probe_address(addr);
                    }
                } else if !nat_hysteresis.is_bootstrap()
                    && nat_hysteresis.effective_status()
                        == crate::network::events::EffectiveNatStatus::Private
                {
                    try_migrate_bootnode_relay(
                        &mut swarm,
                        &mut headroom,
                        &mut relay_listeners,
                        &mut failed_relay_peers,
                        relay_policy!(),
                    );
                }
            }
            Some(resolved) = bootnode_rx.recv() => {
                bootnode_dialer.dial_resolved(&mut swarm, resolved, &banned_peers);
            }
            _ = route_expiry.tick() => {
                routes.tick(&mut swarm);
                bootnode_dialer.run_fallbacks(&mut swarm);
                // Allow 5s for slow WAN / relayed Identify handshakes before dropping early inbound streams.
                const PENDING_INBOUND_GRACE: Duration = Duration::from_secs(5);
                const IDENTIFY_TIMEOUT: Duration = Duration::from_secs(15);
                pending_inbound_streams.retain(|(peer, _, arrived)| {
                    !banned_peers.contains(peer) && arrived.elapsed() < PENDING_INBOUND_GRACE
                });
                let now = Instant::now();
                let mut still_pending = Vec::with_capacity(pending_direct_placements.len());
                for item in pending_direct_placements.drain(..) {
                    if item.response.is_closed() {
                        continue;
                    }
                    let has_direct = peer_conn_addrs.get(&item.peer).is_some_and(|conns| {
                        conns.iter().any(|(_, _, addr)| {
                            !addr
                                .iter()
                                .any(|p| matches!(p, libp2p::multiaddr::Protocol::P2pCircuit))
                        })
                    });
                    if has_direct {
                        placements.send(
                            &mut swarm,
                            item.peer,
                            item.request,
                            item.host_revocations,
                            item.response,
                        );
                    } else if now >= item.deadline {
                        let _ = item.response.send(Err(NetworkError::PeerUnreachable(
                            "Peer is only reachable via circuit relay; direct connection required for storage data".into(),
                        )));
                    } else {
                        still_pending.push(item);
                    }
                }
                pending_direct_placements = still_pending;
                let timed_out: Vec<PeerId> = unverified_connected_at
                    .iter()
                    .filter_map(|(peer, connected_at)| {
                        if !pow_verified_peers.contains(peer)
                            && connected_at.elapsed() >= IDENTIFY_TIMEOUT
                        {
                            Some(*peer)
                        } else {
                            None
                        }
                    })
                    .collect();
                for peer in timed_out {
                    unverified_connected_at.remove(&peer);
                    pending_inbound_streams.retain(|(p, _, _)| *p != peer);
                    warn!(peer_id = %peer, "Peer did not complete Identify/PoW within timeout; disconnecting");
                    let _ = swarm.disconnect_peer_id(peer);
                }
            }
            _ = headroom_expiry.tick() => {
                prune_headroom(
                    &mut swarm,
                    &mut placements,
                    &routes,
                    &mut headroom,
                    &watermarks,
                    &trusted_peers,
                    &bootnode_peers,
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
                let passive_allowed = should_run_passive_discovery(connected, &config);
                let kad_populated = kad_has_peers(&mut swarm);
                if passive_allowed && connected < KAD_HEALTHY_PEERS_THRESHOLD {
                    bootnode_dialer.request(|peer| swarm.is_connected(peer), &banned_peers);
                    // `bootstrap()` fails with `NoKnownPeers` on an empty routing table; the
                    // event-driven trigger after the first bootnode Identify covers that case.
                    if kad_populated {
                        let _ = swarm.behaviour_mut().kademlia.bootstrap();
                    }
                    swarm.behaviour_mut().kademlia.get_closest_peers(libp2p::PeerId::random());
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
                headroom.touch(completion.peer(), Instant::now());
                placements.streams.finish(completion, |peer| {
                    !banned_peers.contains(&peer)
                        && (config.mode != crate::config::NetworkMode::FriendsOnly || trusted_peers.contains(&peer))
                });
            }
            Some((peer, stream)) = async {
                match &mut placement_incoming {
                    Some(incoming) => incoming.next().await,
                    None => std::future::pending().await,
                }
            } => {
                if !banned_peers.contains(&peer)
                    && (config.mode != crate::config::NetworkMode::FriendsOnly || trusted_peers.contains(&peer))
                    && let Some(host) = &placements.host {
                    if pow_verified_peers.contains(&peer) {
                        headroom.touch(peer, Instant::now());
                        let observed_addr = peer_conn_addrs
                            .get(&peer)
                            .and_then(|conns| select_direct_observed_addr(conns));
                        placements.streams.accept(peer, stream, host.clone(), observed_addr);
                    } else {
                        const MAX_PENDING_INBOUND_STREAMS: usize = 64;
                        const MAX_PENDING_INBOUND_PER_PEER: usize = 2;
                        let peer_pending = pending_inbound_streams
                            .iter()
                            .filter(|(p, _, _)| *p == peer)
                            .count();
                        if pending_inbound_streams.len() < MAX_PENDING_INBOUND_STREAMS
                            && peer_pending < MAX_PENDING_INBOUND_PER_PEER
                        {
                            pending_inbound_streams.push((peer, stream, Instant::now()));
                        } else {
                            tracing::debug!(peer_id = %peer, "Dropping unverified inbound placement stream");
                        }
                    }
                }
            }
            // Handle incoming commands
            Some(cmd) = cmd_rx.recv() => {
                match cmd {
                    NetworkCommand::PlacementTransportStats { response } => {
                        placements.streams.expire_idle();
                        let _ = response.send(placements.streams.stats());
                    }
                    NetworkCommand::PlacementAddresses { peer, response } => { let _ = response.send(routes.addresses(peer)); }
                    NetworkCommand::PlacementAddressesBatch { peers, response } => {
                        let _ = response.send(routes.addresses_batch(&peers));
                    }
                    NetworkCommand::ObservedPeerEndpointsBatch { peers, response } => {
                        let _ = response.send(routes.observed_endpoints_batch(&peers));
                    }
                    NetworkCommand::UpdateActivePartners { peers, response } => {
                        headroom.set_active_partners(peers);
                        let _ = response.send(());
                    }
                    NetworkCommand::PlacementRouteStats { response } => {
                        let providers = swarm.behaviour_mut().kademlia.store_mut().provided().count();
                        let _ = response.send(routes.stats(providers));
                    }
                    NetworkCommand::GetZeroStoragePeers { response } => {
                        let _ = response.send(build_hash_state.zero_storage_peers());
                    }
                    NetworkCommand::GetPoolClosedPeers { response } => {
                        let _ = response.send(build_hash_state.pool_closed_peers());
                    }
                    NetworkCommand::GetRelayedOnlyPeers { response } => {
                        let relayed: HashSet<PeerId> = peer_conn_addrs
                            .iter()
                            .filter_map(|(peer, conns)| {
                                (!conns.is_empty()
                                    && conns.iter().all(|(_, _, addr)| {
                                        addr.iter().any(|p| {
                                            matches!(p, libp2p::multiaddr::Protocol::P2pCircuit)
                                        })
                                    }))
                                .then_some(*peer)
                            })
                            .collect();
                        let _ = response.send(relayed);
                    }
                    NetworkCommand::GetPeerCapacityTiers { response } => {
                        let _ = response.send(build_hash_state.peer_capacity_tiers());
                    }
                    NetworkCommand::RecordPeerPoolStatus { peer, pool_open } => {
                        build_hash_state.record_peer_pool_status(peer, pool_open);
                    }
                    #[cfg(test)]
                    NetworkCommand::IsPowVerified { peer, response } => {
                        let _ = response.send(pow_verified_peers.contains(&peer));
                    }
                    NetworkCommand::ConnectPlacementPeer { peer, hints, response } => {
                        if banned_peers.contains(&peer)
                            || (config.mode == crate::config::NetworkMode::FriendsOnly && !trusted_peers.contains(&peer)) {
                            let _ = response.send(Err(NetworkError::PlacementAuthenticationFailed));
                        } else {
                            headroom.touch(peer, Instant::now());
                            routes.connect(&mut swarm, peer, hints, response);
                        }
                    }
                    NetworkCommand::Placement { peer, request, host_revocations, response } => {
                        if banned_peers.contains(&peer)
                            || (config.mode == crate::config::NetworkMode::FriendsOnly && !trusted_peers.contains(&peer)) {
                            let _ = response.send(Err(NetworkError::PlacementRejected(crate::network::protocol::RemoteError::Unauthorized)));
                        } else {
                            let is_relayed_only = peer_conn_addrs.get(&peer).is_some_and(|conns| {
                                !conns.is_empty()
                                    && conns.iter().all(|(_, _, addr)| {
                                        addr.iter().any(|p| {
                                            matches!(p, libp2p::multiaddr::Protocol::P2pCircuit)
                                        })
                                    })
                            });
                            if is_relayed_only {
                                let now = Instant::now();
                                let since = *relayed_only_since.entry(peer).or_insert(now);
                                let deadline = since + DCUTR_UPGRADE_GRACE;
                                if now < deadline
                                    && pending_direct_placements.len() < MAX_PENDING_DIRECT_PLACEMENTS
                                {
                                    pending_direct_placements.push(PendingDirectPlacement {
                                        peer,
                                        request: *request,
                                        host_revocations,
                                        response,
                                        deadline,
                                    });
                                } else {
                                    let _ = response.send(Err(NetworkError::PeerUnreachable(
                                        "Peer is only reachable via circuit relay; direct connection required for storage data".into(),
                                    )));
                                }
                            } else {
                                headroom.touch(peer, Instant::now());
                                placements.send(&mut swarm, peer, *request, host_revocations, response);
                            }
                        }
                    }
                    NetworkCommand::DisconnectPeer { peer } => {
                        placements.disconnect(peer);
                        handle_command(&mut swarm, NetworkCommand::DisconnectPeer { peer }, &mut pending);
                    }
                    NetworkCommand::Dial { addr, response } => {
                        if let Some(peer_id) = peer_id_from_multiaddr(&addr)
                            && banned_peers.contains(&peer_id)
                        {
                            let _ = response.send(Err(NetworkError::Dial("Peer is banned".into())));
                        } else if !ip_gate.allows_addr(&addr, Instant::now()) {
                            let _ = response.send(Err(NetworkError::Dial(
                                "Address family is unreachable from this host".into(),
                            )));
                        } else if nat_hysteresis
                            .dial_policy()
                            .should_block_dial(&addr, Instant::now())
                        {
                            let _ = response.send(Err(NetworkError::Dial(
                                "Address is currently blocked by DialPolicy".into(),
                            )));
                        } else {
                            handle_command(&mut swarm, NetworkCommand::Dial { addr, response }, &mut pending);
                        }
                    }

                    NetworkCommand::SetBannedPeers { peers, response } => {
                        banned_peers = peers;

                        // Best-effort: disconnect any peers that are now banned.
                        let connected: Vec<libp2p::PeerId> = swarm.connected_peers().cloned().collect();
                        for peer in connected {
                            if banned_peers.contains(&peer) {
                                placements.disconnect(peer);
                                let _ = swarm.disconnect_peer_id(peer);
                            }
                        }

                        let _ = response.send(());
                    }

                    NetworkCommand::GetNatStatus { response } => {
                        let _ = response.send(nat_hysteresis.effective_nat_str().to_string());
                    }

                    NetworkCommand::GetDhtMode { response } => {
                        let has_routable_external = swarm
                            .external_addresses()
                            .any(crate::network::address_hygiene::is_direct_routable_external_addr);
                        let has_connected = swarm.connected_peers().next().is_some();
                        let mode = nat_hysteresis
                            .effective_dht_mode(has_routable_external, has_connected)
                            .to_string();
                        let _ = response.send(mode);
                    }

                    NetworkCommand::GetReachability { response } => {
                        let nat_status = nat_hysteresis.effective_nat_str().to_string();
                        let has_v4 = !ipv4_listeners.is_empty()
                            || swarm.listeners().any(|a| {
                                !a.iter().any(|p| p == Protocol::P2pCircuit)
                                    && a.iter().any(|p| matches!(p, Protocol::Ip4(_)))
                            });
                        let has_v6 = !ipv6_listeners.is_empty()
                            || swarm.listeners().any(|a| {
                                !a.iter().any(|p| p == Protocol::P2pCircuit)
                                    && a.iter().any(|p| matches!(p, Protocol::Ip6(_)))
                            });
                        let external_addresses =
                            crate::network::address_hygiene::prioritize_and_bound_multiaddrs(
                                swarm.external_addresses().cloned().collect(),
                                crate::network::address_hygiene::MAX_PEER_ADDRESS_HINTS,
                                false,
                            )
                            .into_iter()
                            .map(|a| a.to_string())
                            .collect();
                        let relay_reservations = if config.effective_enable_relay_server() {
                            server_relay_reservations.saturating_add(headroom.relay_reservation_count())
                        } else {
                            headroom.relay_reservation_count()
                        };
                        let ht = headroom.telemetry(&watermarks);
                        let _ = response.send(crate::network::NetworkReachability {
                            nat_status,
                            ipv4_listening: has_v4,
                            ipv6_listening: has_v6,
                            external_addresses,
                            relay_reservations,
                            connections_in: ht.connections_in,
                            connections_out: ht.connections_out,
                            connections_total: ht.connections_total,
                            sticky_partners_connected: ht.sticky_partners_connected,
                            sticky_partners_total: ht.sticky_partners_total,
                            soft_watermark_in: ht.soft_watermark_in,
                            soft_watermark_out: ht.soft_watermark_out,
                            soft_watermark_total: ht.soft_watermark_total,
                            latest_bootnode_version: build_hash_state.latest_bootnode_version(),
                        });
                    }

                    other => {
                        handle_command(&mut swarm, other, &mut pending);
                    }
                }
            }
            // Handle swarm events
            event = swarm.select_next_some() => {
                let allowed_peer = |peer: &libp2p::PeerId| {
                    !banned_peers.contains(peer)
                        && (config.mode != crate::config::NetworkMode::FriendsOnly
                            || trusted_peers.contains(peer)
                            || bootnode_peers.contains(peer))
                };
                if let libp2p::swarm::SwarmEvent::NewListenAddr {
                    listener_id,
                    address,
                } = &event
                    && !address.iter().any(|p| p == Protocol::P2pCircuit)
                {
                    if address.iter().any(|p| matches!(p, Protocol::Ip4(_))) {
                        ipv4_listeners.insert(*listener_id);
                    }
                    if address.iter().any(|p| matches!(p, Protocol::Ip6(_))) {
                        ipv6_listeners.insert(*listener_id);
                    }
                }
                if let libp2p::swarm::SwarmEvent::ListenerError { listener_id, error } = &event {
                    if ipv6_listeners.remove(listener_id) {
                        warn!(
                            listener_id = ?listener_id,
                            error = %error,
                            "IPv6 listener failed; continuing on IPv4"
                        );
                    } else if ipv4_listeners.remove(listener_id) {
                        warn!(listener_id = ?listener_id, error = %error, "IPv4 listener failed");
                    } else if let Some(relay_peer) = relay_listeners.remove(listener_id) {
                        let _ = swarm.remove_listener(*listener_id);
                        warn!(relay_peer = %relay_peer, error = ?error, "Relay reservation listener failed; initiating failover");
                        let should_failover = !nat_hysteresis.is_bootstrap()
                            && nat_hysteresis.effective_status()
                                == crate::network::events::EffectiveNatStatus::Private;
                        drop_stale_relay_and_failover(
                            &mut swarm,
                            &mut headroom,
                            &mut relay_listeners,
                            &mut failed_relay_peers,
                            relay_policy!(),
                            relay_peer,
                            should_failover,
                        );
                    }
                }
                if let libp2p::swarm::SwarmEvent::ListenerClosed {
                    listener_id,
                    reason,
                    ..
                } = &event
                {
                    ipv4_listeners.remove(listener_id);
                    ipv6_listeners.remove(listener_id);
                    if let Some(relay_peer) = relay_listeners.remove(listener_id) {
                        info!(relay_peer = %relay_peer, reason = ?reason, "Relay reservation listener closed; initiating failover");
                        let should_failover = !nat_hysteresis.is_bootstrap()
                            && nat_hysteresis.effective_status()
                                == crate::network::events::EffectiveNatStatus::Private;
                        drop_stale_relay_and_failover(
                            &mut swarm,
                            &mut headroom,
                            &mut relay_listeners,
                            &mut failed_relay_peers,
                            relay_policy!(),
                            relay_peer,
                            should_failover,
                        );
                    }
                }
                let allow_auto_loopback = config.allow_local_peers.is_none()
                    && !allow_local_addrs
                    && !has_configured_global_anchor
                    && !swarm
                        .external_addresses()
                        .any(crate::network::address_hygiene::is_direct_routable_external_addr);
                if let libp2p::swarm::SwarmEvent::ConnectionEstablished {
                    peer_id,
                    endpoint,
                    connection_id,
                    ..
                } = &event
                {
                    placements.streams.note_connection();
                    relay_directory.note_connection(
                        *peer_id,
                        endpoint.get_remote_address(),
                        endpoint.is_dialer(),
                    );
                    if allowed_peer(peer_id) {
                        if let Err(subnet) = inbound_subnet_guard.admit_or_reject(
                            *peer_id,
                            *connection_id,
                            endpoint.get_remote_address(),
                            endpoint.is_listener(),
                            &trusted_peers,
                            &bootnode_peers,
                            allow_local_addrs,
                            allow_auto_loopback,
                        ) {
                            tracing::debug!(
                                peer_id = %peer_id,
                                connection_id = ?connection_id,
                                remote_addr = %endpoint.get_remote_address(),
                                subnet = %subnet,
                                "Closing inbound connection exceeding per-subnet cap"
                            );
                            let _ = swarm.close_connection(*connection_id);
                            continue;
                        }
                        let conns = peer_conn_addrs.entry(*peer_id).or_default();
                        if conns.len() < 16 {
                            ip_gate.note_connection_opened(
                                endpoint.get_remote_address(),
                                Instant::now(),
                            );
                            conns.push((
                                *connection_id,
                                endpoint.is_listener(),
                                endpoint.get_remote_address().clone(),
                            ));
                        }
                        if crate::network::address_hygiene::is_loopback_multiaddr(
                            endpoint.get_remote_address(),
                        ) {
                            loopback_conns
                                .entry(*peer_id)
                                .or_default()
                                .insert(*connection_id);
                            loopback_peers.insert(*peer_id);
                        }
                        let is_relayed = endpoint
                            .get_remote_address()
                            .iter()
                            .any(|p| matches!(p, libp2p::multiaddr::Protocol::P2pCircuit));
                        if is_relayed {
                            let has_direct = peer_conn_addrs.get(peer_id).is_some_and(|conns| {
                                conns.iter().any(|(_, _, addr)| {
                                    !addr.iter().any(|p| {
                                        matches!(p, libp2p::multiaddr::Protocol::P2pCircuit)
                                    })
                                })
                            });
                            if !has_direct {
                                relayed_only_since.entry(*peer_id).or_insert_with(Instant::now);
                            }
                        } else {
                            relayed_only_since.remove(peer_id);
                            dcutr_failed_this_session.remove(peer_id);
                            if !pending_direct_placements.is_empty() {
                                let mut remaining =
                                    Vec::with_capacity(pending_direct_placements.len());
                                for item in pending_direct_placements.drain(..) {
                                    if item.peer == *peer_id {
                                        headroom.touch(item.peer, Instant::now());
                                        placements.send(
                                            &mut swarm,
                                            item.peer,
                                            item.request,
                                            item.host_revocations,
                                            item.response,
                                        );
                                    } else {
                                        remaining.push(item);
                                    }
                                }
                                pending_direct_placements = remaining;
                            }
                        }
                        headroom.on_established_with_relay(
                            *peer_id,
                            *connection_id,
                            endpoint.is_listener(),
                            is_relayed,
                            Instant::now(),
                        );
                        if !pow_verified_peers.contains(peer_id) {
                            unverified_connected_at
                                .entry(*peer_id)
                                .or_insert_with(Instant::now);
                        }
                        if !nat_hysteresis.is_bootstrap()
                            && nat_hysteresis.effective_status()
                                == crate::network::events::EffectiveNatStatus::Private
                        {
                            headroom.set_nat_private(true);
                            try_reserve_relay(
                                &mut swarm,
                                &mut headroom,
                                &mut relay_listeners,
                                &mut failed_relay_peers,
                                relay_policy!(),
                            );
                        }
                        prune_headroom(
                            &mut swarm,
                            &mut placements,
                            &routes,
                            &mut headroom,
                            &watermarks,
                            &trusted_peers,
                            &bootnode_peers,
                        );
                    }
                }
                if let libp2p::swarm::SwarmEvent::OutgoingConnectionError {
                    peer_id, error, ..
                } = &event
                {
                    let now = Instant::now();
                    // On WrongPeerId, prune the stale (expected_peer, address) from Kademlia and
                    // back off redialing it without penalizing IpFamilyGate (connectivity succeeded).
                    if let libp2p::swarm::DialError::WrongPeerId { address, .. } = error
                        && let Some(expected_peer) = *peer_id
                    {
                        swarm
                            .behaviour_mut()
                            .kademlia
                            .remove_address(&expected_peer, address);
                        if let Some(delay) = nat_hysteresis
                            .dial_policy()
                            .record_direct_dial_failure(Some(expected_peer), address, now)
                        {
                            tracing::debug!(
                                peer_id = %expected_peer,
                                addr = %address,
                                backoff_secs = delay.as_secs(),
                                "Pruned stale Kademlia address and recorded DialPolicy backoff after WrongPeerId"
                            );
                        }
                    }
                    // Back off failed `/p2p-circuit/p2p/<target>` dials (`ResourceLimitExceeded`,
                    // `Unsupported`, `ReservationRefused`, `NoReservation`, `Canceled`) so a
                    // failing circuit target or saturated relay is not hammered every 5-10s.
                    for (target, relay, is_resource_limit) in
                        crate::network::relay_addr::classify_circuit_dial_error(error)
                    {
                        let delay = nat_hysteresis.dial_policy().record_circuit_dial_failure(
                            target,
                            relay,
                            is_resource_limit,
                            now,
                        );
                        tracing::debug!(
                            target = %target,
                            relay = ?relay,
                            is_resource_limit = is_resource_limit,
                            backoff_secs = delay.as_secs(),
                            "Recorded circuit dial failure backoff in DialPolicy"
                        );
                    }
                    let is_autonat_inbound_probe = peer_id.is_some_and(|p| {
                        nat_hysteresis.is_recent_inbound_autonat_probe(&p, now)
                    });
                    // Count at most one soft failure per IP family per OutgoingConnectionError so
                    // multi-address fanout to a single unreachable peer does not burn 3 strikes at once.
                    let mut counted_soft_family = [false; 2];
                    for (addr, hard) in ip_family::classify_dial_error(error) {
                        // Record per-peer / per-addr direct-dial backoff for departed/offline
                        // peers (bootnodes and AutoNAT server dial-back probes are exempt).
                        if !is_autonat_inbound_probe
                            && !addr.iter().any(|p| p == Protocol::P2pCircuit)
                            && let Some(delay) = nat_hysteresis
                                .dial_policy()
                                .record_direct_dial_failure(*peer_id, &addr, now)
                        {
                            tracing::debug!(
                                peer_id = ?peer_id,
                                addr = %addr,
                                backoff_secs = delay.as_secs(),
                                "Recorded direct-dial failure backoff in DialPolicy"
                            );
                        }
                        if !hard
                            && let Some(fam) = ip_family::dial_family(&addr)
                        {
                            if counted_soft_family[fam.index()] {
                                continue;
                            }
                            counted_soft_family[fam.index()] = true;
                        }
                        if let Some(family) =
                            ip_gate.note_dial_result(&addr, false, hard, now)
                        {
                            warn!(
                                family = family.label(),
                                addr = %addr,
                                hard_failure = hard,
                                "Direct dials over this IP family keep failing while the other family works; suppressing them (half-open single-probe in 15-30 min) and preferring /p2p-circuit relays"
                            );
                            purge_kad_family(&mut swarm, family);
                        }
                    }
                }
                routes.event(&mut swarm, &event, allowed_peer);
                if let libp2p::swarm::SwarmEvent::ConnectionClosed {
                    peer_id,
                    connection_id,
                    num_established,
                    ..
                } = &event
                {
                    headroom.on_closed(*connection_id);
                    inbound_subnet_guard.on_closed(*connection_id);
                    if let Some(conns) = peer_conn_addrs.get(peer_id)
                        && let Some((_, _, closed_addr)) =
                            conns.iter().find(|(cid, _, _)| cid == connection_id)
                    {
                        ip_gate.note_connection_closed(closed_addr);
                    }
                    let was_relayed_only = if *num_established == 0 {
                        peer_conn_addrs.remove(peer_id);
                        relayed_only_since.remove(peer_id).is_some()
                    } else if let Some(conns) = peer_conn_addrs.get_mut(peer_id) {
                        conns.retain(|(cid, _, _)| cid != connection_id);
                        if conns.is_empty() {
                            peer_conn_addrs.remove(peer_id);
                            relayed_only_since.remove(peer_id).is_some()
                        } else {
                            false
                        }
                    } else {
                        false
                    };
                    if *num_established == 0 {
                        let already_backed_off = dcutr_failed_this_session.remove(peer_id);
                        if was_relayed_only && !already_backed_off {
                            let backoff = routes.record_dcutr_failure(*peer_id, Instant::now());
                            info!(
                                peer_id = %peer_id,
                                backoff_secs = backoff.as_secs(),
                                "Relayed connection closed without direct upgrade; escalating circuit redial backoff"
                            );
                        }
                    }
                    if let Some(conns) = loopback_conns.get_mut(peer_id) {
                        conns.remove(connection_id);
                        if conns.is_empty() || *num_established == 0 {
                            loopback_conns.remove(peer_id);
                            loopback_peers.remove(peer_id);
                        }
                    }
                    if let Some(conns) = peer_conn_addrs.get(peer_id)
                        && let Some((_, _, closed_addr)) =
                            conns.iter().find(|(cid, _, _)| cid == connection_id)
                    {
                        ip_gate.note_connection_closed(closed_addr);
                    }
                    if *num_established == 0 {
                        pow_verified_peers.remove(peer_id);
                        unverified_connected_at.remove(peer_id);
                        pending_inbound_streams.retain(|(p, _, _)| p != peer_id);
                        placements.disconnect(*peer_id);
                        let was_active_relay = relay_listeners.values().any(|p| p == peer_id);
                        if was_active_relay {
                            let should_failover = !nat_hysteresis.is_bootstrap()
                                && nat_hysteresis.effective_status()
                                    == crate::network::events::EffectiveNatStatus::Private;
                            super::setup::drop_stale_relay_and_failover(
                                &mut swarm,
                                &mut headroom,
                                &mut relay_listeners,
                                &mut failed_relay_peers,
                                relay_policy!(),
                                *peer_id,
                                should_failover,
                            );
                        }
                        relay_directory.forget(peer_id);
                        if !bootnode_peers.contains(peer_id) {
                            swarm.behaviour().keep_alive.unpin(peer_id);
                            swarm.behaviour_mut().autonat.remove_server(peer_id);
                        }
                        headroom.remove_relay_reservation(peer_id);
                        if !was_active_relay
                            && !nat_hysteresis.is_bootstrap()
                            && nat_hysteresis.effective_status()
                                == crate::network::events::EffectiveNatStatus::Private
                            && relay_listeners.is_empty()
                        {
                            try_reserve_relay(
                                &mut swarm,
                                &mut headroom,
                                &mut relay_listeners,
                                &mut failed_relay_peers,
                                relay_policy!(),
                            );
                        }
                    }
                }
                if matches!(
                    &event,
                    libp2p::swarm::SwarmEvent::Behaviour(
                        BackditBehaviourEvent::Autonat(_)
                            | BackditBehaviourEvent::AutonatV2Client(_)
                            | BackditBehaviourEvent::Upnp(_)
                    )
                ) {
                    let prev_nat = nat_hysteresis.effective_status();
                    let mut ctx = EventHandlerContext {
                        pow_difficulty: config.pow_difficulty,
                        pending: &mut pending,
                        workers: &workers,
                        metadata_db: metadata_db.as_ref(),
                        trusted_peers: &trusted_peers,
                        bootnode_peers: &bootnode_peers,
                        banned_peers: &banned_peers,
                        network_mode: config.mode,
                        build_hash_policy: config.build_hash_policy,
                        trusted_build_hashes: &trusted_build_hashes,
                        build_hash_state: &mut build_hash_state,
                        kad_subnet_guard: &mut kad_subnet_guard,
                        allow_local_addrs,
                        allow_auto_loopback,
                        loopback_peers: &loopback_peers,
                        pow_verified_peers: &mut pow_verified_peers,
                        upnp_unavailable_logged: &mut upnp_unavailable_logged,
                        nat_hysteresis: &mut nat_hysteresis,
                    };
                    if let libp2p::swarm::SwarmEvent::Behaviour(ev) = event {
                        handle_swarm_event(
                            &mut swarm,
                            libp2p::swarm::SwarmEvent::Behaviour(ev),
                            &mut ctx,
                        );
                    }
                    let new_nat = nat_hysteresis.effective_status();
                    if new_nat != prev_nat {
                        routes.clear_circuit_backoff();
                    }
                    if !nat_hysteresis.is_bootstrap()
                        && new_nat == crate::network::events::EffectiveNatStatus::Private
                    {
                        if swarm
                            .behaviour_mut()
                            .relay_server
                            .set_public_enabled(false)
                        {
                            info!("Node is PRIVATE: disabled community Circuit Relay v2 server");
                            let connected: Vec<PeerId> = swarm.connected_peers().copied().collect();
                            swarm.behaviour_mut().identify.push(connected);
                        }
                        headroom.set_nat_private(true);
                        try_reserve_relay(
                            &mut swarm,
                            &mut headroom,
                            &mut relay_listeners,
                            &mut failed_relay_peers,
                            relay_policy!(),
                        );
                    } else if new_nat == crate::network::events::EffectiveNatStatus::Public {
                        let relay_server_changed =
                            swarm.behaviour_mut().relay_server.set_public_enabled(true);
                        if relay_server_changed {
                            info!(
                                "Node is PUBLIC: enabled signaling-only community Circuit Relay v2 server (60s / 128 KiB)"
                            );
                        }
                        let circuits_evicted = super::setup::drop_all_relay_reservations(
                            &mut swarm,
                            &mut headroom,
                            &mut relay_listeners,
                            &mut nat_hysteresis,
                            &bootnode_peers,
                        );
                        if relay_server_changed || circuits_evicted {
                            let connected: Vec<PeerId> = swarm.connected_peers().copied().collect();
                            swarm.behaviour_mut().identify.push(connected);
                        }
                        headroom.set_nat_private(false);
                    }
                    continue;
                }
                if let libp2p::swarm::SwarmEvent::Behaviour(BackditBehaviourEvent::Dcutr(
                    ref dcutr_ev,
                )) = event
                    && dcutr_ev.result.is_err()
                {
                    let peer = dcutr_ev.remote_peer_id;
                    let backoff = routes.record_dcutr_failure(peer, Instant::now());
                    dcutr_failed_this_session.insert(peer);
                    let has_direct = peer_conn_addrs.get(&peer).is_some_and(|conns| {
                        conns.iter().any(|(_, _, addr)| {
                            !addr
                                .iter()
                                .any(|p| p == libp2p::multiaddr::Protocol::P2pCircuit)
                        })
                    });
                    if !has_direct {
                        let relayed_conns: Vec<libp2p::swarm::ConnectionId> = peer_conn_addrs
                            .get(&peer)
                            .map(|conns| {
                                conns
                                    .iter()
                                    .filter(|(_, _, addr)| {
                                        addr.iter()
                                            .any(|p| p == libp2p::multiaddr::Protocol::P2pCircuit)
                                    })
                                    .map(|(cid, _, _)| *cid)
                                    .collect()
                            })
                            .unwrap_or_default();
                        for cid in relayed_conns {
                            let _ = swarm.close_connection(cid);
                        }
                        info!(
                            peer_id = %peer,
                            backoff_secs = backoff.as_secs(),
                            "Closed non-upgradeable relayed connection after DCUtR failure; circuit redials backed off"
                        );
                    }
                }
                let mut identify_from: Option<PeerId> = None;
                if let libp2p::swarm::SwarmEvent::Behaviour(BackditBehaviourEvent::Identify(
                    identify::Event::Received { peer_id, info, .. },
                )) = &event
                {
                    let peer = *peer_id;
                    relay_directory.note_identify(peer, info);
                    identify_from = Some(peer);
                    // If our currently reserved relay dropped `/libp2p/circuit/relay/0.2.0/hop`
                    // (e.g. community relay demoted PUBLIC -> PRIVATE), immediately tear down
                    // the stale circuit listener and fail over to a healthy relay.
                    if relay_listeners.values().any(|p| *p == peer)
                        && !relay_directory.is_hop_capable(&peer)
                    {
                        info!(
                            relay_peer = %peer,
                            "Active relay no longer advertises /hop in Identify; failing over immediately"
                        );
                        let should_failover = !nat_hysteresis.is_bootstrap()
                            && nat_hysteresis.effective_status()
                                == crate::network::events::EffectiveNatStatus::Private;
                        drop_stale_relay_and_failover(
                            &mut swarm,
                            &mut headroom,
                            &mut relay_listeners,
                            &mut failed_relay_peers,
                            relay_policy!(),
                            peer,
                            should_failover,
                        );
                    }
                }
                if let libp2p::swarm::SwarmEvent::Behaviour(BackditBehaviourEvent::RelayClient(
                    relay::client::Event::ReservationReqAccepted { relay_peer_id, .. },
                )) = &event
                {
                    let confirmed_relay = *relay_peer_id;
                    headroom.add_relay_reservation(confirmed_relay);
                    drop_bootnode_relays_after_migration(
                        &mut swarm,
                        &mut headroom,
                        &mut relay_listeners,
                        &bootnode_peers,
                        confirmed_relay,
                    );
                }
                if let libp2p::swarm::SwarmEvent::Behaviour(BackditBehaviourEvent::RelayServer(
                    ref server_ev,
                )) = event
                {
                    match server_ev {
                        relay::Event::ReservationReqAccepted { renewed: false, .. } => {
                            server_relay_reservations = server_relay_reservations.saturating_add(1);
                        }
                        relay::Event::ReservationClosed { .. }
                        | relay::Event::ReservationTimedOut { .. } => {
                            server_relay_reservations = server_relay_reservations.saturating_sub(1);
                        }
                        _ => {}
                    }
                }
                let mut ctx = EventHandlerContext {
                    pow_difficulty: config.pow_difficulty,
                    pending: &mut pending,
                    workers: &workers,
                    metadata_db: metadata_db.as_ref(),
                    trusted_peers: &trusted_peers,
                    bootnode_peers: &bootnode_peers,
                    banned_peers: &banned_peers,
                    network_mode: config.mode,
                    build_hash_policy: config.build_hash_policy,
                    trusted_build_hashes: &trusted_build_hashes,
                    build_hash_state: &mut build_hash_state,
                    kad_subnet_guard: &mut kad_subnet_guard,
                    allow_local_addrs,
                    allow_auto_loopback,
                    loopback_peers: &loopback_peers,
                    pow_verified_peers: &mut pow_verified_peers,
                    upnp_unavailable_logged: &mut upnp_unavailable_logged,
                    nat_hysteresis: &mut nat_hysteresis,
                };

                handle_swarm_event(&mut swarm, event, &mut ctx);
                if identify_from.is_some() {
                    // Event-driven bootstrap: the first Identify from any peer (normally a
                    // bootnode) populates Kademlia, so bootstrap right away rather than waiting
                    // for a fixed timer that races DNS/dial latency and fails with `NoKnownPeers`.
                    if !kad_bootstrapped && kad_has_peers(&mut swarm) {
                        match swarm.behaviour_mut().kademlia.bootstrap() {
                            Ok(_) => {
                                kad_bootstrapped = true;
                                info!("Kademlia bootstrap started after first Identify exchange");
                            }
                            Err(error) => {
                                tracing::debug!(error = ?error, "Kademlia bootstrap deferred");
                            }
                        }
                    }
                    // Relay capability is only known after Identify: retry the reservation now,
                    // or proactively migrate off a bootnode relay onto a public community relay.
                    if !nat_hysteresis.is_bootstrap()
                        && nat_hysteresis.effective_status()
                            == crate::network::events::EffectiveNatStatus::Private
                    {
                        headroom.set_nat_private(true);
                        try_reserve_relay(
                            &mut swarm,
                            &mut headroom,
                            &mut relay_listeners,
                            &mut failed_relay_peers,
                            relay_policy!(),
                        );
                        try_migrate_bootnode_relay(
                            &mut swarm,
                            &mut headroom,
                            &mut relay_listeners,
                            &mut failed_relay_peers,
                            relay_policy!(),
                        );
                    }
                }
                unverified_connected_at.retain(|peer, _| !pow_verified_peers.contains(peer));
                if !pending_inbound_streams.is_empty()
                    && let Some(host) = &placements.host
                {
                    let (ready, still_waiting): (Vec<_>, Vec<_>) =
                        std::mem::take(&mut pending_inbound_streams)
                            .into_iter()
                            .partition(|(peer, _, _)| pow_verified_peers.contains(peer));
                    pending_inbound_streams = still_waiting;
                    for (peer, stream, _) in ready {
                        if !banned_peers.contains(&peer)
                            && (config.mode != crate::config::NetworkMode::FriendsOnly
                                || trusted_peers.contains(&peer))
                        {
                            headroom.touch(peer, Instant::now());
                            let observed_addr = peer_conn_addrs
                                .get(&peer)
                                .and_then(|conns| select_direct_observed_addr(conns));
                            placements
                                .streams
                                .accept(peer, stream, host.clone(), observed_addr);
                        }
                    }
                }
            }
        }
    }
    // Stop admission and release reply channels before joining disk/metadata work.
    cmd_rx.close();
    drop(cmd_rx);
    drop(pending);
    drop(placement_incoming);
    drop(routes);
    drop(swarm);
    placements.shutdown().await?;
    workers.drain(Duration::from_secs(30)).await?;
    Ok(())
}

/// Select the observed direct (non-`/p2p-circuit`) address for an inbound direct-only placement
/// stream, preferring the most recent direct inbound connection and falling back to any direct
/// connection (e.g. a DCUtR-upgraded outbound direct connection coexisting with an inbound relay).
pub(crate) fn select_direct_observed_addr(
    conns: &[(libp2p::swarm::ConnectionId, bool, Multiaddr)],
) -> Option<Multiaddr> {
    let is_direct = |addr: &Multiaddr| {
        !addr
            .iter()
            .any(|p| matches!(p, libp2p::multiaddr::Protocol::P2pCircuit))
    };
    conns
        .iter()
        .rev()
        .find(|(_, is_inbound, addr)| *is_inbound && is_direct(addr))
        .or_else(|| conns.iter().rev().find(|(_, _, addr)| is_direct(addr)))
        .map(|(_, _, addr)| addr.clone())
}

#[cfg(test)]
mod direct_addr_tests {
    use super::select_direct_observed_addr;
    use libp2p::Multiaddr;
    use libp2p::swarm::ConnectionId;

    #[test]
    fn select_direct_observed_addr_ignores_coexisting_inbound_circuit() {
        let relayed: Multiaddr =
            "/ip4/198.51.100.1/udp/9010/quic-v1/p2p/12D3KooWBbeiX8C7E2wNUvdEWSHHYHCUqZaZ87iBCQBMJKziz45d/p2p-circuit"
                .parse()
                .unwrap();
        let direct_out: Multiaddr = "/ip4/203.0.113.42/udp/9010/quic-v1".parse().unwrap();
        let conns = vec![
            (ConnectionId::new_unchecked(1), true, relayed.clone()),
            (ConnectionId::new_unchecked(2), false, direct_out.clone()),
        ];
        assert_eq!(select_direct_observed_addr(&conns), Some(direct_out));

        // If only relayed connections exist, return None (never tag a direct-only stream as relayed).
        let only_relayed = vec![(ConnectionId::new_unchecked(1), true, relayed)];
        assert_eq!(select_direct_observed_addr(&only_relayed), None);
    }
}
