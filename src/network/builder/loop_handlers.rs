//! Cohesive command, connection, and swarm-event handlers extracted from `event_loop.rs`.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use libp2p::{
    PeerId, Swarm, core::ConnectedPoint, core::transport::ListenerId, identify,
    kad::store::RecordStore, multiaddr::Protocol, relay, swarm::ConnectionId,
};
use tracing::{info, warn};

use super::event_loop::{
    PeerConnEntry, endpoint_is_relayed, kad_has_peers, peer_id_from_multiaddr, purge_kad_family,
    select_direct_observed_addr,
};
use super::setup::{
    BootnodeDialer, RelayPolicy, drop_bootnode_relays_after_migration,
    drop_stale_relay_and_failover, prune_headroom, try_migrate_bootnode_relay, try_reserve_relay,
};
use super::*;
use crate::network::ip_family;
use crate::network::placement_routes::PlacementRoutes;
use crate::network::relay_addr::RelayDirectory;

const DCUTR_UPGRADE_GRACE: Duration = Duration::from_secs(3);
const MAX_PENDING_DIRECT_PLACEMENTS: usize = 64;

pub(super) struct PendingDirectPlacement {
    pub(super) peer: PeerId,
    pub(super) request: crate::network::protocol::Request,
    pub(super) host_revocations: Vec<crate::device::DeviceRevocation>,
    pub(super) response:
        tokio::sync::oneshot::Sender<Result<crate::network::protocol::Response, NetworkError>>,
    pub(super) deadline: Instant,
}

macro_rules! state_relay_policy {
    ($self:expr) => {
        RelayPolicy {
            bootnode_peers: &$self.bootnode_peers,
            banned_peers: &$self.banned_peers,
            relays: &$self.relay_directory,
            allow_local_addrs: $self.allow_local_addrs,
        }
    };
}

macro_rules! state_event_ctx {
    ($self:expr, $allow_auto_loopback:expr) => {
        EventHandlerContext {
            pow_difficulty: $self.config.pow_difficulty,
            pending: &mut $self.pending,
            workers: &$self.workers,
            metadata_db: $self.metadata_db.as_ref(),
            trusted_peers: &$self.trusted_peers,
            bootnode_peers: &$self.bootnode_peers,
            banned_peers: &$self.banned_peers,
            network_mode: $self.config.mode,
            build_hash_policy: $self.config.build_hash_policy,
            trusted_build_hashes: &$self.trusted_build_hashes,
            build_hash_state: &mut $self.build_hash_state,
            kad_subnet_guard: &mut $self.kad_subnet_guard,
            allow_local_addrs: $self.allow_local_addrs,
            allow_auto_loopback: $allow_auto_loopback,
            loopback_peers: &$self.loopback_peers,
            pow_verified_peers: &mut $self.pow_verified_peers,
            upnp_unavailable_logged: &mut $self.upnp_unavailable_logged,
            nat_hysteresis: &mut $self.nat_hysteresis,
        }
    };
}

pub(super) struct NetworkLoopState {
    pub(super) config: NetworkConfig,
    pub(super) workers: WorkerSet,
    pub(super) metadata_db: Option<Arc<MetadataDb>>,
    pub(super) watermarks: Watermarks,
    pub(super) pending: PendingRequests,
    pub(super) trusted_peers: HashSet<PeerId>,
    pub(super) trusted_build_hashes: HashSet<String>,
    pub(super) build_hash_state: BuildHashState,
    pub(super) bootnode_peers: HashSet<PeerId>,
    pub(super) headroom: ConnectionHeadroom,
    pub(super) banned_peers: HashSet<PeerId>,
    pub(super) allow_local_addrs: bool,
    pub(super) has_configured_global_anchor: bool,
    pub(super) nat_hysteresis: crate::network::events::NatHysteresis,
    pub(super) loopback_conns: HashMap<PeerId, HashSet<ConnectionId>>,
    pub(super) loopback_peers: HashSet<PeerId>,
    pub(super) inbound_subnet_guard: InboundConnectionSubnetGuard,
    pub(super) kad_subnet_guard: KademliaSubnetGuard,
    pub(super) pow_verified_peers: HashSet<PeerId>,
    pub(super) unverified_connected_at: HashMap<PeerId, Instant>,
    pub(super) pending_inbound_streams: Vec<(PeerId, libp2p::Stream, Instant)>,
    pub(super) peer_conn_addrs: HashMap<PeerId, Vec<PeerConnEntry>>,
    pub(super) relayed_only_since: HashMap<PeerId, Instant>,
    /// Tracks peers whose current relayed session already recorded a DCUtR failure so
    /// `ConnectionClosed` does not double-strike `CircuitDialBackoff`.
    pub(super) dcutr_failed_this_session: HashSet<PeerId>,
    pub(super) pending_direct_placements: Vec<PendingDirectPlacement>,
    pub(super) upnp_unavailable_logged: bool,
    pub(super) ipv4_listeners: HashSet<ListenerId>,
    pub(super) ipv6_listeners: HashSet<ListenerId>,
    pub(super) relay_listeners: HashMap<ListenerId, PeerId>,
    pub(super) failed_relay_peers: HashMap<PeerId, Instant>,
    pub(super) server_relay_reservations: usize,
    pub(super) relay_directory: RelayDirectory,
    pub(super) kad_bootstrapped: bool,
    pub(super) ip_gate: &'static ip_family::IpFamilyGate,
}

impl NetworkLoopState {
    pub(super) fn peer_is_allowed_for_placement(&self, peer: &PeerId) -> bool {
        !self.banned_peers.contains(peer)
            && (self.config.mode != crate::config::NetworkMode::FriendsOnly
                || self.trusted_peers.contains(peer))
    }

    pub(super) fn handle_public_reprobe_tick(&mut self, swarm: &mut Swarm<BackditBehaviour>) {
        if !self.nat_hysteresis.is_bootstrap()
            && self.nat_hysteresis.effective_status()
                == crate::network::events::EffectiveNatStatus::Public
        {
            let confirmed = self.nat_hysteresis.confirmed_addrs();
            for addr in confirmed {
                swarm.behaviour_mut().autonat.probe_address(addr);
            }
        } else if !self.nat_hysteresis.is_bootstrap()
            && self.nat_hysteresis.effective_status()
                == crate::network::events::EffectiveNatStatus::Private
        {
            try_migrate_bootnode_relay(
                swarm,
                &mut self.headroom,
                &mut self.relay_listeners,
                &mut self.failed_relay_peers,
                state_relay_policy!(self),
            );
        }
    }

    pub(super) fn handle_route_expiry_tick(
        &mut self,
        swarm: &mut Swarm<BackditBehaviour>,
        placements: &mut PlacementRuntime,
        routes: &mut PlacementRoutes,
        bootnode_dialer: &mut BootnodeDialer,
    ) {
        routes.tick(swarm);
        bootnode_dialer.run_fallbacks(swarm);
        // Allow 5s for slow WAN / relayed Identify handshakes before dropping early inbound streams.
        const PENDING_INBOUND_GRACE: Duration = Duration::from_secs(5);
        const IDENTIFY_TIMEOUT: Duration = Duration::from_secs(15);
        self.pending_inbound_streams.retain(|(peer, _, arrived)| {
            !self.banned_peers.contains(peer) && arrived.elapsed() < PENDING_INBOUND_GRACE
        });
        let now = Instant::now();
        let mut still_pending = Vec::with_capacity(self.pending_direct_placements.len());
        for item in self.pending_direct_placements.drain(..) {
            if item.response.is_closed() {
                continue;
            }
            let has_direct = self
                .peer_conn_addrs
                .get(&item.peer)
                .is_some_and(|conns| conns.iter().any(|conn| !conn.is_relayed));
            if has_direct {
                placements.send(
                    swarm,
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
        self.pending_direct_placements = still_pending;
        let timed_out: Vec<PeerId> = self
            .unverified_connected_at
            .iter()
            .filter_map(|(peer, connected_at)| {
                if !self.pow_verified_peers.contains(peer)
                    && connected_at.elapsed() >= IDENTIFY_TIMEOUT
                {
                    Some(*peer)
                } else {
                    None
                }
            })
            .collect();
        for peer in timed_out {
            self.unverified_connected_at.remove(&peer);
            self.pending_inbound_streams.retain(|(p, _, _)| *p != peer);
            warn!(peer_id = %peer, "Peer did not complete Identify/PoW within timeout; disconnecting");
            let _ = swarm.disconnect_peer_id(peer);
        }
    }

    pub(super) fn handle_inbound_placement_stream(
        &mut self,
        peer: PeerId,
        stream: libp2p::Stream,
        placements: &mut PlacementRuntime,
    ) {
        if self.peer_is_allowed_for_placement(&peer)
            && let Some(host) = &placements.host
        {
            if self.pow_verified_peers.contains(&peer) {
                self.headroom.touch(peer, Instant::now());
                let observed_addr = self
                    .peer_conn_addrs
                    .get(&peer)
                    .and_then(|conns| select_direct_observed_addr(conns));
                placements
                    .streams
                    .accept(peer, stream, host.clone(), observed_addr);
            } else {
                const MAX_PENDING_INBOUND_STREAMS: usize = 64;
                const MAX_PENDING_INBOUND_PER_PEER: usize = 2;
                let peer_pending = self
                    .pending_inbound_streams
                    .iter()
                    .filter(|(p, _, _)| *p == peer)
                    .count();
                if self.pending_inbound_streams.len() < MAX_PENDING_INBOUND_STREAMS
                    && peer_pending < MAX_PENDING_INBOUND_PER_PEER
                {
                    self.pending_inbound_streams
                        .push((peer, stream, Instant::now()));
                } else {
                    tracing::debug!(peer_id = %peer, "Dropping unverified inbound placement stream");
                }
            }
        }
    }

    pub(super) fn handle_network_command(
        &mut self,
        cmd: NetworkCommand,
        swarm: &mut Swarm<BackditBehaviour>,
        placements: &mut PlacementRuntime,
        routes: &mut PlacementRoutes,
    ) {
        match cmd {
            NetworkCommand::PlacementTransportStats { response } => {
                placements.streams.expire_idle();
                let _ = response.send(placements.streams.stats());
            }
            NetworkCommand::PlacementAddresses { peer, response } => {
                let _ = response.send(routes.addresses(peer));
            }
            NetworkCommand::PlacementAddressesBatch { peers, response } => {
                let _ = response.send(routes.addresses_batch(&peers));
            }
            NetworkCommand::ObservedPeerEndpointsBatch { peers, response } => {
                let _ = response.send(routes.observed_endpoints_batch(&peers));
            }
            NetworkCommand::UpdateActivePartners { peers, response } => {
                self.headroom.set_active_partners(peers);
                let _ = response.send(());
            }
            NetworkCommand::PlacementRouteStats { response } => {
                let providers = swarm
                    .behaviour_mut()
                    .kademlia
                    .store_mut()
                    .provided()
                    .count();
                let _ = response.send(routes.stats(providers));
            }
            NetworkCommand::GetZeroStoragePeers { response } => {
                let _ = response.send(self.build_hash_state.zero_storage_peers());
            }
            NetworkCommand::GetPoolClosedPeers { response } => {
                let _ = response.send(self.build_hash_state.pool_closed_peers());
            }
            NetworkCommand::GetRelayedOnlyPeers { response } => {
                let relayed: HashSet<PeerId> = self
                    .peer_conn_addrs
                    .iter()
                    .filter_map(|(peer, conns)| {
                        (!conns.is_empty() && conns.iter().all(|conn| conn.is_relayed))
                            .then_some(*peer)
                    })
                    .collect();
                let _ = response.send(relayed);
            }
            NetworkCommand::GetPeerCapacityTiers { response } => {
                let _ = response.send(self.build_hash_state.peer_capacity_tiers());
            }
            NetworkCommand::RecordPeerPoolStatus { peer, pool_open } => {
                self.build_hash_state
                    .record_peer_pool_status(peer, pool_open);
            }
            #[cfg(test)]
            NetworkCommand::IsPowVerified { peer, response } => {
                let _ = response.send(self.pow_verified_peers.contains(&peer));
            }
            NetworkCommand::ConnectPlacementPeer {
                peer,
                hints,
                response,
            } => {
                if !self.peer_is_allowed_for_placement(&peer) {
                    let _ = response.send(Err(NetworkError::PlacementAuthenticationFailed));
                } else {
                    self.headroom.touch(peer, Instant::now());
                    routes.connect(swarm, peer, hints, response);
                }
            }
            NetworkCommand::Placement {
                peer,
                request,
                host_revocations,
                response,
            } => {
                if !self.peer_is_allowed_for_placement(&peer) {
                    let _ = response.send(Err(NetworkError::PlacementRejected(
                        crate::network::protocol::RemoteError::Unauthorized,
                    )));
                } else {
                    let is_relayed_only = self.peer_conn_addrs.get(&peer).is_some_and(|conns| {
                        !conns.is_empty() && conns.iter().all(|conn| conn.is_relayed)
                    });
                    if is_relayed_only {
                        let now = Instant::now();
                        let since = *self.relayed_only_since.entry(peer).or_insert(now);
                        let deadline = since + DCUTR_UPGRADE_GRACE;
                        if now < deadline
                            && self.pending_direct_placements.len() < MAX_PENDING_DIRECT_PLACEMENTS
                        {
                            self.pending_direct_placements.push(PendingDirectPlacement {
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
                        self.headroom.touch(peer, Instant::now());
                        placements.send(swarm, peer, *request, host_revocations, response);
                    }
                }
            }
            NetworkCommand::DisconnectPeer { peer } => {
                placements.disconnect(peer);
                handle_command(
                    swarm,
                    NetworkCommand::DisconnectPeer { peer },
                    &mut self.pending,
                );
            }
            NetworkCommand::Dial { addr, response } => {
                if let Some(peer_id) = peer_id_from_multiaddr(&addr)
                    && self.banned_peers.contains(&peer_id)
                {
                    let _ = response.send(Err(NetworkError::Dial("Peer is banned".into())));
                } else if !self.ip_gate.allows_addr(&addr, Instant::now()) {
                    let _ = response.send(Err(NetworkError::Dial(
                        "Address family is unreachable from this host".into(),
                    )));
                } else if self
                    .nat_hysteresis
                    .dial_policy()
                    .should_block_dial(&addr, Instant::now())
                {
                    let _ = response.send(Err(NetworkError::Dial(
                        "Address is currently blocked by DialPolicy".into(),
                    )));
                } else {
                    handle_command(
                        swarm,
                        NetworkCommand::Dial { addr, response },
                        &mut self.pending,
                    );
                }
            }
            NetworkCommand::SetBannedPeers { peers, response } => {
                self.banned_peers = peers;
                let connected: Vec<PeerId> = swarm.connected_peers().cloned().collect();
                for peer in connected {
                    if self.banned_peers.contains(&peer) {
                        placements.disconnect(peer);
                        let _ = swarm.disconnect_peer_id(peer);
                    }
                }
                let _ = response.send(());
            }
            NetworkCommand::GetNatStatus { response } => {
                let _ = response.send(self.nat_hysteresis.effective_nat_str().to_string());
            }
            NetworkCommand::GetDhtMode { response } => {
                let has_routable_external = swarm
                    .external_addresses()
                    .any(crate::network::address_hygiene::is_direct_routable_external_addr);
                let has_connected = swarm.connected_peers().next().is_some();
                let mode = self
                    .nat_hysteresis
                    .effective_dht_mode(has_routable_external, has_connected)
                    .to_string();
                let _ = response.send(mode);
            }
            NetworkCommand::GetReachability { response } => {
                let nat_status = self.nat_hysteresis.effective_nat_str().to_string();
                let has_v4 = !self.ipv4_listeners.is_empty()
                    || swarm.listeners().any(|a| {
                        !a.iter().any(|p| p == Protocol::P2pCircuit)
                            && a.iter().any(|p| matches!(p, Protocol::Ip4(_)))
                    });
                let has_v6 = !self.ipv6_listeners.is_empty()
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
                let relay_reservations = if self.config.effective_enable_relay_server() {
                    self.server_relay_reservations
                        .saturating_add(self.headroom.relay_reservation_count())
                } else {
                    self.headroom.relay_reservation_count()
                };
                let ht = self.headroom.telemetry(&self.watermarks);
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
                    latest_bootnode_version: self.build_hash_state.latest_bootnode_version(),
                });
            }
            other => {
                handle_command(swarm, other, &mut self.pending);
            }
        }
    }

    pub(super) fn handle_swarm_event_inner(
        &mut self,
        event: libp2p::swarm::SwarmEvent<BackditBehaviourEvent>,
        swarm: &mut Swarm<BackditBehaviour>,
        placements: &mut PlacementRuntime,
        routes: &mut PlacementRoutes,
    ) {
        self.handle_listener_events(&event, swarm);

        let allow_auto_loopback = self.config.allow_local_peers.is_none()
            && !self.allow_local_addrs
            && !self.has_configured_global_anchor
            && !swarm
                .external_addresses()
                .any(crate::network::address_hygiene::is_direct_routable_external_addr);

        if let libp2p::swarm::SwarmEvent::ConnectionEstablished {
            peer_id,
            endpoint,
            connection_id,
            ..
        } = &event
            && self.handle_connection_established(
                *peer_id,
                endpoint,
                *connection_id,
                allow_auto_loopback,
                swarm,
                placements,
                routes,
            )
        {
            return;
        }

        if let libp2p::swarm::SwarmEvent::OutgoingConnectionError { peer_id, error, .. } = &event {
            self.handle_outgoing_connection_error(*peer_id, error, swarm);
        }

        let banned_peers = &self.banned_peers;
        let network_mode = self.config.mode;
        let trusted_peers = &self.trusted_peers;
        let bootnode_peers = &self.bootnode_peers;
        routes.event(swarm, &event, |peer: &PeerId| {
            !banned_peers.contains(peer)
                && (network_mode != crate::config::NetworkMode::FriendsOnly
                    || trusted_peers.contains(peer)
                    || bootnode_peers.contains(peer))
        });

        if let libp2p::swarm::SwarmEvent::ConnectionClosed {
            peer_id,
            connection_id,
            num_established,
            ..
        } = &event
        {
            self.handle_connection_closed(
                *peer_id,
                *connection_id,
                *num_established,
                swarm,
                placements,
                routes,
            );
        }

        if matches!(
            &event,
            libp2p::swarm::SwarmEvent::Behaviour(
                BackditBehaviourEvent::Autonat(_)
                    | BackditBehaviourEvent::AutonatV2Client(_)
                    | BackditBehaviourEvent::Upnp(_)
            )
        ) {
            self.handle_nat_or_upnp_event(event, allow_auto_loopback, swarm, routes);
            return;
        }

        if let libp2p::swarm::SwarmEvent::Behaviour(BackditBehaviourEvent::Dcutr(ref dcutr_ev)) =
            event
            && dcutr_ev.result.is_err()
        {
            self.handle_dcutr_failure(dcutr_ev.remote_peer_id, swarm, routes);
        }

        let mut identify_from: Option<PeerId> = None;
        if let libp2p::swarm::SwarmEvent::Behaviour(BackditBehaviourEvent::Identify(
            identify::Event::Received { peer_id, info, .. },
        )) = &event
        {
            let peer = *peer_id;
            self.relay_directory.note_identify(peer, info);
            identify_from = Some(peer);
            // If our currently reserved relay dropped `/libp2p/circuit/relay/0.2.0/hop`
            // (e.g. community relay demoted PUBLIC -> PRIVATE), immediately tear down
            // the stale circuit listener and fail over to a healthy relay.
            if self.relay_listeners.values().any(|p| *p == peer)
                && !self.relay_directory.is_hop_capable(&peer)
            {
                info!(
                    relay_peer = %peer,
                    "Active relay no longer advertises /hop in Identify; failing over immediately"
                );
                let should_failover = !self.nat_hysteresis.is_bootstrap()
                    && self.nat_hysteresis.effective_status()
                        == crate::network::events::EffectiveNatStatus::Private;
                drop_stale_relay_and_failover(
                    swarm,
                    &mut self.headroom,
                    &mut self.relay_listeners,
                    &mut self.failed_relay_peers,
                    state_relay_policy!(self),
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
            self.headroom.add_relay_reservation(confirmed_relay);
            drop_bootnode_relays_after_migration(
                swarm,
                &mut self.headroom,
                &mut self.relay_listeners,
                &self.bootnode_peers,
                confirmed_relay,
            );
        }

        if let libp2p::swarm::SwarmEvent::Behaviour(BackditBehaviourEvent::RelayServer(
            ref server_ev,
        )) = event
        {
            match server_ev {
                relay::Event::ReservationReqAccepted { renewed: false, .. } => {
                    self.server_relay_reservations =
                        self.server_relay_reservations.saturating_add(1);
                }
                relay::Event::ReservationClosed { .. }
                | relay::Event::ReservationTimedOut { .. } => {
                    self.server_relay_reservations =
                        self.server_relay_reservations.saturating_sub(1);
                }
                _ => {}
            }
        }

        {
            let mut ctx = state_event_ctx!(self, allow_auto_loopback);
            handle_swarm_event(swarm, event, &mut ctx);
        }

        if identify_from.is_some() {
            // Event-driven bootstrap: the first Identify from any peer (normally a
            // bootnode) populates Kademlia, so bootstrap right away rather than waiting
            // for a fixed timer that races DNS/dial latency and fails with `NoKnownPeers`.
            if !self.kad_bootstrapped && kad_has_peers(swarm) {
                match swarm.behaviour_mut().kademlia.bootstrap() {
                    Ok(_) => {
                        self.kad_bootstrapped = true;
                        info!("Kademlia bootstrap started after first Identify exchange");
                    }
                    Err(error) => {
                        tracing::debug!(error = ?error, "Kademlia bootstrap deferred");
                    }
                }
            }
            // Relay capability is only known after Identify: retry the reservation now,
            // or proactively migrate off a bootnode relay onto a public community relay.
            if !self.nat_hysteresis.is_bootstrap()
                && self.nat_hysteresis.effective_status()
                    == crate::network::events::EffectiveNatStatus::Private
            {
                self.headroom.set_nat_private(true);
                try_reserve_relay(
                    swarm,
                    &mut self.headroom,
                    &mut self.relay_listeners,
                    &mut self.failed_relay_peers,
                    state_relay_policy!(self),
                );
                try_migrate_bootnode_relay(
                    swarm,
                    &mut self.headroom,
                    &mut self.relay_listeners,
                    &mut self.failed_relay_peers,
                    state_relay_policy!(self),
                );
            }
        }

        self.unverified_connected_at
            .retain(|peer, _| !self.pow_verified_peers.contains(peer));
        self.drain_ready_inbound_streams(placements);
    }

    fn handle_listener_events(
        &mut self,
        event: &libp2p::swarm::SwarmEvent<BackditBehaviourEvent>,
        swarm: &mut Swarm<BackditBehaviour>,
    ) {
        if let libp2p::swarm::SwarmEvent::NewListenAddr {
            listener_id,
            address,
        } = event
            && !address.iter().any(|p| p == Protocol::P2pCircuit)
        {
            if address.iter().any(|p| matches!(p, Protocol::Ip4(_))) {
                self.ipv4_listeners.insert(*listener_id);
            }
            if address.iter().any(|p| matches!(p, Protocol::Ip6(_))) {
                self.ipv6_listeners.insert(*listener_id);
            }
        }
        if let libp2p::swarm::SwarmEvent::ListenerError { listener_id, error } = event {
            if self.ipv6_listeners.remove(listener_id) {
                warn!(
                    listener_id = ?listener_id,
                    error = %error,
                    "IPv6 listener failed; continuing on IPv4"
                );
            } else if self.ipv4_listeners.remove(listener_id) {
                warn!(listener_id = ?listener_id, error = %error, "IPv4 listener failed");
            } else if let Some(relay_peer) = self.relay_listeners.remove(listener_id) {
                let _ = swarm.remove_listener(*listener_id);
                warn!(relay_peer = %relay_peer, error = ?error, "Relay reservation listener failed; initiating failover");
                let should_failover = !self.nat_hysteresis.is_bootstrap()
                    && self.nat_hysteresis.effective_status()
                        == crate::network::events::EffectiveNatStatus::Private;
                drop_stale_relay_and_failover(
                    swarm,
                    &mut self.headroom,
                    &mut self.relay_listeners,
                    &mut self.failed_relay_peers,
                    state_relay_policy!(self),
                    relay_peer,
                    should_failover,
                );
            }
        }
        if let libp2p::swarm::SwarmEvent::ListenerClosed {
            listener_id,
            reason,
            ..
        } = event
        {
            self.ipv4_listeners.remove(listener_id);
            self.ipv6_listeners.remove(listener_id);
            if let Some(relay_peer) = self.relay_listeners.remove(listener_id) {
                info!(relay_peer = %relay_peer, reason = ?reason, "Relay reservation listener closed; initiating failover");
                let should_failover = !self.nat_hysteresis.is_bootstrap()
                    && self.nat_hysteresis.effective_status()
                        == crate::network::events::EffectiveNatStatus::Private;
                drop_stale_relay_and_failover(
                    swarm,
                    &mut self.headroom,
                    &mut self.relay_listeners,
                    &mut self.failed_relay_peers,
                    state_relay_policy!(self),
                    relay_peer,
                    should_failover,
                );
            }
        }
    }

    /// Returns `true` when the inbound connection was rejected by `InboundConnectionSubnetGuard`
    /// and the caller should skip further processing for this event.
    #[allow(clippy::too_many_arguments)]
    fn handle_connection_established(
        &mut self,
        peer_id: PeerId,
        endpoint: &ConnectedPoint,
        connection_id: ConnectionId,
        allow_auto_loopback: bool,
        swarm: &mut Swarm<BackditBehaviour>,
        placements: &mut PlacementRuntime,
        routes: &PlacementRoutes,
    ) -> bool {
        placements.streams.note_connection();
        self.relay_directory.note_connection(
            peer_id,
            endpoint.get_remote_address(),
            endpoint.is_dialer(),
        );
        let allowed = !self.banned_peers.contains(&peer_id)
            && (self.config.mode != crate::config::NetworkMode::FriendsOnly
                || self.trusted_peers.contains(&peer_id)
                || self.bootnode_peers.contains(&peer_id));
        if !allowed {
            return false;
        }
        if let Err(subnet) = self.inbound_subnet_guard.admit_or_reject(
            peer_id,
            connection_id,
            endpoint,
            &self.trusted_peers,
            &self.bootnode_peers,
            self.allow_local_addrs,
            allow_auto_loopback,
        ) {
            tracing::debug!(
                peer_id = %peer_id,
                connection_id = ?connection_id,
                remote_addr = %endpoint.get_remote_address(),
                subnet = %subnet,
                "Closing inbound connection exceeding per-subnet cap"
            );
            let _ = swarm.close_connection(connection_id);
            return true;
        }
        let is_relayed = endpoint_is_relayed(endpoint);
        let conns = self.peer_conn_addrs.entry(peer_id).or_default();
        if conns.len() < 16 {
            if !is_relayed {
                self.ip_gate
                    .note_connection_opened(endpoint.get_remote_address(), Instant::now());
            }
            conns.push(PeerConnEntry {
                id: connection_id,
                is_inbound: endpoint.is_listener(),
                is_relayed,
                addr: endpoint.get_remote_address().clone(),
            });
        }
        if crate::network::address_hygiene::is_loopback_multiaddr(endpoint.get_remote_address()) {
            self.loopback_conns
                .entry(peer_id)
                .or_default()
                .insert(connection_id);
            self.loopback_peers.insert(peer_id);
        }
        if is_relayed {
            let has_direct = self
                .peer_conn_addrs
                .get(&peer_id)
                .is_some_and(|conns| conns.iter().any(|conn| !conn.is_relayed));
            if !has_direct {
                self.relayed_only_since
                    .entry(peer_id)
                    .or_insert_with(Instant::now);
            }
        } else {
            self.relayed_only_since.remove(&peer_id);
            self.dcutr_failed_this_session.remove(&peer_id);
            if !self.pending_direct_placements.is_empty() {
                let mut remaining = Vec::with_capacity(self.pending_direct_placements.len());
                for item in self.pending_direct_placements.drain(..) {
                    if item.peer == peer_id {
                        self.headroom.touch(item.peer, Instant::now());
                        placements.send(
                            swarm,
                            item.peer,
                            item.request,
                            item.host_revocations,
                            item.response,
                        );
                    } else {
                        remaining.push(item);
                    }
                }
                self.pending_direct_placements = remaining;
            }
        }
        self.headroom.on_established_with_relay(
            peer_id,
            connection_id,
            endpoint.is_listener(),
            is_relayed,
            Instant::now(),
        );
        if !self.pow_verified_peers.contains(&peer_id) {
            self.unverified_connected_at
                .entry(peer_id)
                .or_insert_with(Instant::now);
        }
        if !self.nat_hysteresis.is_bootstrap()
            && self.nat_hysteresis.effective_status()
                == crate::network::events::EffectiveNatStatus::Private
        {
            self.headroom.set_nat_private(true);
            try_reserve_relay(
                swarm,
                &mut self.headroom,
                &mut self.relay_listeners,
                &mut self.failed_relay_peers,
                state_relay_policy!(self),
            );
        }
        prune_headroom(
            swarm,
            placements,
            routes,
            &mut self.headroom,
            &self.watermarks,
            &self.trusted_peers,
            &self.bootnode_peers,
        );
        false
    }

    fn handle_outgoing_connection_error(
        &mut self,
        peer_id: Option<PeerId>,
        error: &libp2p::swarm::DialError,
        swarm: &mut Swarm<BackditBehaviour>,
    ) {
        let now = Instant::now();
        // On WrongPeerId, prune the stale (expected_peer, address) from Kademlia and
        // back off redialing it without penalizing IpFamilyGate (connectivity succeeded).
        if let libp2p::swarm::DialError::WrongPeerId { address, .. } = error
            && let Some(expected_peer) = peer_id
        {
            swarm
                .behaviour_mut()
                .kademlia
                .remove_address(&expected_peer, address);
            if let Some(delay) = self
                .nat_hysteresis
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
            let delay = self
                .nat_hysteresis
                .dial_policy()
                .record_circuit_dial_failure(target, relay, is_resource_limit, now);
            tracing::debug!(
                target = %target,
                relay = ?relay,
                is_resource_limit = is_resource_limit,
                backoff_secs = delay.as_secs(),
                "Recorded circuit dial failure backoff in DialPolicy"
            );
        }
        let is_autonat_inbound_probe =
            peer_id.is_some_and(|p| self.nat_hysteresis.is_recent_inbound_autonat_probe(&p, now));
        // Count at most one soft failure per IP family per OutgoingConnectionError so
        // multi-address fanout to a single unreachable peer does not burn 3 strikes at once.
        let mut counted_soft_family = [false; 2];
        for (addr, hard) in ip_family::classify_dial_error(error) {
            // Record per-peer / per-addr direct-dial backoff for departed/offline
            // peers (bootnodes and AutoNAT server dial-back probes are exempt).
            if !is_autonat_inbound_probe
                && !addr.iter().any(|p| p == Protocol::P2pCircuit)
                && let Some(delay) = self
                    .nat_hysteresis
                    .dial_policy()
                    .record_direct_dial_failure(peer_id, &addr, now)
            {
                tracing::debug!(
                    peer_id = ?peer_id,
                    addr = %addr,
                    backoff_secs = delay.as_secs(),
                    "Recorded direct-dial failure backoff in DialPolicy"
                );
            }
            if !hard && let Some(fam) = ip_family::dial_family(&addr) {
                if counted_soft_family[fam.index()] {
                    continue;
                }
                counted_soft_family[fam.index()] = true;
            }
            if let Some(family) = self.ip_gate.note_dial_result(&addr, false, hard, now) {
                warn!(
                    family = family.label(),
                    addr = %addr,
                    hard_failure = hard,
                    "Direct dials over this IP family keep failing while the other family works; suppressing them (half-open single-probe in 15-30 min) and preferring /p2p-circuit relays"
                );
                purge_kad_family(swarm, family);
            }
        }
    }

    fn handle_connection_closed(
        &mut self,
        peer_id: PeerId,
        connection_id: ConnectionId,
        num_established: u32,
        swarm: &mut Swarm<BackditBehaviour>,
        placements: &mut PlacementRuntime,
        routes: &mut PlacementRoutes,
    ) {
        self.headroom.on_closed(connection_id);
        self.inbound_subnet_guard.on_closed(connection_id);
        if let Some(conns) = self.peer_conn_addrs.get(&peer_id)
            && let Some(closed) = conns.iter().find(|conn| conn.id == connection_id)
            && !closed.is_relayed
        {
            self.ip_gate.note_connection_closed(&closed.addr);
        }
        let was_relayed_only = if num_established == 0 {
            self.peer_conn_addrs.remove(&peer_id);
            self.relayed_only_since.remove(&peer_id).is_some()
        } else if let Some(conns) = self.peer_conn_addrs.get_mut(&peer_id) {
            conns.retain(|conn| conn.id != connection_id);
            if conns.is_empty() {
                self.peer_conn_addrs.remove(&peer_id);
                self.relayed_only_since.remove(&peer_id).is_some()
            } else {
                false
            }
        } else {
            false
        };
        if num_established == 0 {
            let already_backed_off = self.dcutr_failed_this_session.remove(&peer_id);
            if was_relayed_only && !already_backed_off {
                let backoff = routes.record_dcutr_failure(peer_id, Instant::now());
                info!(
                    peer_id = %peer_id,
                    backoff_secs = backoff.as_secs(),
                    "Relayed connection closed without direct upgrade; escalating circuit redial backoff"
                );
            }
        }
        if let Some(conns) = self.loopback_conns.get_mut(&peer_id) {
            conns.remove(&connection_id);
            if conns.is_empty() || num_established == 0 {
                self.loopback_conns.remove(&peer_id);
                self.loopback_peers.remove(&peer_id);
            }
        }
        if num_established == 0 {
            self.pow_verified_peers.remove(&peer_id);
            self.unverified_connected_at.remove(&peer_id);
            self.pending_inbound_streams
                .retain(|(p, _, _)| *p != peer_id);
            placements.disconnect(peer_id);
            let was_active_relay = self.relay_listeners.values().any(|p| *p == peer_id);
            if was_active_relay {
                let should_failover = !self.nat_hysteresis.is_bootstrap()
                    && self.nat_hysteresis.effective_status()
                        == crate::network::events::EffectiveNatStatus::Private;
                drop_stale_relay_and_failover(
                    swarm,
                    &mut self.headroom,
                    &mut self.relay_listeners,
                    &mut self.failed_relay_peers,
                    state_relay_policy!(self),
                    peer_id,
                    should_failover,
                );
            }
            self.relay_directory.forget(&peer_id);
            if !self.bootnode_peers.contains(&peer_id) {
                swarm.behaviour().keep_alive.unpin(&peer_id);
                swarm.behaviour_mut().autonat.remove_server(&peer_id);
            }
            self.headroom.remove_relay_reservation(&peer_id);
            if !was_active_relay
                && !self.nat_hysteresis.is_bootstrap()
                && self.nat_hysteresis.effective_status()
                    == crate::network::events::EffectiveNatStatus::Private
                && self.relay_listeners.is_empty()
            {
                try_reserve_relay(
                    swarm,
                    &mut self.headroom,
                    &mut self.relay_listeners,
                    &mut self.failed_relay_peers,
                    state_relay_policy!(self),
                );
            }
        }
    }

    fn handle_nat_or_upnp_event(
        &mut self,
        event: libp2p::swarm::SwarmEvent<BackditBehaviourEvent>,
        allow_auto_loopback: bool,
        swarm: &mut Swarm<BackditBehaviour>,
        routes: &mut PlacementRoutes,
    ) {
        let prev_nat = self.nat_hysteresis.effective_status();
        {
            let mut ctx = state_event_ctx!(self, allow_auto_loopback);
            if let libp2p::swarm::SwarmEvent::Behaviour(ev) = event {
                handle_swarm_event(swarm, libp2p::swarm::SwarmEvent::Behaviour(ev), &mut ctx);
            }
        }
        let new_nat = self.nat_hysteresis.effective_status();
        if new_nat != prev_nat {
            routes.clear_circuit_backoff();
        }
        if !self.nat_hysteresis.is_bootstrap()
            && new_nat == crate::network::events::EffectiveNatStatus::Private
        {
            if swarm.behaviour_mut().relay_server.set_public_enabled(false) {
                info!("Node is PRIVATE: disabled community Circuit Relay v2 server");
                let connected: Vec<PeerId> = swarm.connected_peers().copied().collect();
                swarm.behaviour_mut().identify.push(connected);
            }
            self.headroom.set_nat_private(true);
            try_reserve_relay(
                swarm,
                &mut self.headroom,
                &mut self.relay_listeners,
                &mut self.failed_relay_peers,
                state_relay_policy!(self),
            );
        } else if new_nat == crate::network::events::EffectiveNatStatus::Public {
            let relay_server_changed = swarm.behaviour_mut().relay_server.set_public_enabled(true);
            if relay_server_changed {
                info!(
                    "Node is PUBLIC: enabled signaling-only community Circuit Relay v2 server (60s / 128 KiB)"
                );
            }
            let circuits_evicted = super::setup::drop_all_relay_reservations(
                swarm,
                &mut self.headroom,
                &mut self.relay_listeners,
                &mut self.nat_hysteresis,
                &self.bootnode_peers,
            );
            if relay_server_changed || circuits_evicted {
                let connected: Vec<PeerId> = swarm.connected_peers().copied().collect();
                swarm.behaviour_mut().identify.push(connected);
            }
            self.headroom.set_nat_private(false);
        }
    }

    fn handle_dcutr_failure(
        &mut self,
        peer: PeerId,
        swarm: &mut Swarm<BackditBehaviour>,
        routes: &mut PlacementRoutes,
    ) {
        let backoff = routes.record_dcutr_failure(peer, Instant::now());
        self.dcutr_failed_this_session.insert(peer);
        let has_direct = self
            .peer_conn_addrs
            .get(&peer)
            .is_some_and(|conns| conns.iter().any(|conn| !conn.is_relayed));
        if !has_direct {
            let relayed_conns: Vec<ConnectionId> = self
                .peer_conn_addrs
                .get(&peer)
                .map(|conns| {
                    conns
                        .iter()
                        .filter(|conn| conn.is_relayed)
                        .map(|conn| conn.id)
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

    fn drain_ready_inbound_streams(&mut self, placements: &mut PlacementRuntime) {
        if !self.pending_inbound_streams.is_empty()
            && let Some(host) = &placements.host
        {
            let (ready, still_waiting): (Vec<_>, Vec<_>) =
                std::mem::take(&mut self.pending_inbound_streams)
                    .into_iter()
                    .partition(|(peer, _, _)| self.pow_verified_peers.contains(peer));
            self.pending_inbound_streams = still_waiting;
            for (peer, stream, _) in ready {
                if self.peer_is_allowed_for_placement(&peer) {
                    self.headroom.touch(peer, Instant::now());
                    let observed_addr = self
                        .peer_conn_addrs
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
