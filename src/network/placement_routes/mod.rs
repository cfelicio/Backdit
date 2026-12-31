//! Bounded peer-address discovery. Placement authorization remains account-pinned
//! in the client; routing never substitutes another peer for a stored host.
use std::{
    collections::{HashMap, HashSet},
    time::{Duration, Instant},
};

use libp2p::{
    Multiaddr, PeerId, Swarm,
    core::ConnectedPoint,
    identify, kad,
    multiaddr::Protocol,
    swarm::{
        ConnectionId, DialError, SwarmEvent,
        dial_opts::{DialOpts, PeerCondition},
    },
};
use tokio::sync::oneshot;

use super::{
    behaviour::{BackditBehaviour, BackditBehaviourEvent},
    error::NetworkError,
};

const MAX_FLIGHTS: usize = 32;
const MAX_WAITERS: usize = 256;
const MAX_PEER_WAITERS: usize = 16;
const MAX_CACHED_PEERS: usize = 256;
const MAX_ADDRESSES: usize = super::address_hygiene::MAX_PEER_ADDRESS_HINTS;
const MAX_DIAL_ADDRESSES: usize = 2 * MAX_ADDRESSES;
const MAX_ATTEMPTED_ADDRESSES: usize = 4 * MAX_ADDRESSES;
const MAX_ADDRESS_BYTES: usize = 512;
const FLIGHT_LIFETIME: Duration = Duration::from_secs(30);
const DIRECT_DEADLINE: Duration = Duration::from_millis(1000);
const DISCOVERY_DEADLINE: Duration = Duration::from_secs(15);
const REDIAL_DEADLINE: Duration = Duration::from_secs(5);
const NEGATIVE_LIFETIME: Duration = Duration::from_secs(30);

type Waiter = oneshot::Sender<Result<(), NetworkError>>;

#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct PlacementRouteStats {
    pub discovery_queries: u64,
    pub dial_attempts: u64,
    pub active_resolutions: usize,
    pub pending_dials: usize,
    pub cached_peers: usize,
    pub provider_records: usize,
}

#[derive(Clone, Copy)]
enum Stage {
    Dial {
        connection: ConnectionId,
        discovered: bool,
    },
    Discovery(kad::QueryId),
}
struct Flight {
    waiters: Vec<Waiter>,
    stage: Stage,
    deadline: Instant,
    expires: Instant,
    attempted: Vec<Multiaddr>,
    fresh_hints: Vec<Multiaddr>,
}
struct CachedRoute {
    addresses: Vec<Multiaddr>,
    used: Instant,
}

#[derive(Default)]
pub(crate) struct PlacementRoutes {
    flights: HashMap<PeerId, Flight>,
    routes: HashMap<PeerId, CachedRoute>,
    observed_endpoints: HashMap<PeerId, HashMap<ConnectionId, Multiaddr>>,
    /// Global direct addresses explicitly advertised by each peer in Identify `listen_addrs`.
    /// Used both to avoid persisting ephemeral/unadvertised NAT pinholes from DCUtR connections
    /// and to detect genuinely *new* global direct addresses before resetting `CircuitDialBackoff`.
    advertised_global_direct: HashMap<PeerId, HashSet<Multiaddr>>,
    negative: HashMap<PeerId, Instant>,
    /// Shared dial policy (per-peer DCUtR/circuit backoff, direct-dial backoff, self-relay &
    /// cross-family incompatibility), also enforced at `DialPolicyGuardTransport`.
    dial_policy: std::sync::Arc<super::relay_addr::DialPolicy>,
    // Dropping a waiter cannot cancel one particular Swarm dial. Keep its
    // admission until the connection event, including after flight cancellation.
    pending_dials: HashSet<ConnectionId>,
    discovery_queries: u64,
    dial_attempts: u64,
}

impl PlacementRoutes {
    pub(crate) fn with_dial_policy(
        dial_policy: std::sync::Arc<super::relay_addr::DialPolicy>,
    ) -> Self {
        Self {
            dial_policy,
            ..Self::default()
        }
    }

    pub(crate) fn record_dcutr_failure(&mut self, peer: PeerId, now: Instant) -> Duration {
        self.dial_policy.record_dcutr_failure(peer, now)
    }

    pub(crate) fn clear_circuit_backoff(&mut self) {
        self.dial_policy.clear_all();
    }
    pub(crate) fn stats(&self, provider_records: usize) -> PlacementRouteStats {
        PlacementRouteStats {
            discovery_queries: self.discovery_queries,
            dial_attempts: self.dial_attempts,
            active_resolutions: self.flights.len(),
            pending_dials: self.pending_dials.len(),
            cached_peers: self.routes.len(),
            provider_records,
        }
    }

    pub(crate) fn addresses(&self, peer: PeerId) -> Vec<String> {
        self.routes
            .get(&peer)
            .map(|route| route.addresses.iter().map(ToString::to_string).collect())
            .unwrap_or_default()
    }

    pub(crate) fn addresses_batch(&self, peers: &[PeerId]) -> HashMap<PeerId, Vec<String>> {
        let mut out = HashMap::with_capacity(peers.len());
        for &peer in peers {
            if out.contains_key(&peer) {
                continue;
            }
            if let Some(route) = self.routes.get(&peer) {
                out.insert(
                    peer,
                    route.addresses.iter().map(ToString::to_string).collect(),
                );
            }
        }
        out
    }

    pub(crate) fn observed_endpoints_batch(
        &self,
        peers: &[PeerId],
    ) -> HashMap<PeerId, Vec<String>> {
        let mut out = HashMap::with_capacity(peers.len());
        for &peer in peers {
            if out.contains_key(&peer) {
                continue;
            }
            if let Some(conns) = self.observed_endpoints.get(&peer) {
                let mut addrs: Vec<String> = conns.values().map(ToString::to_string).collect();
                addrs.sort();
                addrs.dedup();
                if !addrs.is_empty() {
                    out.insert(peer, addrs);
                }
            }
        }
        out
    }

    fn record_observed_endpoint(
        &mut self,
        peer: PeerId,
        connection_id: ConnectionId,
        remote_addr: Multiaddr,
    ) {
        if self.observed_endpoints.len() >= 2_048 && !self.observed_endpoints.contains_key(&peer) {
            return;
        }
        let entry = self.observed_endpoints.entry(peer).or_default();
        if entry.len() < 16 || entry.contains_key(&connection_id) {
            entry.insert(connection_id, remote_addr);
        }
    }

    fn remove_observed_endpoint(
        &mut self,
        peer: PeerId,
        connection_id: ConnectionId,
        num_established: u32,
    ) {
        if num_established == 0 {
            self.observed_endpoints.remove(&peer);
            return;
        }
        let remove_peer = if let Some(entry) = self.observed_endpoints.get_mut(&peer) {
            entry.remove(&connection_id);
            entry.is_empty()
        } else {
            false
        };
        if remove_peer {
            self.observed_endpoints.remove(&peer);
        }
    }

    pub(crate) fn has_active_flight(&self, peer: &PeerId) -> bool {
        self.flights.contains_key(peer)
    }

    /// Remember the most recent usable observation of this exact transport peer.
    pub(crate) fn remember_route(&mut self, peer: PeerId, address: &Multiaddr) {
        if let Some(local) = self.dial_policy.local_peer()
            && super::relay_addr::is_self_relay_circuit(address, &local)
        {
            return;
        }
        self.cache_address(peer, address, true);
    }

    fn is_advertised_global_direct(&self, peer: &PeerId, addr: &Multiaddr) -> bool {
        let canonical = super::address_hygiene::strip_trailing_p2p(addr);
        self.advertised_global_direct
            .get(peer)
            .is_some_and(|set| set.contains(&canonical))
    }

    fn cache_address(&mut self, peer: PeerId, address: &Multiaddr, recent: bool) {
        let Some(address) = sanitize(peer, address) else {
            return;
        };
        if !self.routes.contains_key(&peer)
            && self.routes.len() >= MAX_CACHED_PEERS
            && let Some(oldest) = self
                .routes
                .iter()
                .min_by_key(|(_, route)| route.used)
                .map(|(peer, _)| *peer)
        {
            self.routes.remove(&oldest);
        }
        let route = self.routes.entry(peer).or_insert_with(|| CachedRoute {
            addresses: Vec::new(),
            used: Instant::now(),
        });
        route.used = Instant::now();
        if let Some(index) = route
            .addresses
            .iter()
            .position(|candidate| candidate == &address)
        {
            if !recent {
                return;
            }
            route.addresses.remove(index);
        }
        if recent {
            route.addresses.insert(0, address);
        } else if route.addresses.len() < MAX_ADDRESSES {
            route.addresses.push(address);
        }
        route.addresses = super::address_hygiene::prioritize_and_bound_multiaddrs(
            std::mem::take(&mut route.addresses),
            MAX_ADDRESSES,
            recent,
        );
    }

    pub(crate) fn connect(
        &mut self,
        swarm: &mut Swarm<BackditBehaviour>,
        peer: PeerId,
        hints: Vec<String>,
        response: Waiter,
    ) {
        if response.is_closed() {
            return;
        }
        if hints.len() > MAX_ADDRESSES || hints.iter().any(|hint| hint.len() > MAX_ADDRESS_BYTES) {
            let _ = response.send(Err(NetworkError::Protocol(
                "Placement route hints exceed bounds".into(),
            )));
            return;
        }
        if swarm.is_connected(&peer) {
            let _ = response.send(Ok(()));
            return;
        }
        self.prune_waiters();
        if self
            .flights
            .values()
            .map(|flight| flight.waiters.len())
            .sum::<usize>()
            >= MAX_WAITERS
        {
            let _ = response.send(Err(NetworkError::ResourceUnavailable));
            return;
        }
        let hints = parsed_hints(peer, &hints);
        if let Some(flight) = self.flights.get_mut(&peer) {
            if flight.waiters.len() >= MAX_PEER_WAITERS {
                let _ = response.send(Err(NetworkError::ResourceUnavailable));
            } else {
                flight.waiters.push(response);
                for address in &hints {
                    if !flight.attempted.contains(address)
                        && !flight.fresh_hints.contains(address)
                        && flight.fresh_hints.len() < MAX_ADDRESSES
                        && flight.attempted.len() + flight.fresh_hints.len()
                            < MAX_ATTEMPTED_ADDRESSES
                    {
                        flight.fresh_hints.push(address.clone());
                    }
                }
                let discovering = matches!(flight.stage, Stage::Discovery(_));
                for address in hints.iter().rev() {
                    self.remember_route(peer, address);
                }
                if discovering {
                    self.retry_hints(swarm, peer);
                }
            }
            return;
        }
        let now = Instant::now();
        let refreshed = hints.iter().any(|address| {
            self.routes
                .get(&peer)
                .is_none_or(|route| !route.addresses.contains(address))
        });
        if !refreshed
            && self
                .negative
                .get(&peer)
                .is_some_and(|expires| *expires > now)
        {
            let _ = response.send(Err(unreachable("Recent peer discovery failed")));
            return;
        }
        self.negative.remove(&peer);
        if self.flights.len() >= MAX_FLIGHTS {
            let _ = response.send(Err(NetworkError::ResourceUnavailable));
            return;
        }
        let expires = now + FLIGHT_LIFETIME;
        // Include both sets even when the cache is full. A newly persisted
        // reachable hint must not be lost behind sixteen stale observations.
        let cached = self.route_addresses(peer);
        let mut addresses = Vec::with_capacity(MAX_DIAL_ADDRESSES);
        // Interleave the two sources so the transport's bounded concurrent dial
        // window tries a refreshed caller hint even behind a full stale cache.
        for index in 0..MAX_ADDRESSES {
            for address in [cached.get(index), hints.get(index)].into_iter().flatten() {
                if !addresses.contains(address) {
                    addresses.push(address.clone());
                }
            }
        }
        for address in hints.iter().rev() {
            self.remember_route(peer, address);
        }
        let attempted = addresses.clone();
        let stage = if addresses.is_empty() {
            Stage::Discovery(self.discover(swarm, peer))
        } else {
            match self.dial(swarm, peer, addresses) {
                Ok(connection) => Stage::Dial {
                    connection,
                    discovered: false,
                },
                Err(NetworkError::ResourceUnavailable) => {
                    let _ = response.send(Err(NetworkError::ResourceUnavailable));
                    return;
                }
                Err(_) => Stage::Discovery(self.discover(swarm, peer)),
            }
        };
        let deadline = now
            + match &stage {
                Stage::Dial { .. } => DIRECT_DEADLINE,
                Stage::Discovery(_) => DISCOVERY_DEADLINE,
            };
        self.flights.insert(
            peer,
            Flight {
                waiters: vec![response],
                stage,
                deadline,
                expires,
                attempted,
                fresh_hints: Vec::new(),
            },
        );
    }

    fn route_addresses(&mut self, peer: PeerId) -> Vec<Multiaddr> {
        self.routes
            .get_mut(&peer)
            .map(|route| {
                route.used = Instant::now();
                route.addresses.clone()
            })
            .unwrap_or_default()
    }

    fn dial(
        &mut self,
        swarm: &mut Swarm<BackditBehaviour>,
        peer: PeerId,
        addresses: Vec<Multiaddr>,
    ) -> Result<ConnectionId, NetworkError> {
        if self.pending_dials.len() >= MAX_FLIGHTS {
            return Err(NetworkError::ResourceUnavailable);
        }
        // Skip global addresses of an IP family this host cannot route (or that keeps failing
        // while the other family works): they only burn the full transport dial timeout.
        // /p2p-circuit addresses are judged by their relay hop, never the destination family.
        let now = Instant::now();
        let ip_gate = super::ip_family::global();
        self.dial_policy.note_peer_addrs(peer, &addresses);
        let skip_circuit = self.dial_policy.is_circuit_blocked(&peer, now);
        let local_peer = self.dial_policy.local_peer();
        let mut addresses = ip_gate.filter_dial_addrs(addresses, now).addrs;
        addresses.retain(|a| {
            if let Some(local) = local_peer
                && super::relay_addr::is_self_relay_circuit(a, &local)
            {
                return false;
            }
            let is_circuit = a
                .iter()
                .any(|p| p == libp2p::multiaddr::Protocol::P2pCircuit);
            if is_circuit {
                !skip_circuit && !self.dial_policy.should_block_dial(a, now)
            } else {
                !self
                    .dial_policy
                    .is_direct_dial_blocked(Some(&peer), Some(a), now)
                    && !self.dial_policy.should_block_dial(a, now)
            }
        });
        if addresses.is_empty() {
            tracing::trace!(
                peer = %peer,
                "Skipping dial (all candidate addresses blocked by DialPolicy)"
            );
            return Err(NetworkError::PeerUnreachable(
                "All candidate addresses blocked by DialPolicy".into(),
            ));
        }
        // Deduplicate /p2p-circuit addresses to at most 1 canonical circuit per relay so Swarm
        // never opens 5 parallel circuits through the same relay.
        let addresses = super::relay_addr::deduplicate_circuit_addrs(addresses, ip_gate, now);
        if addresses.is_empty() {
            return Err(NetworkError::PeerUnreachable(
                "No usable addresses remain after circuit deduplication".into(),
            ));
        }
        let options = DialOpts::peer_id(peer)
            // An independently active dial may succeed for these waiters too.
            // Do not reject just because a behaviour already began dialing.
            .condition(PeerCondition::Disconnected)
            .addresses(addresses)
            .build();
        let connection = options.connection_id();
        self.dial_attempts = self.dial_attempts.saturating_add(1);
        match swarm.dial(options) {
            Ok(()) => {
                self.pending_dials.insert(connection);
            }
            Err(DialError::DialPeerConditionFalse(_)) => {}
            Err(error) => return Err(NetworkError::Dial(error.to_string())),
        }
        Ok(connection)
    }

    fn discover(&mut self, swarm: &mut Swarm<BackditBehaviour>, peer: PeerId) -> kad::QueryId {
        self.discovery_queries = self.discovery_queries.saturating_add(1);
        swarm
            .behaviour_mut()
            .kademlia
            .get_closest_peers(peer.to_bytes())
    }

    pub(crate) fn event(
        &mut self,
        swarm: &mut Swarm<BackditBehaviour>,
        event: &SwarmEvent<BackditBehaviourEvent>,
        allowed: impl Fn(&PeerId) -> bool,
    ) {
        match event {
            SwarmEvent::ConnectionEstablished {
                peer_id,
                endpoint,
                connection_id,
                ..
            } => {
                self.pending_dials.remove(connection_id);
                if !allowed(peer_id) {
                    self.finish(
                        swarm,
                        *peer_id,
                        Err(NetworkError::PlacementAuthenticationFailed),
                        false,
                    );
                    return;
                }
                let remote_addr = endpoint.get_remote_address();
                self.record_observed_endpoint(*peer_id, *connection_id, remote_addr.clone());
                let is_relayed = endpoint.is_relayed()
                    || remote_addr
                        .iter()
                        .any(|p| p == libp2p::multiaddr::Protocol::P2pCircuit);
                // Only a *direct* (non-relayed) connection proves direct reachability and clears
                // DirectDialBackoff and CircuitDialBackoff. Relayed connections must never reset
                // either backoff so inbound/outbound relay chatter does not wipe backoff for
                // unreachable NAT peers.
                if !is_relayed {
                    self.dial_policy.clear_direct_backoff_peer(peer_id);
                    self.dial_policy.clear_direct_backoff_addr(remote_addr);
                    self.dial_policy.clear_circuit_backoff(peer_id);
                }
                if let ConnectedPoint::Dialer { address, .. } = endpoint {
                    // Only cache a global direct connection endpoint if the peer explicitly
                    // advertised it in Identify `listen_addrs`. Unadvertised NAT/DCUtR pinholes
                    // (e.g. `:1056`, `50.64.38.216:9010` on a PRIVATE peer) stay ephemeral for
                    // this live connection only. Non-global loopback/private endpoints (local
                    // tests) remain cacheable.
                    let is_global_direct = !is_relayed
                        && super::address_hygiene::is_direct_routable_external_addr(address);
                    if !is_global_direct || self.is_advertised_global_direct(peer_id, address) {
                        self.remember_route(*peer_id, address);
                    }
                }
                self.negative.remove(peer_id);
                self.finish(swarm, *peer_id, Ok(()), false);
            }
            SwarmEvent::ConnectionClosed {
                peer_id,
                connection_id,
                num_established,
                ..
            } => {
                self.remove_observed_endpoint(*peer_id, *connection_id, *num_established);
            }
            SwarmEvent::OutgoingConnectionError {
                peer_id: Some(peer),
                connection_id,
                error,
                ..
            } => {
                self.pending_dials.remove(connection_id);
                // A condition refusal does not establish that the peer is
                // unreachable: another admitted dial can still connect it.
                if matches!(error, DialError::DialPeerConditionFalse(_)) {
                    return;
                }
                if self.flights.get(peer).is_some_and(|flight| {
                    matches!(flight.stage,
                    Stage::Dial { connection, .. } if connection == *connection_id)
                }) {
                    self.dial_failed(swarm, *peer);
                }
            }
            SwarmEvent::Behaviour(BackditBehaviourEvent::Identify(identify::Event::Received {
                peer_id,
                info,
                ..
            })) => {
                if allowed(peer_id) {
                    let now = Instant::now();
                    let ip_gate = super::ip_family::global();
                    let local_peer = self.dial_policy.local_peer();
                    let clean_addrs: Vec<Multiaddr> = info
                        .listen_addrs
                        .iter()
                        .filter(|addr| {
                            !super::address_hygiene::is_ephemeral_nat_udp_addr(addr)
                                && local_peer.is_none_or(|local| {
                                    !super::relay_addr::is_self_relay_circuit(addr, &local)
                                })
                        })
                        .cloned()
                        .collect();

                    // Track global direct addresses explicitly advertised by this peer in Identify
                    // and detect genuinely *new* global direct addresses (Guardrail #2: unchanged
                    // addresses or non-global LAN/RFC1918 addresses never re-trigger `clear_peer`).
                    let incoming_global_direct: HashSet<Multiaddr> = clean_addrs
                        .iter()
                        .filter(|addr| {
                            super::address_hygiene::is_direct_routable_external_addr(addr)
                        })
                        .map(super::address_hygiene::strip_trailing_p2p)
                        .collect();
                    let had_new_routable_global_direct = {
                        let prev = self.advertised_global_direct.get(peer_id);
                        incoming_global_direct.iter().any(|addr| {
                            ip_gate.allows_addr(addr, now)
                                && prev.is_none_or(|seen| !seen.contains(addr))
                        })
                    };
                    if incoming_global_direct.is_empty() {
                        self.advertised_global_direct.remove(peer_id);
                    } else if self.advertised_global_direct.len() < 2_048
                        || self.advertised_global_direct.contains_key(peer_id)
                    {
                        self.advertised_global_direct
                            .insert(*peer_id, incoming_global_direct);
                    }
                    // A genuinely new routable global direct address warrants trying a direct dial,
                    // so clear DirectDialBackoff only. CircuitDialBackoff is cleared ONLY once a
                    // direct connection actually establishes, never from Identify refreshes.
                    if had_new_routable_global_direct {
                        self.dial_policy.clear_direct_backoff_peer(peer_id);
                    }

                    // Prune previously cached global direct or circuit addresses that disappeared
                    // from a non-empty Identify update (e.g. PUBLIC -> PRIVATE or relay migration).
                    if !clean_addrs.is_empty() {
                        let current_canonical: HashSet<Multiaddr> = clean_addrs
                            .iter()
                            .map(super::address_hygiene::strip_trailing_p2p)
                            .collect();
                        if let Some(route) = self.routes.get_mut(peer_id) {
                            route.addresses.retain(|cached| {
                                let is_circuit = cached
                                    .iter()
                                    .any(|p| p == libp2p::multiaddr::Protocol::P2pCircuit);
                                let is_global =
                                    super::address_hygiene::is_routable_external_addr(cached);
                                if !is_circuit && !is_global {
                                    return true;
                                }
                                current_canonical
                                    .contains(&super::address_hygiene::strip_trailing_p2p(cached))
                            });
                        }
                    }

                    let filtered: Vec<Multiaddr> = clean_addrs
                        .iter()
                        .filter(|addr| ip_gate.allows_addr(addr, now))
                        .cloned()
                        .collect();
                    let deduped =
                        super::relay_addr::deduplicate_circuit_addrs(filtered, ip_gate, now);
                    let bounded = super::address_hygiene::prioritize_and_bound_multiaddrs(
                        deduped,
                        MAX_ADDRESSES,
                        false,
                    );
                    self.dial_policy.note_peer_addrs(*peer_id, &clean_addrs);
                    for address in bounded.iter().rev() {
                        self.remember_route(*peer_id, address);
                    }
                }
            }
            SwarmEvent::Behaviour(BackditBehaviourEvent::Kademlia(
                kad::Event::OutboundQueryProgressed {
                    id,
                    result: kad::QueryResult::GetClosestPeers(result),
                    ..
                },
            )) => {
                let Some(peer) = self.flights.iter().find_map(|(peer, flight)| {
                    matches!(flight.stage, Stage::Discovery(query) if query == *id).then_some(*peer)
                }) else {
                    return;
                };
                self.prune_waiters();
                if self
                    .flights
                    .get(&peer)
                    .is_some_and(|flight| flight.waiters.is_empty())
                {
                    self.finish(swarm, peer, Err(NetworkError::ChannelClosed), false);
                    return;
                }
                if self.flights.get(&peer).is_some_and(|flight| {
                    flight.deadline <= Instant::now() || flight.expires <= Instant::now()
                }) {
                    self.finish(
                        swarm,
                        peer,
                        Err(unreachable("Peer discovery deadline exceeded")),
                        true,
                    );
                    return;
                }
                if !allowed(&peer) {
                    self.finish(
                        swarm,
                        peer,
                        Err(NetworkError::PlacementAuthenticationFailed),
                        false,
                    );
                    return;
                }
                let peers = match result {
                    Ok(result) => &result.peers,
                    Err(kad::GetClosestPeersError::Timeout { peers, .. }) => peers,
                };
                let addresses = exact_peer_addresses(peer, peers);
                if addresses.is_empty() {
                    self.finish(
                        swarm,
                        peer,
                        Err(unreachable("Peer discovery found no target address")),
                        true,
                    );
                    return;
                }
                for address in addresses.iter().rev() {
                    self.remember_route(peer, address);
                }
                if let Some(mut flight) = self.flights.remove(&peer) {
                    finish_query(swarm, &flight.stage);
                    match self.dial(swarm, peer, addresses) {
                        Ok(connection) => {
                            flight.stage = Stage::Dial {
                                connection,
                                discovered: true,
                            };
                            flight.deadline =
                                (Instant::now() + REDIAL_DEADLINE).min(flight.expires);
                            self.flights.insert(peer, flight);
                        }
                        Err(error) => {
                            let negative = !matches!(error, NetworkError::ResourceUnavailable);
                            self.flights.insert(peer, flight);
                            self.finish(swarm, peer, Err(error), negative);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn dial_failed(&mut self, swarm: &mut Swarm<BackditBehaviour>, peer: PeerId) {
        if self.retry_hints(swarm, peer) {
            return;
        }
        let Some(mut flight) = self.flights.remove(&peer) else {
            return;
        };
        flight.waiters.retain(|waiter| !waiter.is_closed());
        if flight.waiters.is_empty() {
            finish_query(swarm, &flight.stage);
            return;
        }
        if matches!(
            flight.stage,
            Stage::Dial {
                discovered: false,
                ..
            }
        ) && Instant::now() < flight.expires
        {
            flight.stage = Stage::Discovery(self.discover(swarm, peer));
            flight.deadline = (Instant::now() + DISCOVERY_DEADLINE).min(flight.expires);
            self.flights.insert(peer, flight);
        } else {
            self.flights.insert(peer, flight);
            self.finish(
                swarm,
                peer,
                Err(unreachable("Discovered peer dial failed")),
                true,
            );
        }
    }

    fn retry_hints(&mut self, swarm: &mut Swarm<BackditBehaviour>, peer: PeerId) -> bool {
        if !self.flights.get(&peer).is_some_and(|flight| {
            !flight.fresh_hints.is_empty()
                && Instant::now() < flight.expires
                && flight.waiters.iter().any(|waiter| !waiter.is_closed())
        }) {
            return false;
        }
        let Some(mut flight) = self.flights.remove(&peer) else {
            return false;
        };
        let discovered = !matches!(
            flight.stage,
            Stage::Dial {
                discovered: false,
                ..
            }
        );
        finish_query(swarm, &flight.stage);
        let addresses = std::mem::take(&mut flight.fresh_hints);
        flight.attempted.extend(addresses.iter().cloned());
        match self.dial(swarm, peer, addresses) {
            Ok(connection) => {
                flight.stage = Stage::Dial {
                    connection,
                    discovered,
                };
                flight.deadline = (Instant::now() + DIRECT_DEADLINE).min(flight.expires);
                self.flights.insert(peer, flight);
            }
            Err(NetworkError::ResourceUnavailable) => {
                self.flights.insert(peer, flight);
                self.finish(swarm, peer, Err(NetworkError::ResourceUnavailable), false);
            }
            Err(error) if discovered => {
                self.flights.insert(peer, flight);
                self.finish(swarm, peer, Err(error), true);
            }
            Err(_) => {
                flight.stage = Stage::Discovery(self.discover(swarm, peer));
                flight.deadline = (Instant::now() + DISCOVERY_DEADLINE).min(flight.expires);
                self.flights.insert(peer, flight);
            }
        }
        true
    }

    fn prune_waiters(&mut self) {
        for flight in self.flights.values_mut() {
            flight.waiters.retain(|waiter| !waiter.is_closed());
        }
    }

    pub(crate) fn tick(&mut self, swarm: &mut Swarm<BackditBehaviour>) {
        let now = Instant::now();
        self.negative.retain(|_, expires| *expires > now);
        self.prune_waiters();
        let expired: Vec<_> = self
            .flights
            .iter()
            .filter_map(|(peer, flight)| {
                (flight.waiters.is_empty() || flight.deadline <= now || flight.expires <= now)
                    .then_some(*peer)
            })
            .collect();
        for peer in expired {
            let Some(flight) = self.flights.get(&peer) else {
                continue;
            };
            if flight.waiters.is_empty() {
                self.finish(swarm, peer, Err(NetworkError::ChannelClosed), false);
            } else if flight.expires > now
                && matches!(
                    flight.stage,
                    Stage::Dial {
                        discovered: false,
                        ..
                    }
                )
            {
                self.dial_failed(swarm, peer);
            } else {
                self.finish(
                    swarm,
                    peer,
                    Err(unreachable("Peer resolution deadline exceeded")),
                    true,
                );
            }
        }
    }

    fn finish(
        &mut self,
        swarm: &mut Swarm<BackditBehaviour>,
        peer: PeerId,
        result: Result<(), NetworkError>,
        negative: bool,
    ) {
        let Some(flight) = self.flights.remove(&peer) else {
            return;
        };
        finish_query(swarm, &flight.stage);
        if negative {
            if !self.negative.contains_key(&peer)
                && self.negative.len() >= MAX_CACHED_PEERS
                && let Some(oldest) = self
                    .negative
                    .iter()
                    .min_by_key(|(_, expires)| **expires)
                    .map(|(peer, _)| *peer)
            {
                self.negative.remove(&oldest);
            }
            self.negative
                .insert(peer, Instant::now() + NEGATIVE_LIFETIME);
        }
        for waiter in flight.waiters {
            let _ = waiter.send(result.clone());
        }
    }
}

fn finish_query(swarm: &mut Swarm<BackditBehaviour>, stage: &Stage) {
    if let Stage::Discovery(id) = stage
        && let Some(mut query) = swarm.behaviour_mut().kademlia.query_mut(id)
    {
        query.finish();
    }
}

fn unreachable(message: &str) -> NetworkError {
    NetworkError::PeerUnreachable(message.into())
}

fn parsed_hints(peer: PeerId, hints: &[String]) -> Vec<Multiaddr> {
    let mut addresses = Vec::new();
    for hint in hints {
        if let Ok(address) = hint.parse()
            && let Some(address) = sanitize(peer, &address)
            && !addresses.contains(&address)
        {
            addresses.push(address);
        }
    }
    super::address_hygiene::prioritize_and_bound_multiaddrs(addresses, MAX_ADDRESSES, false)
}

fn exact_peer_addresses(peer: PeerId, peers: &[kad::PeerInfo]) -> Vec<Multiaddr> {
    let mut addresses = Vec::new();
    for address in peers
        .iter()
        .filter(|info| info.peer_id == peer)
        .flat_map(|info| &info.addrs)
    {
        if let Some(address) = sanitize(peer, address)
            && !addresses.contains(&address)
        {
            addresses.push(address);
        }
    }
    super::address_hygiene::prioritize_and_bound_multiaddrs(addresses, MAX_ADDRESSES, false)
}

fn sanitize(peer: PeerId, address: &Multiaddr) -> Option<Multiaddr> {
    if !super::address_hygiene::is_dialable_addr_with_policy(address, true)
        || super::address_hygiene::is_ephemeral_nat_udp_addr(address)
    {
        return None;
    }
    let mut address = address.clone();
    match address.iter().last() {
        Some(Protocol::P2p(target)) if target != peer => return None,
        Some(Protocol::P2p(_)) => {}
        _ => address.push(Protocol::P2p(peer)),
    }
    (address.len() <= MAX_ADDRESS_BYTES && address.to_string().len() <= MAX_ADDRESS_BYTES)
        .then_some(address)
}

#[cfg(test)]
mod tests;
