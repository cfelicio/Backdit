//! Small utility `NetworkBehaviour`s composed into [`super::BackditBehaviour`].

// `libp2p::core::util::unreachable` is the idiomatic way to discharge `Infallible` events.
#![allow(unreachable_code)]

use std::collections::{HashMap, HashSet, VecDeque};
use std::convert::Infallible;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Instant;

use libp2p::core::transport::ListenerId;
use libp2p::core::upgrade::DeniedUpgrade;
use libp2p::core::{Endpoint, Multiaddr, transport::PortUse};
use libp2p::multiaddr::Protocol;
use libp2p::swarm::derive_prelude::Either;
use libp2p::swarm::handler::{
    ConnectionEvent, FullyNegotiatedInbound, FullyNegotiatedOutbound, ListenUpgradeError,
};
use libp2p::swarm::{
    CloseConnection, ConnectionDenied, ConnectionHandler, ConnectionHandlerEvent, ConnectionId,
    FromSwarm, NetworkBehaviour, NotifyHandler, SubstreamProtocol, THandler, THandlerInEvent,
    THandlerOutEvent, ToSwarm,
};
use libp2p::{PeerId, autonat, identify};

use super::address_hygiene::{
    is_direct_routable_external_addr, is_ephemeral_nat_udp_addr, is_valid_autonat_candidate,
    strip_trailing_p2p,
};
use super::ip_family;
use super::relay_addr::{circuit_addr_rank, relay_peer_id};

const MAX_QUEUED_CANDIDATES: usize = 64;
/// Upstream `libp2p-autonat` v1 uses a hardcoded 1024-byte protobuf frame for `DialRequest`.
/// Bounding candidate addresses fed into v1 prevents `UnexpectedEof` -> `NoServer` storms.
const MAX_AUTONAT_V1_CANDIDATES: usize = 6;

fn is_circuit_addr(addr: &Multiaddr) -> bool {
    addr.iter().any(|p| p == Protocol::P2pCircuit)
}

fn addr_matches_listen_port(addr: &Multiaddr, listen_port: u16) -> bool {
    if listen_port == 0 {
        return true;
    }
    let mut saw_port = false;
    for proto in addr.iter() {
        match proto {
            Protocol::Tcp(p) | Protocol::Udp(p) => {
                saw_port = true;
                if p != listen_port {
                    return false;
                }
            }
            _ => {}
        }
    }
    saw_port
}

/// Injects raw external-address *candidates* into the swarm.
///
/// `libp2p-identify` rewrites the observed port of a QUIC/TCP address to our listen port
/// (`_address_translation`) before reporting it, and `libp2p-dcutr` only learns hole-punch
/// candidates from `NewExternalAddrCandidate`. Behind a Cone NAT that remaps the source port
/// (e.g. `1024`), the translated `:9010` candidate is useless for hole punching, so the raw
/// NAT-mapped observed address is queued here and re-published to every behaviour.
///
/// Because `libp2p-dcutr` retains every `NewExternalAddrCandidate` in an internal 20-entry LRU
/// without expiring old entries, `push_ephemeral` emits at most **1** ephemeral NAT-mapped UDP
/// port per observed global IP (and at most 2 distinct IPs total, e.g. IPv4 + IPv6). Cone NATs
/// report the same port across all peers so 1 per IP is exact; Symmetric NATs randomize ports per
/// peer and cannot hole-punch to stale ports anyway, so suppressing subsequent ports for the
/// same IP prevents 5+ port accumulation and multi-port dial storms.
#[derive(Default)]
pub struct CandidateInjector {
    queue: VecDeque<Multiaddr>,
    /// Emitted ephemeral NAT-mapped UDP endpoint per global IP (max 1 per IP, max 2 IPs total).
    ephemeral_by_ip: VecDeque<(std::net::IpAddr, Multiaddr)>,
    waker: Option<Waker>,
}

const MAX_EPHEMERAL_IPS: usize = 2;

impl CandidateInjector {
    pub fn push(&mut self, addr: Multiaddr) {
        // Never inject /p2p-circuit or bare /p2p/<id> addresses as external candidates.
        if !is_direct_routable_external_addr(&addr) {
            return;
        }
        if self.queue.len() >= MAX_QUEUED_CANDIDATES || self.queue.contains(&addr) {
            return;
        }
        self.queue.push_back(addr);
        if let Some(waker) = self.waker.take() {
            waker.wake();
        }
    }

    /// Queues an ephemeral NAT-mapped UDP endpoint for DCUtR hole-punching, emitting at most
    /// **1** ephemeral port per observed global IP (and at most 2 distinct IPs total) so
    /// Symmetric/port-randomizing NATs never accumulate 5+ stale UDP ports in `libp2p-dcutr`.
    pub fn push_ephemeral(&mut self, addr: Multiaddr) {
        let Some(ip) = super::address_hygiene::extract_global_ip(&addr) else {
            return;
        };
        if !is_direct_routable_external_addr(&addr) {
            return;
        }
        if self
            .ephemeral_by_ip
            .iter()
            .any(|(existing_ip, _)| *existing_ip == ip)
        {
            // Already emitted an ephemeral port for this IP: either duplicate (Cone NAT) or a
            // different per-peer port (Symmetric NAT, where accumulating more ports only amplifies
            // unreachable dials).
            return;
        }
        if self.ephemeral_by_ip.len() >= MAX_EPHEMERAL_IPS {
            self.ephemeral_by_ip.pop_front();
        }
        self.ephemeral_by_ip.push_back((ip, addr.clone()));
        self.push(addr);
    }
}

impl NetworkBehaviour for CandidateInjector {
    type ConnectionHandler = libp2p::swarm::dummy::ConnectionHandler;
    type ToSwarm = Infallible;

    fn handle_established_inbound_connection(
        &mut self,
        _: ConnectionId,
        _: PeerId,
        _: &Multiaddr,
        _: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        Ok(libp2p::swarm::dummy::ConnectionHandler)
    }

    fn handle_established_outbound_connection(
        &mut self,
        _: ConnectionId,
        _: PeerId,
        _: &Multiaddr,
        _: Endpoint,
        _: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        Ok(libp2p::swarm::dummy::ConnectionHandler)
    }

    fn on_swarm_event(&mut self, _: FromSwarm) {}

    fn on_connection_handler_event(
        &mut self,
        _: PeerId,
        _: ConnectionId,
        event: THandlerOutEvent<Self>,
    ) {
        libp2p::core::util::unreachable(event)
    }

    fn poll(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        if let Some(addr) = self.queue.pop_front() {
            return Poll::Ready(ToSwarm::NewExternalAddrCandidate(addr));
        }
        self.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

/// Keeps connections to pinned peers (bootnodes, relays holding our reservation) open.
///
/// In modern `rust-libp2p` neither `ping` nor Kademlia/Identify keep an otherwise idle connection
/// alive; the swarm closes it with `KeepAliveTimeout` after `idle_connection_timeout`. Pinned
/// peers never count as idle, so bootnode/relay connections do not flap every few minutes.
#[derive(Clone, Default)]
pub struct PinnedKeepAlive {
    pinned: Arc<Mutex<HashSet<PeerId>>>,
    dial_policy: Arc<crate::network::relay_addr::DialPolicy>,
}

impl PinnedKeepAlive {
    pub fn with_dial_policy(dial_policy: Arc<crate::network::relay_addr::DialPolicy>) -> Self {
        Self {
            pinned: Arc::new(Mutex::new(HashSet::new())),
            dial_policy,
        }
    }

    pub fn dial_policy(&self) -> &Arc<crate::network::relay_addr::DialPolicy> {
        &self.dial_policy
    }

    fn set(&self) -> std::sync::MutexGuard<'_, HashSet<PeerId>> {
        self.pinned.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn pin(&self, peer: PeerId) {
        self.set().insert(peer);
    }

    pub fn unpin(&self, peer: &PeerId) {
        self.set().remove(peer);
    }

    pub fn is_pinned(&self, peer: &PeerId) -> bool {
        self.set().contains(peer)
    }
}

pub struct PinnedKeepAliveHandler {
    peer: PeerId,
    keep_alive: PinnedKeepAlive,
}

impl NetworkBehaviour for PinnedKeepAlive {
    type ConnectionHandler = PinnedKeepAliveHandler;
    type ToSwarm = Infallible;

    fn handle_established_inbound_connection(
        &mut self,
        _: ConnectionId,
        peer: PeerId,
        _: &Multiaddr,
        _: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        Ok(PinnedKeepAliveHandler {
            peer,
            keep_alive: self.clone(),
        })
    }

    fn handle_established_outbound_connection(
        &mut self,
        _: ConnectionId,
        peer: PeerId,
        _: &Multiaddr,
        _: Endpoint,
        _: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        Ok(PinnedKeepAliveHandler {
            peer,
            keep_alive: self.clone(),
        })
    }

    fn on_swarm_event(&mut self, _: FromSwarm) {}

    fn on_connection_handler_event(
        &mut self,
        _: PeerId,
        _: ConnectionId,
        event: THandlerOutEvent<Self>,
    ) {
        libp2p::core::util::unreachable(event)
    }

    fn poll(&mut self, _: &mut Context<'_>) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        Poll::Pending
    }
}

impl libp2p::swarm::ConnectionHandler for PinnedKeepAliveHandler {
    type FromBehaviour = Infallible;
    type ToBehaviour = Infallible;
    type InboundProtocol = DeniedUpgrade;
    type OutboundProtocol = DeniedUpgrade;
    type InboundOpenInfo = ();
    type OutboundOpenInfo = ();

    fn listen_protocol(&self) -> SubstreamProtocol<Self::InboundProtocol> {
        SubstreamProtocol::new(DeniedUpgrade, ())
    }

    fn on_behaviour_event(&mut self, event: Self::FromBehaviour) {
        libp2p::core::util::unreachable(event)
    }

    fn connection_keep_alive(&self) -> bool {
        self.keep_alive.is_pinned(&self.peer)
    }

    fn poll(
        &mut self,
        _: &mut Context<'_>,
    ) -> Poll<ConnectionHandlerEvent<Self::OutboundProtocol, (), Self::ToBehaviour>> {
        Poll::Pending
    }

    fn on_connection_event(
        &mut self,
        event: ConnectionEvent<Self::InboundProtocol, Self::OutboundProtocol>,
    ) {
        match event {
            ConnectionEvent::FullyNegotiatedInbound(FullyNegotiatedInbound {
                protocol, ..
            }) => libp2p::core::util::unreachable(protocol),
            ConnectionEvent::FullyNegotiatedOutbound(FullyNegotiatedOutbound {
                protocol, ..
            }) => libp2p::core::util::unreachable(protocol),
            _ => {}
        }
    }
}

/// Wrapper around `identify::Behaviour` that:
/// 1. Deduplicates `/p2p-circuit` listen addresses forwarded to `identify` to at most **1
///    canonical circuit address per relay** (preferring literal-IP QUIC in a reachable IP family),
///    preventing 5x circuit address explosion when a relay advertises IPv4/IPv6/DNS/TCP/QUIC.
/// 2. Drops invalid `ToSwarm::NewExternalAddrCandidate` emissions produced by `libp2p-identify`
///    (specifically `/p2p-circuit` addresses, hybrid `<local_ip>/.../p2p/<relay>/p2p-circuit`
///    translations, and bare `/p2p/<self>` addresses).
pub struct FilteredIdentify {
    inner: identify::Behaviour,
    /// Local P2P listen port (`0` disables ephemeral-port filtering in unit tests).
    listen_port: u16,
    /// Currently advertised canonical circuit listen address per relay peer.
    circuit_by_relay: HashMap<PeerId, (ListenerId, u8, Multiaddr)>,
}

impl FilteredIdentify {
    pub fn new(inner: identify::Behaviour, listen_port: u16) -> Self {
        Self {
            inner,
            listen_port,
            circuit_by_relay: HashMap::new(),
        }
    }

    /// Initiates an active Identify push to the specified connected peers (e.g. when dynamic
    /// community relay `/hop` support is enabled or disabled).
    pub fn push<I>(&mut self, peers: I)
    where
        I: IntoIterator<Item = PeerId>,
    {
        self.inner.push(peers);
    }

    /// Filter a `ToSwarm::NewExternalAddrCandidate` emitted by `libp2p-identify`.
    pub fn should_forward_external_candidate(addr: &Multiaddr) -> bool {
        is_direct_routable_external_addr(addr) && !is_ephemeral_nat_udp_addr(addr)
    }

    fn allows_external_candidate(&self, addr: &Multiaddr) -> bool {
        Self::should_forward_external_candidate(addr)
            && addr_matches_listen_port(addr, self.listen_port)
    }

    #[cfg(test)]
    fn advertised_circuit_addrs(&self) -> Vec<Multiaddr> {
        self.circuit_by_relay
            .values()
            .map(|(_, _, addr)| addr.clone())
            .collect()
    }
}

impl NetworkBehaviour for FilteredIdentify {
    type ConnectionHandler = <identify::Behaviour as NetworkBehaviour>::ConnectionHandler;
    type ToSwarm = <identify::Behaviour as NetworkBehaviour>::ToSwarm;

    fn handle_established_inbound_connection(
        &mut self,
        connection_id: ConnectionId,
        peer: PeerId,
        local_addr: &Multiaddr,
        remote_addr: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        self.inner.handle_established_inbound_connection(
            connection_id,
            peer,
            local_addr,
            remote_addr,
        )
    }

    fn handle_established_outbound_connection(
        &mut self,
        connection_id: ConnectionId,
        peer: PeerId,
        addr: &Multiaddr,
        role_override: Endpoint,
        port_use: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        self.inner.handle_established_outbound_connection(
            connection_id,
            peer,
            addr,
            role_override,
            port_use,
        )
    }

    fn on_swarm_event(&mut self, event: FromSwarm) {
        match event {
            FromSwarm::NewListenAddr(libp2p::swarm::NewListenAddr { listener_id, addr })
                if is_circuit_addr(addr) =>
            {
                let gate = ip_family::global();
                let now = Instant::now();
                let family_ok = gate.allows_addr(addr, now)
                    && ip_family::dial_family(addr).is_none_or(|f| gate.allows(f, now));
                if !family_ok {
                    return;
                }
                let rank = circuit_addr_rank(addr);
                if let Some(relay_id) = relay_peer_id(addr) {
                    if let Some((old_lid, old_rank, old_addr)) =
                        self.circuit_by_relay.get(&relay_id)
                    {
                        if rank >= *old_rank {
                            return;
                        }
                        let old_lid = *old_lid;
                        let old_addr = old_addr.clone();
                        self.inner.on_swarm_event(FromSwarm::ExpiredListenAddr(
                            libp2p::swarm::ExpiredListenAddr {
                                listener_id: old_lid,
                                addr: &old_addr,
                            },
                        ));
                    }
                    self.circuit_by_relay
                        .insert(relay_id, (listener_id, rank, addr.clone()));
                }
                self.inner
                    .on_swarm_event(FromSwarm::NewListenAddr(libp2p::swarm::NewListenAddr {
                        listener_id,
                        addr,
                    }));
            }
            FromSwarm::ExpiredListenAddr(libp2p::swarm::ExpiredListenAddr {
                listener_id,
                addr,
            }) if is_circuit_addr(addr) => {
                if let Some(relay_id) = relay_peer_id(addr) {
                    let matches_current = self
                        .circuit_by_relay
                        .get(&relay_id)
                        .is_some_and(|(lid, _, cur)| *lid == listener_id && cur == addr);
                    if !matches_current {
                        return;
                    }
                    self.circuit_by_relay.remove(&relay_id);
                }
                self.inner.on_swarm_event(FromSwarm::ExpiredListenAddr(
                    libp2p::swarm::ExpiredListenAddr { listener_id, addr },
                ));
            }
            FromSwarm::ListenerClosed(closed) => {
                self.circuit_by_relay
                    .retain(|_, (lid, _, _)| *lid != closed.listener_id);
                self.inner.on_swarm_event(FromSwarm::ListenerClosed(closed));
            }
            FromSwarm::NewExternalAddrCandidate(libp2p::swarm::NewExternalAddrCandidate {
                addr,
            }) if !self.allows_external_candidate(addr) => {
                // Keep ephemeral NAT-mapped UDP ports (e.g. :1024, :52914) scoped to DCUtR / NAT
                // probing so they never pollute Identify external-address advertisements.
                tracing::trace!(
                    addr = %addr,
                    listen_port = self.listen_port,
                    "FilteredIdentify suppressed ephemeral/invalid external address candidate"
                );
            }
            FromSwarm::ExternalAddrConfirmed(libp2p::swarm::behaviour::ExternalAddrConfirmed {
                addr,
            }) if !is_circuit_addr(addr) && !self.allows_external_candidate(addr) => {
                tracing::trace!(
                    addr = %addr,
                    listen_port = self.listen_port,
                    "FilteredIdentify suppressed ephemeral/invalid confirmed external address"
                );
            }
            other => self.inner.on_swarm_event(other),
        }
    }

    fn on_connection_handler_event(
        &mut self,
        peer_id: PeerId,
        connection_id: ConnectionId,
        event: THandlerOutEvent<Self>,
    ) {
        self.inner
            .on_connection_handler_event(peer_id, connection_id, event);
    }

    fn poll(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        loop {
            match self.inner.poll(cx) {
                Poll::Ready(ToSwarm::NewExternalAddrCandidate(addr))
                    if !self.allows_external_candidate(&addr) =>
                {
                    tracing::debug!(
                        addr = %addr,
                        "Dropped invalid/circuit/ephemeral external address candidate from identify"
                    );
                }
                Poll::Ready(ToSwarm::NewExternalAddrOfPeer { ref address, .. })
                    if is_ephemeral_nat_udp_addr(address) =>
                {
                    tracing::trace!(
                        addr = %address,
                        "FilteredIdentify dropped ephemeral NAT UDP peer address"
                    );
                }
                other => return other,
            }
        }
    }
}

/// Wrapper around `autonat::Behaviour` (v1) that strictly excludes `/p2p-circuit`, bare
/// `/p2p/<id>`, and ephemeral-port candidates, and caps total unique candidates to stay well
/// within `libp2p-autonat`'s hardcoded 1024-byte `DialRequest` protobuf frame.
pub struct FilteredAutoNatV1 {
    inner: autonat::Behaviour,
    listen_port: u16,
    candidates: HashSet<Multiaddr>,
}

impl FilteredAutoNatV1 {
    pub fn new(inner: autonat::Behaviour, listen_port: u16) -> Self {
        Self {
            inner,
            listen_port,
            candidates: HashSet::new(),
        }
    }

    pub fn nat_status(&self) -> autonat::NatStatus {
        self.inner.nat_status()
    }

    pub fn add_server(&mut self, peer: PeerId, addr: Option<Multiaddr>) {
        self.inner.add_server(peer, addr);
    }

    pub fn remove_server(&mut self, peer: &PeerId) {
        self.inner.remove_server(peer);
    }

    pub fn probe_address(&mut self, addr: Multiaddr) {
        if !self.accept_candidate(&addr) {
            return;
        }
        self.inner.probe_address(addr);
    }

    fn accept_candidate(&mut self, addr: &Multiaddr) -> bool {
        if !is_valid_autonat_candidate(addr, self.listen_port)
            || !addr_matches_listen_port(addr, self.listen_port)
        {
            return false;
        }
        if self.candidates.contains(addr) {
            return true;
        }
        if self.candidates.len() >= MAX_AUTONAT_V1_CANDIDATES {
            return false;
        }
        self.candidates.insert(addr.clone());
        true
    }
}

impl NetworkBehaviour for FilteredAutoNatV1 {
    type ConnectionHandler = <autonat::Behaviour as NetworkBehaviour>::ConnectionHandler;
    type ToSwarm = <autonat::Behaviour as NetworkBehaviour>::ToSwarm;

    fn handle_established_inbound_connection(
        &mut self,
        connection_id: ConnectionId,
        peer: PeerId,
        local_addr: &Multiaddr,
        remote_addr: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        self.inner.handle_established_inbound_connection(
            connection_id,
            peer,
            local_addr,
            remote_addr,
        )
    }

    fn handle_established_outbound_connection(
        &mut self,
        connection_id: ConnectionId,
        peer: PeerId,
        addr: &Multiaddr,
        role_override: Endpoint,
        port_use: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        self.inner.handle_established_outbound_connection(
            connection_id,
            peer,
            addr,
            role_override,
            port_use,
        )
    }

    fn on_swarm_event(&mut self, event: FromSwarm) {
        match event {
            FromSwarm::NewListenAddr(ref e) if is_circuit_addr(e.addr) => {}
            FromSwarm::ExpiredListenAddr(ref e) if is_circuit_addr(e.addr) => {}
            FromSwarm::NewExternalAddrCandidate(ref e) => {
                if self.accept_candidate(e.addr) {
                    self.inner.on_swarm_event(event);
                }
            }
            FromSwarm::ExternalAddrConfirmed(ref e) if is_circuit_addr(e.addr) => {}
            FromSwarm::ExternalAddrExpired(ref e) if is_circuit_addr(e.addr) => {}
            other => self.inner.on_swarm_event(other),
        }
    }

    fn on_connection_handler_event(
        &mut self,
        peer_id: PeerId,
        connection_id: ConnectionId,
        event: THandlerOutEvent<Self>,
    ) {
        self.inner
            .on_connection_handler_event(peer_id, connection_id, event);
    }

    fn poll(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        match self.inner.poll(cx) {
            Poll::Ready(ToSwarm::ExternalAddrConfirmed(addr)) => {
                Poll::Ready(ToSwarm::ExternalAddrConfirmed(strip_trailing_p2p(&addr)))
            }
            other => other,
        }
    }
}

/// Wrapper around `autonat::v2::client::Behaviour` that strictly excludes `/p2p-circuit`,
/// bare `/p2p/<id>`, and ephemeral outbound TCP/UDP source ports from AutoNAT v2 dial-back probes.
pub struct FilteredAutoNatV2Client {
    inner: autonat::v2::client::Behaviour,
    listen_port: u16,
}

impl FilteredAutoNatV2Client {
    pub fn new(inner: autonat::v2::client::Behaviour, listen_port: u16) -> Self {
        Self { inner, listen_port }
    }

    pub fn should_probe(&self, addr: &Multiaddr) -> bool {
        is_valid_autonat_candidate(addr, self.listen_port)
            && addr_matches_listen_port(addr, self.listen_port)
    }
}

impl NetworkBehaviour for FilteredAutoNatV2Client {
    type ConnectionHandler =
        <autonat::v2::client::Behaviour as NetworkBehaviour>::ConnectionHandler;
    type ToSwarm = <autonat::v2::client::Behaviour as NetworkBehaviour>::ToSwarm;

    fn handle_established_inbound_connection(
        &mut self,
        connection_id: ConnectionId,
        peer: PeerId,
        local_addr: &Multiaddr,
        remote_addr: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        self.inner.handle_established_inbound_connection(
            connection_id,
            peer,
            local_addr,
            remote_addr,
        )
    }

    fn handle_established_outbound_connection(
        &mut self,
        connection_id: ConnectionId,
        peer: PeerId,
        addr: &Multiaddr,
        role_override: Endpoint,
        port_use: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        self.inner.handle_established_outbound_connection(
            connection_id,
            peer,
            addr,
            role_override,
            port_use,
        )
    }

    fn on_swarm_event(&mut self, event: FromSwarm) {
        match event {
            FromSwarm::NewListenAddr(ref e) if is_circuit_addr(e.addr) => {}
            FromSwarm::ExpiredListenAddr(ref e) if is_circuit_addr(e.addr) => {}
            FromSwarm::NewExternalAddrCandidate(ref e) => {
                if self.should_probe(e.addr) {
                    self.inner.on_swarm_event(event);
                }
            }
            FromSwarm::ExternalAddrConfirmed(ref e) if is_circuit_addr(e.addr) => {}
            FromSwarm::ExternalAddrExpired(ref e) if is_circuit_addr(e.addr) => {}
            other => self.inner.on_swarm_event(other),
        }
    }

    fn on_connection_handler_event(
        &mut self,
        peer_id: PeerId,
        connection_id: ConnectionId,
        event: THandlerOutEvent<Self>,
    ) {
        self.inner
            .on_connection_handler_event(peer_id, connection_id, event);
    }

    fn poll(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        match self.inner.poll(cx) {
            Poll::Ready(ToSwarm::ExternalAddrConfirmed(addr)) => {
                Poll::Ready(ToSwarm::ExternalAddrConfirmed(strip_trailing_p2p(&addr)))
            }
            other => other,
        }
    }
}

type RelayInnerHandler = <libp2p::relay::Behaviour as NetworkBehaviour>::ConnectionHandler;
type RelayInnerIn = THandlerInEvent<libp2p::relay::Behaviour>;
type RelayInnerOut = THandlerOutEvent<libp2p::relay::Behaviour>;

/// Behaviour-to-handler command for [`GatedRelayServerHandler`].
#[derive(Debug)]
pub enum GatedRelayHandlerIn {
    /// Forwarded event for the underlying `libp2p::relay` handler.
    Inner(Box<RelayInnerIn>),
    /// Wakes the connection task so `libp2p-swarm` re-evaluates `listen_protocol()` and emits
    /// `LocalProtocolsChange` (adding or removing `/libp2p/circuit/relay/0.2.0/hop`) without
    /// requiring a reconnect.
    Refresh,
}

/// Dynamic connection handler for [`GatedRelayServer`].
///
/// Shares an `Arc<AtomicBool>` with [`GatedRelayServer`] so connections established while the
/// node is still `Unknown` / `PRIVATE` dynamically begin advertising and accepting
/// `/libp2p/circuit/relay/0.2.0/hop` upon `PUBLIC` promotion without reconnecting, and
/// immediately stop advertising / accepting `/hop` upon `PUBLIC -> PRIVATE` demotion.
pub struct GatedRelayServerHandler {
    inner: Option<RelayInnerHandler>,
    enabled: Arc<AtomicBool>,
}

impl ConnectionHandler for GatedRelayServerHandler {
    type FromBehaviour = GatedRelayHandlerIn;
    type ToBehaviour = RelayInnerOut;
    type InboundProtocol =
        Either<<RelayInnerHandler as ConnectionHandler>::InboundProtocol, DeniedUpgrade>;
    type OutboundProtocol = <RelayInnerHandler as ConnectionHandler>::OutboundProtocol;
    type InboundOpenInfo = Either<<RelayInnerHandler as ConnectionHandler>::InboundOpenInfo, ()>;
    type OutboundOpenInfo = <RelayInnerHandler as ConnectionHandler>::OutboundOpenInfo;

    fn listen_protocol(&self) -> SubstreamProtocol<Self::InboundProtocol, Self::InboundOpenInfo> {
        if self.enabled.load(Ordering::Acquire)
            && let Some(inner) = self.inner.as_ref()
        {
            inner
                .listen_protocol()
                .map_upgrade(Either::Left)
                .map_info(Either::Left)
        } else {
            SubstreamProtocol::new(Either::Right(DeniedUpgrade), Either::Right(()))
        }
    }

    fn on_behaviour_event(&mut self, event: Self::FromBehaviour) {
        match event {
            GatedRelayHandlerIn::Inner(ev) => {
                if let Some(inner) = self.inner.as_mut() {
                    match (inner, *ev) {
                        (Either::Left(handler), Either::Left(inner_ev)) => {
                            handler.on_behaviour_event(inner_ev);
                        }
                        (Either::Right(handler), Either::Right(inner_ev)) => {
                            handler.on_behaviour_event(inner_ev);
                        }
                        (Either::Right(_), Either::Left(_))
                        | (Either::Left(_), Either::Right(_)) => {
                            // Upstream `libp2p-relay` 0.22 inserts relayed connections (whose
                            // handler is `Either::Right(dummy::ConnectionHandler)`) into its
                            // `self.connections` map and broadcasts `Either::Left(SetStatus)`
                            // to all tracked connections whenever `external_addresses` changes
                            // between empty and non-empty. Drop the mismatched variant here
                            // instead of panicking in `libp2p-swarm`'s `Either::on_behaviour_event`.
                            tracing::trace!(
                                "Dropped mismatched Either event for GatedRelayServerHandler"
                            );
                        }
                    }
                }
            }
            GatedRelayHandlerIn::Refresh => {
                // Delivery itself wakes `Connection::poll`, which re-checks `listen_protocol()`
                // and emits `LocalProtocolsChange` to `identify::Handler`.
            }
        }
    }

    fn connection_keep_alive(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
            && self
                .inner
                .as_ref()
                .is_some_and(|inner| inner.connection_keep_alive())
    }

    fn poll(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<
        ConnectionHandlerEvent<Self::OutboundProtocol, Self::OutboundOpenInfo, Self::ToBehaviour>,
    > {
        if self.enabled.load(Ordering::Acquire)
            && let Some(inner) = self.inner.as_mut()
        {
            inner.poll(cx)
        } else {
            Poll::Pending
        }
    }

    fn on_connection_event(
        &mut self,
        event: ConnectionEvent<
            Self::InboundProtocol,
            Self::OutboundProtocol,
            Self::InboundOpenInfo,
            Self::OutboundOpenInfo,
        >,
    ) {
        match event {
            ConnectionEvent::FullyNegotiatedInbound(FullyNegotiatedInbound { protocol, info }) => {
                if let (Some(inner), futures::future::Either::Left(proto), Either::Left(inner_info)) =
                    (self.inner.as_mut(), protocol, info)
                    && self.enabled.load(Ordering::Acquire)
                {
                    inner.on_connection_event(ConnectionEvent::FullyNegotiatedInbound(
                        FullyNegotiatedInbound {
                            protocol: proto,
                            info: inner_info,
                        },
                    ));
                }
            }
            ConnectionEvent::FullyNegotiatedOutbound(FullyNegotiatedOutbound {
                protocol,
                info,
            }) => {
                if let Some(inner) = self.inner.as_mut() {
                    inner.on_connection_event(ConnectionEvent::FullyNegotiatedOutbound(
                        FullyNegotiatedOutbound { protocol, info },
                    ));
                }
            }
            ConnectionEvent::AddressChange(change) => {
                if let Some(inner) = self.inner.as_mut() {
                    inner.on_connection_event(ConnectionEvent::AddressChange(change));
                }
            }
            ConnectionEvent::DialUpgradeError(err) => {
                if let Some(inner) = self.inner.as_mut() {
                    inner.on_connection_event(ConnectionEvent::DialUpgradeError(err));
                }
            }
            ConnectionEvent::ListenUpgradeError(ListenUpgradeError { info, error }) => {
                if let (Some(inner), Either::Left(inner_info)) = (self.inner.as_mut(), info) {
                    let mapped_error = match error {
                        Either::Left(err) => err,
                        Either::Right(void) => libp2p::core::util::unreachable(void),
                    };
                    inner.on_connection_event(ConnectionEvent::ListenUpgradeError(
                        ListenUpgradeError {
                            info: inner_info,
                            error: mapped_error,
                        },
                    ));
                }
            }
            ConnectionEvent::LocalProtocolsChange(change) => {
                if let Some(inner) = self.inner.as_mut() {
                    inner.on_connection_event(ConnectionEvent::LocalProtocolsChange(change));
                }
            }
            ConnectionEvent::RemoteProtocolsChange(change) => {
                if let Some(inner) = self.inner.as_mut() {
                    inner.on_connection_event(ConnectionEvent::RemoteProtocolsChange(change));
                }
            }
            _ => {}
        }
    }
}

/// Dynamic signaling-only Circuit Relay v2 server wrapper.
///
/// - On `Bootstrap` / `Seed` profiles (or `enable_relay_server = Some(true)`), starts enabled.
/// - When `enable_relay_server = Some(false)`, stays permanently disabled.
/// - On `Desktop` with `enable_relay_server = None`, starts disabled while `Unknown`/`PRIVATE`
///   and dynamically enables signaling-only Circuit Relay v2 (`60s / 128 KiB`) on ALL connections
///   (including pre-existing ones) once AutoNAT confirms `PUBLIC` reachability; upon `PUBLIC ->
///   PRIVATE` demotion, actively tears down active client reservations and stops serving `/hop`.
pub struct GatedRelayServer {
    inner: Option<libp2p::relay::Behaviour>,
    enabled: Arc<AtomicBool>,
    allow_dynamic: bool,
    connected_conns: HashMap<PeerId, HashSet<ConnectionId>>,
    reserved_peers: HashSet<PeerId>,
    pending_actions: VecDeque<ToSwarm<libp2p::relay::Event, GatedRelayHandlerIn>>,
    waker: Option<Waker>,
}

impl GatedRelayServer {
    pub fn new(
        inner: Option<libp2p::relay::Behaviour>,
        initially_enabled: bool,
        allow_dynamic: bool,
    ) -> Self {
        let has_inner = inner.is_some();
        Self {
            inner,
            enabled: Arc::new(AtomicBool::new(has_inner && initially_enabled)),
            allow_dynamic,
            connected_conns: HashMap::new(),
            reserved_peers: HashSet::new(),
            pending_actions: VecDeque::new(),
            waker: None,
        }
    }

    /// Returns `true` when this node is currently serving signaling-only Circuit Relay v2 hops.
    pub fn is_enabled(&self) -> bool {
        self.inner.is_some() && self.enabled.load(Ordering::Acquire)
    }

    /// Dynamically toggles relay serving on `Desktop` nodes as NAT reachability changes between
    /// `PUBLIC` and `PRIVATE`. Returns `true` if the enabled state actually changed.
    ///
    /// - On `PRIVATE -> PUBLIC`: flips the shared atomic flag so every pre-existing connection
    ///   handler immediately advertises and accepts `/libp2p/circuit/relay/0.2.0/hop`, and wakes
    ///   all connection handlers so `LocalProtocolsChange` fires before Identify push.
    /// - On `PUBLIC -> PRIVATE`: flips the shared atomic flag off, actively closes connections
    ///   for peers holding active relay reservations so they immediately observe `ListenerClosed`
    ///   and fail over, and wakes remaining connections so Identify drops `/hop`.
    pub fn set_public_enabled(&mut self, public: bool) -> bool {
        if !self.allow_dynamic || self.inner.is_none() {
            return false;
        }
        if self.enabled.load(Ordering::Acquire) == public {
            return false;
        }
        self.enabled.store(public, Ordering::Release);
        if public {
            for (&peer_id, cids) in &self.connected_conns {
                for &cid in cids {
                    self.pending_actions.push_back(ToSwarm::NotifyHandler {
                        peer_id,
                        handler: NotifyHandler::One(cid),
                        event: GatedRelayHandlerIn::Refresh,
                    });
                }
            }
        } else {
            let revoked: HashSet<PeerId> = std::mem::take(&mut self.reserved_peers);
            for peer_id in &revoked {
                self.pending_actions.push_back(ToSwarm::CloseConnection {
                    peer_id: *peer_id,
                    connection: CloseConnection::All,
                });
            }
            for (&peer_id, cids) in &self.connected_conns {
                if !revoked.contains(&peer_id) {
                    for &cid in cids {
                        self.pending_actions.push_back(ToSwarm::NotifyHandler {
                            peer_id,
                            handler: NotifyHandler::One(cid),
                            event: GatedRelayHandlerIn::Refresh,
                        });
                    }
                }
            }
        }
        if let Some(waker) = self.waker.take() {
            waker.wake();
        }
        true
    }
}

impl NetworkBehaviour for GatedRelayServer {
    type ConnectionHandler = GatedRelayServerHandler;
    type ToSwarm = libp2p::relay::Event;

    fn handle_established_inbound_connection(
        &mut self,
        connection_id: ConnectionId,
        peer: PeerId,
        local_addr: &Multiaddr,
        remote_addr: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        let inner = match self.inner.as_mut() {
            Some(behaviour) => Some(behaviour.handle_established_inbound_connection(
                connection_id,
                peer,
                local_addr,
                remote_addr,
            )?),
            None => None,
        };
        Ok(GatedRelayServerHandler {
            inner,
            enabled: Arc::clone(&self.enabled),
        })
    }

    fn handle_established_outbound_connection(
        &mut self,
        connection_id: ConnectionId,
        peer: PeerId,
        addr: &Multiaddr,
        role_override: Endpoint,
        port_use: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        let inner = match self.inner.as_mut() {
            Some(behaviour) => Some(behaviour.handle_established_outbound_connection(
                connection_id,
                peer,
                addr,
                role_override,
                port_use,
            )?),
            None => None,
        };
        Ok(GatedRelayServerHandler {
            inner,
            enabled: Arc::clone(&self.enabled),
        })
    }

    fn on_swarm_event(&mut self, event: FromSwarm) {
        match event {
            FromSwarm::ConnectionEstablished(ref e) => {
                self.connected_conns
                    .entry(e.peer_id)
                    .or_default()
                    .insert(e.connection_id);
            }
            FromSwarm::ConnectionClosed(ref e) => {
                if let Some(cids) = self.connected_conns.get_mut(&e.peer_id) {
                    cids.remove(&e.connection_id);
                    if cids.is_empty() || e.remaining_established == 0 {
                        self.connected_conns.remove(&e.peer_id);
                    }
                }
                if e.remaining_established == 0 {
                    self.reserved_peers.remove(&e.peer_id);
                }
            }
            _ => {}
        }
        if let Some(inner) = self.inner.as_mut() {
            // Never forward `/p2p-circuit` external addresses to the relay server:
            // Circuit Relay v2 forbids nested relaying, and forwarding a PRIVATE node's
            // circuit address causes upstream `libp2p-relay` to flip `Status::Disable ->
            // Status::Enable` and broadcast `Either::Left(SetStatus)` to relayed connections.
            match event {
                FromSwarm::ExternalAddrConfirmed(ref e) if is_circuit_addr(e.addr) => {}
                FromSwarm::ExternalAddrExpired(ref e) if is_circuit_addr(e.addr) => {}
                other => inner.on_swarm_event(other),
            }
        }
    }

    fn on_connection_handler_event(
        &mut self,
        peer_id: PeerId,
        connection_id: ConnectionId,
        event: THandlerOutEvent<Self>,
    ) {
        if let Some(inner) = self.inner.as_mut() {
            inner.on_connection_handler_event(peer_id, connection_id, event);
        }
    }

    fn poll(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        if let Some(action) = self.pending_actions.pop_front() {
            return Poll::Ready(action);
        }
        let Some(inner) = self.inner.as_mut() else {
            return Poll::Pending;
        };
        let enabled = self.enabled.load(Ordering::Acquire);
        match inner.poll(cx) {
            Poll::Ready(action) => {
                if let ToSwarm::GenerateEvent(ref ev) = action {
                    match ev {
                        libp2p::relay::Event::ReservationReqAccepted { src_peer_id, .. } => {
                            if enabled {
                                self.reserved_peers.insert(*src_peer_id);
                            }
                        }
                        libp2p::relay::Event::ReservationClosed { src_peer_id }
                        | libp2p::relay::Event::ReservationTimedOut { src_peer_id } => {
                            self.reserved_peers.remove(src_peer_id);
                        }
                        _ => {}
                    }
                }
                Poll::Ready(action.map_in(|ev| GatedRelayHandlerIn::Inner(Box::new(ev))))
            }
            Poll::Pending => {
                self.waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_set_is_shared_between_behaviour_and_handlers() {
        let keep_alive = PinnedKeepAlive::default();
        let peer = PeerId::random();
        let handler = PinnedKeepAliveHandler {
            peer,
            keep_alive: keep_alive.clone(),
        };
        use libp2p::swarm::ConnectionHandler;
        assert!(!handler.connection_keep_alive());
        keep_alive.pin(peer);
        assert!(handler.connection_keep_alive());
        keep_alive.unpin(&peer);
        assert!(!handler.connection_keep_alive());
    }

    #[test]
    fn injector_dedups_and_bounds_queue() {
        let mut injector = CandidateInjector::default();
        let a: Multiaddr = "/ip4/203.0.113.9/udp/1024/quic-v1".parse().unwrap();
        injector.push(a.clone());
        injector.push(a);
        assert_eq!(injector.queue.len(), 1);
        for port in 0..200u16 {
            injector.push(
                format!("/ip4/203.0.113.9/udp/{}/quic-v1", 2000 + port)
                    .parse()
                    .unwrap(),
            );
        }
        assert_eq!(injector.queue.len(), MAX_QUEUED_CANDIDATES);
    }

    #[test]
    fn injector_and_filtered_identify_reject_circuit_hybrid_and_bare_p2p_candidates() {
        let relay = PeerId::random();
        let self_peer = PeerId::random();
        let circuit: Multiaddr =
            format!("/dns/boot2.backdit.org/udp/9010/quic-v1/p2p/{relay}/p2p-circuit")
                .parse()
                .unwrap();
        let hybrid: Multiaddr =
            format!("/ip4/50.68.114.30/tcp/9010/p2p/{relay}/p2p-circuit/p2p/{self_peer}")
                .parse()
                .unwrap();
        let bare: Multiaddr = format!("/p2p/{self_peer}").parse().unwrap();
        let valid_direct: Multiaddr = "/ip4/50.68.114.30/udp/9010/quic-v1".parse().unwrap();

        let mut injector = CandidateInjector::default();
        injector.push(circuit.clone());
        injector.push(hybrid.clone());
        injector.push(bare.clone());
        assert!(injector.queue.is_empty());

        assert!(!FilteredIdentify::should_forward_external_candidate(
            &circuit
        ));
        assert!(!FilteredIdentify::should_forward_external_candidate(
            &hybrid
        ));
        assert!(!FilteredIdentify::should_forward_external_candidate(&bare));
        assert!(FilteredIdentify::should_forward_external_candidate(
            &valid_direct
        ));
    }

    #[test]
    fn autonat_filters_reject_circuit_bare_and_ephemeral_ports() {
        let relay = PeerId::random();
        let self_peer = PeerId::random();
        let client = FilteredAutoNatV2Client::new(
            autonat::v2::client::Behaviour::new(
                rand::make_rng::<rand::rngs::StdRng>(),
                autonat::v2::client::Config::default(),
            ),
            9010,
        );

        let circuit: Multiaddr =
            format!("/ip4/198.51.100.2/udp/9010/quic-v1/p2p/{relay}/p2p-circuit")
                .parse()
                .unwrap();
        let bare: Multiaddr = format!("/p2p/{self_peer}").parse().unwrap();
        let ephemeral_tcp: Multiaddr = "/ip4/203.0.113.5/tcp/54484".parse().unwrap();
        let ephemeral_udp: Multiaddr = "/ip4/203.0.113.5/udp/38554/quic-v1".parse().unwrap();
        let listen_tcp: Multiaddr = "/ip4/203.0.113.5/tcp/9010".parse().unwrap();
        let listen_udp: Multiaddr = "/ip4/203.0.113.5/udp/9010/quic-v1".parse().unwrap();

        assert!(!client.should_probe(&circuit));
        assert!(!client.should_probe(&bare));
        assert!(!client.should_probe(&ephemeral_tcp));
        assert!(!client.should_probe(&ephemeral_udp));
        assert!(client.should_probe(&listen_tcp));
        assert!(client.should_probe(&listen_udp));
    }

    #[test]
    fn nat_hysteresis_never_promotes_on_circuit_or_ephemeral_and_demotes_cleanly() {
        use crate::config::NetworkProfile;
        use crate::network::events::{EffectiveNatStatus, NatHysteresis};

        let relay = PeerId::random();
        let mut h = NatHysteresis::new(NetworkProfile::Desktop, false).with_listen_port(9010);

        // Circuit address (even with DNS or IPv4) must never promote or record families.
        let dns_circuit: Multiaddr =
            format!("/dns/boot2.backdit.org/udp/9010/quic-v1/p2p/{relay}/p2p-circuit")
                .parse()
                .unwrap();
        let ip_circuit: Multiaddr =
            format!("/ip4/198.51.100.2/udp/9010/quic-v1/p2p/{relay}/p2p-circuit")
                .parse()
                .unwrap();
        let ephemeral_udp: Multiaddr = "/ip4/203.0.113.5/udp/54321/quic-v1".parse().unwrap();

        assert!(!h.on_direct_probe_success(&dns_circuit));
        assert!(!h.on_direct_probe_success(&ip_circuit));
        assert!(!h.on_direct_probe_success(&ephemeral_udp));
        assert_eq!(h.effective_status(), EffectiveNatStatus::Unknown);
        assert!(h.confirmed_families().is_empty());

        // Direct listen-port address promotes to PUBLIC and records IPv4 family.
        let direct_v4: Multiaddr = "/ip4/203.0.113.5/udp/9010/quic-v1".parse().unwrap();
        assert!(h.on_direct_probe_success(&direct_v4));
        assert_eq!(h.effective_status(), EffectiveNatStatus::Public);
        assert!(!h.confirmed_families().is_empty());

        // When direct address expires and 2 distinct servers report failure, demotes to PRIVATE.
        h.note_expired(&direct_v4);
        assert!(!h.on_probe_failure(PeerId::random()));
        assert!(h.on_probe_failure(PeerId::random()));
        assert_eq!(h.effective_status(), EffectiveNatStatus::Private);
    }

    #[test]
    fn filtered_identify_dedups_circuit_listeners_per_relay() {
        let kp = libp2p::identity::Keypair::generate_ed25519();
        let identify =
            identify::Behaviour::new(identify::Config::new("/backdit/test".into(), kp.public()));
        let mut filtered = FilteredIdentify::new(identify, 0);
        let relay = PeerId::random();
        let self_peer = kp.public().to_peer_id();
        let lid = ListenerId::next();

        for s in [
            format!("/dns/boot2.backdit.org/tcp/9010/p2p/{relay}/p2p-circuit/p2p/{self_peer}"),
            format!(
                "/dns/boot2.backdit.org/udp/9010/quic-v1/p2p/{relay}/p2p-circuit/p2p/{self_peer}"
            ),
            format!("/ip4/198.51.100.2/tcp/9010/p2p/{relay}/p2p-circuit/p2p/{self_peer}"),
            format!("/ip4/198.51.100.2/udp/9010/quic-v1/p2p/{relay}/p2p-circuit/p2p/{self_peer}"),
        ] {
            let addr: Multiaddr = s.parse().unwrap();
            filtered.on_swarm_event(FromSwarm::NewListenAddr(libp2p::swarm::NewListenAddr {
                listener_id: lid,
                addr: &addr,
            }));
        }

        let advertised = filtered.advertised_circuit_addrs();
        assert_eq!(advertised.len(), 1);
        assert_eq!(
            advertised[0].to_string(),
            format!("/ip4/198.51.100.2/udp/9010/quic-v1/p2p/{relay}/p2p-circuit/p2p/{self_peer}")
        );
    }

    #[test]
    fn filtered_identify_and_candidate_injector_contain_ephemeral_nat_ports() {
        let kp = libp2p::identity::Keypair::generate_ed25519();
        let identify =
            identify::Behaviour::new(identify::Config::new("/backdit/1.2.0".into(), kp.public()));
        let filtered = FilteredIdentify::new(identify, 9010);

        let listen_port_addr: Multiaddr = "/ip4/34.4.210.149/udp/9010/quic-v1".parse().unwrap();
        let ephemeral_1024: Multiaddr = "/ip4/34.4.210.149/udp/1024/quic-v1".parse().unwrap();
        let ephemeral_52914: Multiaddr = "/ip4/34.4.210.149/udp/52914/quic-v1".parse().unwrap();
        assert!(filtered.allows_external_candidate(&listen_port_addr));
        assert!(!filtered.allows_external_candidate(&ephemeral_1024));
        assert!(!filtered.allows_external_candidate(&ephemeral_52914));

        // CandidateInjector emits at most 1 ephemeral NAT UDP port per global IP (preventing
        // Symmetric NAT port accumulation in libp2p-dcutr's 20-entry LRU) and at most 2 IPs total.
        let mut injector = CandidateInjector::default();
        let e1: Multiaddr = "/ip4/50.68.114.30/udp/40640/quic-v1".parse().unwrap();
        let e2: Multiaddr = "/ip4/50.68.114.30/udp/35811/quic-v1".parse().unwrap();
        let e3: Multiaddr = "/ip4/50.68.114.30/udp/12190/quic-v1".parse().unwrap();
        let e4: Multiaddr = "/ip4/50.68.114.30/udp/61687/quic-v1".parse().unwrap();
        let e_v6: Multiaddr = "/ip6/2001:db8::42/udp/52914/quic-v1".parse().unwrap();
        injector.push_ephemeral(e1.clone());
        injector.push_ephemeral(e1.clone()); // duplicate ignored
        injector.push_ephemeral(e2); // same IP, different port -> suppressed (Symmetric NAT)
        injector.push_ephemeral(e3); // same IP, different port -> suppressed (Symmetric NAT)
        injector.push_ephemeral(e4); // same IP, different port -> suppressed (Symmetric NAT)
        injector.push_ephemeral(e_v6.clone()); // distinct IPv6 -> allowed (1 per IP)
        assert_eq!(injector.ephemeral_by_ip.len(), 2);
        assert_eq!(injector.queue.len(), 2);
        assert_eq!(injector.queue[0], e1);
        assert_eq!(injector.queue[1], e_v6);
    }

    #[test]
    fn gated_relay_server_drops_mismatched_either_events_and_ignores_circuit_external_addrs() {
        use std::task::{Context, Poll};

        let local_peer = PeerId::random();
        let remote_peer = PeerId::random();
        let relay_peer = PeerId::random();
        let conn_id = ConnectionId::new_unchecked(9);

        let mut server = GatedRelayServer::new(
            Some(libp2p::relay::Behaviour::new(
                local_peer,
                Default::default(),
            )),
            false,
            true,
        );

        let relayed_addr: Multiaddr = format!(
            "/ip4/35.210.142.184/udp/9010/quic-v1/p2p/{relay_peer}/p2p-circuit/p2p/{remote_peer}"
        )
        .parse()
        .unwrap();

        // 1. Establish a relayed outbound connection -> inner handler is Either::Right(dummy).
        let mut handler = server
            .handle_established_outbound_connection(
                conn_id,
                remote_peer,
                &relayed_addr,
                Endpoint::Dialer,
                PortUse::Reuse,
            )
            .expect("relayed connection handler");

        let endpoint = libp2p::core::ConnectedPoint::Dialer {
            address: relayed_addr.clone(),
            role_override: Endpoint::Dialer,
            port_use: PortUse::Reuse,
        };
        server.on_swarm_event(FromSwarm::ConnectionEstablished(
            libp2p::swarm::behaviour::ConnectionEstablished {
                peer_id: remote_peer,
                connection_id: conn_id,
                endpoint: &endpoint,
                failed_addresses: &[],
                other_established: 0,
            },
        ));

        // 2. Confirming a `/p2p-circuit` external address must NOT trigger Status::Enable
        //    or emit any NotifyHandler event from the inner relay server.
        let own_circuit_addr: Multiaddr = format!(
            "/ip4/35.210.142.184/udp/9010/quic-v1/p2p/{relay_peer}/p2p-circuit/p2p/{local_peer}"
        )
        .parse()
        .unwrap();
        server.on_swarm_event(FromSwarm::ExternalAddrConfirmed(
            libp2p::swarm::behaviour::ExternalAddrConfirmed {
                addr: &own_circuit_addr,
            },
        ));
        let waker = futures::task::noop_waker();
        let mut cx = Context::from_waker(&waker);
        assert!(matches!(server.poll(&mut cx), Poll::Pending));

        // 3. Even when a real direct external address IS confirmed (causing upstream
        //    `libp2p-relay` to broadcast `Either::Left(SetStatus)` to all tracked connections,
        //    including relayed ones), delivering that event to `GatedRelayServerHandler`
        //    must NOT panic at `libp2p-swarm/src/handler/either.rs:110`.
        let direct_addr: Multiaddr = "/ip4/203.0.113.10/tcp/9010".parse().unwrap();
        server.on_swarm_event(FromSwarm::ExternalAddrConfirmed(
            libp2p::swarm::behaviour::ExternalAddrConfirmed { addr: &direct_addr },
        ));
        let mut saw_notify = false;
        while let Poll::Ready(action) = server.poll(&mut cx) {
            if let ToSwarm::NotifyHandler { event, .. } = action {
                saw_notify = true;
                handler.on_behaviour_event(event);
            }
        }
        assert!(
            saw_notify,
            "expected upstream relay::Behaviour to emit SetStatus NotifyHandler on direct addr confirmation"
        );
    }
}
