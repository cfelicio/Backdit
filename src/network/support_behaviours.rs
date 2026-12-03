//! Small utility `NetworkBehaviour`s composed into [`super::BackditBehaviour`].

// `libp2p::core::util::unreachable` is the idiomatic way to discharge `Infallible` events.
#![allow(unreachable_code)]

use std::collections::{HashSet, VecDeque};
use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use libp2p::PeerId;
use libp2p::core::upgrade::DeniedUpgrade;
use libp2p::core::{Endpoint, Multiaddr, transport::PortUse};
use libp2p::swarm::handler::{ConnectionEvent, FullyNegotiatedInbound, FullyNegotiatedOutbound};
use libp2p::swarm::{
    ConnectionDenied, ConnectionHandlerEvent, ConnectionId, FromSwarm, NetworkBehaviour,
    SubstreamProtocol, THandler, THandlerInEvent, THandlerOutEvent, ToSwarm,
};

const MAX_QUEUED_CANDIDATES: usize = 64;

/// Injects raw external-address *candidates* into the swarm.
///
/// `libp2p-identify` rewrites the observed port of a QUIC/TCP address to our listen port
/// (`_address_translation`) before reporting it, and `libp2p-dcutr` only learns hole-punch
/// candidates from `NewExternalAddrCandidate`. Behind a Cone NAT that remaps the source port
/// (e.g. `1024`), the translated `:9010` candidate is useless for hole punching, so the raw
/// NAT-mapped observed address is queued here and re-published to every behaviour.
#[derive(Default)]
pub struct CandidateInjector {
    queue: VecDeque<Multiaddr>,
    waker: Option<Waker>,
}

impl CandidateInjector {
    pub fn push(&mut self, addr: Multiaddr) {
        if self.queue.len() >= MAX_QUEUED_CANDIDATES || self.queue.contains(&addr) {
            return;
        }
        self.queue.push_back(addr);
        if let Some(waker) = self.waker.take() {
            waker.wake();
        }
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
}

impl PinnedKeepAlive {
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
}
