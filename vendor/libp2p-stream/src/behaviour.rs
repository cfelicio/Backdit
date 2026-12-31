use core::fmt;
use std::{
    sync::{Arc, Mutex},
    task::{Context, Poll},
};

use libp2p_core::{Endpoint, Multiaddr, transport::PortUse};
use libp2p_identity::PeerId;
use libp2p_swarm::{
    self as swarm, ConnectionDenied, ConnectionId, FromSwarm, NetworkBehaviour, THandler,
    THandlerInEvent, THandlerOutEvent, ToSwarm, dial_opts::DialOpts,
};
use swarm::{
    ConnectionClosed, DialError, DialFailure, behaviour::ConnectionEstablished,
    dial_opts::PeerCondition,
};

use crate::{Control, handler::Handler, shared::Shared};

/// A generic behaviour for stream-oriented protocols.
pub struct Behaviour {
    shared: Arc<Mutex<Shared>>,
    direct_only: bool,
    /// Active relayed (`/p2p-circuit`) connections tracked in `direct_only` mode so we only
    /// fast-fail `DialPeerConditionFalse` when a peer is actually relayed-only (not when an
    /// independent direct dial is already in flight).
    relayed_connections: std::collections::HashMap<ConnectionId, PeerId>,
}

fn is_relayed_addr(addr: &Multiaddr) -> bool {
    addr.iter()
        .any(|p| matches!(p, libp2p_core::multiaddr::Protocol::P2pCircuit))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn terminal_dial_failures_allow_a_fresh_attempt() {
        let peer = PeerId::from_bytes(&[0, 1, 7]).unwrap();
        for error in [
            DialError::Aborted,
            DialError::LocalPeerId {
                address: Multiaddr::empty(),
            },
        ] {
            let mut behaviour = Behaviour::new();
            let waker = futures::task::noop_waker();
            let mut cx = Context::from_waker(&waker);
            drop(Shared::lock(&behaviour.shared).sender(peer));
            assert!(matches!(
                behaviour.poll(&mut cx),
                Poll::Ready(ToSwarm::Dial { .. })
            ));
            behaviour.on_swarm_event(FromSwarm::DialFailure(DialFailure {
                peer_id: Some(peer),
                error: &error,
                connection_id: ConnectionId::new_unchecked(1),
            }));
            drop(Shared::lock(&behaviour.shared).sender(peer));
            assert!(matches!(
                behaviour.poll(&mut cx),
                Poll::Ready(ToSwarm::Dial { .. })
            ));
        }
    }
}

impl Default for Behaviour {
    fn default() -> Self {
        Self::new()
    }
}

impl Behaviour {
    pub fn new() -> Self {
        Self {
            shared: Arc::new(Mutex::new(Shared::new())),
            direct_only: false,
            relayed_connections: Default::default(),
        }
    }

    /// Create a behaviour that refuses inbound and outbound streams over `/p2p-circuit`
    /// relayed connections, ensuring bulk data streams only traverse direct connections.
    pub fn new_direct_only() -> Self {
        Self {
            shared: Arc::new(Mutex::new(Shared::new())),
            direct_only: true,
            relayed_connections: Default::default(),
        }
    }

    /// Obtain a new [`Control`].
    pub fn new_control(&self) -> Control {
        Control::new(self.shared.clone())
    }
}

/// The protocol is already registered.
#[derive(Debug)]
pub struct AlreadyRegistered;

impl fmt::Display for AlreadyRegistered {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "The protocol is already registered")
    }
}

impl std::error::Error for AlreadyRegistered {}

impl NetworkBehaviour for Behaviour {
    type ConnectionHandler = Handler;
    type ToSwarm = ();

    fn handle_established_inbound_connection(
        &mut self,
        connection_id: ConnectionId,
        peer: PeerId,
        local_addr: &Multiaddr,
        remote_addr: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        if self.direct_only && (is_relayed_addr(local_addr) || is_relayed_addr(remote_addr)) {
            return Ok(Handler::new_relayed_disabled(
                peer,
                connection_id,
                self.shared.clone(),
            ));
        }
        Ok(Handler::new(
            peer,
            connection_id,
            self.shared.clone(),
            Shared::lock(&self.shared).receiver(peer, connection_id),
        ))
    }

    fn handle_established_outbound_connection(
        &mut self,
        connection_id: ConnectionId,
        peer: PeerId,
        remote_addr: &Multiaddr,
        _: Endpoint,
        _: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        if self.direct_only && is_relayed_addr(remote_addr) {
            return Ok(Handler::new_relayed_disabled(
                peer,
                connection_id,
                self.shared.clone(),
            ));
        }
        Ok(Handler::new(
            peer,
            connection_id,
            self.shared.clone(),
            Shared::lock(&self.shared).receiver(peer, connection_id),
        ))
    }

    fn on_swarm_event(&mut self, event: FromSwarm) {
        match event {
            FromSwarm::ConnectionEstablished(ConnectionEstablished {
                peer_id,
                connection_id,
                endpoint,
                ..
            }) => {
                if self.direct_only
                    && (endpoint.is_relayed() || is_relayed_addr(endpoint.get_remote_address()))
                {
                    self.relayed_connections.insert(connection_id, peer_id);
                } else {
                    Shared::lock(&self.shared).on_connection_established(connection_id, peer_id);
                }
            }
            FromSwarm::ConnectionClosed(ConnectionClosed { connection_id, .. }) => {
                self.relayed_connections.remove(&connection_id);
                Shared::lock(&self.shared).on_connection_closed(connection_id)
            }
            FromSwarm::DialFailure(DialFailure {
                peer_id: Some(peer_id),
                error:
                    error @ (DialError::Transport(_)
                    | DialError::Denied { .. }
                    | DialError::NoAddresses
                    | DialError::Aborted
                    | DialError::LocalPeerId { .. }
                    | DialError::WrongPeerId { .. }),
                ..
            }) => {
                let reason = error.to_string(); // We can only forward the string repr but it is better than nothing.

                Shared::lock(&self.shared).on_dial_failure(peer_id, reason)
            }
            FromSwarm::DialFailure(DialFailure {
                peer_id: Some(peer_id),
                error: DialError::DialPeerConditionFalse(_),
                ..
            }) if self.direct_only
                && self.relayed_connections.values().any(|p| p == &peer_id) =>
            {
                // Direct-only mode never uses relayed `/p2p-circuit` connections for streams.
                // Only fail fast when the peer actually holds a relayed connection and has no
                // direct connection; if an independent direct dial is already in flight, let it
                // complete normally.
                let mut shared = Shared::lock(&self.shared);
                if !shared.has_connection(&peer_id) {
                    shared.on_dial_failure(
                        peer_id,
                        "no direct connection available (peer is relayed-only)".to_string(),
                    );
                }
            }
            _ => {}
        }
    }

    fn on_connection_handler_event(
        &mut self,
        _peer_id: PeerId,
        _connection_id: ConnectionId,
        event: THandlerOutEvent<Self>,
    ) {
        libp2p_core::util::unreachable(event);
    }

    fn poll(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        if let Poll::Ready(peer) = Shared::lock(&self.shared).poll_dial(cx) {
            return Poll::Ready(ToSwarm::Dial {
                opts: DialOpts::peer_id(peer)
                    .condition(PeerCondition::DisconnectedAndNotDialing)
                    .build(),
            });
        }

        Poll::Pending
    }
}

#[cfg(test)]
mod drop_cleanup_tests {
    use super::*;

    #[test]
    fn dropping_handler_without_connection_closed_frees_sender() {
        let mut behaviour = Behaviour::new();
        let peer = libp2p_identity::Keypair::ed25519_from_bytes([7u8; 32])
            .expect("ed25519")
            .public()
            .to_peer_id();
        let conn_id = ConnectionId::new_unchecked(42);
        let addr: Multiaddr = "/ip4/127.0.0.1/tcp/9010".parse().expect("valid multiaddr");

        let handler = behaviour
            .handle_established_inbound_connection(conn_id, peer, &addr, &addr)
            .expect("handler created");
        // Simulate a sibling NetworkBehaviour denying the connection: libp2p-swarm drops
        // the handler without emitting ConnectionEstablished or ConnectionClosed.
        drop(handler);

        // If Shared::senders leaked conn_id, a subsequent close would still see it; verify
        // via a second check that the sender map is clean.
        assert!(
            !Shared::lock(&behaviour.shared).has_sender(conn_id),
            "Handler::drop must remove connection sender from Shared::senders"
        );
    }

    #[test]
    fn direct_only_ignores_relayed_connections() {
        use libp2p_core::ConnectedPoint;

        let mut behaviour = Behaviour::new_direct_only();
        let peer = libp2p_identity::Keypair::ed25519_from_bytes([9u8; 32])
            .expect("ed25519")
            .public()
            .to_peer_id();
        let relay = libp2p_identity::Keypair::ed25519_from_bytes([8u8; 32])
            .expect("ed25519")
            .public()
            .to_peer_id();
        let inbound_relayed_conn = ConnectionId::new_unchecked(100);
        let outbound_relayed_conn = ConnectionId::new_unchecked(101);
        let direct_conn = ConnectionId::new_unchecked(102);

        let local_direct: Multiaddr = "/ip4/127.0.0.1/tcp/9010".parse().expect("valid multiaddr");
        let remote_direct: Multiaddr = "/ip4/127.0.0.1/tcp/40000".parse().expect("valid multiaddr");
        // Real libp2p-relay 0.22.0 ConnectedPoint::Listener layout:
        // local_addr carries `<relay_addr>/p2p-circuit`, while send_back_addr/remote_addr is bare `/p2p/<peer>`.
        let inbound_circuit_local: Multiaddr =
            format!("/ip4/198.51.100.1/udp/9010/quic-v1/p2p/{relay}/p2p-circuit")
                .parse()
                .expect("valid relayed local multiaddr");
        let inbound_circuit_remote: Multiaddr = format!("/p2p/{peer}")
            .parse()
            .expect("valid bare peer multiaddr");
        let outbound_circuit_remote: Multiaddr =
            format!("/ip4/198.51.100.1/udp/9010/quic-v1/p2p/{relay}/p2p-circuit/p2p/{peer}")
                .parse()
                .expect("valid relayed remote multiaddr");

        let _inbound_relayed_handler = behaviour
            .handle_established_inbound_connection(
                inbound_relayed_conn,
                peer,
                &inbound_circuit_local,
                &inbound_circuit_remote,
            )
            .expect("inbound relayed handler");
        assert!(
            !Shared::lock(&behaviour.shared).has_sender(inbound_relayed_conn),
            "inbound relayed connection (p2p-circuit on local_addr) must not register a stream sender in direct_only mode"
        );
        let inbound_endpoint = ConnectedPoint::Listener {
            local_addr: inbound_circuit_local.clone(),
            send_back_addr: inbound_circuit_remote.clone(),
        };
        behaviour.on_swarm_event(FromSwarm::ConnectionEstablished(ConnectionEstablished {
            peer_id: peer,
            connection_id: inbound_relayed_conn,
            endpoint: &inbound_endpoint,
            failed_addresses: &[],
            other_established: 0,
        }));
        assert!(
            !Shared::lock(&behaviour.shared).has_connection(&peer),
            "inbound relayed ConnectionEstablished must not register a direct stream connection"
        );
        assert!(
            behaviour
                .relayed_connections
                .contains_key(&inbound_relayed_conn),
            "inbound relayed ConnectionEstablished must be tracked in relayed_connections"
        );

        // Fast-fail DialPeerConditionFalse when only an inbound relayed connection exists.
        let mut sender = Shared::lock(&behaviour.shared).sender(peer);
        let (tx, mut rx) = futures::channel::oneshot::channel();
        sender
            .try_send(crate::handler::NewStream {
                protocol: libp2p_swarm::StreamProtocol::new("/test/1.0.0"),
                sender: tx,
            })
            .ok();
        let cond_err = DialError::DialPeerConditionFalse(PeerCondition::DisconnectedAndNotDialing);
        behaviour.on_swarm_event(FromSwarm::DialFailure(DialFailure {
            peer_id: Some(peer),
            error: &cond_err,
            connection_id: ConnectionId::new_unchecked(199),
        }));
        match rx.try_recv() {
            Ok(Some(Err(crate::OpenStreamError::Io(err)))) => {
                assert_eq!(err.kind(), std::io::ErrorKind::NotConnected);
            }
            other => panic!("expected fast-fail NotConnected for inbound-relayed peer, got {other:?}"),
        }

        let _outbound_relayed_handler = behaviour
            .handle_established_outbound_connection(
                outbound_relayed_conn,
                peer,
                &outbound_circuit_remote,
                Endpoint::Dialer,
                PortUse::Reuse,
            )
            .expect("outbound relayed handler");
        assert!(
            !Shared::lock(&behaviour.shared).has_sender(outbound_relayed_conn),
            "outbound relayed connection must not register a stream sender in direct_only mode"
        );
        let outbound_endpoint = ConnectedPoint::Dialer {
            address: outbound_circuit_remote,
            role_override: Endpoint::Dialer,
            port_use: PortUse::Reuse,
        };
        behaviour.on_swarm_event(FromSwarm::ConnectionEstablished(ConnectionEstablished {
            peer_id: peer,
            connection_id: outbound_relayed_conn,
            endpoint: &outbound_endpoint,
            failed_addresses: &[],
            other_established: 1,
        }));
        assert!(
            !Shared::lock(&behaviour.shared).has_connection(&peer),
            "outbound relayed ConnectionEstablished must not register a direct stream connection"
        );
        assert!(
            behaviour
                .relayed_connections
                .contains_key(&outbound_relayed_conn),
            "outbound relayed ConnectionEstablished must be tracked in relayed_connections"
        );

        let _direct_handler = behaviour
            .handle_established_inbound_connection(direct_conn, peer, &local_direct, &remote_direct)
            .expect("direct handler");
        assert!(
            Shared::lock(&behaviour.shared).has_sender(direct_conn),
            "direct connection must register a stream sender in direct_only mode"
        );
        let direct_endpoint = ConnectedPoint::Listener {
            local_addr: local_direct,
            send_back_addr: remote_direct,
        };
        behaviour.on_swarm_event(FromSwarm::ConnectionEstablished(ConnectionEstablished {
            peer_id: peer,
            connection_id: direct_conn,
            endpoint: &direct_endpoint,
            failed_addresses: &[],
            other_established: 2,
        }));
        assert!(
            Shared::lock(&behaviour.shared).has_connection(&peer),
            "direct ConnectionEstablished must register a stream connection"
        );
    }
}
