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
        _: &Multiaddr,
        _: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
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
        _: &Multiaddr,
        _: Endpoint,
        _: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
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
                ..
            }) => Shared::lock(&self.shared).on_connection_established(connection_id, peer_id),
            FromSwarm::ConnectionClosed(ConnectionClosed { connection_id, .. }) => {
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
}
