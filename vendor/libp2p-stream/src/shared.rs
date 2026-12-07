use std::{
    collections::{HashMap, VecDeque, hash_map::Entry},
    io,
    sync::{Arc, Mutex, MutexGuard},
    task::{Context, Poll, Waker},
};

use futures::channel::mpsc;
use libp2p_identity::PeerId;
use libp2p_swarm::{ConnectionId, Stream, StreamProtocol};
use rand::seq::IteratorRandom as _;

use crate::{AlreadyRegistered, IncomingStreams, handler::NewStream};

pub(crate) struct Shared {
    /// Tracks the supported inbound protocols created via
    /// [`Control::accept`](crate::Control::accept).
    ///
    /// For each [`StreamProtocol`], we hold the [`mpsc::Sender`] corresponding to the
    /// [`mpsc::Receiver`] in [`IncomingStreams`].
    supported_inbound_protocols: HashMap<StreamProtocol, mpsc::Sender<(PeerId, Stream)>>,

    connections: HashMap<ConnectionId, PeerId>,
    senders: HashMap<ConnectionId, mpsc::Sender<NewStream>>,

    /// Tracks channel pairs for a peer whilst we are dialing them.
    pending_channels: HashMap<PeerId, (mpsc::Sender<NewStream>, mpsc::Receiver<NewStream>)>,

    // Each pending peer owns one notification. A burst cannot lose hints while
    // the behaviour is between polls; callers bound pending stream ownership.
    pending_dials: VecDeque<PeerId>,
    dial_waker: Option<Waker>,
}

#[cfg(test)]
mod tests {
    use super::*;
    fn peer(value: u8) -> PeerId {
        PeerId::from_bytes(&[0, 1, value]).unwrap()
    }
    #[test]
    fn burst_dials_are_retained_once_per_peer_and_resolved_hints_are_removed() {
        let mut shared = Shared::new();
        let waker = futures::task::noop_waker();
        let mut cx = Context::from_waker(&waker);
        assert!(shared.poll_dial(&mut cx).is_pending());
        for value in 1..=128 {
            drop(shared.sender(peer(value)));
            drop(shared.sender(peer(value)));
        }
        assert_eq!(shared.pending_channels.len(), 128);
        assert_eq!(shared.pending_dials.len(), 128);
        for value in 1..=128 {
            assert_eq!(shared.poll_dial(&mut cx), Poll::Ready(peer(value)));
        }
        assert!(shared.poll_dial(&mut cx).is_pending());
        shared.on_dial_failure(peer(1), "test failure".into());
        drop(shared.sender(peer(1)));
        assert_eq!(shared.pending_dials.len(), 1);
        shared.on_connection_established(ConnectionId::new_unchecked(1), peer(1));
        assert!(shared.pending_dials.is_empty());
        let receiver = shared.receiver(peer(1), ConnectionId::new_unchecked(1));
        assert!(!shared.pending_channels.contains_key(&peer(1)));
        drop(receiver);
        shared.on_connection_closed(ConnectionId::new_unchecked(1));
        assert!(shared.senders.is_empty());
    }
    #[test]
    fn repeated_connections_release_sender_allocations() {
        let mut shared = Shared::new();
        for value in 0..1024 {
            let connection = ConnectionId::new_unchecked(value);
            let receiver = shared.receiver(peer(1), connection);
            shared.on_connection_established(connection, peer(1));
            assert_eq!(shared.senders.len(), 1);
            assert_eq!(shared.connections.len(), 1);
            drop(receiver);
            shared.on_connection_closed(connection);
            assert!(shared.senders.is_empty());
            assert!(shared.connections.is_empty());
        }
    }
}

impl Shared {
    pub(crate) fn lock(shared: &Arc<Mutex<Shared>>) -> MutexGuard<'_, Shared> {
        shared.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl Shared {
    pub(crate) fn new() -> Self {
        Self {
            pending_dials: VecDeque::new(),
            dial_waker: None,
            connections: Default::default(),
            senders: Default::default(),
            pending_channels: Default::default(),
            supported_inbound_protocols: Default::default(),
        }
    }

    pub(crate) fn poll_dial(&mut self, cx: &mut Context<'_>) -> Poll<PeerId> {
        if let Some(peer) = self.pending_dials.pop_front() {
            return Poll::Ready(peer);
        }
        self.dial_waker = Some(cx.waker().clone());
        Poll::Pending
    }

    pub(crate) fn accept(
        &mut self,
        protocol: StreamProtocol,
    ) -> Result<IncomingStreams, AlreadyRegistered> {
        self.supported_inbound_protocols
            .retain(|_, sender| !sender.is_closed());

        if self.supported_inbound_protocols.contains_key(&protocol) {
            return Err(AlreadyRegistered);
        }

        const INBOUND_STREAM_CHANNEL_CAPACITY: usize = 64;
        let (sender, receiver) = mpsc::channel(INBOUND_STREAM_CHANNEL_CAPACITY);
        self.supported_inbound_protocols
            .insert(protocol.clone(), sender);

        Ok(IncomingStreams::new(receiver))
    }

    /// Lists the protocols for which we have an active [`IncomingStreams`] instance.
    pub(crate) fn supported_inbound_protocols(&mut self) -> Vec<StreamProtocol> {
        self.supported_inbound_protocols
            .retain(|_, sender| !sender.is_closed());

        self.supported_inbound_protocols.keys().cloned().collect()
    }

    pub(crate) fn on_inbound_stream(
        &mut self,
        remote: PeerId,
        stream: Stream,
        protocol: StreamProtocol,
    ) {
        match self.supported_inbound_protocols.entry(protocol.clone()) {
            Entry::Occupied(mut entry) => match entry.get_mut().try_send((remote, stream)) {
                Ok(()) => {}
                Err(e) if e.is_full() => {
                    tracing::debug!(%protocol, "Channel is full, dropping inbound stream");
                }
                Err(e) if e.is_disconnected() => {
                    tracing::debug!(%protocol, "Channel is gone, dropping inbound stream");
                    entry.remove();
                }
                _ => unreachable!(),
            },
            Entry::Vacant(_) => {
                tracing::debug!(%protocol, "channel is gone, dropping inbound stream");
            }
        }
    }

    pub(crate) fn on_connection_established(&mut self, conn: ConnectionId, peer: PeerId) {
        self.connections.insert(conn, peer);
        self.pending_dials.retain(|pending| *pending != peer);
    }

    #[cfg(test)]
    pub(crate) fn has_sender(&self, conn: ConnectionId) -> bool {
        self.senders.contains_key(&conn)
    }

    pub(crate) fn on_connection_closed(&mut self, conn: ConnectionId) {
        self.connections.remove(&conn);
        self.senders.remove(&conn);
    }

    pub(crate) fn on_dial_failure(&mut self, peer: PeerId, reason: String) {
        self.pending_dials.retain(|pending| *pending != peer);
        let Some((_, mut receiver)) = self.pending_channels.remove(&peer) else {
            return;
        };

        while let Ok(new_stream) = receiver.try_recv() {
            let _ = new_stream
                .sender
                .send(Err(crate::OpenStreamError::Io(io::Error::new(
                    io::ErrorKind::NotConnected,
                    reason.clone(),
                ))));
        }
    }

    pub(crate) fn has_connection(&self, peer: &PeerId) -> bool {
        self.connections.values().any(|p| p == peer)
    }

    pub(crate) fn sender(&mut self, peer: PeerId) -> mpsc::Sender<NewStream> {
        let maybe_sender = self
            .connections
            .iter()
            .filter_map(|(c, p)| (p == &peer).then_some(c))
            .choose(&mut rand::rng())
            .and_then(|c| self.senders.get(c));

        match maybe_sender {
            Some(sender) => {
                tracing::debug!("Returning sender to existing connection");

                sender.clone()
            }
            None => {
                tracing::debug!(%peer, "Not connected to peer, initiating dial");

                if let Entry::Vacant(entry) = self.pending_channels.entry(peer) {
                    entry.insert(mpsc::channel(0));
                    self.pending_dials.push_back(peer);
                    if let Some(waker) = self.dial_waker.take() {
                        waker.wake();
                    }
                }
                let (sender, _) = self
                    .pending_channels
                    .get(&peer)
                    .expect("pending peer inserted");

                sender.clone()
            }
        }
    }

    pub(crate) fn receiver(
        &mut self,
        peer: PeerId,
        connection: ConnectionId,
    ) -> mpsc::Receiver<NewStream> {
        if let Some((sender, receiver)) = self.pending_channels.remove(&peer) {
            tracing::debug!(%peer, %connection, "Returning existing pending receiver");

            self.senders.insert(connection, sender);
            return receiver;
        }

        tracing::debug!(%peer, %connection, "Creating new channel pair");

        let (sender, receiver) = mpsc::channel(0);
        self.senders.insert(connection, sender);

        receiver
    }
}
