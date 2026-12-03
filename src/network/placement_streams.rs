//! Bounded, sequential exchanges on authenticated libp2p streams. Host mutations
//! stay owned by HostService when a stream, timeout, or caller disappears.
use super::{
    NetworkError,
    protocol::{self, HostService, PlacementCodec, Request, Response},
};
use crate::{device::DeviceRevocation, workers::PlacementCpu};
use futures::{StreamExt, future::BoxFuture, stream::FuturesUnordered};
use libp2p::{Multiaddr, PeerId, Stream};
use std::{
    collections::HashMap,
    io,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

const MAX_OUTBOUND: usize = 256;
const MAX_INBOUND: usize = 64;
const MAX_INBOUND_PER_PEER: usize = 2;
const MAX_EXCHANGES: u16 = 256;
const MAX_LIFETIME: Duration = Duration::from_secs(300);
const IDLE_LIFETIME: Duration = Duration::from_secs(30);
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, Default)]
pub struct PlacementTransportStats {
    pub connections_opened: u64,
    pub outbound_streams: u64,
    pub inbound_streams: u64,
    pub outbound_exchanges: u64,
    pub inbound_exchanges: u64,
    pub active_outbound: usize,
    pub active_inbound: usize,
    pub idle_outbound: usize,
}
#[derive(Default)]
struct Counters {
    outbound_streams: AtomicU64,
    inbound_streams: AtomicU64,
    outbound_exchanges: AtomicU64,
    inbound_exchanges: AtomicU64,
}
struct ReusableStream {
    stream: Stream,
    opened: Instant,
    last_used: Instant,
    exchanges: u16,
}
impl ReusableStream {
    fn reusable(&self) -> bool {
        self.exchanges < MAX_EXCHANGES
            && self.opened.elapsed() < MAX_LIFETIME
            && self.last_used.elapsed() < IDLE_LIFETIME
    }
}
pub(super) struct OutboundRequest {
    pub peer: PeerId,
    pub request: Request,
    pub revocations: Vec<DeviceRevocation>,
    pub sender: oneshot::Sender<Result<Response, NetworkError>>,
}
enum Outcome {
    Response(Box<Response>, ReusableStream),
}
pub(super) enum Completion {
    Outbound(Box<OutboundCompletion>),
    Inbound { peer: PeerId, id: u64 },
}
impl Completion {
    pub fn peer(&self) -> PeerId {
        match self {
            Self::Outbound(out) => out.peer,
            Self::Inbound { peer, .. } => *peer,
        }
    }
}
pub(super) struct OutboundCompletion {
    peer: PeerId,
    sender: oneshot::Sender<Result<Response, NetworkError>>,
    result: Result<Outcome, NetworkError>,
}

pub(super) struct PlacementStreams {
    control: libp2p_stream::Control,
    incoming: Option<libp2p_stream::IncomingStreams>,
    jobs: FuturesUnordered<BoxFuture<'static, Completion>>,
    outbound: HashMap<PeerId, CancellationToken>,
    inbound: HashMap<PeerId, HashMap<u64, CancellationToken>>,
    idle: HashMap<PeerId, ReusableStream>,
    next_inbound: u64,
    counters: Arc<Counters>,
    connections_opened: u64,
    cpu: PlacementCpu,
}
impl PlacementStreams {
    pub fn new(mut control: libp2p_stream::Control, host: bool) -> io::Result<Self> {
        let incoming = if host {
            Some(
                control
                    .accept(protocol::STREAM_PROTOCOL)
                    .map_err(io::Error::other)?,
            )
        } else {
            None
        };
        Ok(Self {
            control,
            incoming,
            jobs: FuturesUnordered::new(),
            outbound: HashMap::new(),
            inbound: HashMap::new(),
            idle: HashMap::new(),
            next_inbound: 0,
            counters: Arc::new(Counters::default()),
            connections_opened: 0,
            cpu: PlacementCpu::default(),
        })
    }
    pub fn with_cpu(mut self, cpu: PlacementCpu) -> Self {
        self.cpu = cpu;
        self
    }
    pub fn note_connection(&mut self) {
        self.connections_opened = self.connections_opened.saturating_add(1);
    }
    pub fn stats(&self) -> PlacementTransportStats {
        PlacementTransportStats {
            connections_opened: self.connections_opened,
            outbound_streams: self.counters.outbound_streams.load(Ordering::Relaxed),
            inbound_streams: self.counters.inbound_streams.load(Ordering::Relaxed),
            outbound_exchanges: self.counters.outbound_exchanges.load(Ordering::Relaxed),
            inbound_exchanges: self.counters.inbound_exchanges.load(Ordering::Relaxed),
            active_outbound: self.outbound.len(),
            active_inbound: self.inbound.values().map(HashMap::len).sum(),
            idle_outbound: self.idle.len(),
        }
    }
    pub fn has_jobs(&self) -> bool {
        !self.jobs.is_empty()
    }
    pub async fn completed(&mut self) -> Option<Completion> {
        self.jobs.next().await
    }
    pub fn take_incoming(&mut self) -> Option<libp2p_stream::IncomingStreams> {
        self.incoming.take()
    }
    pub fn expire_idle(&mut self) {
        self.idle.retain(|_, stream| stream.reusable());
    }
    pub fn is_peer_active(&self, peer: &PeerId) -> bool {
        self.outbound.contains_key(peer) || self.inbound.get(peer).is_some_and(|m| !m.is_empty())
    }
    pub fn send(&mut self, operation: OutboundRequest) {
        let OutboundRequest {
            peer,
            request,
            revocations,
            sender,
        } = operation;
        if sender.is_closed() {
            return;
        }
        // One exchange per peer prevents multiplexing replies or unbounded queues
        // inside a stream. The shared client serializes this route normally.
        if self.outbound.len() >= MAX_OUTBOUND || self.outbound.contains_key(&peer) {
            let _ = sender.send(Err(NetworkError::ResourceUnavailable));
            return;
        }
        self.expire_idle();
        let cached = self.idle.remove(&peer);
        if cached.is_none()
            && self.idle.len() + self.outbound.len() >= MAX_OUTBOUND
            && let Some(oldest) = self
                .idle
                .iter()
                .min_by_key(|(_, stream)| stream.last_used)
                .map(|(peer, _)| *peer)
        {
            self.idle.remove(&oldest);
        }
        let cancel = CancellationToken::new();
        self.outbound.insert(peer, cancel.clone());
        // At most MAX_OUTBOUND clones can submit an open concurrently.
        let mut control = self.control.clone();
        let counters = self.counters.clone();
        let cpu = self.cpu.clone();
        self.jobs.push(Box::pin(async move {
            let exchange = async {
                let mut lease = if let Some(cached) = cached {
                    cached
                } else {
                    match control.open_stream(peer, protocol::STREAM_PROTOCOL).await {
                        Ok(stream) => {
                            counters.outbound_streams.fetch_add(1, Ordering::Relaxed);
                            ReusableStream { stream, opened: Instant::now(), last_used: Instant::now(), exchanges: 0 }
                        }
                        Err(libp2p_stream::OpenStreamError::UnsupportedProtocol(_)) => {
                            return Err(NetworkError::Protocol(
                                "Peer does not support placement stream protocol".into(),
                            ));
                        }
                        Err(error) => {
                            tracing::debug!(peer = %peer, error = ?error, "Placement stream negotiation failed");
                            #[cfg(test)]
                            eprintln!("placement-stream-open-failed: peer={peer} error={error:?}");
                            return Err(NetworkError::PeerUnreachable("Placement stream negotiation failed".into()));
                        }
                    }
                };
                let signed = request.control.clone();
                let mut codec = PlacementCodec::default().with_cpu(cpu.clone());
                codec.write_stream_request(&mut lease.stream, request).await.map_err(stream_error)?;
                let response = codec.read_stream_response(&mut lease.stream).await.map_err(stream_error)?;
                let response = cpu.run(move || {
                    let now = protocol::wire::current_time()?;
                    response.verify_for(&signed, peer, signed.auth.target, &revocations, now)?;
                    Ok::<_, io::Error>(response)
                }).await.map_err(stream_error)?
                    .map_err(|err| {
                        tracing::warn!(
                            peer = %peer,
                            error = %err,
                            "Placement response verify_for failed"
                        );
                        NetworkError::PlacementAuthenticationFailed
                    })?;
                counters.outbound_exchanges.fetch_add(1, Ordering::Relaxed);
                lease.exchanges += 1;
                lease.last_used = Instant::now();
                Ok(Outcome::Response(Box::new(response), lease))
            };
            let result = tokio::select! {
                biased;
                _ = cancel.cancelled() => Err(NetworkError::ChannelClosed),
                result = tokio::time::timeout(EXCHANGE_TIMEOUT, exchange) => {
                    result.unwrap_or_else(|_| Err(NetworkError::PeerUnreachable("Placement stream deadline exceeded".into())))
                }
            };
            Completion::Outbound(Box::new(OutboundCompletion { peer, sender, result }))
        }));
    }
    pub fn accept(
        &mut self,
        peer: PeerId,
        stream: Stream,
        host: Arc<HostService>,
        remote_addr: Option<Multiaddr>,
    ) {
        let active: usize = self.inbound.values().map(HashMap::len).sum();
        if active >= MAX_INBOUND
            || self
                .inbound
                .get(&peer)
                .is_some_and(|streams| streams.len() >= MAX_INBOUND_PER_PEER)
        {
            return;
        }
        let id = self.next_inbound;
        self.next_inbound = self.next_inbound.wrapping_add(1);
        let cancel = CancellationToken::new();
        self.inbound
            .entry(peer)
            .or_default()
            .insert(id, cancel.clone());
        let counters = self.counters.clone();
        counters.inbound_streams.fetch_add(1, Ordering::Relaxed);
        self.jobs.push(Box::pin(async move {
            let serve = serve(peer, stream, host, counters, remote_addr);
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {},
                _ = serve => {},
            }
            Completion::Inbound { peer, id }
        }));
    }
    pub fn finish(&mut self, completion: Completion, allowed: impl Fn(PeerId) -> bool) {
        match completion {
            Completion::Inbound { peer, id } => {
                if let Some(streams) = self.inbound.get_mut(&peer) {
                    streams.remove(&id);
                    if streams.is_empty() {
                        self.inbound.remove(&peer);
                    }
                }
            }
            Completion::Outbound(completion) => {
                let OutboundCompletion {
                    peer,
                    sender,
                    result,
                } = *completion;
                self.outbound.remove(&peer);
                if !allowed(peer) {
                    let _ = sender.send(Err(NetworkError::PlacementAuthenticationFailed));
                    return;
                }
                match result {
                    Ok(Outcome::Response(response, lease)) => {
                        if let Err(err) = protocol::wire::current_time()
                            .and_then(|now| response.recheck_auth(now))
                        {
                            tracing::warn!(
                                peer = %peer,
                                error = %err,
                                "Placement response recheck_auth failed"
                            );
                            let _ = sender.send(Err(NetworkError::PlacementAuthenticationFailed));
                            return;
                        }
                        // Error replies are also signed/correlated; a new proof
                        // can use the same stream, but cannot use an old session.
                        if lease.reusable() {
                            if self.idle.len() >= MAX_OUTBOUND
                                && let Some(oldest) = self
                                    .idle
                                    .iter()
                                    .min_by_key(|(_, stream)| stream.last_used)
                                    .map(|(peer, _)| *peer)
                            {
                                self.idle.remove(&oldest);
                            }
                            self.idle.insert(peer, lease);
                        }
                        let _ = sender.send(Ok(*response));
                    }
                    Err(error) => {
                        let _ = sender.send(Err(error));
                    }
                }
            }
        }
    }
    pub fn disconnect(&mut self, peer: PeerId) {
        self.idle.remove(&peer);
        if let Some(cancel) = self.outbound.get(&peer) {
            cancel.cancel();
        }
        if let Some(streams) = self.inbound.get(&peer) {
            for cancel in streams.values() {
                cancel.cancel();
            }
        }
    }
}

async fn serve(
    peer: PeerId,
    mut stream: Stream,
    host: Arc<HostService>,
    counters: Arc<Counters>,
    remote_addr: Option<Multiaddr>,
) {
    let mut codec = PlacementCodec::with_admission(host.admission())
        .with_cpu(host.cpu())
        .with_reject_inbound_payloads(host.is_zero_storage());
    let lifetime = tokio::time::Instant::now() + MAX_LIFETIME;
    for _ in 0..MAX_EXCHANGES {
        let deadline = lifetime.min(tokio::time::Instant::now() + EXCHANGE_TIMEOUT);
        let operation = async {
            let request = codec.read_stream_request(&mut stream, peer).await?;
            // The independently bounded host owns the mutation through disk/DB
            // reconciliation. Dropping this waiter cannot abort publication.
            let response = host
                .handle_with_addr(request, peer, remote_addr.as_ref())
                .await?;
            codec.write_stream_response(&mut stream, response).await?;
            counters.inbound_exchanges.fetch_add(1, Ordering::Relaxed);
            Ok::<_, io::Error>(())
        };
        if !matches!(
            tokio::time::timeout_at(deadline, operation).await,
            Ok(Ok(()))
        ) {
            break;
        }
    }
}
fn stream_error(error: io::Error) -> NetworkError {
    match error.kind() {
        io::ErrorKind::PermissionDenied => {
            tracing::warn!(error = %error, "Placement stream PermissionDenied");
            NetworkError::PlacementAuthenticationFailed
        }
        io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput => {
            NetworkError::CorruptedPlacement
        }
        io::ErrorKind::WouldBlock => NetworkError::ResourceUnavailable,
        _ => NetworkError::PeerUnreachable("Placement stream unavailable".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn outbound_admission_bounds_jobs_and_disconnect_releases_pending_owner() {
        let behaviour = libp2p_stream::Behaviour::new();
        let mut streams = PlacementStreams::new(behaviour.new_control(), false).unwrap();
        let now = protocol::wire::current_time().unwrap();
        let identity = crate::identity::IdentityBundle::from_mnemonic(
            &bip39::Mnemonic::from_entropy(&[91; 32]).unwrap(),
            now - 1,
        )
        .unwrap();
        let request = || {
            Request::signed(
                &identity,
                Some(identity.account().account_id()),
                [0; 32],
                protocol::RequestOperation::Hello,
                None,
                now,
            )
            .unwrap()
        };
        let peers: Vec<_> = (0..MAX_OUTBOUND).map(|_| PeerId::random()).collect();
        let mut receivers = Vec::new();
        for peer in &peers {
            let (sender, receiver) = oneshot::channel();
            streams.send(OutboundRequest {
                peer: *peer,
                request: request(),
                revocations: vec![],
                sender,
            });
            receivers.push(receiver);
        }
        assert_eq!(streams.stats().active_outbound, MAX_OUTBOUND);
        assert_eq!(streams.jobs.len(), MAX_OUTBOUND);
        for peer in [peers[0], PeerId::random()] {
            let (sender, receiver) = oneshot::channel();
            streams.send(OutboundRequest {
                peer,
                request: request(),
                revocations: vec![],
                sender,
            });
            assert!(matches!(
                receiver.await.unwrap(),
                Err(NetworkError::ResourceUnavailable)
            ));
        }
        streams.disconnect(peers[0]);
        let completion = tokio::time::timeout(Duration::from_secs(1), streams.completed())
            .await
            .unwrap()
            .unwrap();
        streams.finish(completion, |_| true);
        assert!(matches!(
            receivers.remove(0).await.unwrap(),
            Err(NetworkError::ChannelClosed)
        ));
        assert_eq!(streams.stats().active_outbound, MAX_OUTBOUND - 1);
        // No swarm was polled or background task spawned. Dropping the bounded
        // runtime owns every remaining request/sender and releases those waits.
        drop(streams);
        for receiver in receivers {
            assert!(receiver.await.is_err());
        }
    }
}
