//! Placement stream runtime ownership inside the Swarm loop.
use super::{
    BackditBehaviour, NetworkError,
    protocol::{self, HostService, Request, Response},
};
use crate::{device::DeviceRevocation, workers::PlacementCpu};
use libp2p::{PeerId, Swarm};
use std::{io, sync::Arc};
use tokio::sync::oneshot;

pub(super) struct PlacementRuntime {
    pub host: Option<Arc<HostService>>,
    pub(super) streams: super::placement_streams::PlacementStreams,
}

impl PlacementRuntime {
    pub fn new(
        host: Option<Arc<HostService>>,
        control: libp2p_stream::Control,
        cpu: PlacementCpu,
    ) -> io::Result<Self> {
        let streams =
            super::placement_streams::PlacementStreams::new(control, host.is_some())?.with_cpu(cpu);
        Ok(Self { host, streams })
    }

    pub fn is_peer_busy(&self, peer: PeerId) -> bool {
        self.streams.is_peer_active(&peer)
    }

    pub fn send(
        &mut self,
        swarm: &mut Swarm<BackditBehaviour>,
        peer: PeerId,
        request: Request,
        revocations: Vec<DeviceRevocation>,
        sender: oneshot::Sender<Result<Response, NetworkError>>,
    ) {
        if sender.is_closed() {
            return;
        }
        let valid = protocol::wire::current_time().and_then(|now| request.validate_shape(now));
        if valid.is_err()
            || request.control.auth.certificate.peer_id().ok() != Some(*swarm.local_peer_id())
            || revocations.len() > crate::metadata::MAX_HOST_REVOCATIONS
        {
            let _ = sender.send(Err(NetworkError::Protocol(
                "Invalid local placement request".into(),
            )));
            return;
        }
        self.streams
            .send(super::placement_streams::OutboundRequest {
                peer,
                request,
                revocations,
                sender,
            });
    }

    pub fn disconnect(&mut self, peer: PeerId) {
        self.streams.disconnect(peer);
        if let Some(host) = &self.host {
            host.admission().disconnect(peer);
        }
    }

    pub async fn shutdown(self) -> Result<(), NetworkError> {
        let Self { host, streams } = self;
        drop(streams);
        if let Some(host) = host {
            host.drain().await?;
        }
        Ok(())
    }
}
