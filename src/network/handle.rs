//! NetworkHandle for sending commands to the network task.

use libp2p::{Multiaddr, PeerId};
use std::collections::{HashMap, HashSet};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};

use super::command::NetworkCommand;
use super::error::NetworkError;

/// Handle to send commands to the network task.
#[derive(Clone)]
pub struct NetworkHandle {
    pub(crate) cmd_tx: mpsc::Sender<NetworkCommand>,
}

impl NetworkHandle {
    /// Resolve the stored peer and wait for an actual authenticated transport
    /// connection. Account/storage authorization still belongs to the client.
    pub async fn connect_placement_peer(
        &self,
        peer: PeerId,
        hints: Vec<String>,
    ) -> Result<(), NetworkError> {
        if hints.len() > 16 || hints.iter().any(|hint| hint.len() > 512) {
            return Err(NetworkError::Protocol(
                "Placement route hints exceed bounds".into(),
            ));
        }
        tokio::time::timeout(Duration::from_secs(35), async {
            let (tx, rx) = oneshot::channel();
            self.cmd_tx
                .send(NetworkCommand::ConnectPlacementPeer {
                    peer,
                    hints,
                    response: tx,
                })
                .await
                .map_err(|_| NetworkError::ChannelClosed)?;
            rx.await.map_err(|_| NetworkError::ChannelClosed)?
        })
        .await
        .map_err(|_| NetworkError::PeerUnreachable("Peer discovery deadline exceeded".into()))?
    }

    pub async fn placement_route_stats(&self) -> Result<super::PlacementRouteStats, NetworkError> {
        tokio::time::timeout(Duration::from_secs(10), async {
            let (tx, rx) = oneshot::channel();
            self.cmd_tx
                .send(NetworkCommand::PlacementRouteStats { response: tx })
                .await
                .map_err(|_| NetworkError::ChannelClosed)?;
            rx.await.map_err(|_| NetworkError::ChannelClosed)
        })
        .await
        .map_err(|_| NetworkError::ChannelClosed)?
    }
    pub async fn placement_transport_stats(
        &self,
    ) -> Result<super::PlacementTransportStats, NetworkError> {
        tokio::time::timeout(Duration::from_secs(10), async {
            let (tx, rx) = oneshot::channel();
            self.cmd_tx
                .send(NetworkCommand::PlacementTransportStats { response: tx })
                .await
                .map_err(|_| NetworkError::ChannelClosed)?;
            rx.await.map_err(|_| NetworkError::ChannelClosed)
        })
        .await
        .map_err(|_| NetworkError::ChannelClosed)?
    }
    pub async fn placement_addresses(&self, peer: PeerId) -> Result<Vec<String>, NetworkError> {
        tokio::time::timeout(Duration::from_secs(10), async {
            let (tx, rx) = oneshot::channel();
            self.cmd_tx
                .send(NetworkCommand::PlacementAddresses { peer, response: tx })
                .await
                .map_err(|_| NetworkError::ChannelClosed)?;
            rx.await.map_err(|_| NetworkError::ChannelClosed)
        })
        .await
        .map_err(|_| NetworkError::PeerUnreachable("Route hint deadline exceeded".into()))?
    }

    pub async fn placement_addresses_batch(
        &self,
        peers: Vec<PeerId>,
    ) -> Result<HashMap<PeerId, Vec<String>>, NetworkError> {
        if peers.is_empty() {
            return Ok(HashMap::new());
        }
        tokio::time::timeout(Duration::from_secs(10), async {
            let (tx, rx) = oneshot::channel();
            self.cmd_tx
                .send(NetworkCommand::PlacementAddressesBatch {
                    peers,
                    response: tx,
                })
                .await
                .map_err(|_| NetworkError::ChannelClosed)?;
            rx.await.map_err(|_| NetworkError::ChannelClosed)
        })
        .await
        .map_err(|_| NetworkError::PeerUnreachable("Batch route hint deadline exceeded".into()))?
    }

    /// Batch fetch observed remote connection endpoints (`ConnectedPoint`) for candidate peers.
    pub async fn observed_peer_endpoints_batch(
        &self,
        peers: Vec<PeerId>,
    ) -> Result<HashMap<PeerId, Vec<String>>, NetworkError> {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (tx, rx) = oneshot::channel();
            self.cmd_tx
                .send(NetworkCommand::ObservedPeerEndpointsBatch {
                    peers,
                    response: tx,
                })
                .await
                .map_err(|_| NetworkError::ChannelClosed)?;
            rx.await.map_err(|_| NetworkError::ChannelClosed)
        })
        .await
        .map_err(|_| {
            NetworkError::PeerUnreachable("Batch endpoint lookup deadline exceeded".into())
        })?
    }

    /// Update the set of active bilateral partners protected from idle headroom eviction.
    pub async fn update_active_partners(&self, peers: HashSet<PeerId>) -> Result<(), NetworkError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(NetworkCommand::UpdateActivePartners {
                peers,
                response: tx,
            })
            .await
            .map_err(|_| NetworkError::ChannelClosed)?;
        rx.await.map_err(|_| NetworkError::ChannelClosed)?;
        Ok(())
    }
    /// Bound command submission and the full response wait to one deadline.
    /// A timed-out caller does not cancel an already-admitted host mutation.
    pub async fn placement_request(
        &self,
        peer: PeerId,
        request: super::protocol::Request,
        host_revocations: Vec<crate::device::DeviceRevocation>,
    ) -> Result<super::protocol::Response, NetworkError> {
        tokio::time::timeout(Duration::from_secs(65), async {
            let (tx, rx) = oneshot::channel();
            self.cmd_tx
                .send(NetworkCommand::Placement {
                    peer,
                    request: Box::new(request),
                    host_revocations,
                    response: tx,
                })
                .await
                .map_err(|_| NetworkError::ChannelClosed)?;
            rx.await.map_err(|_| NetworkError::ChannelClosed)?
        })
        .await
        .map_err(|_| NetworkError::PeerUnreachable("Placement request timed out".into()))?
    }

    /// Dial a peer by multiaddress.
    pub async fn dial(&self, addr: Multiaddr) -> Result<(), NetworkError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(NetworkCommand::Dial { addr, response: tx })
            .await
            .map_err(|_| NetworkError::ChannelClosed)?;
        rx.await.map_err(|_| NetworkError::ChannelClosed)?
    }

    /// Get our local peer ID.
    pub async fn local_peer_id(&self) -> Result<PeerId, NetworkError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(NetworkCommand::LocalPeerId { response: tx })
            .await
            .map_err(|_| NetworkError::ChannelClosed)?;
        rx.await.map_err(|_| NetworkError::ChannelClosed)
    }

    /// Get our listening addresses.
    pub async fn listening_addresses(&self) -> Result<Vec<Multiaddr>, NetworkError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(NetworkCommand::ListeningAddresses { response: tx })
            .await
            .map_err(|_| NetworkError::ChannelClosed)?;
        rx.await.map_err(|_| NetworkError::ChannelClosed)
    }

    /// Get the count of connected peers.
    pub async fn connected_peer_count(&self) -> Result<usize, NetworkError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(NetworkCommand::GetConnectedPeerCount { response: tx })
            .await
            .map_err(|_| NetworkError::ChannelClosed)?;
        rx.await.map_err(|_| NetworkError::ChannelClosed)
    }

    /// Get the list of connected peer IDs.
    pub async fn get_connected_peers(&self) -> Result<Vec<PeerId>, NetworkError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(NetworkCommand::GetConnectedPeers { response: tx })
            .await
            .map_err(|_| NetworkError::ChannelClosed)?;
        rx.await.map_err(|_| NetworkError::ChannelClosed)
    }

    /// Get peers known via Identify to run in zero-storage (`Bootstrap`) mode.
    pub async fn zero_storage_peers(&self) -> HashSet<PeerId> {
        let (tx, rx) = oneshot::channel();
        if self
            .cmd_tx
            .send(NetworkCommand::GetZeroStoragePeers { response: tx })
            .await
            .is_err()
        {
            return HashSet::new();
        }
        rx.await.unwrap_or_default()
    }

    /// Get peers known via Identify or live handshake to advertise `;pool=closed`.
    pub async fn pool_closed_peers(&self) -> HashSet<PeerId> {
        let (tx, rx) = oneshot::channel();
        if self
            .cmd_tx
            .send(NetworkCommand::GetPoolClosedPeers { response: tx })
            .await
            .is_err()
        {
            return HashSet::new();
        }
        rx.await.unwrap_or_default()
    }

    /// Get connected peers whose active connections are all `/p2p-circuit` (no direct connection).
    pub async fn relayed_only_peers(&self) -> HashSet<PeerId> {
        let (tx, rx) = oneshot::channel();
        if self
            .cmd_tx
            .send(NetworkCommand::GetRelayedOnlyPeers { response: tx })
            .await
            .is_err()
        {
            return HashSet::new();
        }
        rx.await.unwrap_or_default()
    }

    /// Best-effort non-blocking update of a peer's live `pool_open` status.
    pub fn try_record_peer_pool_status(&self, peer: PeerId, pool_open: Option<bool>) {
        let _ = self
            .cmd_tx
            .try_send(NetworkCommand::RecordPeerPoolStatus { peer, pool_open });
    }

    /// Get peers' advertised coarse capacity tiers (`S`/`M`/`L`/`XL`).
    pub async fn peer_capacity_tiers(&self) -> HashMap<PeerId, crate::network::pow::CapacityTier> {
        let (tx, rx) = oneshot::channel();
        if self
            .cmd_tx
            .send(NetworkCommand::GetPeerCapacityTiers { response: tx })
            .await
            .is_err()
        {
            return HashMap::new();
        }
        rx.await.unwrap_or_default()
    }

    /// Test helper: returns `true` once Identify + PoW verification + Kademlia insertion completed.
    #[cfg(test)]
    pub async fn is_pow_verified(&self, peer: PeerId) -> bool {
        let (tx, rx) = oneshot::channel();
        if self
            .cmd_tx
            .send(NetworkCommand::IsPowVerified { peer, response: tx })
            .await
            .is_err()
        {
            return false;
        }
        rx.await.unwrap_or(false)
    }

    /// Store a record in the DHT (for Cloud Header backup).
    pub async fn put_dht_record(&self, key: [u8; 32], value: Vec<u8>) -> Result<(), NetworkError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(NetworkCommand::PutDhtRecord {
                key,
                value,
                response: tx,
            })
            .await
            .map_err(|_| NetworkError::ChannelClosed)?;
        rx.await.map_err(|_| NetworkError::ChannelClosed)?
    }

    /// Get a record from the DHT (for Cloud Header recovery, with 30 second timeout).
    pub async fn get_dht_record(&self, key: [u8; 32]) -> Result<Option<Vec<u8>>, NetworkError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(NetworkCommand::GetDhtRecord { key, response: tx })
            .await
            .map_err(|_| NetworkError::ChannelClosed)?;

        // Wrap in 30 second timeout
        tokio::time::timeout(Duration::from_secs(30), rx)
            .await
            .map_err(|_| NetworkError::RequestFailed("DHT query timed out after 30s".into()))?
            .map_err(|_| NetworkError::ChannelClosed)?
    }

    /// Register this node as a provider for a DHT key (host-side Recovery Capsule advertisement).
    pub async fn start_providing(&self, key: [u8; 32]) -> Result<(), NetworkError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(NetworkCommand::StartProviding { key, response: tx })
            .await
            .map_err(|_| NetworkError::ChannelClosed)?;
        tokio::time::timeout(Duration::from_secs(30), rx)
            .await
            .map_err(|_| NetworkError::RequestFailed("start_providing timed out after 30s".into()))?
            .map_err(|_| NetworkError::ChannelClosed)?
    }

    /// Queue a DHT provider advertisement without blocking on Kademlia peer lookup timeouts.
    pub async fn queue_start_providing(&self, key: [u8; 32]) -> Result<(), NetworkError> {
        let (tx, _rx) = oneshot::channel();
        self.cmd_tx
            .send(NetworkCommand::StartProviding { key, response: tx })
            .await
            .map_err(|_| NetworkError::ChannelClosed)
    }

    /// Discover providers for a key in the DHT (clean-machine Recovery Capsule discovery).
    pub async fn get_providers(&self, key: [u8; 32]) -> Result<HashSet<PeerId>, NetworkError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(NetworkCommand::GetProviders { key, response: tx })
            .await
            .map_err(|_| NetworkError::ChannelClosed)?;
        tokio::time::timeout(Duration::from_secs(30), rx)
            .await
            .map_err(|_| NetworkError::RequestFailed("get_providers timed out after 30s".into()))?
            .map_err(|_| NetworkError::ChannelClosed)?
    }

    /// UI1: Get current NAT status for GUI display.
    ///
    /// Returns "public", "private", or "unknown" based on AutoNAT probing results.
    pub async fn get_nat_status(&self) -> Result<String, NetworkError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(NetworkCommand::GetNatStatus { response: tx })
            .await
            .map_err(|_| NetworkError::ChannelClosed)?;
        rx.await.map_err(|_| NetworkError::ChannelClosed)
    }

    /// Query structured NAT, dual-stack listener, external address, and relay reservation telemetry.
    pub async fn get_reachability(&self) -> Result<super::NetworkReachability, NetworkError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(NetworkCommand::GetReachability { response: tx })
            .await
            .map_err(|_| NetworkError::ChannelClosed)?;
        rx.await.map_err(|_| NetworkError::ChannelClosed)
    }

    /// Issue #6: Get DHT mode for Dashboard display.
    ///
    /// Returns "full" (server mode), "partial" (client mode), or "unknown".
    pub async fn get_dht_mode(&self) -> Result<String, NetworkError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(NetworkCommand::GetDhtMode { response: tx })
            .await
            .map_err(|_| NetworkError::ChannelClosed)?;
        rx.await.map_err(|_| NetworkError::ChannelClosed)
    }

    /// Disconnect a peer immediately (best-effort).
    pub async fn disconnect_peer(&self, peer: PeerId) {
        let _ = self
            .cmd_tx
            .send(NetworkCommand::DisconnectPeer { peer })
            .await;
    }

    /// Discover closest peers from Kademlia DHT (bounded with a 10s fallback timeout).
    pub async fn discover_closest_peers(&self, target: PeerId) -> Vec<PeerId> {
        let (tx, rx) = oneshot::channel();
        if self
            .cmd_tx
            .send(NetworkCommand::DiscoverClosestPeers {
                target,
                response: tx,
            })
            .await
            .is_err()
        {
            return Vec::new();
        }
        tokio::time::timeout(Duration::from_secs(10), rx)
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or_default()
    }

    /// Replace the in-memory banned peer set (applies immediately).
    pub async fn set_banned_peers(&self, peers: HashSet<PeerId>) -> Result<(), NetworkError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(NetworkCommand::SetBannedPeers {
                peers,
                response: tx,
            })
            .await
            .map_err(|_| NetworkError::ChannelClosed)?;
        rx.await.map_err(|_| NetworkError::ChannelClosed)?;
        Ok(())
    }
}
