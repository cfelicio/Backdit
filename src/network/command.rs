//! Network commands for the command channel.

use libp2p::{Multiaddr, PeerId};
use std::collections::{HashMap, HashSet};
use tokio::sync::oneshot;

use super::error::NetworkError;

/// Structured reachability & dual-stack telemetry snapshot for `GET /api/v1/status`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetworkReachability {
    pub nat_status: String,
    pub ipv4_listening: bool,
    pub ipv6_listening: bool,
    pub external_addresses: Vec<String>,
    pub relay_reservations: usize,
    pub connections_in: usize,
    pub connections_out: usize,
    pub connections_total: usize,
    pub sticky_partners_connected: usize,
    pub sticky_partners_total: usize,
    pub soft_watermark_in: usize,
    pub soft_watermark_out: usize,
    pub soft_watermark_total: usize,
    pub latest_bootnode_version: Option<String>,
}

/// Commands that can be sent to the network task.
#[derive(Debug)]
pub enum NetworkCommand {
    ConnectPlacementPeer {
        peer: PeerId,
        hints: Vec<String>,
        response: oneshot::Sender<Result<(), NetworkError>>,
    },
    PlacementRouteStats {
        response: oneshot::Sender<super::PlacementRouteStats>,
    },
    PlacementTransportStats {
        response: oneshot::Sender<super::PlacementTransportStats>,
    },
    /// A signed placement operation; response correlation is validated by the runtime.
    Placement {
        peer: PeerId,
        request: Box<super::protocol::Request>,
        host_revocations: Vec<crate::device::DeviceRevocation>,
        response: oneshot::Sender<Result<super::protocol::Response, NetworkError>>,
    },
    /// Dial a peer by multiaddress.
    Dial {
        addr: Multiaddr,
        response: oneshot::Sender<Result<(), NetworkError>>,
    },
    /// Get our local peer ID.
    LocalPeerId { response: oneshot::Sender<PeerId> },
    /// Get our listening addresses.
    ListeningAddresses {
        response: oneshot::Sender<Vec<Multiaddr>>,
    },
    /// Store a record in the DHT (for Cloud Header).
    PutDhtRecord {
        key: [u8; 32],
        value: Vec<u8>,
        response: oneshot::Sender<Result<(), NetworkError>>,
    },
    /// Get a record from the DHT (for Cloud Header).
    GetDhtRecord {
        key: [u8; 32],
        response: oneshot::Sender<Result<Option<Vec<u8>>, NetworkError>>,
    },
    /// Register as a provider for a key in the DHT (host-side Recovery Capsule advertisement).
    StartProviding {
        key: [u8; 32],
        response: oneshot::Sender<Result<(), NetworkError>>,
    },
    /// Discover providers for a key in the DHT (clean-machine Recovery Capsule discovery).
    GetProviders {
        key: [u8; 32],
        response: oneshot::Sender<Result<HashSet<PeerId>, NetworkError>>,
    },
    /// Get the count of connected peers.
    GetConnectedPeerCount { response: oneshot::Sender<usize> },
    /// Get the list of connected peer IDs.
    GetConnectedPeers {
        response: oneshot::Sender<Vec<PeerId>>,
    },
    /// Get peers that advertised zero-storage/bootstrap-only mode via Identify.
    GetZeroStoragePeers {
        response: oneshot::Sender<HashSet<PeerId>>,
    },
    /// Get peers that advertised `;pool=closed` via Identify or live session handshake.
    GetPoolClosedPeers {
        response: oneshot::Sender<HashSet<PeerId>>,
    },
    /// Get connected peers whose active connections are all `/p2p-circuit` (no direct connection).
    GetRelayedOnlyPeers {
        response: oneshot::Sender<HashSet<PeerId>>,
    },
    /// Update a peer's observed `;pool=open|closed` status from a live placement handshake or rejection.
    RecordPeerPoolStatus {
        peer: PeerId,
        pool_open: Option<bool>,
    },
    #[cfg(test)]
    IsPowVerified {
        peer: PeerId,
        response: oneshot::Sender<bool>,
    },
    PlacementAddresses {
        peer: PeerId,
        response: oneshot::Sender<Vec<String>>,
    },
    PlacementAddressesBatch {
        peers: Vec<PeerId>,
        response: oneshot::Sender<HashMap<PeerId, Vec<String>>>,
    },
    /// Observed remote socket endpoints (`ConnectedPoint`) per peer, never Identify self-reports.
    ObservedPeerEndpointsBatch {
        peers: Vec<PeerId>,
        response: oneshot::Sender<HashMap<PeerId, Vec<String>>>,
    },
    UpdateActivePartners {
        peers: HashSet<PeerId>,
        response: oneshot::Sender<()>,
    },
    /// UI1: Get current NAT status for GUI display.
    /// Returns "public", "private", or "unknown".
    GetNatStatus { response: oneshot::Sender<String> },
    /// Query structured NAT, dual-stack listener, external address, and relay reservation state.
    GetReachability {
        response: oneshot::Sender<NetworkReachability>,
    },
    /// Issue #6: Get DHT mode for Dashboard.
    /// Returns "full" (server), "partial" (client), or "unknown".
    GetDhtMode { response: oneshot::Sender<String> },

    /// Disconnect a peer immediately (best-effort).
    DisconnectPeer { peer: PeerId },

    /// Discover closest peers via Kademlia lookup (returns peer IDs found).
    DiscoverClosestPeers {
        target: PeerId,
        response: oneshot::Sender<Vec<PeerId>>,
    },
    /// Replace the in-memory banned peer set.
    ///
    /// Used to apply config changes (Settings unban/ban list edits) without restart.
    SetBannedPeers {
        peers: HashSet<PeerId>,
        response: oneshot::Sender<()>,
    },
    /// Query peers' advertised coarse capacity tiers (`S`/`M`/`L`/`XL`).
    GetPeerCapacityTiers {
        response: oneshot::Sender<HashMap<PeerId, crate::network::pow::CapacityTier>>,
    },
}
