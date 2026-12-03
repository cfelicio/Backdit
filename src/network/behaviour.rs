//! Network behaviour aggregating all libp2p protocols.

// Scoped exclusively to this 62-line module: `libp2p::NetworkBehaviour` derive generates
// sibling `impl NetworkBehaviour` arms with `unreachable` calls for void sub-behaviour events
// in libp2p 0.57.1 on Rust 1.100+, so item-level `#[allow]` on the struct does not cover them.
#![allow(unreachable_code)]

use libp2p::{
    autonat, connection_limits, dcutr, identify,
    kad::{self, store::MemoryStore},
    relay,
    swarm::NetworkBehaviour,
    upnp,
};

/// Combined network behaviour for Backdit.
///
/// This struct aggregates multiple libp2p behaviours into a single swarm:
///
/// # Behaviours
///
/// - **kademlia**: Distributed hash table for peer discovery and content routing
/// - **placement_streams**: Persistent receiver-sealed placement exchanges over libp2p streams
/// - **identify**: Peer info exchange (includes POW nonce for Sybil resistance)
/// - **autonat**: NAT type detection (public, private, or unknown)
/// - **dcutr**: Direct Connection Upgrade through Relay for hole punching
/// - **relay_client**: Fallback relay when direct connections fail
///
/// # NAT Traversal Strategy
///
/// 1. `autonat` detects if we're behind NAT
/// 2. If private: Use `relay_client` to connect via a relay peer
/// 3. `dcutr` attempts to upgrade relay connections to direct UDP/QUIC
#[derive(NetworkBehaviour)]
pub struct BackditBehaviour {
    /// Swarm connection limits protecting desktop NAT tables and preventing FD exhaustion.
    /// Placed first so denied connections are rejected before downstream behaviours allocate state.
    pub connection_limits: connection_limits::Behaviour,
    /// Kademlia DHT for peer discovery and content routing.
    /// Peer discovery and coarse recovery records; placements use owner-held routes.
    pub kademlia: kad::Behaviour<MemoryStore>,
    /// Persistent placement exchanges, with bounded ownership in the runtime.
    pub placement_streams: libp2p_stream::Behaviour,
    /// Identify protocol for peer info exchange.
    /// Agent version contains POW nonce for Sybil resistance.
    pub identify: identify::Behaviour,
    /// AutoNAT for NAT type detection.
    /// Determines if we need relay/hole-punching.
    pub autonat: autonat::Behaviour,
    /// AutoNAT v2 client: confirms each candidate address (IPv4 and IPv6) independently and
    /// emits `ExternalAddrConfirmed`. Needs v2-capable servers (redeployed bootnodes / new
    /// peers); v1 above remains for older servers.
    pub autonat_v2_client: autonat::v2::client::Behaviour,
    /// AutoNAT v2 server so other new nodes can probe individual addresses through us.
    pub autonat_v2_server: autonat::v2::server::Behaviour,
    /// Republishes raw NAT-mapped observed addresses as DCUtR hole-punch candidates.
    pub candidate_injector: crate::network::support_behaviours::CandidateInjector,
    /// Keeps bootnode/relay connections from idling out.
    pub keep_alive: crate::network::support_behaviours::PinnedKeepAlive,
    /// DCUtR for direct connection upgrade through relay.
    /// Attempts to establish direct UDP/QUIC after initial relay connection.
    pub dcutr: dcutr::Behaviour,
    /// Relay client for NAT traversal.
    /// Used when direct connections are not possible.
    pub relay_client: relay::client::Behaviour,
    /// Signaling-only Circuit Relay v2 server (enabled on Bootstrap/Seed profiles).
    pub relay_server: libp2p::swarm::behaviour::toggle::Toggle<relay::Behaviour>,

    /// UPnP port mapping for faster public reachability.
    ///
    /// Attempts to create router port mappings for our listen ports and emits external
    /// multiaddrs that can be advertised to peers.
    pub upnp: libp2p::swarm::behaviour::toggle::Toggle<upnp::tokio::Behaviour>,
}
