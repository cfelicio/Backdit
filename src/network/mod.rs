//! Network module: The "Dumb Pipe" for P2P connections, NAT traversal, and routing.
//!
//! This module provides the networking layer for Backdit using libp2p. It handles
//! peer discovery, shard distribution, and NAT traversal to enable connectivity
//! even for nodes behind home routers and firewalls.

pub mod address_hygiene;
pub mod asn;
mod behaviour;
mod builder;
mod command;
mod error;
mod events;
mod handle;
pub mod headroom;
pub mod ip_family;
mod placement_routes;
mod placement_runtime;
mod placement_streams;
pub mod pow;
pub mod protocol;
mod relay_addr;
mod support_behaviours;

#[cfg(test)]
mod tests;

// Re-export public items for backward compatibility
pub use address_hygiene::{
    MAX_PEER_ADDRESS_HINTS, is_routable_external_addr, sanitize_and_bound_address_strings,
};
pub use behaviour::BackditBehaviour;
pub use builder::{NetworkRuntime, build_relay_server_config};
pub use builder::{start_network_runtime, start_placement_network_runtime};
pub use command::{NetworkCommand, NetworkReachability};
pub use error::NetworkError;
pub use handle::NetworkHandle;
pub use placement_routes::PlacementRouteStats;
pub use placement_streams::PlacementTransportStats;
pub use pow::{solve_puzzle, verify_puzzle};
