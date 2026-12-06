//! Network builder and event loop.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures::StreamExt;
use libp2p::{
    Multiaddr, PeerId, Swarm, autonat,
    core::transport::ListenerId,
    identify,
    identity::Keypair,
    kad::{
        self, Mode as KadMode,
        store::{MemoryStore, RecordStore},
    },
    multiaddr::Protocol,
    noise, relay, tcp, yamux,
};
use std::str::FromStr;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tracing::{info, warn};

use crate::config::{NetworkConfig, PROTOCOL_ID};
use crate::metadata::MetadataDb;
use crate::{runtime_config::RuntimeConfig, workers::WorkerSet};

use crate::network::behaviour::{BackditBehaviour, BackditBehaviourEvent};
use crate::network::command::NetworkCommand;
use crate::network::error::NetworkError;
use crate::network::events::{
    BuildHashState, EventHandlerContext, KademliaSubnetGuard, PendingRequests, handle_command,
    handle_swarm_event,
};
use crate::network::handle::NetworkHandle;
use crate::network::headroom::{
    ConnectionHeadroom, InboundConnectionSubnetGuard, Watermarks, should_run_passive_discovery,
};
use crate::network::placement_runtime::PlacementRuntime;
use crate::network::pow::{
    current_build_hash, current_provenance_hex, current_provenance_sha256, solve_puzzle,
};
use crate::network::protocol::HostService;

mod event_loop;
pub(in crate::network) mod setup;
mod swarm;

pub use event_loop::run_network_loop;
use event_loop::run_network_loop_with_host;
#[cfg(test)]
pub(in crate::network) use event_loop::run_network_loop_with_options;
pub(in crate::network) use swarm::build_swarm_with_options;
#[cfg(test)]
pub(in crate::network) use swarm::build_swarm_with_upnp;

/// DHT value/provider record TTL.
///
/// This primarily affects Cloud Header persistence when an owner goes offline.
/// Note: libp2p-kad may decrease TTL for values stored on nodes beyond the k-closest.
pub(super) const DHT_RECORD_TTL: Duration = Duration::from_secs(60 * 24 * 60 * 60); // 60 days

/// Maximum Kademlia value record payload size (8 KiB; capsules bypass DHT via HostService).
pub const KADEMLIA_MAX_VALUE_BYTES: usize = 8 * 1024;
/// Maximum Kademlia value records stored per peer.
pub const KADEMLIA_MAX_RECORDS: usize = 2_048;
/// Maximum provider entries retained per key in Kademlia memory store.
pub const KADEMLIA_MAX_PROVIDERS_PER_KEY: usize = 32;

/// Build Kademlia memory store configuration aligned with `config`'s network profile.
pub fn build_memory_store_config(config: &NetworkConfig) -> kad::store::MemoryStoreConfig {
    kad::store::MemoryStoreConfig {
        max_records: KADEMLIA_MAX_RECORDS,
        max_provided_keys: config.effective_kad_max_provided_keys(),
        max_providers_per_key: KADEMLIA_MAX_PROVIDERS_PER_KEY,
        // Capsules use authenticated HostService StoreCapsule RPCs (up to 16 MiB);
        // cap Kademlia value records to 8 KiB to prevent memory-amplification DoS.
        max_value_bytes: KADEMLIA_MAX_VALUE_BYTES,
    }
}

/// Build `libp2p-connection-limits` policy for desktop vs bootstrap/seed profiles.
pub fn build_connection_limits(
    config: &NetworkConfig,
) -> libp2p::connection_limits::ConnectionLimits {
    libp2p::connection_limits::ConnectionLimits::default()
        .with_max_established_incoming(Some(config.effective_max_incoming_connections()))
        .with_max_established_outgoing(Some(config.effective_max_outgoing_connections()))
        .with_max_established(Some(config.effective_max_established_connections()))
        .with_max_established_per_peer(Some(crate::config::DEFAULT_MAX_ESTABLISHED_PER_PEER))
}

/// Build and start the network, returning both a command handle and the background task.
///
/// Use this when you need to await shutdown or detect unexpected task exit.
pub async fn start_network_runtime(
    keypair: Keypair,
    runtime_config: Arc<RuntimeConfig>,
    metadata_db: Option<Arc<MetadataDb>>,
    cancel: tokio_util::sync::CancellationToken,
) -> Result<NetworkRuntime, NetworkError> {
    let peer_id = keypair.public().to_peer_id();
    info!("Starting network with PeerId: {}", peer_id);

    // Build the swarm
    let active_cfg = runtime_config.active();
    let zero_storage = active_cfg
        .storage
        .is_zero_storage(active_cfg.network.profile);
    let pool_open = !zero_storage
        && metadata_db
            .as_ref()
            .and_then(|db| db.total_bootstrap_debt().ok())
            .unwrap_or(0)
            < active_cfg
                .storage
                .bootstrap_pool_limit_bytes_for(active_cfg.network.profile);
    let capacity_tier = (!zero_storage).then(|| {
        crate::network::pow::CapacityTier::from_offered_gb(
            active_cfg
                .storage
                .effective_offered_storage_gb(active_cfg.network.profile),
        )
    });
    let swarm = build_swarm_with_options(
        keypair,
        &active_cfg.network,
        active_cfg.network.effective_enable_upnp(),
        zero_storage,
        pool_open,
        capacity_tier,
    )?;

    // Create command channel
    let (cmd_tx, cmd_rx) = mpsc::channel(256);

    // Spawn the network task
    let task = tokio::spawn(run_network_loop(
        swarm,
        cmd_rx,
        runtime_config,
        metadata_db,
        cancel,
    ));

    Ok(NetworkRuntime {
        handle: NetworkHandle { cmd_tx },
        host: None,
        task,
    })
}

/// Normal daemon entrypoint: owns only the hosted store, never an owned cache.
pub async fn start_placement_network_runtime(
    identity: Arc<crate::identity::IdentityBundle>,
    runtime_config: Arc<RuntimeConfig>,
    metadata: Arc<MetadataDb>,
    objects: crate::storage::HostedObjectStore,
    cancel: tokio_util::sync::CancellationToken,
) -> Result<NetworkRuntime, NetworkError> {
    let keypair = identity.device_keypair().clone();
    let now = super::protocol::wire::current_time()
        .map_err(|_| NetworkError::Protocol("Invalid system clock".into()))?;
    identity
        .certificate()
        .authorize(
            identity.account().account_id(),
            keypair.public().to_peer_id(),
            now,
            &[],
        )
        .map_err(|_| NetworkError::Protocol("Invalid local device authorization".into()))?;
    let host = HostService::open_with_max_ready_sessions(
        identity,
        metadata.clone(),
        objects,
        WorkerSet::new(cancel.clone()),
        runtime_config
            .active()
            .network
            .effective_max_ready_sessions(),
    )
    .await
    .map_err(|_| NetworkError::Protocol("Placement host initialization failed".into()))?;
    let active_cfg = runtime_config.active();
    let zero_storage = active_cfg
        .storage
        .is_zero_storage(active_cfg.network.profile);
    let pool_open = !zero_storage
        && metadata.total_bootstrap_debt().unwrap_or(0)
            < active_cfg
                .storage
                .bootstrap_pool_limit_bytes_for(active_cfg.network.profile);
    let capacity_tier = (!zero_storage).then(|| {
        crate::network::pow::CapacityTier::from_offered_gb(
            active_cfg
                .storage
                .effective_offered_storage_gb(active_cfg.network.profile),
        )
    });
    let swarm = build_swarm_with_options(
        keypair,
        &active_cfg.network,
        active_cfg.network.effective_enable_upnp(),
        zero_storage,
        pool_open,
        capacity_tier,
    )?;
    let (cmd_tx, cmd_rx) = mpsc::channel(256);
    let task = tokio::spawn(run_network_loop_with_host(
        swarm,
        cmd_rx,
        runtime_config,
        Some(metadata),
        cancel,
        Some(host.clone()),
    ));
    let handle = NetworkHandle { cmd_tx };
    {
        let host = host.clone();
        let handle = handle.clone();
        tokio::spawn(async move {
            host.set_network_handle(handle).await;
        });
    }
    Ok(NetworkRuntime {
        handle,
        host: Some(host),
        task,
    })
}

/// Running network instance (command handle + background task).
///
/// The task should typically run until the provided cancellation token is cancelled.
pub struct NetworkRuntime {
    pub handle: NetworkHandle,
    pub host: Option<Arc<HostService>>,
    pub task: JoinHandle<Result<(), NetworkError>>,
}

/// Build Circuit Relay v2 server config for Bootstrap/Seed relays.
///
/// Limits are strictly signaling-only: sized for Noise + Yamux + Identify + DCUtR
/// `CONNECT`/`SYNC` hole-punch coordination with margin (128 KiB / 60s), while preventing
/// bulk shard data from traversing `/p2p-circuit`. Reservations stay long-lived (3600s) so
/// private peers maintain cheap signaling reachability.
pub fn build_relay_server_config() -> relay::Config {
    relay::Config {
        max_reservations: crate::config::RELAY_MAX_RESERVATIONS,
        max_reservations_per_peer: crate::config::RELAY_MAX_RESERVATIONS_PER_PEER,
        reservation_duration: Duration::from_secs(crate::config::RELAY_RESERVATION_DURATION_SECS),
        max_circuits: crate::config::RELAY_MAX_CIRCUITS,
        max_circuits_per_peer: crate::config::RELAY_MAX_CIRCUITS_PER_PEER,
        max_circuit_duration: Duration::from_secs(crate::config::RELAY_MAX_CIRCUIT_DURATION_SECS),
        max_circuit_bytes: crate::config::RELAY_MAX_CIRCUIT_BYTES,
        ..Default::default()
    }
}

/// Build the libp2p swarm with all behaviours.
#[allow(dead_code)]
#[cfg(test)]
#[path = "../transport_tests/mod.rs"]
mod transport_tests;
