use std::collections::HashSet;
use std::sync::Arc;

use futures::stream::StreamExt;
use libp2p::PeerId;

use crate::config::NetworkMode;
use crate::metadata::MetadataDb;
use crate::network::NetworkHandle;

use super::super::ControllerError;

/// Proactively dials up to `MAX_STARTUP_CACHED_PEER_DIALS` (`16`) recently seen non-banned
/// cached reliable peers concurrently (bounded concurrency `8`), bypassing bootnode SPOF when
/// previously known public peers are online.
pub async fn dial_cached_reliable_peers(
    metadata: Arc<MetadataDb>,
    network: &NetworkHandle,
    banned_peers: &HashSet<PeerId>,
    trusted_peers: &HashSet<PeerId>,
    mode: NetworkMode,
) -> Result<usize, ControllerError> {
    let now = crate::common::time::unix_timestamp().unwrap_or(0);
    let limit = crate::metadata::MAX_STARTUP_CACHED_PEER_DIALS;
    let db_read = metadata.clone();
    let cached = tokio::task::spawn_blocking(move || db_read.list_reliable_peers(now, limit * 2))
        .await
        .map_err(|e| ControllerError::Internal(format!("reliable peer worker failed: {e}")))??;

    let connected: HashSet<PeerId> = network.get_connected_peers().await?.into_iter().collect();
    let targets: Vec<_> = cached
        .into_iter()
        .filter(|entry| {
            !connected.contains(&entry.peer_id)
                && !banned_peers.contains(&entry.peer_id)
                && (mode != NetworkMode::FriendsOnly || trusted_peers.contains(&entry.peer_id))
        })
        .take(limit)
        .collect();
    if targets.is_empty() {
        return Ok(0);
    }

    let dialed: Vec<bool> = futures::stream::iter(targets)
        .map(|candidate| {
            let net = network.clone();
            async move {
                net.connect_placement_peer(candidate.peer_id, candidate.addresses)
                    .await
                    .is_ok()
            }
        })
        .buffer_unordered(8)
        .collect()
        .await;

    Ok(dialed.into_iter().filter(|ok| *ok).count())
}
