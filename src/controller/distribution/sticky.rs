use std::collections::HashSet;
use std::sync::Arc;

use futures::stream::StreamExt;
use libp2p::PeerId;

use crate::config::NetworkMode;
use crate::metadata::{MAX_STICKY_PARTNERS, MetadataDb};
use crate::network::NetworkHandle;

use super::super::ControllerError;

/// Proactively dials up to `MAX_STICKY_PARTNERS` disconnected bilateral storage partners at
/// startup/idle using cached route hints with Kademlia fallback (concurrency 8), while syncing the
/// protected active-partner set into `ConnectionHeadroom`.
pub async fn dial_sticky_bilateral_partners(
    metadata: Arc<MetadataDb>,
    network: &NetworkHandle,
    banned_peers: &HashSet<PeerId>,
    trusted_peers: &HashSet<PeerId>,
    mode: NetworkMode,
) -> Result<usize, ControllerError> {
    let now = crate::common::time::unix_timestamp().unwrap_or(0);
    let db_read = metadata.clone();
    let partners = tokio::task::spawn_blocking(move || {
        db_read.list_sticky_bilateral_partners(now, MAX_STICKY_PARTNERS)
    })
    .await
    .map_err(|e| ControllerError::Internal(format!("sticky partner worker failed: {e}")))??;

    let filtered: Vec<_> = partners
        .into_iter()
        .filter(|c| {
            !banned_peers.contains(&c.peer_id)
                && (mode != NetworkMode::FriendsOnly || trusted_peers.contains(&c.peer_id))
        })
        .collect();

    let protected: HashSet<PeerId> = filtered.iter().map(|c| c.peer_id).collect();
    let _ = network.update_active_partners(protected).await;

    let connected: HashSet<PeerId> = network.get_connected_peers().await?.into_iter().collect();
    let disconnected: Vec<_> = filtered
        .into_iter()
        .filter(|c| !connected.contains(&c.peer_id))
        .collect();
    if disconnected.is_empty() {
        return Ok(0);
    }

    let dialed_counts: Vec<bool> = futures::stream::iter(disconnected)
        .map(|candidate| {
            let net = network.clone();
            let db = metadata.clone();
            async move {
                if net
                    .connect_placement_peer(candidate.peer_id, candidate.addresses)
                    .await
                    .is_ok()
                {
                    if let Ok(fresh_addrs) = net.placement_addresses(candidate.peer_id).await
                        && !fresh_addrs.is_empty()
                    {
                        let _ = tokio::task::spawn_blocking(move || {
                            let _ = db.record_partner_route_hint(
                                candidate.account_id,
                                &candidate.peer_id.to_bytes(),
                                &fresh_addrs,
                                now,
                            );
                        })
                        .await;
                    }
                    true
                } else {
                    false
                }
            }
        })
        .buffer_unordered(8)
        .collect()
        .await;

    Ok(dialed_counts.into_iter().filter(|ok| *ok).count())
}
