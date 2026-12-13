//! Client-side disaster recovery engine for two-tier Recovery Capsules (Phase D).
//!
//! Implements:
//! - Uniform `RecoveryRootCapsule` (`<= 1 MiB`) + erasure-coded (`8+6`) metadata segments
//! - Incremental Delta segment publishing & automatic Base compaction
//! - Active capsule segment self-healing hook for `Sentinel`
//! - DHT locator provider discovery, hedged header polling, and `buffer_unordered(4)` recovery

mod compact;
mod discover;
mod publish;
mod restore;

pub use compact::{cleanup_pending_recovery_retirements, repair_degraded_capsule_segments};
pub use discover::{DiscoveredRecoveryCapsule, discover_recovery_capsule};
pub use publish::{
    publish_recovery_capsule, publish_recovery_capsule_with_config,
    publish_recovery_capsule_with_pool,
};
pub use restore::{RecoveryRestoreOptions, restore_clean_machine};

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use futures::future::join_all;
use futures::stream::{self, FuturesUnordered, StreamExt};
use libp2p::PeerId;
use rand::seq::SliceRandom;
use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use uuid::Uuid;

/// Maximum distinct host candidates probed/contacted per recovery capsule publish.
pub const MAX_CAPSULE_REPLICAS: usize = 24;
/// Target number of distinct-account confirmed replicas per capsule publish (`16-20`).
pub const TARGET_CONFIRMED_REPLICAS: usize = 20;
/// Bounded concurrency for `StoreCapsule`, `Store`, and recovery segment transfers.
const CAPSULE_PUBLISH_CONCURRENCY: usize = 4;

/// Runs blocking synchronous `redb` recovery operations on a multi-threaded Tokio worker
/// via `block_in_place` so async swarm/API tasks are never starved, while staying safe on
/// single-threaded `#[tokio::test]` runtimes.
pub(super) fn run_db_blocking<F, R>(f: F) -> R
where
    F: FnOnce() -> R,
{
    if matches!(
        tokio::runtime::Handle::try_current().map(|h| h.runtime_flavor()),
        Ok(tokio::runtime::RuntimeFlavor::MultiThread)
    ) {
        tokio::task::block_in_place(f)
    } else {
        f()
    }
}

use crate::account::AccountId;
use crate::config::{ERASURE_K, TOTAL_SHARDS};
use crate::identity::IdentityBundle;
use crate::metadata::{
    LocalSegmentRecord, MetadataDb, PlacementHost, PlacementId, RetiringSegmentPlacement,
    StorageReceipt,
};
use crate::network::NetworkHandle;
use crate::network::protocol::wire::current_time;
use crate::network::protocol::{
    HostEndpoint, PlacementClient, PlacementClientPool, Request, RequestOperation,
    ResponseOperation,
};
use crate::recovery::RecoveryError;
use crate::recovery::capsule::{compute_capsule_locator, next_capsule_sequence};
use crate::recovery::segment::{
    CapsuleHostDirEntry, CapsuleSegmentKind, CapsuleSegmentRef, SegmentPlacementRef,
};
use crate::storage::sealing::{ProofRecipientContext, StorageConnection, answer_challenge};
use crate::workers::WorkerSet;

/// An authenticated client session with a storage host.
#[derive(Clone, Debug)]
pub struct ClientSession {
    pub peer: PeerId,
    pub host: AccountId,
    pub session: [u8; 32],
}

/// Establishes an authenticated session with a storage host via Hello -> Challenge -> Prove handshake.
pub async fn establish_client_session(
    network: &NetworkHandle,
    identity: &IdentityBundle,
    peer: PeerId,
) -> Result<ClientSession, RecoveryError> {
    match network.connect_placement_peer(peer, vec![]).await {
        Ok(()) => {}
        Err(err @ crate::network::NetworkError::Dial(_)) => return Err(err.into()),
        Err(crate::network::NetworkError::PeerUnreachable(msg)) if msg.contains("DialPolicy") => {
            return Err(crate::network::NetworkError::PeerUnreachable(msg).into());
        }
        Err(_) => {}
    }
    let now = current_time().map_err(|e| RecoveryError::InvalidBackup(e.to_string()))?;

    let hello_req = Request::signed(identity, None, [0; 32], RequestOperation::Hello, None, now)
        .map_err(|e| RecoveryError::InvalidBackup(e.to_string()))?;

    let hello_resp = network.placement_request(peer, hello_req, vec![]).await?;
    let ResponseOperation::Challenge { challenge } = hello_resp.control.body else {
        return Err(RecoveryError::CapsuleResolutionFailed);
    };

    let challenge = challenge
        .into_challenge()
        .map_err(|e| RecoveryError::InvalidBackup(e.to_string()))?;
    let token = challenge.connection.session;
    let host = challenge.host;

    let conn = StorageConnection {
        account: identity.account().account_id(),
        peer: identity.device_keypair().public().to_peer_id(),
        session: token,
    };
    let now = current_time().map_err(|e| RecoveryError::InvalidBackup(e.to_string()))?;
    let proof = answer_challenge(
        identity.account(),
        identity.device_keypair(),
        &challenge,
        ProofRecipientContext {
            host,
            connection: &conn,
            now,
        },
    )
    .map_err(|e| RecoveryError::InvalidBackup(e.to_string()))?;

    let prove_req = Request::signed(
        identity,
        Some(host),
        token,
        RequestOperation::Prove {
            proof: proof.into(),
        },
        None,
        now,
    )
    .map_err(|e| RecoveryError::InvalidBackup(e.to_string()))?;

    let prove_resp = network.placement_request(peer, prove_req, vec![]).await?;
    if !matches!(prove_resp.control.body, ResponseOperation::Ready { .. }) {
        return Err(RecoveryError::CapsuleResolutionFailed);
    }

    Ok(ClientSession {
        peer,
        host,
        session: token,
    })
}

pub(super) struct ReplicaCandidateCursor {
    candidates: Vec<PeerId>,
    next_idx: usize,
    seen_accounts: HashSet<AccountId>,
    pub(super) replica_clients: Vec<Arc<PlacementClient>>,
    pub(super) distinct_hosts: Vec<(Arc<PlacementClient>, Vec<String>)>,
}

impl ReplicaCandidateCursor {
    pub(super) async fn discover_initial(
        identity: &IdentityBundle,
        metadata: &MetadataDb,
        network: &NetworkHandle,
        pool: &PlacementClientPool,
        target_hosts: &[PeerId],
        limit: usize,
    ) -> Self {
        let mut excluded_peers = network.zero_storage_peers().await;
        excluded_peers.extend(pool.bootstrap_only_peers());
        excluded_peers.extend(pool.insufficient_credit_peers());
        let mut pool_closed_peers = network.pool_closed_peers().await;
        pool_closed_peers.extend(pool.pool_closed_peers());
        let candidates = prioritize_replica_candidates_filtered(
            identity,
            metadata,
            target_hosts,
            &excluded_peers,
            &pool_closed_peers,
        );
        let mut cursor = Self {
            candidates,
            next_idx: 0,
            seen_accounts: HashSet::new(),
            replica_clients: Vec::new(),
            distinct_hosts: Vec::new(),
        };
        cursor.fill_until(pool, network, limit, TOTAL_SHARDS).await;
        cursor
    }

    pub(super) async fn fill_until(
        &mut self,
        pool: &PlacementClientPool,
        network: &NetworkHandle,
        min_clients: usize,
        min_distinct: usize,
    ) {
        while self.next_idx < self.candidates.len()
            && (self.replica_clients.len() < min_clients
                || self.distinct_hosts.len() < min_distinct)
        {
            let batch_end =
                (self.next_idx + CAPSULE_PUBLISH_CONCURRENCY).min(self.candidates.len());
            let batch: Vec<PeerId> = self.candidates[self.next_idx..batch_end].to_vec();
            self.next_idx = batch_end;
            let results = stream::iter(
                batch
                    .into_iter()
                    .map(|peer| async move { (peer, pool.discover(peer).await) }),
            )
            .buffer_unordered(CAPSULE_PUBLISH_CONCURRENCY)
            .collect::<Vec<_>>()
            .await;

            for (peer, res) in results {
                let Ok(client) = res else {
                    continue;
                };
                let account = client.endpoint().account;
                if self.seen_accounts.insert(account) {
                    let hints = network.placement_addresses(peer).await.unwrap_or_default();
                    self.distinct_hosts.push((Arc::clone(&client), hints));
                }
                self.replica_clients.push(client);
            }
        }
    }

    pub(super) async fn discover_next_distinct(
        &mut self,
        pool: &PlacementClientPool,
        network: &NetworkHandle,
    ) -> Vec<usize> {
        let credit_banned = pool.insufficient_credit_peers();
        let bootstrap_banned = pool.bootstrap_only_peers();
        while self.next_idx < self.candidates.len() {
            let batch_end =
                (self.next_idx + CAPSULE_PUBLISH_CONCURRENCY).min(self.candidates.len());
            let batch: Vec<PeerId> = self.candidates[self.next_idx..batch_end]
                .iter()
                .copied()
                .filter(|p| !credit_banned.contains(p) && !bootstrap_banned.contains(p))
                .collect();
            self.next_idx = batch_end;
            if batch.is_empty() {
                continue;
            }
            let results = stream::iter(
                batch
                    .into_iter()
                    .map(|peer| async move { (peer, pool.discover(peer).await) }),
            )
            .buffer_unordered(CAPSULE_PUBLISH_CONCURRENCY)
            .collect::<Vec<_>>()
            .await;
            let mut added_indices = Vec::new();
            for (peer, res) in results {
                let Ok(client) = res else {
                    continue;
                };
                let account = client.endpoint().account;
                if self.seen_accounts.insert(account) {
                    let hints = network.placement_addresses(peer).await.unwrap_or_default();
                    let idx = self.distinct_hosts.len();
                    self.distinct_hosts.push((Arc::clone(&client), hints));
                    added_indices.push(idx);
                }
                self.replica_clients.push(client);
            }
            if !added_indices.is_empty() {
                return added_indices;
            }
        }
        Vec::new()
    }
}

pub(super) fn prioritize_replica_candidates_filtered(
    identity: &IdentityBundle,
    metadata: &MetadataDb,
    target_hosts: &[PeerId],
    excluded_peers: &HashSet<PeerId>,
    pool_closed_peers: &HashSet<PeerId>,
) -> Vec<PeerId> {
    let local_peer = identity.device_keypair().public().to_peer_id();
    let now = current_time().unwrap_or(0);
    let remembered: HashSet<PeerId> = metadata
        .get_recovery_replicas()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|raw| PeerId::from_bytes(&raw).ok())
        .collect();

    let mut positive_credit_peers: HashMap<PeerId, i128> = HashMap::new();
    if let Ok(ledgers) = metadata.list_bilateral_ledgers() {
        for mut ledger in ledgers {
            ledger.accrue(now);
            let credit_ok = ledger.balance_byte_seconds > 0
                || ledger.bytes_hosted_for_peer > ledger.bytes_stored_by_peer;
            if credit_ok
                && let Ok(Some(route)) = metadata.get_partner_route_hint(ledger.remote_account)
                && let Ok(peer) = PeerId::from_bytes(&route.peer_id)
            {
                positive_credit_peers.insert(peer, ledger.balance_byte_seconds.max(1));
            }
        }
    }

    let mut seen = HashSet::new();
    let mut tier_credit: Vec<(i128, PeerId)> = Vec::new();
    let mut tier_remembered = Vec::new();
    let mut tier_reputable: Vec<(i32, u64, PeerId)> = Vec::new();
    let mut tier_other = Vec::new();

    for &peer in target_hosts {
        if peer == local_peer || excluded_peers.contains(&peer) || !seen.insert(peer) {
            continue;
        }
        let has_credit = positive_credit_peers.get(&peer).copied().unwrap_or(0);
        if pool_closed_peers.contains(&peer) && has_credit <= 0 {
            continue;
        }
        let peer_bytes = peer.to_bytes();
        let stats = metadata.get_peer(&peer_bytes).ok().flatten();
        if stats.as_ref().is_some_and(|s| s.ban_state(now).is_banned()) {
            continue;
        }
        if has_credit > 0 {
            tier_credit.push((has_credit, peer));
        } else if remembered.contains(&peer) {
            tier_remembered.push(peer);
        } else if let Some(ref st) = stats
            && (matches!(st.risk_level(), crate::metadata::RiskLevel::Tenured) || st.score > 0)
        {
            tier_reputable.push((st.score, u64::from(st.retention_credit), peer));
        } else {
            tier_other.push(peer);
        }
    }

    let mut rng = rand::rng();
    tier_credit.shuffle(&mut rng);
    tier_credit.sort_by_key(|a| std::cmp::Reverse(a.0));
    tier_remembered.shuffle(&mut rng);
    tier_reputable.shuffle(&mut rng);
    tier_reputable.sort_by_key(|a| std::cmp::Reverse((a.0, a.1)));
    tier_other.shuffle(&mut rng);

    tier_credit
        .into_iter()
        .map(|(_, peer)| peer)
        .chain(tier_remembered)
        .chain(tier_reputable.into_iter().map(|(_, _, peer)| peer))
        .chain(tier_other)
        .collect()
}

fn ephemeral_pool(identity: &IdentityBundle, network: &NetworkHandle) -> PlacementClientPool {
    PlacementClientPool::new(
        Arc::new(identity.clone()),
        network.clone(),
        WorkerSet::new(CancellationToken::new()),
    )
}

async fn connect_or_fallback(
    pool: &PlacementClientPool,
    ep: HostEndpoint,
    hints: &[String],
) -> Result<Arc<PlacementClient>, RecoveryError> {
    match pool.connect_hint(ep, hints).await {
        Ok(()) | Err(crate::network::NetworkError::ChannelClosed) => {}
        Err(err) => return Err(RecoveryError::NetworkError(err)),
    }
    pool.pinned(ep, vec![])
        .await
        .map_err(RecoveryError::NetworkError)
}

#[cfg(test)]
mod tests;
