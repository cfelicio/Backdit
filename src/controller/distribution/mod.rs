//! Shared shard distribution logic for uploads and repairs.
//!
//! This module provides the D1 "Smarter Shard Distribution" behavior:
//! - **Shuffled Selection**: Randomized peer order for every batch.
//! - **Peer Cap**: Limits dial count while maintaining diversity.
//! - **Skip-Failed**: Peers that fail are skipped for the rest of the batch.
//! - **Jittered Retries**: Adds ±10% jitter to exponential backoff.

mod peer_cache;
pub(crate) mod selection;
mod sticky;
#[cfg(test)]
mod tests;

pub use peer_cache::dial_cached_reliable_peers;
#[cfg(test)]
use selection::{CandidateDiscoveryInput, select_candidate_hosts_with};
#[cfg(test)]
pub(crate) use selection::{SubnetPrefix, extract_subnet_prefix, extract_subnet_prefixes};
pub use sticky::dial_sticky_bilateral_partners;

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use libp2p::PeerId;
use rand::seq::SliceRandom;
use tokio::sync::Mutex;

/// D1: Maximum unique peers to use per file/operation.
///
/// Balances distribution diversity against download complexity:
/// - Too low (14): Single peer death affects all chunks
/// - Too high (1000): Download requires dialing many peers via DHT
/// - 100: Good balance - 7× more resilient than 14, bounded dial count
pub const MAX_UNIQUE_PEERS: usize = 100;

/// Default retry delays in milliseconds for exponential backoff.
pub const DEFAULT_RETRY_DELAYS_MS: [u64; 3] = [1000, 2000, 4000];

/// Configuration for shard distribution behavior.
#[derive(Debug, Clone)]
pub struct DistributionConfig {
    /// Maximum unique peers to use (default: 100)
    pub max_peers: usize,
    /// Base retry delays in ms (default: [1000, 2000, 4000])
    pub retry_delays_ms: Vec<u64>,
    /// Jitter factor range (default: 0.9..1.1 for ±10%)
    pub jitter_min: f64,
    pub jitter_max: f64,
}

impl Default for DistributionConfig {
    fn default() -> Self {
        Self {
            max_peers: MAX_UNIQUE_PEERS,
            retry_delays_ms: DEFAULT_RETRY_DELAYS_MS.to_vec(),
            jitter_min: 0.9,
            jitter_max: 1.1,
        }
    }
}

/// Handles peer selection and retry logic for shard distribution.
///
/// This struct encapsulates the D1 shard distribution improvements:
/// - Shuffled peer selection for diversity
/// - Skip-failed mechanism within a batch
/// - Jittered exponential backoff for retries
#[derive(Clone)]
pub struct ShardDistributor {
    /// Configuration for distribution behavior.
    pub config: DistributionConfig,
    /// Selected and shuffled peers for this distribution batch.
    selected_peers: Vec<PeerId>,
    /// Peers that have failed during this batch (shared across tasks).
    failed_peers: Arc<Mutex<HashSet<PeerId>>>,
}

impl ShardDistributor {
    /// Create a new distributor with peers shuffled and capped per D1 spec.
    ///
    /// # Arguments
    /// * `peers` - Available peers (will be shuffled and truncated)
    /// * `config` - Distribution configuration
    pub fn new(peers: Vec<PeerId>, config: DistributionConfig) -> Self {
        let mut selected = peers;
        selected.shuffle(&mut rand::rng());
        selected.truncate(config.max_peers);

        Self {
            config,
            selected_peers: selected,
            failed_peers: Arc::new(Mutex::new(HashSet::new())),
        }
    }

    /// Create a distributor with pre-excluded peers filtered out.
    pub fn with_excluded(
        peers: Vec<PeerId>,
        excluded: &HashSet<Vec<u8>>,
        config: DistributionConfig,
    ) -> Self {
        let filtered: Vec<PeerId> = peers
            .into_iter()
            .filter(|p| !excluded.contains(&p.to_bytes()))
            .collect();
        Self::new(filtered, config)
    }

    /// Get the selected peers for this batch.
    pub fn selected_peers(&self) -> &[PeerId] {
        &self.selected_peers
    }

    /// Get peer order for a specific shard, rotating to spread load.
    ///
    /// Returns an iterator over peers, starting from a position based on `shard_index`.
    pub fn peer_order_for_shard(&self, shard_index: usize) -> impl Iterator<Item = &PeerId> {
        let len = self.selected_peers.len();
        if len == 0 {
            return PeerOrderIter {
                peers: &self.selected_peers,
                start: 0,
                current: 0,
                done: true,
            };
        }
        let start = shard_index % len;
        PeerOrderIter {
            peers: &self.selected_peers,
            start,
            current: 0,
            done: false,
        }
    }

    /// Check if a peer should be skipped (already failed in this batch).
    pub async fn should_skip(&self, peer: &PeerId) -> bool {
        self.failed_peers.lock().await.contains(peer)
    }

    /// Mark a peer as failed for this batch.
    pub async fn mark_failed(&self, peer: PeerId) {
        self.failed_peers.lock().await.insert(peer);
    }

    /// Get the shared failed peers set (for parallel tasks).
    pub fn failed_peers_handle(&self) -> Arc<Mutex<HashSet<PeerId>>> {
        Arc::clone(&self.failed_peers)
    }

    /// Calculate a jittered delay for retry.
    ///
    /// Applies ±10% jitter (configurable) to reduce synchronized retries.
    pub fn jittered_delay(&self, base_ms: u64) -> Duration {
        let jitter_factor = self.config.jitter_min
            + (rand::random::<f64>() * (self.config.jitter_max - self.config.jitter_min));
        let jittered_ms = (base_ms as f64 * jitter_factor) as u64;
        Duration::from_millis(jittered_ms)
    }

    /// Get retry delays from config.
    pub fn retry_delays(&self) -> &[u64] {
        &self.config.retry_delays_ms
    }

    /// Check if distributor has any peers available.
    pub fn is_empty(&self) -> bool {
        self.selected_peers.is_empty()
    }

    /// Get the number of selected peers.
    pub fn len(&self) -> usize {
        self.selected_peers.len()
    }
}

/// Iterator for peer order that wraps around from a starting position.
struct PeerOrderIter<'a> {
    peers: &'a [PeerId],
    start: usize,
    current: usize,
    done: bool,
}

impl<'a> Iterator for PeerOrderIter<'a> {
    type Item = &'a PeerId;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.peers.is_empty() {
            return None;
        }

        let len = self.peers.len();
        let idx = (self.start + self.current) % len;
        self.current += 1;

        if self.current >= len {
            self.done = true;
        }

        Some(&self.peers[idx])
    }
}
