//! Persistent cache of verified publicly routable peers for bootnode-independent restarts.
//!
//! Stores up to `MAX_CACHED_BOOTSTRAP_PEERS` (`64`) recently observed peers in `TABLE_STORAGE_METRICS`
//! keyed by `reliable_peer:<peer_id_bytes>`, keeping at most `8` prioritized multiaddr hints per peer
//! and evicting oldest entries by `last_seen_unix` (LRU).

use std::collections::HashSet;

use libp2p::{Multiaddr, PeerId};
use redb::{ReadableDatabase, ReadableTable};
use serde::{Deserialize, Serialize};

use crate::metadata::envelope::{Record, deserialize, serialize};
use crate::metadata::tables::{TABLE_PEERS, TABLE_STORAGE_METRICS};
use crate::metadata::types::{BanReason, PeerStats};
use crate::metadata::{MetadataDb, MetadataError};
use crate::network::address_hygiene::{
    MAX_PEER_ADDRESS_HINTS, is_dialable_addr_with_policy, is_routable_external_addr,
    prioritize_and_bound_multiaddrs,
};

/// Maximum number of verified routable peers retained in persistent storage.
pub const MAX_CACHED_BOOTSTRAP_PEERS: usize = 64;

/// Maximum number of cached reliable peers proactively dialed on daemon startup.
pub const MAX_STARTUP_CACHED_PEER_DIALS: usize = 16;

const RELIABLE_PEER_PREFIX: &[u8] = b"reliable_peer:";
const RELIABLE_PEER_END: &[u8] = b"reliable_peer;";

/// Persisted record of a verified peer's routable listen multiaddresses and last observation time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReliablePeerEntry {
    pub peer_id: Vec<u8>,
    pub addresses: Vec<String>,
    pub last_seen_unix: u64,
}

impl Record for ReliablePeerEntry {
    const KIND: u16 = 42;
}

/// Decoded reliable peer candidate ready for startup dialing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CachedReliablePeer {
    pub peer_id: PeerId,
    pub addresses: Vec<String>,
    pub last_seen_unix: u64,
}

fn reliable_peer_key(peer_id: &PeerId) -> Vec<u8> {
    let peer_bytes = peer_id.to_bytes();
    let mut key = Vec::with_capacity(RELIABLE_PEER_PREFIX.len() + peer_bytes.len());
    key.extend_from_slice(RELIABLE_PEER_PREFIX);
    key.extend_from_slice(&peer_bytes);
    key
}

fn filter_and_bound_peer_addrs(addrs: &[Multiaddr], allow_local: bool) -> Vec<String> {
    let mut seen = HashSet::new();
    let filtered: Vec<Multiaddr> = addrs
        .iter()
        .filter(|addr| {
            if crate::network::address_hygiene::is_ephemeral_nat_udp_addr(addr) {
                return false;
            }
            let valid = if allow_local {
                is_dialable_addr_with_policy(addr, true)
            } else {
                is_routable_external_addr(addr)
            };
            valid && seen.insert((*addr).clone())
        })
        .cloned()
        .collect();
    prioritize_and_bound_multiaddrs(filtered, MAX_PEER_ADDRESS_HINTS, false)
        .into_iter()
        .map(|addr| addr.to_string())
        .collect()
}

pub(crate) fn upsert_reliable_peer_in_table(
    table: &mut redb::Table<&[u8], &[u8]>,
    peer_id: &PeerId,
    addrs: &[Multiaddr],
    now: u64,
    allow_local: bool,
) -> Result<bool, MetadataError> {
    let bounded = filter_and_bound_peer_addrs(addrs, allow_local);
    if bounded.is_empty() {
        return Ok(false);
    }

    let key = reliable_peer_key(peer_id);
    let entry = ReliablePeerEntry {
        peer_id: peer_id.to_bytes(),
        addresses: bounded,
        last_seen_unix: now,
    };
    table.insert(key.as_slice(), serialize(&entry)?.as_slice())?;

    // Evict least-recently-seen entries when cache exceeds MAX_CACHED_BOOTSTRAP_PEERS.
    let mut entries: Vec<(Vec<u8>, u64)> = Vec::new();
    for row in table.range(RELIABLE_PEER_PREFIX..RELIABLE_PEER_END)? {
        let (row_key, row_val) = row?;
        let ts = deserialize::<ReliablePeerEntry>(row_val.value())
            .map(|item| item.last_seen_unix)
            .unwrap_or(0);
        entries.push((row_key.value().to_vec(), ts));
    }
    if entries.len() > MAX_CACHED_BOOTSTRAP_PEERS {
        entries.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
        let overflow = entries.len() - MAX_CACHED_BOOTSTRAP_PEERS;
        for (evict_key, _) in entries.into_iter().take(overflow) {
            table.remove(evict_key.as_slice())?;
        }
    }

    Ok(true)
}

impl MetadataDb {
    /// Persist a verified peer with strictly globally routable (`is_routable_external_addr`)
    /// multiaddresses in `TABLE_STORAGE_METRICS`, capping hints at `8` and evicting LRU > `64`.
    pub fn record_reliable_peer(
        &self,
        peer_id: &PeerId,
        addrs: &[Multiaddr],
        now: u64,
    ) -> Result<bool, MetadataError> {
        self.record_reliable_peer_with_policy(peer_id, addrs, now, false)
    }

    /// Persist a verified peer using explicit local-address policy (`allow_local = true` only for
    /// localhost/LAN testnets or `FriendsOnly` mode; WAN production always uses `false`).
    pub fn record_reliable_peer_with_policy(
        &self,
        peer_id: &PeerId,
        addrs: &[Multiaddr],
        now: u64,
        allow_local: bool,
    ) -> Result<bool, MetadataError> {
        let write_txn = self.db.begin_write()?;
        let inserted = {
            let mut table = write_txn.open_table(TABLE_STORAGE_METRICS)?;
            upsert_reliable_peer_in_table(&mut table, peer_id, addrs, now, allow_local)?
        };
        if inserted {
            write_txn.commit()?;
        } else {
            write_txn.abort()?;
        }
        Ok(inserted)
    }

    /// List up to `limit` non-banned cached reliable peers ordered most-recently-seen first.
    pub fn list_reliable_peers(
        &self,
        now: u64,
        limit: usize,
    ) -> Result<Vec<CachedReliablePeer>, MetadataError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let read_txn = self.db.begin_read()?;
        let metrics_table = read_txn.open_table(TABLE_STORAGE_METRICS)?;
        let peers_table = read_txn.open_table(TABLE_PEERS)?;

        let mut results = Vec::new();
        for row in metrics_table.range(RELIABLE_PEER_PREFIX..RELIABLE_PEER_END)? {
            let (_, val) = row?;
            let Ok(entry) = deserialize::<ReliablePeerEntry>(val.value()) else {
                continue;
            };
            let Ok(peer_id) = PeerId::from_bytes(&entry.peer_id) else {
                continue;
            };
            if entry.addresses.is_empty() {
                continue;
            }
            if let Some(peer_row) = peers_table.get(entry.peer_id.as_slice())?
                && let Ok(stats) = deserialize::<PeerStats>(peer_row.value())
                && matches!(
                    stats.ban_state(now),
                    BanReason::SoftBan { .. } | BanReason::HardBan { .. }
                )
            {
                continue;
            }
            results.push(CachedReliablePeer {
                peer_id,
                addresses: entry.addresses,
                last_seen_unix: entry.last_seen_unix,
            });
        }

        results.sort_by(|a, b| {
            b.last_seen_unix
                .cmp(&a.last_seen_unix)
                .then_with(|| a.peer_id.to_bytes().cmp(&b.peer_id.to_bytes()))
        });
        results.truncate(limit);
        Ok(results)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::MetadataConfig;
    use tempfile::TempDir;

    fn random_peer() -> PeerId {
        libp2p::identity::Keypair::generate_ed25519()
            .public()
            .to_peer_id()
    }

    #[test]
    fn reliable_peer_cache_filters_non_routable_bounds_hints_and_evicts_lru() {
        let tmp = TempDir::new().unwrap();
        let db =
            MetadataDb::open(&tmp.path().join("meta.redb"), &MetadataConfig::default()).unwrap();

        let bad_peer = random_peer();
        let rejected = db
            .record_reliable_peer(
                &bad_peer,
                &[
                    "/ip4/127.0.0.1/tcp/9010".parse().unwrap(),
                    "/ip4/192.168.1.10/tcp/9010".parse().unwrap(),
                    "/ip6/fe80::1/tcp/9010".parse().unwrap(),
                    "/ip6/fc00::1/tcp/9010".parse().unwrap(),
                    "/ip6/::ffff:198.51.100.1/tcp/9010".parse().unwrap(),
                ],
                1_000,
            )
            .unwrap();
        assert!(!rejected);
        assert!(db.list_reliable_peers(1_000, 64).unwrap().is_empty());

        let rich_peer = random_peer();
        let many_global: Vec<Multiaddr> = (1..=12)
            .map(|i| format!("/ip4/198.51.100.{i}/tcp/9010").parse().unwrap())
            .collect();
        assert!(
            db.record_reliable_peer(&rich_peer, &many_global, 2_000)
                .unwrap()
        );
        let list = db.list_reliable_peers(2_000, 64).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].addresses.len(), MAX_PEER_ADDRESS_HINTS);

        // Insert 70 total peers -> capped at MAX_CACHED_BOOTSTRAP_PEERS (64), evicting oldest LRU.
        for idx in 1..=70u64 {
            let p = random_peer();
            let addr: Multiaddr = format!("/ip4/203.0.113.{}/tcp/9010", (idx % 200) + 1)
                .parse()
                .unwrap();
            db.record_reliable_peer(&p, &[addr], 3_000 + idx).unwrap();
        }
        let cached = db.list_reliable_peers(4_000, 100).unwrap();
        assert_eq!(cached.len(), MAX_CACHED_BOOTSTRAP_PEERS);
        assert_eq!(cached[0].last_seen_unix, 3_070);
        assert_eq!(cached.last().unwrap().last_seen_unix, 3_007);
    }
}
