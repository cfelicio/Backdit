//! Peer-related database operations.

use redb::{ReadableDatabase, ReadableTable};

use super::db::MetadataDb;
use super::tables::*;
use super::types::*;

pub(super) const OFFLINE_RETRY_INTERVAL_SECS: u64 = 10 * 60;

mod audit_ops;

pub use audit_ops::{
    DRAINING_DEADLINE_MAX_FUTURE_SECS, DRAINING_DEADLINE_PAST_SLACK_SECS,
    DRAINING_PLACEMENT_COOLDOWN_SECS, DrainingDeadlineStatus,
    MAX_DRAINING_MIGRATIONS_PER_HOST_PER_DAY, OutboundAuditOutcome, classify_draining_deadline,
    draining_migration_daily_cap,
};

impl MetadataDb {
    // ========================================================================
    // Peer Operations
    // ========================================================================

    /// Store or update peer stats.
    pub fn put_peer(&self, peer_id: &[u8], stats: &PeerStats) -> Result<(), MetadataError> {
        let value = super::envelope::serialize(stats)?;

        let write_txn = self.begin_write_critical()?;
        {
            let mut table = write_txn.open_table(TABLE_PEERS)?;
            table.insert(peer_id, value.as_slice())?;

            // Maintain Sentinel schedules/queues.
            self.update_peer_schedules_in_txn(&write_txn, peer_id, stats)?;
        }
        write_txn.commit()?;
        Ok(())
    }

    /// Get peer stats.
    pub fn get_peer(&self, peer_id: &[u8]) -> Result<Option<PeerStats>, MetadataError> {
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(TABLE_PEERS)?;

        let result = match table.get(peer_id)? {
            Some(value) => {
                let stats: PeerStats = super::envelope::deserialize(value.value())?;
                Ok(Some(stats))
            }
            None => Ok(None),
        };

        drop(table);
        drop(read_txn);
        result
    }

    /// Update a peer's audit score atomically.
    /// Score delta is typically +1 for success, -10 for failure.
    /// If the new score drops below -20, the peer is automatically banned.
    pub fn update_peer_score(&self, peer_id: &[u8], delta: i32) -> Result<i32, MetadataError> {
        let write_txn = self.begin_write_critical()?;
        let new_score: i32;
        {
            let mut table = write_txn.open_table(TABLE_PEERS)?;

            // Get existing stats or create default
            let mut stats = match table.get(peer_id)? {
                Some(value) => super::envelope::deserialize(value.value())?,
                None => PeerStats::default(),
            };

            // Update score with clamping to [HARD_BAN_THRESHOLD, MAX_SCORE]
            stats.score = stats
                .score
                .saturating_add(delta)
                .clamp(HARD_BAN_THRESHOLD, MAX_SCORE);
            new_score = stats.score;

            // Write back
            let value = super::envelope::serialize(&stats)?;
            table.insert(peer_id, value.as_slice())?;

            // Maintain Sentinel schedules/queues.
            self.update_peer_schedules_in_txn(&write_txn, peer_id, &stats)?;
        }
        write_txn.commit()?;
        Ok(new_score)
    }

    /// Increment successful_audits counter for a peer.
    /// Called by Sentinel when a peer passes an audit.
    pub fn increment_successful_audits(&self, peer_id: &[u8]) -> Result<u32, MetadataError> {
        let write_txn = self.begin_write_critical()?;
        let new_count: u32;
        {
            let mut table = write_txn.open_table(TABLE_PEERS)?;

            let mut stats = match table.get(peer_id)? {
                Some(value) => super::envelope::deserialize(value.value())?,
                None => PeerStats::default(),
            };

            stats.successful_audits = stats.successful_audits.saturating_add(1);
            new_count = stats.successful_audits;

            let value = super::envelope::serialize(&stats)?;
            table.insert(peer_id, value.as_slice())?;

            // Maintain Sentinel schedules/queues (maturity changes audit interval/offline thresholds).
            self.update_peer_schedules_in_txn(&write_txn, peer_id, &stats)?;
        }
        write_txn.commit()?;
        Ok(new_count)
    }

    /// Update last_audit_timestamp for a peer.
    /// Called by Sentinel after auditing a peer.
    pub fn update_peer_audit_timestamp(
        &self,
        peer_id: &[u8],
        timestamp: u64,
    ) -> Result<(), MetadataError> {
        let write_txn = self.begin_write_critical()?;
        {
            let mut table = write_txn.open_table(TABLE_PEERS)?;

            let mut stats = match table.get(peer_id)? {
                Some(value) => super::envelope::deserialize(value.value())?,
                None => PeerStats::default(),
            };

            stats.last_audit_timestamp = timestamp;

            let value = super::envelope::serialize(&stats)?;
            table.insert(peer_id, value.as_slice())?;

            // Maintain Sentinel schedules/queues.
            self.update_peer_schedules_in_txn(&write_txn, peer_id, &stats)?;
        }
        write_txn.commit()?;
        Ok(())
    }

    /// Update byte count stored for a peer (tracks reciprocity).
    pub fn update_bytes_stored_for_peer(
        &self,
        peer_id: &[u8],
        delta: i64,
    ) -> Result<u64, MetadataError> {
        let write_txn = self.begin_write_critical()?;
        let new_total: u64;
        {
            let mut table = write_txn.open_table(TABLE_PEERS)?;

            let mut stats = match table.get(peer_id)? {
                Some(value) => super::envelope::deserialize(value.value())?,
                None => PeerStats::default(),
            };

            if delta >= 0 {
                stats.bytes_stored_for_peer =
                    stats.bytes_stored_for_peer.saturating_add(delta as u64);
            } else {
                stats.bytes_stored_for_peer =
                    stats.bytes_stored_for_peer.saturating_sub((-delta) as u64);
            }
            new_total = stats.bytes_stored_for_peer;

            let value = super::envelope::serialize(&stats)?;
            table.insert(peer_id, value.as_slice())?;
        }
        write_txn.commit()?;
        Ok(new_total)
    }

    /// Set a peer's claimed quota (called during connection handshake).
    pub fn set_peer_quota(&self, peer_id: &[u8], quota_bytes: u64) -> Result<(), MetadataError> {
        let write_txn = self.begin_write_critical()?;
        {
            let mut table = write_txn.open_table(TABLE_PEERS)?;

            let mut stats = match table.get(peer_id)? {
                Some(value) => super::envelope::deserialize(value.value())?,
                None => PeerStats::default(),
            };

            stats.claimed_quota_bytes = quota_bytes;

            let value = super::envelope::serialize(&stats)?;
            table.insert(peer_id, value.as_slice())?;
        }
        write_txn.commit()?;
        Ok(())
    }

    /// Garbage collect stale peer credit records.
    ///
    /// Removes PeerStats for peers not seen in 90+ days.
    /// Returns the number of stale peers removed.
    pub fn gc_stale_peers(&self) -> Result<usize, MetadataError> {
        // Ensure any buffered last_seen updates are materialized before we make
        // deletion decisions based on timestamps.
        self.flush_soft_state()?;

        let now = match crate::common::time::unix_timestamp() {
            Ok(now) => now,
            Err(e) => {
                tracing::warn!("Clock error while GC'ing stale peers: {e}");
                return Ok(0);
            }
        };

        let threshold = now.saturating_sub(90 * 86400); // 90 days ago

        // First, collect peer IDs to delete
        let peers_to_delete: Vec<Vec<u8>> = {
            let read_txn = self.db.begin_read()?;
            let table = read_txn.open_table(TABLE_PEERS)?;

            let mut to_delete = Vec::new();
            for entry in table.iter()? {
                let (key, value) = entry?;
                let stats: PeerStats = super::envelope::deserialize(value.value())?;

                if stats.last_seen < threshold {
                    to_delete.push(key.value().to_vec());
                }
            }
            to_delete
        };

        // Now delete them in a write transaction
        let count = peers_to_delete.len();
        if count > 0 {
            let write_txn = self.begin_write_critical()?;
            {
                let mut table = write_txn.open_table(TABLE_PEERS)?;
                for peer_id in &peers_to_delete {
                    table.remove(peer_id.as_slice())?;
                }
            }
            write_txn.commit()?;
        }

        Ok(count)
    }

    // ========================================================================
    // Peer Enumeration (for GC)
    // ========================================================================

    /// List all peers with their stats.
    pub fn list_all_peers(&self) -> Result<Vec<(Vec<u8>, PeerStats)>, MetadataError> {
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(TABLE_PEERS)?;

        let mut peers = Vec::new();
        for entry in table.iter()? {
            let (key, value) = entry?;
            let peer_id = key.value().to_vec();
            let stats: PeerStats = super::envelope::deserialize(value.value())?;
            peers.push((peer_id, stats));
        }
        Ok(peers)
    }

    /// Issue #13: Get total bytes stored across all peers (for global quota check).
    ///
    /// Returns the sum of `bytes_stored_for_peer` across all peer records.
    /// This is O(n) where n = number of peers, but is cached per-request so acceptable
    /// for the Store handler quota check.
    pub fn get_total_bytes_stored_for_all_peers(&self) -> Result<u64, MetadataError> {
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(TABLE_PEERS)?;

        let mut total: u64 = 0;
        for entry in table.iter()? {
            let (_, value) = entry?;
            let stats: PeerStats = super::envelope::deserialize(value.value())?;
            total = total.saturating_add(stats.bytes_stored_for_peer);
        }
        Ok(total)
    }

    /// Issue #11/#78: Sum growth pool weights of all eligible peers.
    ///
    /// Returns the sum of `growth_pool_weight()` across peers.
    /// Peers with negative score contribute 0 (excluded).
    pub fn sum_growth_pool_weights(&self) -> Result<f64, MetadataError> {
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(TABLE_PEERS)?;

        let mut total: f64 = 0.0;
        for entry in table.iter()? {
            let (_, value) = entry?;
            let stats: PeerStats = super::envelope::deserialize(value.value())?;
            total += stats.growth_pool_weight();
        }
        Ok(total)
    }

    /// Update the last_seen timestamp for a peer.
    pub fn update_last_seen(&self, peer_id: &[u8], timestamp: u64) -> Result<(), MetadataError> {
        if self.soft_state_enabled() {
            return self.enqueue_soft_state(|pending| {
                pending.last_seen.insert(peer_id.to_vec(), timestamp);
            });
        }

        // Batching disabled: fall back to immediate write.
        let write_txn = self.begin_write_critical()?;
        {
            let mut table = write_txn.open_table(TABLE_PEERS)?;

            // Get existing stats or create default
            let mut stats = match table.get(peer_id)? {
                Some(value) => super::envelope::deserialize(value.value())?,
                None => PeerStats::default(),
            };

            stats.last_seen = timestamp;

            let value = super::envelope::serialize(&stats)?;
            table.insert(peer_id, value.as_slice())?;
        }
        write_txn.commit()?;
        Ok(())
    }

    /// Delete a peer and all their stats.
    pub fn delete_peer(&self, peer_id: &[u8]) -> Result<(), MetadataError> {
        let write_txn = self.begin_write_critical()?;
        {
            let mut table = write_txn.open_table(TABLE_PEERS)?;
            table.remove(peer_id)?;
        }
        write_txn.commit()?;
        Ok(())
    }

    /// Update the last_shard_served timestamp for a peer.
    ///
    /// M3/B6: Called when we successfully serve a shard to a peer.
    /// Used for health dashboards to track shard hosting activity.
    pub fn update_last_shard_served(
        &self,
        peer_id: &[u8],
        timestamp: u64,
    ) -> Result<(), MetadataError> {
        if self.soft_state_enabled() {
            return self.enqueue_soft_state(|pending| {
                pending
                    .last_shard_served
                    .insert(peer_id.to_vec(), timestamp);
            });
        }

        // Batching disabled: fall back to immediate write.
        let write_txn = self.begin_write_critical()?;
        {
            let mut table = write_txn.open_table(TABLE_PEERS)?;

            let mut stats = match table.get(peer_id)? {
                Some(value) => super::envelope::deserialize(value.value())?,
                None => PeerStats::default(),
            };

            stats.last_shard_served = timestamp;

            let value = super::envelope::serialize(&stats)?;
            table.insert(peer_id, value.as_slice())?;
        }
        write_txn.commit()?;
        Ok(())
    }

    /// Sum all verified inbound audit challenges passed on this host across all peers.
    pub fn total_inbound_audits_passed(&self) -> Result<u64, MetadataError> {
        Ok(self.summary_counters_snapshot()?.inbound_audits_passed)
    }

    /// Record an inbound audit challenge outcome (peer/owner is challenging us).
    pub fn record_inbound_audit_challenge(
        &self,
        peer_id: &[u8],
        passed: bool,
        now: u64,
    ) -> Result<(), MetadataError> {
        let write_txn = self.begin_write_critical()?;
        {
            let mut peers_table = write_txn.open_table(TABLE_PEERS)?;
            let mut peer_stats = match peers_table.get(peer_id)? {
                Some(value) => super::envelope::deserialize::<PeerStats>(value.value())?,
                None => PeerStats {
                    first_seen: now,
                    last_seen: now,
                    ..PeerStats::default()
                },
            };
            if passed {
                peer_stats.inbound_audit_challenges_pass =
                    peer_stats.inbound_audit_challenges_pass.saturating_add(1);
            } else {
                peer_stats.inbound_audit_challenges_fail =
                    peer_stats.inbound_audit_challenges_fail.saturating_add(1);
            }
            peer_stats.last_inbound_audit_challenge =
                peer_stats.last_inbound_audit_challenge.max(now);
            peer_stats.last_seen = peer_stats.last_seen.max(now);
            peers_table.insert(peer_id, super::envelope::serialize(&peer_stats)?.as_slice())?;
        }
        let commit_token = self.summary_counters.begin_commit();
        write_txn.commit()?;
        if passed && peer_id.len() == 32 {
            self.summary_counters
                .finish_commit(commit_token, |counters| {
                    counters.add_inbound_audits_passed(1);
                });
        } else {
            self.summary_counters.finish_commit(commit_token, |_| {});
        }
        Ok(())
    }

    /// Record that we handled an inbound Get request from a peer.
    pub fn record_inbound_get_served(
        &self,
        peer_id: &[u8],
        found: bool,
    ) -> Result<(), MetadataError> {
        let write_txn = self.begin_write_critical()?;
        {
            let mut table = write_txn.open_table(TABLE_PEERS)?;
            let mut stats = match table.get(peer_id)? {
                Some(value) => super::envelope::deserialize::<PeerStats>(value.value())?,
                None => PeerStats::default(),
            };
            if found {
                stats.get_served_found = stats.get_served_found.saturating_add(1);
            } else {
                stats.get_served_not_found = stats.get_served_not_found.saturating_add(1);
            }
            let value = super::envelope::serialize(&stats)?;
            table.insert(peer_id, value.as_slice())?;
        }
        write_txn.commit()?;
        Ok(())
    }

    /// List all unique file IDs that have at least one committed placement hosted by `peer_id`.
    pub fn list_files_with_peer(&self, peer_id: &[u8]) -> Result<Vec<uuid::Uuid>, MetadataError> {
        let read_txn = self.db.begin_read()?;
        let placements = read_txn.open_table(TABLE_PLACEMENTS)?;
        let mut out = std::collections::HashSet::new();
        for entry in placements.iter()? {
            let (_, val) = entry?;
            if let Ok(row) =
                super::envelope::deserialize::<super::placement::PlacementRecord>(val.value())
                && row.state == super::placement::PlacementState::Committed
                && row
                    .host
                    .as_ref()
                    .is_some_and(|h| h.device_peer_id.as_slice() == peer_id)
            {
                out.insert(row.file_id);
            }
        }
        Ok(out.into_iter().collect())
    }
}
