//! File health cache operations.

use redb::{ReadableDatabase, ReadableTable};
use uuid::Uuid;

use super::db::MetadataDb;
use super::tables::*;
use super::types::*;
use super::{BackupPolicy, JournalState, PlacementState, independent_shard_hosts};

/// Issue #2: Peers not seen in this many seconds are considered "stale" for health calculations.
/// This catches peers that went offline suddenly before ban detection kicks in (12-24h).
const STALE_PEER_THRESHOLD_SECS: u64 = 3600; // 1 hour

impl MetadataDb {
    fn compute_placement_health(
        &self,
        backup: &super::BackupIntent,
    ) -> Result<(FileHealthCache, usize, usize), MetadataError> {
        let chunks = backup.profile.stripe_count(backup.source_size)? as usize;
        let now = crate::common::time::unix_timestamp()
            .map_err(|_| MetadataError::InvalidRecord("health clock unavailable".into()))?;
        let mut health = FileHealthCache::default_for_chunks(chunks);
        let mut minimum_independent = crate::config::TOTAL_SHARDS;
        let mut minimum_present = crate::config::TOTAL_SHARDS;
        let mut min_retention: Option<u32> = None;
        for chunk in 0..chunks {
            let hashes = self
                .get_shard_hashes_for_chunk(&backup.file_id, chunk as u32)
                .ok();
            let rows =
                self.placements_for_chunk(backup.file_id, backup.file_version_id, chunk as u64)?;
            let mut graph = vec![Vec::new(); crate::config::TOTAL_SHARDS];
            for (journal, row) in rows {
                if journal.state != super::JournalState::Committed
                    || row.state != super::PlacementState::Committed
                {
                    continue;
                }
                if row.owner_account_id != backup.owner_account_id
                    || row.shard_index as usize >= graph.len()
                {
                    continue;
                }
                if let Some(ref h_list) = hashes
                    && let Some(expected_hash) = h_list.get(row.shard_index as usize)
                    && *expected_hash != [0u8; 32]
                    && expected_hash != &row.source_hash
                {
                    return Err(MetadataError::InvalidRecord(
                        "health placement differs from backup".into(),
                    ));
                }
                let host = match row.host {
                    Some(h) => h,
                    None => continue,
                };
                let peer = self.get_peer(&host.device_peer_id)?;
                if peer.as_ref().is_some_and(|peer| {
                    peer.ban_state(now).is_banned()
                        || now.saturating_sub(peer.last_seen) > STALE_PEER_THRESHOLD_SECS
                }) {
                    continue;
                }
                let retention = peer.map_or(0, |p| {
                    if p.score < HARD_BAN_THRESHOLD {
                        0
                    } else {
                        p.retention_credit
                    }
                });
                min_retention = Some(min_retention.map_or(retention, |m| m.min(retention)));
                graph[row.shard_index as usize].push(host.account_id);
            }
            let present = graph.iter().filter(|hosts| !hosts.is_empty()).count();
            health.healthy_shards += present;
            minimum_present = minimum_present.min(present);
            minimum_independent = minimum_independent.min(super::independent_shard_hosts(&graph));
        }
        health.min_chunk_shards = if chunks == 0 {
            0
        } else {
            minimum_present as u8
        };
        health.min_retention_hours = if chunks > 0 && minimum_present == crate::config::TOTAL_SHARDS
        {
            min_retention.unwrap_or(0)
        } else {
            0
        };
        health.status = if chunks == 0 || minimum_independent == crate::config::TOTAL_SHARDS {
            HealthStatus::Healthy
        } else if minimum_independent >= crate::config::REPAIR_THRESHOLD {
            HealthStatus::AtRisk
        } else {
            HealthStatus::Critical
        };
        health.updated_at = crate::common::time::unix_timestamp()
            .map_err(|_| MetadataError::InvalidRecord("health clock unavailable".into()))?;
        let missing = health.total_shards.saturating_sub(health.healthy_shards);
        Ok((health, missing, 0))
    }

    // ========================================================================
    // File Health Cache Operations
    // ========================================================================

    /// Get cached file health status.
    pub fn get_file_health(
        &self,
        file_id: &Uuid,
    ) -> Result<Option<FileHealthCache>, MetadataError> {
        let key = file_id.as_bytes();

        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(TABLE_FILE_HEALTH)?;

        match table.get(key.as_slice())? {
            Some(value) => {
                let health: FileHealthCache = super::envelope::deserialize(value.value())?;
                Ok(Some(health))
            }
            None => Ok(None),
        }
    }

    /// Store cached file health status.
    pub fn put_file_health(
        &self,
        file_id: &Uuid,
        health: &FileHealthCache,
    ) -> Result<(), MetadataError> {
        let key = file_id.as_bytes();
        let value = super::envelope::serialize(health)?;

        let write_txn = self.begin_write_critical()?;
        {
            let mut table = write_txn.open_table(TABLE_FILE_HEALTH)?;
            table.insert(key.as_slice(), value.as_slice())?;
        }
        write_txn.commit()?;
        Ok(())
    }

    /// Delete cached file health when file is deleted.
    pub fn delete_file_health(&self, file_id: &Uuid) -> Result<(), MetadataError> {
        let key = file_id.as_bytes();

        let write_txn = self.begin_write_critical()?;
        {
            let mut table = write_txn.open_table(TABLE_FILE_HEALTH)?;
            table.remove(key.as_slice())?;
        }
        write_txn.commit()?;
        Ok(())
    }

    /// Compute health from persisted shard locations. Invalid records propagate
    /// as errors rather than being interpreted as healthy/unknown peers.
    pub fn compute_file_health(&self, file_id: &Uuid) -> Result<FileHealthCache, MetadataError> {
        self.compute_file_health_detailed(file_id)
            .map(|(health, _, _)| health)
    }

    /// Returns health, missing locations, and shards whose known hosts are
    /// banned or stale. Unknown peers preserve the existing neutral policy.
    pub fn compute_file_health_detailed(
        &self,
        file_id: &Uuid,
    ) -> Result<(FileHealthCache, usize, usize), MetadataError> {
        let manifest = self.get_storage_manifest(*file_id)?;
        let file_id = &manifest.id;
        if let Some(backup) = self.get_backup_intent(*file_id)? {
            return self.compute_placement_health(&backup);
        }
        let chunks = manifest.profile.stripe_count(manifest.size)? as usize;
        Ok((FileHealthCache::default_for_chunks(chunks), 0, 0))
    }

    /// Reads locally committed, non-banned placement coverage without consulting `last_seen`
    /// and without generating any outbound network probes.
    pub(crate) fn passive_committed_summary(
        &self,
        manifest: &FileManifest,
        now: u64,
    ) -> Result<(usize, usize, Option<BackupPolicy>), MetadataError> {
        let (target_id, target_size, target_profile, fallback_version) = match manifest.storage {
            FileStorage::Packed {
                pack_id,
                pack_version,
                pack_size,
                ..
            } => (pack_id, pack_size, manifest.profile, pack_version),
            FileStorage::Direct | FileStorage::PackData => {
                (manifest.id, manifest.size, manifest.profile, manifest.id)
            }
        };

        let chunks = target_profile.stripe_count(target_size)? as usize;
        if chunks == 0 {
            return Ok((0, 0, None));
        }

        use super::{BackupIntent, JournalEntry, PlacementId, PlacementRecord};
        use crate::packs::PackRecord;
        use std::collections::HashMap;

        let read_txn = self.db.begin_read()?;
        let backup_table = read_txn.open_table(TABLE_BACKUP_INTENTS)?;
        let packs_table = read_txn.open_table(TABLE_PACKS)?;
        let index_table = read_txn.open_table(TABLE_PLACEMENT_INDEX)?;
        let rows_table = read_txn.open_table(TABLE_PLACEMENTS)?;
        let journals_table = read_txn.open_table(TABLE_JOURNAL)?;
        let peers_table = read_txn.open_table(TABLE_PEERS)?;

        let backup: Option<BackupIntent> = backup_table
            .get(target_id.as_bytes().as_slice())?
            .map(|v| super::envelope::deserialize(v.value()))
            .transpose()?;
        let pack_version = packs_table
            .get(target_id.as_bytes().as_slice())?
            .map(|v| super::envelope::deserialize::<PackRecord>(v.value()).map(|p| p.pack_version))
            .transpose()?;
        let default_version = backup
            .as_ref()
            .map(|b| b.file_version_id)
            .or(pack_version)
            .unwrap_or(fallback_version);

        let mut min_shards = crate::config::TOTAL_SHARDS;
        let mut min_hosts = crate::config::TOTAL_SHARDS;
        let mut banned_cache: HashMap<Vec<u8>, bool> = HashMap::new();

        for chunk in 0..chunks {
            let (low, high) =
                super::backup_ops::chunk_bounds(target_id, default_version, chunk as u64);

            let mut graph = vec![Vec::new(); crate::config::TOTAL_SHARDS];
            for entry in index_table.range(low.as_slice()..=high.as_slice())? {
                let (key, value) = entry?;
                if key.value().len() != 74 {
                    continue;
                }
                let Ok(id_bytes) = <[u8; 32]>::try_from(&key.value()[42..]) else {
                    continue;
                };
                let id = PlacementId::from_bytes(id_bytes);
                let Ok(journal_id) = Uuid::from_slice(value.value()) else {
                    continue;
                };
                let Some(row_val) = rows_table.get(id.as_bytes().as_slice())? else {
                    continue;
                };
                let row: PlacementRecord = super::envelope::deserialize(row_val.value())?;
                let Some(journal_val) = journals_table.get(journal_id.as_bytes().as_slice())?
                else {
                    continue;
                };
                let journal: JournalEntry = super::envelope::deserialize(journal_val.value())?;

                if journal.state != JournalState::Committed
                    || row.state != PlacementState::Committed
                    || row.shard_index as usize >= graph.len()
                {
                    continue;
                }
                let Some(host) = row.host else {
                    continue;
                };
                let is_banned = if let Some(&cached) = banned_cache.get(&host.device_peer_id) {
                    cached
                } else {
                    let flagged =
                        if let Some(val) = peers_table.get(host.device_peer_id.as_slice())? {
                            let stats: PeerStats = super::envelope::deserialize(val.value())?;
                            stats.ban_state(now).is_banned()
                        } else {
                            false
                        };
                    banned_cache.insert(host.device_peer_id.clone(), flagged);
                    flagged
                };
                if is_banned {
                    continue;
                }
                graph[row.shard_index as usize].push(host.account_id);
            }

            let present = graph.iter().filter(|hosts| !hosts.is_empty()).count();
            min_shards = min_shards.min(present);
            min_hosts = min_hosts.min(independent_shard_hosts(&graph));
        }

        Ok((min_shards, min_hosts, backup.map(|b| b.policy)))
    }
}
