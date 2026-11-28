//! File-related database operations.

use redb::{ReadableDatabase, ReadableTable};
use uuid::Uuid;

use crate::config::TOTAL_SHARDS;

use super::db::MetadataDb;
use super::placement::PlacementState;
use super::tables::*;
use super::types::*;

impl MetadataDb {
    // ========================================================================
    // File Operations
    // ========================================================================

    /// Store a file manifest.
    pub fn put_file(&self, manifest: &FileManifest) -> Result<(), MetadataError> {
        let key = manifest.id.as_bytes();
        let value = super::envelope::serialize(manifest)?;

        let write_txn = self.begin_write_critical()?;
        let old_manifest: Option<FileManifest> = {
            let mut table = write_txn.open_table(TABLE_FILES)?;
            let old = table
                .get(key.as_slice())?
                .map(|v| super::envelope::deserialize(v.value()))
                .transpose()?;
            table.insert(key.as_slice(), value.as_slice())?;
            old
        };
        super::capsule_ops::record_dirty_keys_in_txn(
            &write_txn,
            &[super::DirtyRecoveryKey::File(manifest.id)],
        )?;
        let commit_token = self.summary_counters.begin_commit();
        write_txn.commit()?;
        self.summary_counters
            .finish_commit(commit_token, |counters| {
                counters.apply_file_upsert(old_manifest.as_ref(), manifest);
            });
        Ok(())
    }

    /// Get a file manifest by UUID.
    pub fn get_file(&self, id: &Uuid) -> Result<FileManifest, MetadataError> {
        let key = id.as_bytes();

        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(TABLE_FILES)?;

        let value = table
            .get(key.as_slice())?
            .ok_or_else(|| MetadataError::FileNotFound(*id))?;

        super::envelope::deserialize(value.value())
    }

    /// Delete a file manifest.
    pub fn delete_file(&self, id: &Uuid) -> Result<(), MetadataError> {
        let key = id.as_bytes();

        // Best-effort: remove content-hash index entry if it points at this file.
        // If the index is stale or points elsewhere (e.g., another dedup-linked manifest),
        // leave it alone.
        let manifest = self.get_file(id).ok();
        if manifest
            .as_ref()
            .is_some_and(|m| m.storage != FileStorage::Direct)
        {
            return Err(MetadataError::InvalidRecord(
                "pack files require reference-aware deletion".into(),
            ));
        }

        let write_txn = self.begin_write_critical()?;
        let removed_manifest: Option<FileManifest> = {
            let mut table = write_txn.open_table(TABLE_FILES)?;
            table
                .remove(key.as_slice())?
                .map(|v| super::envelope::deserialize::<FileManifest>(v.value()))
                .transpose()?
        };
        {
            let mut local_sources = write_txn.open_table(TABLE_LOCAL_SOURCES)?;
            let _ = local_sources.remove(key.as_slice())?;
        }
        super::capsule_ops::record_dirty_keys_in_txn(
            &write_txn,
            &[super::DirtyRecoveryKey::File(*id)],
        )?;
        let commit_token = self.summary_counters.begin_commit();
        write_txn.commit()?;
        self.summary_counters
            .finish_commit(commit_token, |counters| {
                counters.apply_file_remove(removed_manifest.as_ref());
            });
        Ok(())
    }

    /// Update a file's name in its manifest.
    pub fn update_file_name(&self, file_id: &Uuid, new_name: String) -> Result<(), MetadataError> {
        let key = file_id.as_bytes();
        let dirty_keys = vec![super::DirtyRecoveryKey::File(*file_id)];

        let write_txn = self.begin_write_critical()?;
        {
            let mut table = write_txn.open_table(TABLE_FILES)?;

            // Get existing manifest - deserialize and drop the guard before inserting
            let maybe_manifest: Option<FileManifest> = match table.get(key.as_slice())? {
                Some(value) => {
                    let manifest: FileManifest = super::envelope::deserialize(value.value())?;
                    Some(manifest)
                }
                _ => None,
            };

            // Now update and insert without borrowing table twice
            if let Some(mut manifest) = maybe_manifest {
                manifest.name = new_name;
                let updated_value = super::envelope::serialize(&manifest)?;
                table.insert(key.as_slice(), updated_value.as_slice())?;
            }
            drop(table);
        }
        super::capsule_ops::record_dirty_keys_in_txn(&write_txn, &dirty_keys)?;
        write_txn.commit()?;
        Ok(())
    }

    /// List all active user-visible file manifests (excluding internal `PackData` and deleting backups).
    pub fn list_files(&self) -> Result<Vec<FileManifest>, MetadataError> {
        let deleting = self.list_deleting_file_ids().unwrap_or_default();
        Ok(self
            .list_all_file_manifests()?
            .into_iter()
            .filter(|m| {
                m.storage != FileStorage::PackData
                    && !deleting.contains(&m.id)
                    && !matches!(
                        m.storage,
                        FileStorage::Packed { pack_id, .. } if deleting.contains(&pack_id)
                    )
            })
            .collect())
    }
    pub fn list_all_file_manifests(&self) -> Result<Vec<FileManifest>, MetadataError> {
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(TABLE_FILES)?;

        let mut files = Vec::new();
        for entry in table.iter()? {
            let (_, value) = entry?;
            let manifest: FileManifest = super::envelope::deserialize(value.value())?;
            files.push(manifest);
        }
        Ok(files)
    }

    /// Point-lookup check verifying which file UUIDs currently exist in `TABLE_FILES`.
    pub(crate) fn existing_file_ids(
        &self,
        ids: &[Uuid],
    ) -> Result<std::collections::HashSet<Uuid>, MetadataError> {
        let mut present = std::collections::HashSet::with_capacity(ids.len());
        if ids.is_empty() {
            return Ok(present);
        }
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(TABLE_FILES)?;
        for id in ids {
            if table.get(id.as_bytes().as_slice())?.is_some() {
                present.insert(*id);
            }
        }
        Ok(present)
    }

    /// List files with pagination and optional search filter.
    ///
    /// # Arguments
    /// * `page` - 1-indexed page number
    /// * `limit` - items per page (clamped to 1-100)
    /// * `search` - optional search term for filename filtering (case-insensitive)
    ///
    /// # Returns
    /// Tuple of (paginated files, total matching count before pagination)
    pub fn list_files_paginated(
        &self,
        page: usize,
        limit: usize,
        search: Option<&str>,
    ) -> Result<(Vec<FileManifest>, usize), MetadataError> {
        // Get all files
        let all_files = self.list_files()?;

        // Filter by search term if provided (case-insensitive)
        let filtered: Vec<_> = if let Some(term) = search {
            if term.is_empty() {
                all_files
            } else {
                let term_lower = term.to_lowercase();
                all_files
                    .into_iter()
                    .filter(|f| f.name.to_lowercase().contains(&term_lower))
                    .collect()
            }
        } else {
            all_files
        };

        let total = filtered.len();

        // Apply pagination (1-indexed page)
        let page = page.max(1);
        let limit = limit.clamp(1, 100);
        let offset = (page - 1) * limit;

        let paginated: Vec<_> = filtered.into_iter().skip(offset).take(limit).collect();

        Ok((paginated, total))
    }

    /// Get a random file manifest for audit purposes.
    /// Returns None if no files are stored.
    ///
    /// # Performance
    /// This method is optimized to avoid loading all files into memory.
    /// It counts entries first, then skips to a random index.
    pub fn get_random_file(&self) -> Result<Option<FileManifest>, MetadataError> {
        use rand::RngExt;
        use redb::ReadableTableMetadata;

        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(TABLE_FILES)?;

        let count = table.len()?;
        if count == 0 {
            return Ok(None);
        }

        let target_idx = rand::rng().random_range(0..count);

        // Skip to target index - only loads one entry into memory
        for (idx, entry) in table.iter()?.enumerate() {
            if idx == target_idx as usize {
                let (_, value) = entry?;
                let manifest: FileManifest = super::envelope::deserialize(value.value())?;
                return Ok(Some(manifest));
            }
        }

        Ok(None)
    }

    // ========================================================================
    // Shard Hash Lookup (from TABLE_PLACEMENT_INDEX / TABLE_PLACEMENTS)
    // ========================================================================

    /// Fetch the shard hashes for a single chunk directly from placement records.
    pub fn get_shard_hashes_for_chunk(
        &self,
        file_id: &Uuid,
        chunk_index: u32,
    ) -> Result<Vec<[u8; 32]>, MetadataError> {
        let version_id = self
            .get_backup_intent(*file_id)?
            .map(|intent| intent.file_version_id)
            .or_else(|| {
                self.get_pack(*file_id)
                    .ok()
                    .flatten()
                    .map(|p| p.pack_version)
            })
            .ok_or_else(|| MetadataError::SerializationError("missing shard hash".to_string()))?;

        let placements = self.placements_for_chunk(*file_id, version_id, chunk_index as u64)?;
        let mut out = vec![[0u8; 32]; TOTAL_SHARDS];
        let mut seen = [false; TOTAL_SHARDS];
        for (_, row) in placements {
            let idx = row.shard_index as usize;
            if idx < TOTAL_SHARDS
                && row.source_hash != [0u8; 32]
                && matches!(
                    row.state,
                    PlacementState::Committed
                        | PlacementState::DeletePending
                        | PlacementState::Deleted
                )
            {
                out[idx] = row.source_hash;
                seen[idx] = true;
            }
        }
        if !seen.iter().all(|present| *present) {
            return Err(MetadataError::SerializationError(
                "missing shard hash".to_string(),
            ));
        }
        Ok(out)
    }

    // ========================================================================
    // Local-Only Source Path Index (Never Leaves Local Machine)
    // ========================================================================

    /// Persist a strictly local-only source file path for zero-WAN stripe repair.
    pub fn set_local_source_path(
        &self,
        file_id: &Uuid,
        path: &std::path::Path,
    ) -> Result<(), MetadataError> {
        let Some(path_str) = path.to_str() else {
            return Err(MetadataError::InvalidRecord(
                "Local source path is not valid UTF-8".into(),
            ));
        };
        let write_txn = self.begin_write_critical()?;
        {
            let mut table = write_txn.open_table(TABLE_LOCAL_SOURCES)?;
            table.insert(file_id.as_bytes().as_slice(), path_str.as_bytes())?;
        }
        write_txn.commit()?;
        Ok(())
    }

    /// Look up the optional local-only source path for a file.
    pub fn get_local_source_path(
        &self,
        file_id: &Uuid,
    ) -> Result<Option<std::path::PathBuf>, MetadataError> {
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(TABLE_LOCAL_SOURCES)?;
        let Some(val) = table.get(file_id.as_bytes().as_slice())? else {
            return Ok(None);
        };
        let s = std::str::from_utf8(val.value())
            .map_err(|_| MetadataError::InvalidRecord("Invalid UTF-8 in local_sources".into()))?;
        Ok(Some(std::path::PathBuf::from(s)))
    }

    /// Remove any local-only source path association for a file.
    pub fn delete_local_source_path(&self, file_id: &Uuid) -> Result<(), MetadataError> {
        let write_txn = self.begin_write_critical()?;
        {
            let mut table = write_txn.open_table(TABLE_LOCAL_SOURCES)?;
            let _ = table.remove(file_id.as_bytes().as_slice())?;
        }
        write_txn.commit()?;
        Ok(())
    }
}
