//! Transfer progress operations for resumable uploads/downloads.

use redb::{ReadableDatabase, ReadableTable};
use uuid::Uuid;

use super::db::MetadataDb;
use super::tables::*;
use super::types::*;

impl MetadataDb {
    // ========================================================================
    // Transfer Progress Operations (Resumable Uploads)
    // ========================================================================

    /// Create or update a transfer progress record.
    pub fn put_transfer(&self, progress: &TransferProgress) -> Result<(), MetadataError> {
        let key = progress.id.as_bytes();
        let value = super::envelope::serialize(progress)?;

        let write_txn = self.begin_write_critical()?;
        {
            let mut table = write_txn.open_table(TABLE_TRANSFERS)?;
            table.insert(key.as_slice(), value.as_slice())?;
        }
        write_txn.commit()?;
        Ok(())
    }

    /// Get a transfer progress record by ID.
    pub fn get_transfer(&self, id: &Uuid) -> Result<Option<TransferProgress>, MetadataError> {
        let key = id.as_bytes();

        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(TABLE_TRANSFERS)?;

        let result = match table.get(key.as_slice())? {
            Some(value) => {
                let progress: TransferProgress = super::envelope::deserialize(value.value())?;
                Ok(Some(progress))
            }
            None => Ok(None),
        };

        drop(table);
        drop(read_txn);
        result
    }

    /// List all active (in-progress) transfers.
    pub fn list_active_transfers(&self) -> Result<Vec<TransferProgress>, MetadataError> {
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(TABLE_TRANSFERS)?;

        let mut transfers = Vec::new();
        for entry in table.iter()? {
            let (_, value) = entry?;
            let progress: TransferProgress = super::envelope::deserialize(value.value())?;
            if progress.status == TransferStatus::InProgress {
                transfers.push(progress);
            }
        }
        Ok(transfers)
    }

    /// List all transfers (for UI, includes completed/failed).
    pub fn list_all_transfers(&self) -> Result<Vec<TransferProgress>, MetadataError> {
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(TABLE_TRANSFERS)?;

        let mut transfers = Vec::new();
        for entry in table.iter()? {
            let (_, value) = entry?;
            let progress: TransferProgress = super::envelope::deserialize(value.value())?;
            transfers.push(progress);
        }
        Ok(transfers)
    }

    /// Delete a transfer record (after completion or cleanup).
    pub fn delete_transfer(&self, id: &Uuid) -> Result<(), MetadataError> {
        let key = id.as_bytes();

        let write_txn = self.begin_write_critical()?;
        {
            let mut table = write_txn.open_table(TABLE_TRANSFERS)?;
            table.remove(key.as_slice())?;
        }
        write_txn.commit()?;
        Ok(())
    }

    /// Clean up old completed/failed transfers (older than given age).
    pub fn cleanup_old_transfers(&self, max_age_secs: u64) -> Result<usize, MetadataError> {
        let now = match crate::common::time::unix_timestamp() {
            Ok(now) => now,
            Err(e) => {
                tracing::warn!("Clock error while cleaning up old transfers: {e}");
                return Ok(0);
            }
        };
        let cutoff = now.saturating_sub(max_age_secs);

        let transfers = self.list_all_transfers()?;
        let mut deleted = 0;

        for t in transfers {
            if (t.status == TransferStatus::Completed || t.status == TransferStatus::Failed)
                && t.updated_at < cutoff
            {
                self.delete_transfer(&t.id)?;
                deleted += 1;
            }
        }

        Ok(deleted)
    }
}
