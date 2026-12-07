//! Storage boundaries: owned reconstruction cache is not remote host capacity.
use super::{Controller, error::ControllerError};
impl Controller {
    /// Legacy unsealed inbound requests cannot write the owned cache.
    pub async fn handle_store_request(
        &self,
        _shard_hash: [u8; 32],
        _data: Vec<u8>,
    ) -> Result<(), ControllerError> {
        Err(ControllerError::Network(
            crate::network::NetworkError::Protocol(
                "Legacy storage is unsupported; receiver-sealed placement protocol is required"
                    .into(),
            ),
        ))
    }
    pub async fn get_owned_cache_usage(&self) -> Result<u64, ControllerError> {
        Ok(self.shard_store.storage_used().await?)
    }
    /// Resume authenticated deletion by placement ID before removing file metadata.
    pub async fn delete_file_from_network(&self, file: uuid::Uuid) -> Result<(), ControllerError> {
        if self.delete_pack_member(file).await? {
            return Ok(());
        }
        self.reject_physical_pack(file).await?;
        self.delete_direct_file_from_network(file).await
    }
    pub(crate) async fn delete_direct_file_from_network(
        &self,
        file: uuid::Uuid,
    ) -> Result<(), ControllerError> {
        let backup = self
            .metadata_work(move |db| {
                db.get_backup_intent(file)?.ok_or_else(|| {
                    crate::metadata::MetadataError::InvalidRecord("Backup intent is missing".into())
                })
            })
            .await?;
        self.retire_backup_intent_placements(&backup, true).await
    }

    /// Retire and delete all remote placements belonging to a specific `BackupIntent` version.
    /// When `mark_file_deleting` is `false` (e.g. retiring superseded `V1` placements after a
    /// successful overwrite, or cleaning up a cancelled overwrite `V2`), `TABLE_FILES` is left intact.
    pub(crate) async fn retire_backup_intent_placements(
        &self,
        backup: &crate::metadata::BackupIntent,
        mark_file_deleting: bool,
    ) -> Result<(), ControllerError> {
        let file = backup.file_id;
        if backup.owner_account_id != self.owner_transfers.account_id() {
            return Err(ControllerError::Identity("Foreign file deletion".into()));
        }
        if mark_file_deleting {
            let deletion = backup.clone();
            let now = crate::common::time::unix_timestamp()?;
            self.metadata_work(move |db| db.mark_backup_deleting(&deletion, now))
                .await?;
        }

        // Phase 1: Durably prepare JournalKind::Delete (Committed -> DeletePending + one-time severance)
        // for every remote placement upfront before touching the network.
        let mut delete_journals = Vec::new();
        for chunk in 0..backup.profile.stripe_count(backup.source_size)? as u64 {
            let version = backup.file_version_id;
            let rows = self
                .metadata_work(move |db| db.placements_for_chunk(file, version, chunk))
                .await?;
            for (_, row) in rows {
                if matches!(
                    row.state,
                    crate::metadata::PlacementState::Committed
                        | crate::metadata::PlacementState::DeletePending
                ) && row.receipt.is_some()
                {
                    let jid = self
                        .owner_transfers
                        .prepare_or_existing_delete(row.id)
                        .await?;
                    delete_journals.push((row.id, jid));
                }
            }
        }

        // Phase 2: Bounded best-effort concurrent remote Delete fan-out. Unreachable or busy
        // hosts remain DeletePending in TABLE_JOURNAL for Sentinel's background delete reaper.
        use futures::stream::{self, StreamExt};
        let transfers = self.owner_transfers.clone();
        let outcomes: Vec<(crate::metadata::PlacementId, Result<(), ControllerError>)> =
            stream::iter(delete_journals)
                .map(|(pid, jid)| {
                    let transfers = transfers.clone();
                    async move { (pid, transfers.apply_delete(jid).await) }
                })
                .buffer_unordered(8)
                .collect()
                .await;

        let mut deferred = 0usize;
        for (pid, res) in outcomes {
            if let Err(err) = res {
                deferred += 1;
                tracing::debug!(
                    file_id = %file,
                    placement_id = %pid,
                    error = %err,
                    "Deferring remote shard deletion to background reaper"
                );
            }
        }
        if deferred > 0 {
            tracing::info!(
                file_id = %file,
                deferred_shards = deferred,
                "Completed local file deletion; deferred unreachable remote shard deletes to background reaper"
            );
        }
        Ok(())
    }
}
