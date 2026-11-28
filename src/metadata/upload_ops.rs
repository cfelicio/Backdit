//! Bounded durable acknowledgements survive successful chunked source cleanup.
use super::{
    envelope::{deserialize, serialize},
    *,
};
use redb::{Durability, ReadableDatabase, ReadableTable, ReadableTableMetadata, WriteTransaction};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const UPLOAD_COMPLETION_RETENTION_SECS: u64 = 7 * 24 * 60 * 60;
pub const MAX_UPLOAD_COMPLETIONS: u64 = 4096;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadCompletion {
    pub upload_id: Uuid,
    pub transfer_id: Uuid,
    pub file_id: Uuid,
    pub completed_at: u64,
}

pub enum UploadSessionResolution {
    Completed(UploadCompletion),
    Pending(PendingUpload),
    Missing,
}
impl UploadCompletion {
    fn validate(&self, key: &[u8]) -> Result<(), MetadataError> {
        if key != self.upload_id.as_bytes()
            || self.upload_id.is_nil()
            || self.transfer_id.is_nil()
            || self.file_id.is_nil()
            || self.completed_at == 0
            || self
                .completed_at
                .checked_add(UPLOAD_COMPLETION_RETENTION_SECS)
                .is_none()
        {
            return Err(invalid("Invalid upload completion binding"));
        }
        Ok(())
    }
    fn expired(&self, now: u64) -> bool {
        now >= self
            .completed_at
            .saturating_add(UPLOAD_COMPLETION_RETENTION_SECS)
    }
}
fn invalid(message: &str) -> MetadataError {
    MetadataError::InvalidRecord(message.into())
}
fn prune(table: &mut redb::Table<'_, &[u8], &[u8]>, now: u64) -> Result<(), MetadataError> {
    if table.len()? > MAX_UPLOAD_COMPLETIONS {
        return Err(invalid("Upload completion bound exceeded"));
    }
    let mut expired = Vec::new();
    for entry in table.iter()? {
        let (key, value) = entry?;
        let record: UploadCompletion = deserialize(value.value())?;
        record.validate(key.value())?;
        if record.expired(now) {
            expired.push(record.upload_id);
        }
    }
    for id in expired {
        table.remove(id.as_bytes().as_slice())?;
    }
    Ok(())
}

/// Publish acknowledgement in the same transaction as file/progress completion.
pub(crate) fn publish_source_completions(
    write: &WriteTransaction,
    manifest: &FileManifest,
    transfer: &TransferProgress,
) -> Result<(), MetadataError> {
    let mut sessions = write.open_table(TABLE_PENDING_UPLOADS)?;
    if sessions.len()? > MAX_UPLOAD_COMPLETIONS {
        return Err(invalid("Pending upload bound exceeded"));
    }
    let mut matching = Vec::new();
    for item in sessions.iter()? {
        let (key, value) = item?;
        let pending: PendingUpload = deserialize(value.value())?;
        if key.value() != pending.upload_id.as_bytes() {
            return Err(invalid("Pending upload key mismatch"));
        }
        if transfer.source_path.as_deref() == Some(pending.temp_file_path.as_str()) {
            matching.push(pending);
        }
    }
    if matching.is_empty() {
        return Ok(());
    }
    if matching.len() != 1 {
        return Err(invalid("Source has multiple reception identities"));
    }
    let pending = &matching[0];
    if transfer.direction != TransferDirection::Upload
        || transfer.status != TransferStatus::Completed
        || transfer.file_id != Some(manifest.id)
        || transfer.file_size != pending.file_size
        || manifest.size != pending.file_size
        || transfer.content_hash != Some(manifest.content_hash)
        || transfer.nonce != Some(manifest.nonce)
        || pending.chunks_received.len() != pending.total_chunks as usize
        || pending.chunks_received.iter().any(|received| !received)
    {
        return Err(invalid("Completed source differs from reception"));
    }
    let mut completions = write.open_table(TABLE_UPLOAD_COMPLETIONS)?;
    prune(&mut completions, transfer.updated_at)?;
    if completions.len()? >= MAX_UPLOAD_COMPLETIONS {
        return Err(MetadataError::UploadCompletionCapacity);
    }
    let completed = UploadCompletion {
        upload_id: pending.upload_id,
        transfer_id: transfer.id,
        file_id: manifest.id,
        completed_at: transfer.updated_at,
    };
    completed.validate(pending.upload_id.as_bytes())?;
    if completions
        .get(pending.upload_id.as_bytes().as_slice())?
        .is_some()
    {
        return Err(MetadataError::JournalConflict(
            "Upload acknowledgement already exists".into(),
        ));
    }
    let bytes = serialize(&completed)?;
    completions.insert(pending.upload_id.as_bytes().as_slice(), bytes.as_slice())?;
    sessions.remove(pending.upload_id.as_bytes().as_slice())?;
    Ok(())
}

impl MetadataDb {
    pub fn resolve_upload_session(
        &self,
        id: Uuid,
        now: u64,
    ) -> Result<UploadSessionResolution, MetadataError> {
        let read = self.db.begin_read()?;
        let completed = read.open_table(TABLE_UPLOAD_COMPLETIONS)?;
        if completed.len()? > MAX_UPLOAD_COMPLETIONS {
            return Err(invalid("Upload completion bound exceeded"));
        }
        if let Some(value) = completed.get(id.as_bytes().as_slice())? {
            let record: UploadCompletion = deserialize(value.value())?;
            record.validate(id.as_bytes())?;
            if !record.expired(now) {
                return Ok(UploadSessionResolution::Completed(record));
            }
        }
        let pending = read.open_table(TABLE_PENDING_UPLOADS)?;
        let record = pending
            .get(id.as_bytes().as_slice())?
            .map(|value| deserialize::<PendingUpload>(value.value()))
            .transpose()?;
        if let Some(record) = record {
            if record.upload_id != id {
                return Err(invalid("Pending upload key mismatch"));
            }
            Ok(UploadSessionResolution::Pending(record))
        } else {
            Ok(UploadSessionResolution::Missing)
        }
    }
    pub fn get_upload_completion(
        &self,
        id: Uuid,
        now: u64,
    ) -> Result<Option<UploadCompletion>, MetadataError> {
        let read = self.db.begin_read()?;
        let table = read.open_table(TABLE_UPLOAD_COMPLETIONS)?;
        if table.len()? > MAX_UPLOAD_COMPLETIONS {
            return Err(invalid("Upload completion bound exceeded"));
        }
        let Some(value) = table.get(id.as_bytes().as_slice())? else {
            return Ok(None);
        };
        let record: UploadCompletion = deserialize(value.value())?;
        record.validate(id.as_bytes())?;
        Ok((!record.expired(now)).then_some(record))
    }
    /// Reserve acknowledgement capacity with reception admission, before any Store.
    pub fn begin_upload_session(
        &self,
        pending: &PendingUpload,
        now: u64,
    ) -> Result<(), MetadataError> {
        if pending.upload_id.is_nil() {
            return Err(invalid("Invalid upload ID"));
        }
        let bytes = serialize(pending)?;
        let mut write = self.begin_write_critical()?;
        write.set_durability(Durability::Immediate)?;
        {
            let mut completions = write.open_table(TABLE_UPLOAD_COMPLETIONS)?;
            prune(&mut completions, now)?;
            let mut sessions = write.open_table(TABLE_PENDING_UPLOADS)?;
            if sessions
                .get(pending.upload_id.as_bytes().as_slice())?
                .is_some()
                || completions
                    .get(pending.upload_id.as_bytes().as_slice())?
                    .is_some()
            {
                return Err(MetadataError::JournalConflict(
                    "Upload ID already exists".into(),
                ));
            }
            if completions.len()?.saturating_add(sessions.len()?) >= MAX_UPLOAD_COMPLETIONS {
                return Err(MetadataError::UploadCompletionCapacity);
            }
            sessions.insert(pending.upload_id.as_bytes().as_slice(), bytes.as_slice())?;
        }
        write.commit()?;
        Ok(())
    }
    /// Completion binding and reception removal publish atomically, before input cleanup.
    pub fn complete_upload_session(
        &self,
        id: Uuid,
        transfer_id: Uuid,
        now: u64,
    ) -> Result<UploadCompletion, MetadataError> {
        let mut write = self.begin_write_critical()?;
        write.set_durability(Durability::Immediate)?;
        let result;
        {
            let mut completions = write.open_table(TABLE_UPLOAD_COMPLETIONS)?;
            if let Some(value) = completions.get(id.as_bytes().as_slice())? {
                let record: UploadCompletion = deserialize(value.value())?;
                record.validate(id.as_bytes())?;
                if record.transfer_id != transfer_id {
                    return Err(MetadataError::JournalConflict(
                        "Completed upload cannot change transfer".into(),
                    ));
                }
                return Ok(record);
            }
            prune(&mut completions, now)?;
            if completions.len()? >= MAX_UPLOAD_COMPLETIONS {
                return Err(MetadataError::UploadCompletionCapacity);
            }
            let mut pending_table = write.open_table(TABLE_PENDING_UPLOADS)?;
            let pending: PendingUpload = pending_table
                .get(id.as_bytes().as_slice())?
                .map(|value| deserialize(value.value()))
                .transpose()?
                .ok_or_else(|| invalid("Upload session is missing"))?;
            let transfers = write.open_table(TABLE_TRANSFERS)?;
            let transfer: TransferProgress = transfers
                .get(transfer_id.as_bytes().as_slice())?
                .map(|value| deserialize(value.value()))
                .transpose()?
                .ok_or_else(|| invalid("Completed transfer is missing"))?;
            if pending.upload_id != id
                || transfer.id != transfer_id
                || transfer.direction != TransferDirection::Upload
                || transfer.status != TransferStatus::Completed
                || transfer.source_path.as_deref() != Some(pending.temp_file_path.as_str())
                || transfer.file_size != pending.file_size
            {
                return Err(invalid("Completion differs from source-bound transfer"));
            }
            let file_id = transfer
                .file_id
                .ok_or_else(|| invalid("Completed transfer has no file"))?;
            let files = write.open_table(TABLE_FILES)?;
            let manifest: FileManifest = files
                .get(file_id.as_bytes().as_slice())?
                .map(|value| deserialize(value.value()))
                .transpose()?
                .ok_or_else(|| invalid("Completed file is missing"))?;
            if manifest.id != file_id
                || transfer.content_hash != Some(manifest.content_hash)
                || transfer.nonce != Some(manifest.nonce)
                || transfer.file_size != manifest.size
            {
                return Err(invalid("Completed file binding differs"));
            }
            result = UploadCompletion {
                upload_id: id,
                transfer_id,
                file_id,
                completed_at: now,
            };
            result.validate(id.as_bytes())?;
            let bytes = serialize(&result)?;
            completions.insert(id.as_bytes().as_slice(), bytes.as_slice())?;
            pending_table.remove(id.as_bytes().as_slice())?;
        }
        write.commit()?;
        Ok(result)
    }

    // ========================================================================
    // Pending Upload Operations (Chunked/Resumable Uploads)
    // ========================================================================

    /// List sessions with envelope and key binding checks.
    pub fn list_pending_uploads(&self) -> Result<Vec<PendingUpload>, MetadataError> {
        let read = self.db.begin_read()?;
        let table = read.open_table(TABLE_PENDING_UPLOADS)?;
        let mut uploads = Vec::new();
        for item in table.iter()? {
            let (key, value) = item?;
            let upload: PendingUpload = deserialize(value.value())?;
            if key.value() != upload.upload_id.as_bytes() {
                return Err(MetadataError::InvalidRecord(
                    "Pending upload key mismatch".into(),
                ));
            }
            uploads.push(upload);
        }
        Ok(uploads)
    }

    /// Count active pending uploads (for concurrent limit check).
    pub fn count_pending_uploads(&self) -> Result<usize, MetadataError> {
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(TABLE_PENDING_UPLOADS)?;
        let count = table.iter()?.count();
        Ok(count)
    }

    /// Create or update a pending upload session.
    pub fn put_pending_upload(&self, upload: &PendingUpload) -> Result<(), MetadataError> {
        let key = upload.upload_id.as_bytes();
        let value = serialize(upload)?;

        let write_txn = self.begin_write_critical()?;
        {
            let mut table = write_txn.open_table(TABLE_PENDING_UPLOADS)?;
            table.insert(key.as_slice(), value.as_slice())?;
        }
        write_txn.commit()?;
        Ok(())
    }

    /// Get a pending upload by session ID.
    pub fn get_pending_upload(
        &self,
        upload_id: &Uuid,
    ) -> Result<Option<PendingUpload>, MetadataError> {
        let key = upload_id.as_bytes();

        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(TABLE_PENDING_UPLOADS)?;

        let result = match table.get(key.as_slice())? {
            Some(value) => {
                let upload = deserialize(value.value())?;
                Ok(Some(upload))
            }
            None => Ok(None),
        };

        drop(table);
        drop(read_txn);
        result
    }

    /// Delete a pending upload session.
    pub fn delete_pending_upload(&self, upload_id: &Uuid) -> Result<(), MetadataError> {
        let key = upload_id.as_bytes();

        let write_txn = self.begin_write_critical()?;
        {
            let mut table = write_txn.open_table(TABLE_PENDING_UPLOADS)?;
            table.remove(key.as_slice())?;
        }
        write_txn.commit()?;
        Ok(())
    }

    /// Find existing pending upload by filename and file size.
    pub fn find_pending_upload_by_name_size(
        &self,
        file_name: &str,
        file_size: u64,
    ) -> Result<Option<PendingUpload>, MetadataError> {
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(TABLE_PENDING_UPLOADS)?;

        for entry in table.iter()? {
            let (_, value) = entry?;
            let upload: PendingUpload = deserialize(value.value())?;

            if upload.file_name == file_name && upload.file_size == file_size {
                return Ok(Some(upload));
            }
        }

        Ok(None)
    }

    /// Mark a chunk as received in a pending upload.
    pub fn mark_chunk_received(
        &self,
        upload_id: &Uuid,
        chunk_index: u32,
    ) -> Result<(), MetadataError> {
        let key = upload_id.as_bytes();

        let write_txn = self.begin_write_critical()?;
        {
            let mut table = write_txn.open_table(TABLE_PENDING_UPLOADS)?;

            let value_bytes: Option<Vec<u8>> =
                table.get(key.as_slice())?.map(|v| v.value().to_vec());

            if let Some(bytes) = value_bytes {
                let mut upload: PendingUpload = deserialize(&bytes)?;

                if (chunk_index as usize) < upload.chunks_received.len() {
                    upload.chunks_received[chunk_index as usize] = true;
                }

                let new_value = serialize(&upload)?;
                table.insert(key.as_slice(), new_value.as_slice())?;
            }
        }
        write_txn.commit()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reception(path: &str, size: u64) -> PendingUpload {
        PendingUpload {
            upload_id: Uuid::new_v4(),
            file_name: "empty.bin".into(),
            file_size: size,
            chunk_size: crate::config::CHUNK_SIZE,
            total_chunks: 0,
            chunks_received: Vec::new(),
            temp_file_path: path.into(),
            created_at: 1000,
            expires_at: 2000,
        }
    }

    #[test]
    fn completion_publication_rolls_back_and_survives_progress_dismissal_and_reopen() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("metadata.redb");
        let config = crate::config::MetadataConfig::default();
        let db = MetadataDb::open(&path, &config).unwrap();
        let keys = crate::account::AccountKeys::from_mnemonic(
            &bip39::Mnemonic::from_entropy(&[7; 32]).unwrap(),
        )
        .unwrap();
        let intent = BackupIntent {
            profile: crate::metadata::StripeProfile::default(),
            file_id: Uuid::new_v4(),
            file_version_id: Uuid::new_v4(),
            owner_account_id: keys.account_id(),
            source_size: 0,
            source_hash: [0; 32],
            nonce: [3; 24],
            policy: BackupPolicy::IndependentHosts,
            created_at: 1000,
        };
        let mut transfer = TransferProgress {
            id: Uuid::new_v4(),
            file_id: Some(intent.file_id),
            direction: TransferDirection::Upload,
            status: TransferStatus::InProgress,
            file_name: "empty.bin".into(),
            file_size: 0,
            total_chunks: 0,
            chunks_completed: 0,
            bytes_transferred: 0,
            started_at: 1000,
            updated_at: 1001,
            error: None,
            source_path: Some("owner-source".into()),
            nonce: Some(intent.nonce),
            content_hash: Some(intent.source_hash),
        };
        let manifest = FileManifest {
            storage: crate::metadata::FileStorage::Direct,
            profile: crate::metadata::StripeProfile::default(),
            id: intent.file_id,
            name: transfer.file_name.clone(),
            size: 0,
            content_hash: intent.source_hash,
            nonce: intent.nonce,
            merkle_root: [0; 32],
            created_at: 1000,
            expires_at: None,
        };
        let mut pending = reception("owner-source", 1);
        db.begin_upload_session(&pending, 1000).unwrap();
        db.begin_backup(&intent, &transfer).unwrap();
        transfer.status = TransferStatus::Completed;
        assert!(db.finish_backup(&manifest, &transfer).is_err());
        assert!(db.get_file(&intent.file_id).is_err());
        assert_eq!(
            db.get_transfer(&transfer.id).unwrap().unwrap().status,
            TransferStatus::InProgress
        );
        assert!(
            db.get_upload_completion(pending.upload_id, 1001)
                .unwrap()
                .is_none()
        );
        assert!(db.get_pending_upload(&pending.upload_id).unwrap().is_some());

        pending.file_size = 0;
        db.put_pending_upload(&pending).unwrap();
        let mut altered = manifest.clone();
        altered.profile = crate::metadata::StripeProfile::new(16).unwrap();
        assert!(db.finish_backup(&altered, &transfer).is_err());
        assert!(db.get_file(&intent.file_id).is_err());
        assert!(db.get_pending_upload(&pending.upload_id).unwrap().is_some());
        db.finish_backup(&manifest, &transfer).unwrap();
        let ack = db
            .get_upload_completion(pending.upload_id, 1001)
            .unwrap()
            .unwrap();
        assert_eq!(ack.file_id, intent.file_id);
        assert_eq!(ack.transfer_id, transfer.id);
        assert!(db.get_pending_upload(&pending.upload_id).unwrap().is_none());
        assert!(matches!(
            db.complete_upload_session(pending.upload_id, Uuid::new_v4(), 1001),
            Err(MetadataError::JournalConflict(_))
        ));
        db.delete_transfer(&transfer.id).unwrap();
        db.shutdown().unwrap();
        drop(db);
        let db = MetadataDb::open(&path, &config).unwrap();
        assert!(db.get_transfer(&transfer.id).unwrap().is_none());
        assert!(matches!(
            db.resolve_upload_session(pending.upload_id, 1002).unwrap(),
            UploadSessionResolution::Completed(value) if value == ack
        ));
        assert!(matches!(
            db.resolve_upload_session(
                pending.upload_id,
                ack.completed_at + UPLOAD_COMPLETION_RETENTION_SECS
            )
            .unwrap(),
            UploadSessionResolution::Missing
        ));
    }

    #[test]
    fn completion_admission_reserves_capacity_and_prunes_only_expired_results() {
        let temp = tempfile::tempdir().unwrap();
        let db = MetadataDb::open(
            &temp.path().join("metadata.redb"),
            &crate::config::MetadataConfig::default(),
        )
        .unwrap();
        let mut retained = None;
        let write = db.begin_write_critical().unwrap();
        {
            let mut table = write.open_table(TABLE_UPLOAD_COMPLETIONS).unwrap();
            for index in 0..MAX_UPLOAD_COMPLETIONS - 1 {
                let ack = UploadCompletion {
                    upload_id: Uuid::new_v4(),
                    transfer_id: Uuid::new_v4(),
                    file_id: Uuid::new_v4(),
                    completed_at: 1000 + u64::from(index == 0),
                };
                let bytes = serialize(&ack).unwrap();
                table
                    .insert(ack.upload_id.as_bytes().as_slice(), bytes.as_slice())
                    .unwrap();
                if index == 0 {
                    retained = Some(ack);
                }
            }
        }
        write.commit().unwrap();
        let reserved = reception("reserved", 0);
        db.begin_upload_session(&reserved, 1001).unwrap();
        let next = reception("next", 0);
        assert!(matches!(
            db.begin_upload_session(&next, 1001),
            Err(MetadataError::UploadCompletionCapacity)
        ));
        assert!(db.get_pending_upload(&next.upload_id).unwrap().is_none());
        let boundary = 1000 + UPLOAD_COMPLETION_RETENTION_SECS;
        db.begin_upload_session(&next, boundary).unwrap();
        let retained = retained.unwrap();
        assert_eq!(
            db.get_upload_completion(retained.upload_id, boundary)
                .unwrap(),
            Some(retained)
        );
        assert!(
            db.get_pending_upload(&reserved.upload_id)
                .unwrap()
                .is_some()
        );
        let read = db.db.begin_read().unwrap();
        assert_eq!(
            read.open_table(TABLE_UPLOAD_COMPLETIONS)
                .unwrap()
                .len()
                .unwrap(),
            1
        );
    }
}
