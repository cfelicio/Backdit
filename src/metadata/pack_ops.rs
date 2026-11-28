//! Pack/reference publication and deletion share durable writer ownership.
use super::{
    envelope::{deserialize, serialize},
    *,
};
use crate::{
    account::AccountId,
    packs::{PackRecord, PackState},
};
use redb::{Durability, ReadableDatabase, ReadableTable, WriteTransaction};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackDeleteAction {
    Retained,
    DeleteData(Uuid),
    Done,
}
fn invalid() -> MetadataError {
    MetadataError::InvalidRecord("invalid pack/reference lifecycle".into())
}

pub(crate) fn prepare_pack(
    transaction: &WriteTransaction,
    record: &PackRecord,
    intent: &BackupIntent,
) -> Result<(), MetadataError> {
    record.validate()?;
    if record.state != PackState::Prepared
        || record.id != intent.file_id
        || record.pack_version != intent.file_version_id
        || record.owner != intent.owner_account_id
        || record.size != intent.source_size
        || record.source_hash != intent.source_hash
        || intent.profile.stripe_bytes as u64 != crate::packs::PACK_TARGET
    {
        return Err(invalid());
    }
    let mut packs = transaction.open_table(TABLE_PACKS)?;
    let mut members = transaction.open_table(TABLE_PACK_MEMBERS)?;
    let files = transaction.open_table(TABLE_FILES)?;
    if packs.get(record.id.as_bytes().as_slice())?.is_some() {
        return Err(invalid());
    }
    for id in &record.member_ids {
        if members.get(id.as_bytes().as_slice())?.is_some()
            || files.get(id.as_bytes().as_slice())?.is_some()
        {
            return Err(invalid());
        }
        members.insert(id.as_bytes().as_slice(), record.id.as_bytes().as_slice())?;
    }
    packs.insert(
        record.id.as_bytes().as_slice(),
        serialize(record)?.as_slice(),
    )?;
    Ok(())
}
pub(crate) fn publish_pack(
    transaction: &WriteTransaction,
    data: &FileManifest,
    members: &[FileManifest],
) -> Result<(), MetadataError> {
    let mut packs = transaction.open_table(TABLE_PACKS)?;
    let mut record: PackRecord = deserialize(
        packs
            .get(data.id.as_bytes().as_slice())?
            .ok_or_else(invalid)?
            .value(),
    )?;
    if record.state != PackState::Prepared
        || data.storage != FileStorage::PackData
        || data.size != record.size
        || data.content_hash != record.source_hash
        || members.iter().map(|m| m.id).collect::<Vec<_>>() != record.member_ids
    {
        return Err(invalid());
    }
    let mapping = transaction.open_table(TABLE_PACK_MEMBERS)?;
    let mut files = transaction.open_table(TABLE_FILES)?;
    for member in members {
        let FileStorage::Packed {
            pack_id,
            pack_version,
            pack_size,
            ..
        } = member.storage
        else {
            return Err(invalid());
        };
        if pack_id != record.id
            || pack_version != record.pack_version
            || pack_size != record.size
            || member.profile != data.profile
            || member.nonce != data.nonce
            || member.merkle_root != data.merkle_root
            || mapping
                .get(member.id.as_bytes().as_slice())?
                .map(|v| v.value().to_vec())
                .as_deref()
                != Some(record.id.as_bytes().as_slice())
            || files.get(member.id.as_bytes().as_slice())?.is_some()
        {
            return Err(invalid());
        }
        files.insert(
            member.id.as_bytes().as_slice(),
            serialize(member)?.as_slice(),
        )?;
    }
    record.state = PackState::Committed;
    packs.insert(
        record.id.as_bytes().as_slice(),
        serialize(&record)?.as_slice(),
    )?;
    Ok(())
}

fn remove_file(
    transaction: &WriteTransaction,
    id: Uuid,
) -> Result<Option<FileManifest>, MetadataError> {
    let mut files = transaction.open_table(TABLE_FILES)?;
    let old = files
        .remove(id.as_bytes().as_slice())?
        .map(|v| deserialize::<FileManifest>(v.value()))
        .transpose()?;
    transaction
        .open_table(TABLE_FILE_HEALTH)?
        .remove(id.as_bytes().as_slice())?;
    Ok(old)
}
pub(crate) fn restore_pack_records(
    transaction: &WriteTransaction,
    records: &[PackRecord],
) -> Result<(), MetadataError> {
    let mut packs = transaction.open_table(TABLE_PACKS)?;
    let mut members = transaction.open_table(TABLE_PACK_MEMBERS)?;
    for record in records {
        record.validate()?;
        if !matches!(
            record.state,
            PackState::Committed | PackState::DeletePending
        ) {
            return Err(invalid());
        }
        if let Some(old) = packs.get(record.id.as_bytes().as_slice())?
            && deserialize::<PackRecord>(old.value())? != *record
        {
            return Err(invalid());
        }
        for member in &record.member_ids {
            if let Some(old) = members.get(member.as_bytes().as_slice())?
                && old.value() != record.id.as_bytes()
            {
                return Err(invalid());
            }
            members.insert(
                member.as_bytes().as_slice(),
                record.id.as_bytes().as_slice(),
            )?;
        }
        packs.insert(
            record.id.as_bytes().as_slice(),
            serialize(record)?.as_slice(),
        )?;
    }
    drop(members);
    drop(packs);
    Ok(())
}
impl MetadataDb {
    pub fn get_pack(&self, id: Uuid) -> Result<Option<PackRecord>, MetadataError> {
        let transaction = self.db.begin_read()?;
        let table = transaction.open_table(TABLE_PACKS)?;
        let record = table
            .get(id.as_bytes().as_slice())?
            .map(|v| deserialize::<PackRecord>(v.value()))
            .transpose()?;
        if record.as_ref().is_some_and(|r| r.id != id) {
            return Err(invalid());
        }
        Ok(record)
    }
    pub fn list_packs(&self) -> Result<Vec<PackRecord>, MetadataError> {
        let transaction = self.db.begin_read()?;
        let table = transaction.open_table(TABLE_PACKS)?;
        let mut records = Vec::new();
        for entry in table.iter()? {
            let (key, value) = entry?;
            let record: PackRecord = deserialize(value.value())?;
            if key.value() != record.id.as_bytes() {
                return Err(invalid());
            }
            records.push(record);
        }
        Ok(records)
    }
    pub fn pack_for_member(&self, member: Uuid) -> Result<Option<PackRecord>, MetadataError> {
        let transaction = self.db.begin_read()?;
        let mapping = transaction.open_table(TABLE_PACK_MEMBERS)?;
        let packs = transaction.open_table(TABLE_PACKS)?;
        let Some(id) = mapping.get(member.as_bytes().as_slice())? else {
            return Ok(None);
        };
        let record: PackRecord = deserialize(packs.get(id.value())?.ok_or_else(invalid)?.value())?;
        if record.id.as_bytes() != id.value() || !record.member_ids.contains(&member) {
            return Err(invalid());
        }
        Ok(Some(record))
    }
    /// Resolve a logical member to its authenticated physical source manifest.
    pub fn get_storage_manifest(&self, member: Uuid) -> Result<FileManifest, MetadataError> {
        let logical = self.get_file(&member)?;
        let FileStorage::Packed {
            pack_id,
            pack_version,
            pack_size,
            ..
        } = logical.storage
        else {
            return Ok(logical);
        };
        let record = self.pack_for_member(member)?.ok_or_else(invalid)?;
        let data = self.get_file(&pack_id)?;
        let intent = self.get_backup_intent(pack_id)?.ok_or_else(invalid)?;
        if record.id != pack_id
            || record.pack_version != pack_version
            || record.size != pack_size
            || record.state != PackState::Committed
            || !record.live_members.contains(&member)
            || data.storage != FileStorage::PackData
            || data.size != record.size
            || data.content_hash != record.source_hash
            || intent.file_version_id != pack_version
            || intent.owner_account_id != record.owner
            || intent.source_hash != data.content_hash
            || intent.source_size != data.size
            || logical.profile != data.profile
            || logical.nonce != data.nonce
            || logical.merkle_root != data.merkle_root
        {
            return Err(invalid());
        }
        Ok(data)
    }
    pub fn begin_pack_member_delete(
        &self,
        member: Uuid,
        owner: AccountId,
    ) -> Result<PackDeleteAction, MetadataError> {
        let mut transaction = self.begin_write_critical()?;
        transaction.set_durability(Durability::Immediate)?;
        let mut packs = transaction.open_table(TABLE_PACKS)?;
        let mapping = transaction.open_table(TABLE_PACK_MEMBERS)?;
        let id = mapping
            .get(member.as_bytes().as_slice())?
            .ok_or_else(invalid)?;
        let mut record: PackRecord =
            deserialize(packs.get(id.value())?.ok_or_else(invalid)?.value())?;
        if record.owner != owner
            || !record.member_ids.contains(&member)
            || record.state == PackState::Prepared
        {
            return Err(invalid());
        }
        if !record.live_members.contains(&member) {
            return Ok(PackDeleteAction::Done);
        }
        let mut removed_file: Option<FileManifest> = None;
        let action = if record.live_members.len() == 1 {
            record.state = PackState::DeletePending;
            PackDeleteAction::DeleteData(record.id)
        } else {
            record.live_members.retain(|id| *id != member);
            removed_file = remove_file(&transaction, member)?;
            PackDeleteAction::Retained
        };
        packs.insert(
            record.id.as_bytes().as_slice(),
            serialize(&record)?.as_slice(),
        )?;
        drop(id);
        drop(mapping);
        drop(packs);
        let mut dirty_keys = vec![super::DirtyRecoveryKey::Pack(record.id)];
        if matches!(action, PackDeleteAction::Retained) {
            dirty_keys.push(super::DirtyRecoveryKey::File(member));
        }
        super::capsule_ops::record_dirty_keys_in_txn(&transaction, &dirty_keys)?;
        let commit_token = self.summary_counters.begin_commit();
        transaction.commit()?;
        self.summary_counters
            .finish_commit(commit_token, |counters| {
                counters.apply_file_remove(removed_file.as_ref());
            });
        Ok(action)
    }
    pub fn finish_pack_member_delete(
        &self,
        member: Uuid,
        owner: AccountId,
    ) -> Result<(), MetadataError> {
        let mut transaction = self.begin_write_critical()?;
        transaction.set_durability(Durability::Immediate)?;
        let mut packs = transaction.open_table(TABLE_PACKS)?;
        let mapping = transaction.open_table(TABLE_PACK_MEMBERS)?;
        let id = mapping
            .get(member.as_bytes().as_slice())?
            .ok_or_else(invalid)?;
        let mut record: PackRecord =
            deserialize(packs.get(id.value())?.ok_or_else(invalid)?.value())?;
        if record.owner != owner
            || record.state != PackState::DeletePending
            || record.live_members != [member]
        {
            return Err(invalid());
        }
        let intent = self.get_backup_intent(record.id)?.ok_or_else(invalid)?;
        if intent.file_version_id != record.pack_version
            || intent.owner_account_id != owner
            || intent.source_size != record.size
            || intent.source_hash != record.source_hash
            || intent.profile.stripe_bytes as u64 != crate::packs::PACK_TARGET
        {
            return Err(invalid());
        }
        let mut deleted = [false; crate::config::TOTAL_SHARDS];
        for (_, row) in self.placements_for_chunk(record.id, record.pack_version, 0)? {
            let shard = row.shard_index as usize;
            if !matches!(
                row.state,
                PlacementState::DeletePending | PlacementState::Deleted
            ) || row.owner_account_id != owner
                || shard >= deleted.len()
                || row.source_hash == [0u8; 32]
            {
                return Err(invalid());
            }
            if row.receipt.is_some() {
                deleted[shard] = true;
            }
        }
        // An empty/truncated index is not evidence that remote objects were
        // deleted. Keep the last logical reference and retry state on failure.
        if !deleted.iter().all(|value| *value) {
            return Err(invalid());
        }
        let removed_member = remove_file(&transaction, member)?;
        let removed_pack = remove_file(&transaction, record.id)?;
        record.live_members.clear();
        record.state = PackState::Deleted;
        packs.insert(
            record.id.as_bytes().as_slice(),
            serialize(&record)?.as_slice(),
        )?;
        drop(id);
        drop(mapping);
        drop(packs);
        super::capsule_ops::record_dirty_keys_in_txn(
            &transaction,
            &[
                super::DirtyRecoveryKey::Pack(record.id),
                super::DirtyRecoveryKey::File(member),
                super::DirtyRecoveryKey::File(record.id),
            ],
        )?;
        let commit_token = self.summary_counters.begin_commit();
        transaction.commit()?;
        self.summary_counters
            .finish_commit(commit_token, |counters| {
                counters.apply_file_remove(removed_member.as_ref());
                counters.apply_file_remove(removed_pack.as_ref());
            });
        Ok(())
    }
}
