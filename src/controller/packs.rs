//! Owner-side assembly and member restoration. Hosted peers see only sealed pieces.
use super::{Controller, ControllerError, ReconstructedStripe, sources::SourceLease};
use crate::{
    metadata::{FileManifest, FileStorage, PackDeleteAction, SourceFingerprint},
    packs::*,
};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use uuid::Uuid;

pub(crate) struct PackBuilder {
    source: SourceLease,
    file: tokio::fs::File,
    index: PackIndex,
    length: u64,
}
impl PackBuilder {
    pub(crate) async fn new(controller: &Controller) -> Result<Self, ControllerError> {
        let (source, mut file) = controller.upload_sources.create().await?;
        let index = PackIndex {
            version: 1,
            pack_id: Uuid::new_v4(),
            pack_version: Uuid::new_v4(),
            members: Vec::new(),
        };
        source.reserve(PACK_HEADER_BYTES as usize)?;
        file.write_all(&pack_header(index.pack_id, index.pack_version, 0))
            .await?;
        Ok(Self {
            source,
            file,
            index,
            length: PACK_HEADER_BYTES,
        })
    }
    pub(crate) fn member_count(&self) -> usize {
        self.index.members.len()
    }
    pub(crate) fn would_fill(&self, size: u64) -> bool {
        self.length.saturating_add(size) > PACK_TARGET
            || self.index.members.len() == MAX_PACK_MEMBERS
    }

    /// Add one file. On error the pack is rolled back to its previous members and stays usable.
    pub(crate) async fn append_path(
        &mut self,
        path: &std::path::Path,
        name: String,
    ) -> Result<(), ControllerError> {
        let length = self.length;
        let members = self.index.members.len();
        let result = self.append_member(path, name).await;
        if result.is_err() {
            self.length = length;
            self.index.members.truncate(members);
            // Settle any buffered write first; its bytes are discarded either way.
            let _ = self.file.flush().await;
            // If this fails, `seal` rejects the pack because its size no longer matches.
            self.file.set_len(length).await?;
            self.file.seek(std::io::SeekFrom::Start(length)).await?;
            self.source.reset_reservation(length);
        }
        result
    }

    async fn append_member(
        &mut self,
        path: &std::path::Path,
        name: String,
    ) -> Result<(), ControllerError> {
        let mut input = tokio::fs::File::open(path).await?;
        let before = input.metadata().await?;
        let size = before.len();
        if self.would_fill(size) {
            return Err(ControllerError::ShardTooLarge {
                size: size as usize,
            });
        }
        let mut member = PackMember {
            id: Uuid::new_v4(),
            version: Uuid::new_v4(),
            name,
            offset: self.length,
            size,
            hash: [0; 32],
        };
        let mut hash = Sha256::new();
        let mut bytes = vec![0; 1024 * 1024];
        let mut copied = 0;
        loop {
            let length = input.read(&mut bytes).await?;
            if length == 0 {
                break;
            }
            copied += length as u64;
            if copied > size {
                return Err(ControllerError::FileModified);
            }
            self.source.reserve(length)?;
            self.file.write_all(&bytes[..length]).await?;
            hash.update(&bytes[..length]);
        }
        // Surface deferred write errors now, while they still belong to this member.
        self.file.flush().await?;
        if copied != size || input.metadata().await?.len() != size {
            return Err(ControllerError::FileModified);
        }
        member.hash = if size == 0 {
            crate::vault::compute_stripe_root_hash(0, &[])
        } else {
            let digest: [u8; 32] = hash.finalize().into();
            crate::vault::compute_stripe_root_hash(size, &[digest])
        };
        let after = input.metadata().await?;
        if SourceFingerprint::modified_unix_nanos(&after)
            != SourceFingerprint::modified_unix_nanos(&before)
        {
            return Err(ControllerError::FileModified);
        }
        self.length += size;
        self.index.members.push(member);
        self.index.validate(self.length)?;
        Ok(())
    }
    pub(crate) async fn seal(
        mut self,
        controller: &Controller,
    ) -> Result<(SourceLease, PackRecord), ControllerError> {
        self.index.validate(self.length)?;
        self.file.seek(std::io::SeekFrom::Start(0)).await?;
        self.file
            .write_all(&pack_header(
                self.index.pack_id,
                self.index.pack_version,
                self.index.members.len(),
            ))
            .await?;
        self.file.sync_all().await?;
        drop(self.file);
        self.source.sync_parent().await?;
        let (size, hash) = controller
            .hash_source(self.source.path().to_path_buf())
            .await?;
        if size != self.length {
            return Err(ControllerError::FileModified);
        }
        let root = controller.pack_index_key.clone();
        let owner = controller.owner_transfers.account_id();
        let index = self.index;
        let record = controller
            .workers
            .spawn_blocking(move || PackRecord::seal(&index, owner, size, hash, &root))
            .await
            .map_err(|_| ControllerError::Internal("Pack index worker failed".into()))??;
        Ok((self.source, record))
    }
}
impl Controller {
    pub(crate) async fn fetch_pack_member(
        &self,
        member: &FileManifest,
        chunk: u32,
    ) -> Result<ReconstructedStripe, ControllerError> {
        if chunk != 0 {
            return Err(ControllerError::Internal(
                "Pack member stripe out of range".into(),
            ));
        }
        let id = member.id;
        let (data, pack) = self
            .metadata_work(move |db| {
                let data = db.get_storage_manifest(id)?;
                let pack = db
                    .pack_for_member(id)?
                    .ok_or(crate::metadata::MetadataError::FileNotFound(id))?;
                Ok((data, pack))
            })
            .await?;
        let mut bytes = Box::pin(self.fetch_and_reconstruct_chunk(&data, 0)).await?;
        let logical = member.clone();
        let root = self.pack_index_key.clone();
        let owner = self.owner_transfers.account_id();
        bytes = self
            .workers
            .spawn_blocking(move || {
                let index = pack.open(owner, &root)?;
                bytes.range = Some(pack.member_range(&index, &logical, &bytes.data)?);
                Ok::<_, crate::metadata::MetadataError>(bytes)
            })
            .await
            .map_err(|_| ControllerError::Internal("Pack restore worker failed".into()))??;
        Ok(bytes)
    }
    pub(crate) async fn delete_pack_member(&self, file: Uuid) -> Result<bool, ControllerError> {
        let pack = self
            .metadata_work(move |db| db.pack_for_member(file))
            .await?;
        let Some(pack) = pack else {
            return Ok(false);
        };
        if pack.owner != self.owner_transfers.account_id() {
            return Err(ControllerError::Identity("Foreign pack deletion".into()));
        }
        let owner = self.owner_transfers.account_id();
        let action = self
            .metadata_work(move |db| db.begin_pack_member_delete(file, owner))
            .await?;
        if let PackDeleteAction::DeleteData(id) = action {
            self.delete_direct_file_from_network(id).await?;
            self.metadata_work(move |db| db.finish_pack_member_delete(file, owner))
                .await?;
        }
        self.invalidate_file_durability(file);
        Ok(true)
    }
    pub(crate) async fn pack_result_files(
        &self,
        physical: Uuid,
    ) -> Result<Vec<Uuid>, ControllerError> {
        Ok(self
            .metadata_work(move |db| db.get_pack(physical))
            .await?
            .map(|p| p.member_ids)
            .unwrap_or(vec![physical]))
    }
    pub(crate) async fn reject_physical_pack(&self, id: Uuid) -> Result<(), ControllerError> {
        if self
            .metadata_work(move |db| db.get_file(&id))
            .await?
            .storage
            == FileStorage::PackData
        {
            return Err(ControllerError::Identity(
                "Physical packs are internal; select a logical member".into(),
            ));
        }
        Ok(())
    }
}
