//! Immutable owner packs. Only the encrypted owner index carries member ranges.
use crate::{
    account::AccountId,
    metadata::{FileManifest, FileStorage, MetadataError},
};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

pub const PACK_TARGET: u64 = 64 * 1024 * 1024;
pub const MAX_PACK_MEMBERS: usize = 256;
pub const PACK_HEADER_BYTES: u64 = 48;
const INDEX_LIMIT: usize = 256 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackMember {
    pub id: Uuid,
    pub version: Uuid,
    pub name: String,
    pub offset: u64,
    pub size: u64,
    pub hash: [u8; 32],
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackIndex {
    pub version: u16,
    pub pack_id: Uuid,
    pub pack_version: Uuid,
    pub members: Vec<PackMember>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PackState {
    Prepared,
    Committed,
    DeletePending,
    Deleted,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackRecord {
    pub version: u16,
    pub id: Uuid,
    pub pack_version: Uuid,
    pub owner: AccountId,
    pub size: u64,
    pub source_hash: [u8; 32],
    pub member_ids: Vec<Uuid>,
    pub live_members: Vec<Uuid>,
    pub index_nonce: [u8; 24],
    pub encrypted_index: Vec<u8>,
    pub state: PackState,
}

pub fn pack_header(id: Uuid, version: Uuid, count: usize) -> [u8; 48] {
    let mut header = [0; 48];
    header[..8].copy_from_slice(b"SYMPACK2");
    header[8..10].copy_from_slice(&1u16.to_be_bytes());
    header[12..16].copy_from_slice(&(count as u32).to_be_bytes());
    header[16..32].copy_from_slice(id.as_bytes());
    header[32..].copy_from_slice(version.as_bytes());
    header
}
impl PackIndex {
    pub fn validate(&self, size: u64) -> Result<(), MetadataError> {
        if self.version != 1
            || self.pack_id.is_nil()
            || self.pack_version.is_nil()
            || self.members.is_empty()
            || self.members.len() > MAX_PACK_MEMBERS
            || !(PACK_HEADER_BYTES..=PACK_TARGET).contains(&size)
        {
            return Err(invalid());
        }
        let mut ids = std::collections::HashSet::new();
        let mut versions = std::collections::HashSet::new();
        let mut next = PACK_HEADER_BYTES;
        for member in &self.members {
            if member.id.is_nil()
                || member.id == self.pack_id
                || member.version.is_nil()
                || !ids.insert(member.id)
                || !versions.insert(member.version)
                || member.offset != next
                || member.name.is_empty()
                || matches!(member.name.as_str(), "." | "..")
                || member.name.len() > 255
                || member.name.contains(['/', '\\', '\0'])
            {
                return Err(invalid());
            }
            next = next.checked_add(member.size).ok_or_else(invalid)?;
            if next > size {
                return Err(invalid());
            }
        }
        if next != size {
            return Err(invalid());
        }
        Ok(())
    }
    pub fn manifests(&self, pack: &FileManifest) -> Result<Vec<FileManifest>, MetadataError> {
        self.validate(pack.size)?;
        if pack.id != self.pack_id || pack.storage != FileStorage::PackData {
            return Err(invalid());
        }
        Ok(self
            .members
            .iter()
            .map(|member| FileManifest {
                profile: pack.profile,
                storage: FileStorage::Packed {
                    pack_id: self.pack_id,
                    pack_version: self.pack_version,
                    member_version: member.version,
                    pack_size: pack.size,
                },
                id: member.id,
                name: member.name.clone(),
                size: member.size,
                content_hash: member.hash,
                nonce: pack.nonce,
                merkle_root: pack.merkle_root,
                created_at: pack.created_at,
                expires_at: None,
            })
            .collect())
    }
}
impl PackRecord {
    pub fn validate(&self) -> Result<(), MetadataError> {
        let ids: std::collections::HashSet<_> = self.member_ids.iter().copied().collect();
        let live: std::collections::HashSet<_> = self.live_members.iter().copied().collect();
        if self.version != 1
            || self.id.is_nil()
            || self.pack_version.is_nil()
            || !(PACK_HEADER_BYTES..=PACK_TARGET).contains(&self.size)
            || ids.is_empty()
            || ids.len() != self.member_ids.len()
            || ids.len() > MAX_PACK_MEMBERS
            || ids.iter().any(|id| id.is_nil() || *id == self.id)
            || live.len() != self.live_members.len()
            || !live.is_subset(&ids)
            || self.encrypted_index.len() < 16
            || self.encrypted_index.len() > INDEX_LIMIT
            || (self.state == PackState::Prepared && live != ids)
            || (self.state == PackState::Committed && live.is_empty())
            || (self.state == PackState::DeletePending && live.len() != 1)
            || (self.state == PackState::Deleted && !live.is_empty())
        {
            return Err(invalid());
        }
        Ok(())
    }
    fn aad(&self) -> Vec<u8> {
        let mut aad = b"backdit/pack-index/1".to_vec();
        aad.extend_from_slice(self.owner.as_bytes());
        aad.extend_from_slice(self.id.as_bytes());
        aad.extend_from_slice(self.pack_version.as_bytes());
        aad.extend_from_slice(&self.size.to_be_bytes());
        aad.extend_from_slice(&self.source_hash);
        for id in &self.member_ids {
            aad.extend_from_slice(id.as_bytes());
        }
        aad
    }
    fn key(&self, recovery_root: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, MetadataError> {
        let mut key = Zeroizing::new([0; 32]);
        hkdf::Hkdf::<Sha256>::new(Some(b"backdit/pack-index-key/1"), recovery_root)
            .expand(&self.aad(), key.as_mut())
            .map_err(|_| invalid())?;
        Ok(key)
    }
    pub fn seal(
        index: &PackIndex,
        owner: AccountId,
        size: u64,
        source_hash: [u8; 32],
        recovery_root: &[u8; 32],
    ) -> Result<Self, MetadataError> {
        index.validate(size)?;
        let mut record = Self {
            version: 1,
            id: index.pack_id,
            pack_version: index.pack_version,
            owner,
            size,
            source_hash,
            member_ids: index.members.iter().map(|m| m.id).collect(),
            live_members: index.members.iter().map(|m| m.id).collect(),
            index_nonce: rand::random(),
            encrypted_index: Vec::new(),
            state: PackState::Prepared,
        };
        let plaintext = Zeroizing::new(postcard::to_allocvec(index).map_err(|_| invalid())?);
        if plaintext.len() > INDEX_LIMIT {
            return Err(invalid());
        }
        let key = record.key(recovery_root)?;
        let nonce = XNonce::from(record.index_nonce);
        record.encrypted_index = XChaCha20Poly1305::new((&*key).into())
            .encrypt(
                &nonce,
                Payload {
                    msg: &plaintext,
                    aad: &record.aad(),
                },
            )
            .map_err(|_| invalid())?;
        record.validate()?;
        Ok(record)
    }
    pub fn open(
        &self,
        owner: AccountId,
        recovery_root: &[u8; 32],
    ) -> Result<PackIndex, MetadataError> {
        self.validate()?;
        if owner != self.owner {
            return Err(invalid());
        }
        let key = self.key(recovery_root)?;
        let nonce = XNonce::from(self.index_nonce);
        let plaintext = Zeroizing::new(
            XChaCha20Poly1305::new((&*key).into())
                .decrypt(
                    &nonce,
                    Payload {
                        msg: &self.encrypted_index,
                        aad: &self.aad(),
                    },
                )
                .map_err(|_| invalid())?,
        );
        if plaintext.len() > INDEX_LIMIT {
            return Err(invalid());
        }
        let (index, trailing): (PackIndex, &[u8]) =
            postcard::take_from_bytes(&plaintext).map_err(|_| invalid())?;
        if !trailing.is_empty() {
            return Err(invalid());
        }
        index.validate(self.size)?;
        if index.pack_id != self.id
            || index.pack_version != self.pack_version
            || index.members.iter().map(|m| m.id).collect::<Vec<_>>() != self.member_ids
        {
            return Err(invalid());
        }
        Ok(index)
    }
    pub fn member_range(
        &self,
        index: &PackIndex,
        manifest: &FileManifest,
        bytes: &[u8],
    ) -> Result<std::ops::Range<usize>, MetadataError> {
        index.validate(self.size)?;
        let member = index
            .members
            .iter()
            .find(|m| m.id == manifest.id)
            .ok_or_else(invalid)?;
        if manifest.storage
            != (FileStorage::Packed {
                pack_id: self.id,
                pack_version: self.pack_version,
                member_version: member.version,
                pack_size: self.size,
            })
            || manifest.size != member.size
            || manifest.content_hash != member.hash
            || !self.live_members.contains(&member.id)
            || bytes.len() as u64 != self.size
            || bytes.get(..48)
                != Some(&pack_header(
                    self.id,
                    self.pack_version,
                    index.members.len(),
                ))
            || crate::vault::compute_stripe_root_hash(self.size, &[Sha256::digest(bytes).into()])
                != self.source_hash
        {
            return Err(invalid());
        }
        let range = member.offset as usize..(member.offset + member.size) as usize;
        let member_root = if member.size == 0 {
            crate::vault::compute_stripe_root_hash(0, &[])
        } else {
            crate::vault::compute_stripe_root_hash(
                member.size,
                &[Sha256::digest(&bytes[range.clone()]).into()],
            )
        };
        if member_root != member.hash {
            return Err(invalid());
        }
        Ok(range)
    }
}
fn invalid() -> MetadataError {
    MetadataError::InvalidRecord("invalid pack/index binding".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn encrypted_index_binds_owner_identity_source_and_member_ranges() {
        let account = crate::account::AccountKeys::from_mnemonic(
            &bip39::Mnemonic::from_entropy(&[19; 32]).unwrap(),
        )
        .unwrap();
        let mut index = PackIndex {
            version: 1,
            pack_id: Uuid::new_v4(),
            pack_version: Uuid::new_v4(),
            members: vec![PackMember {
                id: Uuid::new_v4(),
                version: Uuid::new_v4(),
                name: "member.bin".into(),
                offset: PACK_HEADER_BYTES,
                size: 3,
                hash: crate::vault::compute_stripe_root_hash(3, &[Sha256::digest(b"abc").into()]),
            }],
        };
        let size = PACK_HEADER_BYTES + 3;
        let mut source = pack_header(index.pack_id, index.pack_version, 1).to_vec();
        source.extend_from_slice(b"abc");
        let record = PackRecord::seal(
            &index,
            account.account_id(),
            size,
            crate::vault::compute_stripe_root_hash(size, &[Sha256::digest(&source).into()]),
            &account.recovery_key(),
        )
        .unwrap();
        assert_eq!(
            record
                .open(account.account_id(), &account.recovery_key())
                .unwrap(),
            index
        );
        assert!(record.open(account.account_id(), &[9; 32]).is_err());
        let mut changed = record.clone();
        changed.source_hash[0] ^= 1;
        assert!(
            changed
                .open(account.account_id(), &account.recovery_key())
                .is_err()
        );
        changed = record.clone();
        changed.encrypted_index[0] ^= 1;
        assert!(
            changed
                .open(account.account_id(), &account.recovery_key())
                .is_err()
        );
        let other = crate::account::AccountKeys::from_mnemonic(
            &bip39::Mnemonic::from_entropy(&[20; 32]).unwrap(),
        )
        .unwrap();
        changed = record;
        changed.owner = other.account_id();
        assert!(
            changed
                .open(account.account_id(), &account.recovery_key())
                .is_err()
        );
        index.members[0].offset += 1;
        assert!(index.validate(size).is_err());
        index.members[0].offset -= 1;
        for name in [".", "..", "nested/file", "nested\\file"] {
            index.members[0].name = name.into();
            assert!(index.validate(size).is_err());
        }
        index.members[0].name = "member.bin".into();
        index.members.push(index.members[0].clone());
        assert!(index.validate(size + 3).is_err());
    }
}
