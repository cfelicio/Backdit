//! Local persisted records: explicit type/version, bounded payload, exact decoding.
//!
//! The digest detects accidental corruption; it is not an authenticity boundary.
use serde::{Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};

use super::types::*;

const MAGIC: &[u8; 8] = b"BACKDIT1";
const VERSION: u16 = 1;
const HEADER_LEN: usize = 48;
pub(crate) const MAX_RECORD_BYTES: usize = 16 * 1024 * 1024;

pub trait Record: Serialize {
    const KIND: u16;
    fn validate(&self) -> Result<(), MetadataError> {
        Ok(())
    }
}

macro_rules! records {
    ($($kind:literal => $ty:ty),* $(,)?) => { $(impl Record for $ty { const KIND: u16 = $kind; })* };
}
records! {
    2 => PeerStats, 3 => Vec<Vec<u8>>,
    4 => [u8; 32], 7 => PendingUpload,
    10 => FileHealthCache,
    11 => TransferProgress,
    20 => super::placement::PlacementRecord, 21 => super::placement::StorageReceipt,
    22 => super::placement::JournalEntry,
    23 => super::host_placement::HostedPlacementRecord, 24 => crate::device::DeviceRevocation,
    26 => super::upload_ops::UploadCompletion,
    43 => super::placement::SourceFingerprint,
}

// New record kinds explicitly distinguish the Phase 7 serialized layouts.
impl Record for FileManifest {
    const KIND: u16 = 29;
    fn validate(&self) -> Result<(), MetadataError> {
        self.storage.validate(self.size)?;
        if self.storage != FileStorage::Direct
            && self.profile.stripe_bytes as u64 != crate::packs::PACK_TARGET
        {
            return Err(MetadataError::InvalidRecord(
                "unsupported pack stripe profile".into(),
            ));
        }
        self.profile
            .stripe_count(self.storage.source_size(self.size))
            .map(|_| ())
    }
}
impl Record for crate::packs::PackRecord {
    const KIND: u16 = 30;
    fn validate(&self) -> Result<(), MetadataError> {
        self.validate()
    }
}
impl Record for super::placement::BackupIntent {
    const KIND: u16 = 28;
    fn validate(&self) -> Result<(), MetadataError> {
        self.validate()
    }
}

impl Record for [Vec<u8>] {
    const KIND: u16 = 3;
}

pub fn serialize<T: Record + ?Sized>(value: &T) -> Result<Vec<u8>, MetadataError> {
    value.validate()?;
    let payload = postcard::to_allocvec(value)
        .map_err(|e| MetadataError::SerializationError(e.to_string()))?;
    if payload.len() > MAX_RECORD_BYTES {
        return Err(MetadataError::InvalidRecord(
            "record exceeds size limit".into(),
        ));
    }
    let mut bytes = Vec::with_capacity(HEADER_LEN + payload.len());
    bytes.extend_from_slice(MAGIC);
    bytes.extend_from_slice(&VERSION.to_be_bytes());
    bytes.extend_from_slice(&T::KIND.to_be_bytes());
    bytes.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    bytes.extend_from_slice(&Sha256::digest(&payload));
    bytes.extend_from_slice(&payload);
    Ok(bytes)
}

pub fn deserialize<T: Record + DeserializeOwned>(bytes: &[u8]) -> Result<T, MetadataError> {
    if bytes.len() < HEADER_LEN || &bytes[..8] != MAGIC {
        return Err(MetadataError::InvalidRecord(
            "missing metadata envelope".into(),
        ));
    }
    let version = crate::common::bytes::read_u16_be(bytes, 8)
        .ok_or_else(|| MetadataError::InvalidRecord("missing metadata version".into()))?;
    if version != VERSION {
        return Err(MetadataError::UnsupportedRecordVersion(version));
    }
    let kind = crate::common::bytes::read_u16_be(bytes, 10)
        .ok_or_else(|| MetadataError::InvalidRecord("missing metadata kind".into()))?;
    if kind != T::KIND {
        return Err(MetadataError::InvalidRecord("record type mismatch".into()));
    }
    let length = crate::common::bytes::read_u32_be(bytes, 12)
        .ok_or_else(|| MetadataError::InvalidRecord("missing record length".into()))?
        as usize;
    if length > MAX_RECORD_BYTES || bytes.len() != HEADER_LEN + length {
        return Err(MetadataError::InvalidRecord("invalid record length".into()));
    }
    let payload = &bytes[HEADER_LEN..];
    if Sha256::digest(payload)[..] != bytes[16..48] {
        return Err(MetadataError::InvalidRecord(
            "record checksum mismatch".into(),
        ));
    }
    let (value, trailing): (T, &[u8]) = postcard::take_from_bytes(payload)
        .map_err(|e| MetadataError::InvalidRecord(e.to_string()))?;
    if !trailing.is_empty() {
        return Err(MetadataError::InvalidRecord(
            "trailing bytes in record payload".into(),
        ));
    }
    value.validate()?;
    Ok(value)
}
