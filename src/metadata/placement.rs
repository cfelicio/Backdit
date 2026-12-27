//! Placement and crash-recovery records.
use libp2p::{PeerId, identity::Keypair};
use serde::{Deserialize, Serialize};
use sha2::Digest;
use uuid::Uuid;

use super::MetadataError;
use crate::account::AccountId;

pub const STORAGE_RECEIPT_VERSION: u16 = 1;
pub const MAX_JOURNAL_PLACEMENTS: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BackupPolicy {
    IndependentHosts,
    DegradedPrivate,
    DegradedAlpha,
}

/// Fast O(1) source-file identity fingerprint for zero-pre-pass upload startup and resume.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceFingerprint {
    pub size: u64,
    pub modified_unix_nanos: u128,
    /// SHA-256 over file size + first 64 KiB + last 64 KiB (or entire file when <= 128 KiB).
    pub boundary_hash: [u8; 32],
}

impl SourceFingerprint {
    const BOUNDARY_SAMPLE_BYTES: usize = 64 * 1024;

    pub(crate) fn modified_unix_nanos(meta: &std::fs::Metadata) -> u128 {
        meta.modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    }

    /// Compute an O(1) fingerprint of a regular file on disk (reads at most 128 KiB).
    pub fn compute(path: &std::path::Path) -> std::io::Result<Self> {
        use std::io::{Read, Seek, SeekFrom};
        let mut file = std::fs::File::open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Backup source must be a regular file",
            ));
        }
        let size = meta.len();
        let modified_unix_nanos = Self::modified_unix_nanos(&meta);

        let mut hasher = sha2::Sha256::new();
        hasher.update(b"backdit/source-fingerprint/v1\0");
        hasher.update(size.to_be_bytes());
        let mut buf = vec![0u8; Self::BOUNDARY_SAMPLE_BYTES];
        if size <= (Self::BOUNDARY_SAMPLE_BYTES as u64) * 2 {
            loop {
                let n = file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
        } else {
            let mut read_head = 0usize;
            while read_head < Self::BOUNDARY_SAMPLE_BYTES {
                let n = file.read(&mut buf[read_head..])?;
                if n == 0 {
                    break;
                }
                read_head += n;
            }
            hasher.update(&buf[..read_head]);

            file.seek(SeekFrom::Start(size - Self::BOUNDARY_SAMPLE_BYTES as u64))?;
            let mut read_tail = 0usize;
            while read_tail < Self::BOUNDARY_SAMPLE_BYTES {
                let n = file.read(&mut buf[read_tail..])?;
                if n == 0 {
                    break;
                }
                read_tail += n;
            }
            hasher.update(&buf[..read_tail]);
        }
        Ok(Self {
            size,
            modified_unix_nanos,
            boundary_hash: hasher.finalize().into(),
        })
    }
}

/// Immutable owner intent, written with transfer progress before any Store.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupIntent {
    pub file_id: Uuid,
    pub file_version_id: Uuid,
    pub owner_account_id: AccountId,
    pub source_size: u64,
    pub source_hash: [u8; 32],
    pub nonce: [u8; 24],
    pub profile: super::StripeProfile,
    pub policy: BackupPolicy,
    pub created_at: u64,
}
impl BackupIntent {
    pub fn validate(&self) -> Result<(), MetadataError> {
        validate_account(self.owner_account_id)?;
        self.profile.stripe_count(self.source_size)?;
        if self.file_id.is_nil() || self.file_version_id.is_nil() {
            return Err(invalid("invalid backup intent bounds"));
        }
        Ok(())
    }
}

pub fn placement_store_fingerprint(
    placement: PlacementId,
    owner: AccountId,
    recipient: [u8; 32],
    length: u64,
    digest: [u8; 32],
) -> [u8; 32] {
    let mut hash = sha2::Sha256::new();
    hash.update(b"backdit/store-request/placement-fingerprint");
    hash.update(placement.as_bytes());
    hash.update(owner.as_bytes());
    hash.update(recipient);
    hash.update(length.to_be_bytes());
    hash.update(digest);
    hash.finalize().into()
}

/// Random object identifier, independent of a content hash or owner identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PlacementId([u8; 32]);
impl PlacementId {
    pub fn random() -> Self {
        Self(rand::random())
    }
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}
impl std::fmt::Display for PlacementId {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&hex::encode(self.0))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PlacementState {
    Pending,
    Committed,
    Superseded,
    Tombstoned,
    DeletePending,
    Deleted,
    OrphanCandidate,
}
impl PlacementState {
    pub fn can_transition_to(self, next: Self) -> bool {
        use PlacementState::*;
        self == next
            || matches!(
                (self, next),
                (Pending, Committed | OrphanCandidate | DeletePending)
                    | (Committed, Superseded | Tombstoned | DeletePending)
                    | (Superseded | Tombstoned | OrphanCandidate, DeletePending)
                    | (DeletePending, Deleted)
            )
    }
}

/// Address hints assist routing; they do not prove account/device authorization.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlacementHost {
    pub account_id: AccountId,
    pub device_peer_id: Vec<u8>,
    pub addresses: Vec<String>,
}
impl PlacementHost {
    pub fn validate(&self) -> Result<(), MetadataError> {
        validate_account(self.account_id)?;
        validate_peer(&self.device_peer_id)?;
        if self.addresses.len() > 16 || self.addresses.iter().any(|a| a.len() > 512) {
            return Err(invalid("host address hints exceed limits"));
        }
        Ok(())
    }
}

/// Complete immutable binding signed by a host after durable receiver sealing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptBinding {
    pub placement_id: PlacementId,
    pub owner_account_id: AccountId,
    pub storage_recipient_public_key: [u8; 32],
    pub source_size: u64,
    pub sealed_size: u64,
    pub sealed_root: [u8; 32],
    /// Indexed 64 KiB sealed-block commitment, separate from the whole digest.
    pub sealed_audit_root: [u8; 32],
    /// Placement-scoped request fingerprint; never the original shard hash itself.
    pub store_fingerprint: [u8; 32],
}

/// A host device signs bytes it actually sealed and stored. Verification of this
/// signature is necessary but does not substitute for its account certificate,
/// which the placement transport must authorize before accepting a remote receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageReceipt {
    pub format_version: u16,
    pub placement_id: PlacementId,
    pub owner_account_id: AccountId,
    pub storage_recipient_public_key: [u8; 32],
    pub source_size: u64,
    pub store_fingerprint: [u8; 32],
    pub sealed_size: u64,
    pub sealed_root: [u8; 32],
    pub sealed_audit_root: [u8; 32],
    pub stored_at: u64,
    pub host_account_id: AccountId,
    pub host_certificate: crate::device::DeviceCertificate,
    pub host_device_peer_id: Vec<u8>,
    pub host_device_public_key: [u8; 32],
    pub signature: Vec<u8>,
}
impl StorageReceipt {
    pub fn sign(
        binding: ReceiptBinding,
        stored_at: u64,
        host_certificate: &crate::device::DeviceCertificate,
        device_keypair: &Keypair,
    ) -> Result<Self, MetadataError> {
        let public = device_keypair
            .public()
            .try_into_ed25519()
            .map_err(|_| invalid("receipt device must use Ed25519"))?;
        let mut receipt = Self {
            format_version: STORAGE_RECEIPT_VERSION,
            placement_id: binding.placement_id,
            owner_account_id: binding.owner_account_id,
            storage_recipient_public_key: binding.storage_recipient_public_key,
            source_size: binding.source_size,
            store_fingerprint: binding.store_fingerprint,
            sealed_size: binding.sealed_size,
            sealed_root: binding.sealed_root,
            sealed_audit_root: binding.sealed_audit_root,
            stored_at,
            host_account_id: host_certificate.account_id,
            host_certificate: host_certificate.clone(),
            host_device_peer_id: device_keypair.public().to_peer_id().to_bytes(),
            host_device_public_key: public.to_bytes(),
            signature: Vec::new(),
        };
        receipt.signature = device_keypair
            .sign(&receipt.signing_bytes()?)
            .map_err(|_| invalid("receipt signing failed"))?;
        receipt.validate()?;
        Ok(receipt)
    }

    fn signing_bytes(&self) -> Result<Vec<u8>, MetadataError> {
        if self.format_version != STORAGE_RECEIPT_VERSION
            || self.source_size == 0
            || self.source_size > crate::storage::sealing::MAX_REMOTE_BYTES as u64
            || self.sealed_size != self.source_size + 72
            || self.storage_recipient_public_key == [0; 32]
            || self.store_fingerprint == [0; 32]
            || self.host_certificate.peer_id.len() > 128
            || self.host_certificate.signature.len() != 64
        {
            return Err(invalid("unsupported or empty storage receipt"));
        }
        validate_account(self.host_account_id)?;
        validate_account(self.owner_account_id)?;
        validate_peer(&self.host_device_peer_id)?;
        if self.host_certificate.device_public_key != self.host_device_public_key {
            return Err(invalid("receipt signer differs from its certificate"));
        }
        self.host_certificate
            .authorize(
                self.host_account_id,
                PeerId::from_bytes(&self.host_device_peer_id)
                    .map_err(|_| invalid("invalid receipt peer"))?,
                self.stored_at,
                &[],
            )
            .map_err(|_| invalid("receipt certificate does not authorize historical signer"))?;
        let cert_hash = self
            .host_certificate
            .canonical_hash()
            .map_err(|_| invalid("invalid receipt certificate"))?;
        let mut bytes = b"backdit/storage-receipt/v1".to_vec();
        bytes.extend_from_slice(&self.format_version.to_be_bytes());
        bytes.extend_from_slice(self.placement_id.as_bytes());
        bytes.extend_from_slice(self.owner_account_id.as_bytes());
        bytes.extend_from_slice(&self.storage_recipient_public_key);
        bytes.extend_from_slice(&self.source_size.to_be_bytes());
        bytes.extend_from_slice(&self.store_fingerprint);
        bytes.extend_from_slice(&self.sealed_size.to_be_bytes());
        bytes.extend_from_slice(&self.sealed_root);
        bytes.extend_from_slice(&self.sealed_audit_root);
        bytes.extend_from_slice(&self.stored_at.to_be_bytes());
        bytes.extend_from_slice(self.host_account_id.as_bytes());
        bytes.extend_from_slice(&cert_hash);
        bytes.extend_from_slice(&(self.host_device_peer_id.len() as u16).to_be_bytes());
        bytes.extend_from_slice(&self.host_device_peer_id);
        bytes.extend_from_slice(&self.host_device_public_key);
        Ok(bytes)
    }

    pub fn validate(&self) -> Result<(), MetadataError> {
        let key =
            libp2p::identity::ed25519::PublicKey::try_from_bytes(&self.host_device_public_key)
                .map_err(|_| invalid("invalid receipt public key"))?;
        let public = libp2p::identity::PublicKey::from(key);
        if self.signature.len() != 64
            || public.to_peer_id().to_bytes() != self.host_device_peer_id
            || !crate::signatures::verify_ed25519(
                &self.host_device_public_key,
                &self.signing_bytes()?,
                &self.signature,
            )
        {
            return Err(invalid("invalid receipt signature or device binding"));
        }
        Ok(())
    }

    /// A receipt's historic signer may differ from the current host device.
    pub fn verify_account(
        &self,
        account: AccountId,
        revocations: &[crate::device::DeviceRevocation],
    ) -> Result<(), MetadataError> {
        self.validate()?;
        self.host_certificate
            .authorize(
                account,
                PeerId::from_bytes(&self.host_device_peer_id)
                    .map_err(|_| invalid("invalid receipt peer"))?,
                self.stored_at,
                revocations,
            )
            .map_err(|_| invalid("receipt signer was not authorized at storage time"))
    }
    pub fn verify_host(&self, account: AccountId, device: PeerId) -> Result<(), MetadataError> {
        self.validate()?;
        if self.host_account_id != account || self.host_device_peer_id != device.to_bytes() {
            return Err(invalid("receipt host does not match authorized host"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlacementRecord {
    pub id: PlacementId,
    pub owner_account_id: AccountId,
    pub file_id: Uuid,
    pub file_version_id: Uuid,
    pub chunk_index: u64,
    pub shard_index: u16,
    /// Owner-only source binding needed to replay an interrupted Store safely.
    pub source_size: u64,
    pub source_hash: [u8; 32],
    pub storage_recipient_public_key: [u8; 32],
    pub host: Option<PlacementHost>,
    pub state: PlacementState,
    pub receipt: Option<StorageReceipt>,
    pub created_at: u64,
    pub updated_at: u64,
}
impl PlacementRecord {
    pub fn validate(&self) -> Result<(), MetadataError> {
        validate_account(self.owner_account_id)?;
        if self.source_size == 0
            || self.source_size > crate::storage::sealing::MAX_REMOTE_BYTES as u64
        {
            return Err(invalid("invalid owner placement source size"));
        }
        if self.updated_at < self.created_at {
            return Err(invalid("placement timestamp regressed"));
        }
        if let Some(host) = &self.host {
            host.validate()?;
        }
        if let Some(receipt) = &self.receipt {
            receipt.validate()?;
            let host = self
                .host
                .as_ref()
                .ok_or_else(|| invalid("receipt requires host binding"))?;
            if receipt.placement_id != self.id
                || receipt.owner_account_id != self.owner_account_id
                || receipt.storage_recipient_public_key != self.storage_recipient_public_key
                || receipt.source_size != self.source_size
                || receipt.store_fingerprint
                    != placement_store_fingerprint(
                        self.id,
                        self.owner_account_id,
                        self.storage_recipient_public_key,
                        self.source_size,
                        self.source_hash,
                    )
                || receipt.host_account_id != host.account_id
            {
                return Err(invalid("receipt does not match placement"));
            }
        }
        Ok(())
    }

    pub(crate) fn validate_update(&self, next: &Self) -> Result<(), MetadataError> {
        next.validate()?;
        if next.state == PlacementState::Committed && next.receipt.is_none() {
            return Err(invalid("committed placement requires signed receipt"));
        }
        if self.id != next.id
            || self.owner_account_id != next.owner_account_id
            || self.file_id != next.file_id
            || self.file_version_id != next.file_version_id
            || self.chunk_index != next.chunk_index
            || self.shard_index != next.shard_index
            || self.source_size != next.source_size
            || self.source_hash != next.source_hash
            || self.storage_recipient_public_key != next.storage_recipient_public_key
            || self.created_at != next.created_at
            || next.updated_at < self.updated_at
            || !self.state.can_transition_to(next.state)
        {
            return Err(invalid("invalid placement lifecycle transition"));
        }
        if self.receipt.is_some() && self.receipt != next.receipt {
            return Err(invalid("stored receipt is immutable"));
        }
        if self.host.is_some()
            && self.host.as_ref().map(|h| h.account_id) != next.host.as_ref().map(|h| h.account_id)
        {
            return Err(invalid("prepared host account binding is immutable"));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum JournalKind {
    Upload,
    Repair,
    Delete,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum JournalState {
    Prepared,
    Applying,
    Committed,
    RollingBack,
    RolledBack,
}
impl JournalState {
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Committed | Self::RolledBack)
    }
    pub fn can_transition_to(self, next: Self) -> bool {
        use JournalState::*;
        matches!(
            (self, next),
            (Prepared, Applying | RollingBack)
                | (Applying, Applying | Committed | RollingBack)
                | (RollingBack, RollingBack | RolledBack)
        )
    }
}

/// A durable intent and its monotonic revision survive crashes between remote
/// side effects. The caller replays or rolls back unfinished entries explicitly.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalEntry {
    pub id: Uuid,
    pub owner_account_id: AccountId,
    pub kind: JournalKind,
    pub state: JournalState,
    pub revision: u64,
    pub placements: Vec<PlacementId>,
    pub created_at: u64,
    pub updated_at: u64,
}
impl JournalEntry {
    pub fn validate(&self) -> Result<(), MetadataError> {
        validate_account(self.owner_account_id)?;
        if self.placements.is_empty()
            || self.placements.len() > MAX_JOURNAL_PLACEMENTS
            || self.updated_at < self.created_at
            || self
                .placements
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len()
                != self.placements.len()
        {
            return Err(invalid(
                "invalid journal bounds, duplicate placements, or timestamp",
            ));
        }
        Ok(())
    }
}

fn validate_account(account: AccountId) -> Result<(), MetadataError> {
    AccountId::from_public_key(*account.as_bytes()).map_err(|_| invalid("invalid account ID"))?;
    Ok(())
}
fn validate_peer(bytes: &[u8]) -> Result<(), MetadataError> {
    if bytes.len() > 128 || PeerId::from_bytes(bytes).is_err() {
        return Err(invalid("invalid device PeerId"));
    }
    Ok(())
}
fn invalid(message: &str) -> MetadataError {
    MetadataError::InvalidRecord(message.into())
}
