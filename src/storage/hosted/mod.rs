//! Placement-addressed opaque hosted objects. No recipient secret or unseal API.
//!
//! Receiver sealing supplies the capability; this module never accepts raw remote
//! Store bytes. The receiver sealer supplies the production constructor.
//! Local validation is corruption detection, not proof
//! that an untrusted uploader encrypted its bytes.

use super::audit::{self, SealedAuditTree};
use crate::{
    account::AccountId,
    metadata::PlacementId,
    recovery::capsule::{HEADER_SIZE, RecoveryCapsule, RecoveryCapsuleHeader},
    runtime_config::RuntimeConfig,
    workers::WorkerSet,
};
use fs2::FileExt;
use sha2::Sha256;
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use thiserror::Error;

mod object;
mod reconcile;
#[path = "../sealing.rs"]
pub mod sealing;
#[cfg(test)]
mod tests;

pub use object::SealedHostedObject;
pub(in crate::storage) use reconcile::sync_directory;
use reconcile::{
    TempFile, check_admission, object_path, read_object, reconcile, reject_symlink, usage,
};

const MAGIC: &[u8; 8] = b"BKDTHOST";
const VERSION: u16 = 2;
const CHECKSUM_OFFSET: usize = 8 + 2 + 32 + 32 + 32 + 8 + 32 + 32;
const HEADER_BYTES: usize = CHECKSUM_OFFSET + 32;
const MAX_SEALED_BYTES: usize = 64 * 1024 * 1024;
pub const DISK_FLOOR: u64 = 100 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum HostedStorageError {
    #[error("Hosted storage I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("Unsupported hosted object version {0}")]
    UnsupportedVersion(u16),
    #[error("Invalid hosted object: {0}")]
    InvalidObject(&'static str),
    #[error("Placement ID already binds another object")]
    Conflict,
    #[error(
        "Hosted disk encryption setting differs from its persisted profile; restore the original setting or use a fresh hosted root"
    )]
    DiskProfileMismatch,
    #[error("Hosted capacity or reserve exceeded")]
    QuotaExceeded,
    #[error("Insufficient physical disk space for hosted object and reserve")]
    DiskFull,
    #[error("Hosted storage worker failed: {0}")]
    Worker(#[from] tokio::task::JoinError),
    #[error("Capsule sequence {incoming} is stale (stored sequence is {stored})")]
    StaleSequence { incoming: u64, stored: u64 },
    #[error("Invalid recovery capsule: {0}")]
    InvalidCapsule(String),
}

pub struct HostedUsage {
    pub committed_bytes: u64,
    pub object_count: u64,
    pub offered_bytes: u64,
    pub reserve_bytes: u64,
    pub usable_bytes: u64,
    pub available_bytes: u64,
    pub physical_available_bytes: u64,
}
#[derive(Default)]
pub(super) struct Inventory {
    pub(super) bytes: u64,
    pub(super) count: u64,
    pub(super) capsules: std::collections::HashMap<[u8; 32], (AccountId, u64)>,
}
pub(super) struct Inner {
    pub(super) root: PathBuf,
    pub(super) config: Arc<RuntimeConfig>,
    pub(super) inventory: Mutex<Inventory>,
    pub(super) codec: super::outer::DiskCodec,
    // Exclusive root owner covers separate processes and independently opened stores.
    pub(super) _lock: File,
    #[cfg(test)]
    pub(super) before_publish: Mutex<Option<Box<dyn FnOnce(&Path) -> std::io::Result<()> + Send>>>,
    #[cfg(test)]
    pub(super) offered_bytes_override: Mutex<Option<u64>>,
    #[cfg(test)]
    pub(super) physical_available_override: Mutex<Option<u64>>,
}
#[derive(Clone)]
pub struct HostedObjectStore {
    inner: Arc<Inner>,
    workers: WorkerSet,
}

impl HostedObjectStore {
    /// Reconcile committed files and interrupted temps before admitting writes.
    /// The root must be distinct from the owned cache; no alpha file adoption.
    pub async fn open(
        root: PathBuf,
        config: Arc<RuntimeConfig>,
        workers: WorkerSet,
    ) -> Result<Self, HostedStorageError> {
        let inner = workers
            .spawn_blocking(move || {
                if !root.is_absolute() {
                    return Err(HostedStorageError::InvalidObject("root must be absolute"));
                }
                fs::create_dir_all(&root)?;
                reject_symlink(&root)?;
                let lock_path = root.join("store.lock");
                if lock_path.exists() {
                    reject_symlink(&lock_path)?;
                }
                let lock = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(false)
                    .open(lock_path)?;
                lock.try_lock_exclusive()?;
                super::claim_root(&root, b"backdit/hosted")?;
                let codec = super::outer::DiskCodec::open(&root, &config.active().storage)?;
                let inventory = reconcile(&root, &codec)?;
                Ok::<_, HostedStorageError>(Arc::new(Inner {
                    root,
                    config,
                    inventory: Mutex::new(inventory),
                    codec,
                    _lock: lock,
                    #[cfg(test)]
                    before_publish: Mutex::new(None),
                    #[cfg(test)]
                    offered_bytes_override: Mutex::new(None),
                    #[cfg(test)]
                    physical_available_override: Mutex::new(None),
                }))
            })
            .await??;
        Ok(Self { inner, workers })
    }
    #[cfg(test)]
    pub(crate) fn test_set_offered_bytes(&self, offered: Option<u64>) {
        *self
            .inner
            .offered_bytes_override
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = offered;
    }
    #[cfg(test)]
    pub(crate) fn test_set_physical_available_bytes(&self, avail: Option<u64>) {
        *self
            .inner
            .physical_available_override
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = avail;
    }
    pub fn root(&self) -> &Path {
        &self.inner.root
    }
    pub fn config(&self) -> &Arc<RuntimeConfig> {
        &self.inner.config
    }
    pub async fn usage(&self) -> Result<HostedUsage, HostedStorageError> {
        let inner = self.inner.clone();
        self.workers
            .spawn_blocking(move || {
                let inventory = inner.inventory.lock().unwrap_or_else(|e| e.into_inner());
                usage(&inner, &inventory)
            })
            .await?
    }
    /// Returns current storage usage alongside a snapshot of persisted capsules (`locator -> (owner, size)`).
    pub async fn usage_and_capsules(
        &self,
    ) -> Result<
        (
            HostedUsage,
            std::collections::HashMap<[u8; 32], (AccountId, u64)>,
        ),
        HostedStorageError,
    > {
        let inner = self.inner.clone();
        self.workers
            .spawn_blocking(move || {
                let inventory = inner.inventory.lock().unwrap_or_else(|e| e.into_inner());
                let status = usage(&inner, &inventory)?;
                Ok((status, inventory.capsules.clone()))
            })
            .await?
    }
    /// Persist an immutable sealed object. Retrying the same binding charges once.
    /// Already-running disk work stays tracked if the requesting future is dropped.
    pub async fn put(&self, object: SealedHostedObject) -> Result<(), HostedStorageError> {
        let inner = self.inner.clone();
        self.workers
            .spawn_blocking(move || {
                object.validate()?;
                let mut inventory = inner.inventory.lock().unwrap_or_else(|e| e.into_inner());
                let path = object_path(&inner.root, object.placement_id);
                if let Some(existing) = read_object(&path, object.placement_id, &inner.codec)? {
                    return if existing == object {
                        Ok(())
                    } else {
                        Err(HostedStorageError::Conflict)
                    };
                }
                let status = usage(&inner, &inventory)?;
                check_admission(
                    &status,
                    inner.codec.stored_size(object.framed_size()),
                    status.physical_available_bytes,
                )?;
                // Retried placements need neither new randomness nor another disk encoding.
                let bytes = inner.codec.encode(object.placement_id, object.encode()?)?;
                let parent = path.parent().ok_or(HostedStorageError::InvalidObject(
                    "missing object parent directory",
                ))?;
                fs::create_dir_all(parent)?;
                reject_symlink(parent)?;
                let tmp = path.with_extension(format!("tmp.{}", uuid::Uuid::new_v4()));
                let mut file = crate::common::fs::create_new_file(&tmp, Some(0o600))?;
                let guard = TempFile(tmp.clone());
                file.write_all(&bytes)?;
                file.sync_all()?;
                drop(file);
                #[cfg(test)]
                if let Some(hook) = inner.before_publish.lock().unwrap().take() {
                    hook(&tmp)?;
                }
                // Link publishes atomically without replacing an immutable placement.
                // Same filesystem siblings; unsupported hard links fail, never overwrite.
                fs::hard_link(&tmp, &path)?;
                // Publication has happened: always account for the committed file,
                // including directory-sync failures. Reopen reconciles the disk truth.
                inventory.bytes = inventory
                    .bytes
                    .checked_add(bytes.len() as u64)
                    .ok_or(HostedStorageError::QuotaExceeded)?;
                inventory.count += 1;
                drop(guard);
                sync_directory(parent)?;
                sync_directory(&inner.root)?;
                Ok(())
            })
            .await?
    }

    #[cfg(test)]
    pub fn set_before_publish(
        &self,
        hook: impl FnOnce(&Path) -> std::io::Result<()> + Send + 'static,
    ) {
        *self.inner.before_publish.lock().unwrap() = Some(Box::new(hook));
    }

    pub async fn get_sealed(
        &self,
        id: PlacementId,
    ) -> Result<Option<SealedHostedObject>, HostedStorageError> {
        let inner = self.inner.clone();
        self.workers
            .spawn_blocking(move || {
                let _serial = inner.inventory.lock().unwrap_or_else(|e| e.into_inner());
                read_object(&object_path(&inner.root, id), id, &inner.codec)
            })
            .await?
    }
    /// Retry/restart barrier: re-sync the committed file and publication directories
    /// before a coordinator promotes an interrupted preparation to a receipt.
    pub async fn confirm_durable(&self, id: PlacementId) -> Result<(), HostedStorageError> {
        let inner = self.inner.clone();
        self.workers
            .spawn_blocking(move || {
                let _serial = inner.inventory.lock().unwrap_or_else(|e| e.into_inner());
                let path = object_path(&inner.root, id);
                if read_object(&path, id, &inner.codec)?.is_none() {
                    return Err(HostedStorageError::InvalidObject("publication is missing"));
                }
                OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&path)?
                    .sync_all()?;
                let parent = path.parent().ok_or(HostedStorageError::InvalidObject(
                    "missing object parent directory",
                ))?;
                sync_directory(parent)?;
                sync_directory(&inner.root)?;
                Ok(())
            })
            .await?
    }

    /// An interrupted delete may have removed the file without syncing its directory.
    /// Sync absence before marking the durable tombstone complete.
    pub async fn confirm_absent_durable(&self, id: PlacementId) -> Result<(), HostedStorageError> {
        let inner = self.inner.clone();
        self.workers
            .spawn_blocking(move || {
                let _serial = inner.inventory.lock().unwrap_or_else(|e| e.into_inner());
                let path = object_path(&inner.root, id);
                match fs::symlink_metadata(&path) {
                    Ok(_) => return Err(HostedStorageError::Conflict),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error.into()),
                }
                let parent = path.parent().ok_or(HostedStorageError::InvalidObject(
                    "missing object parent directory",
                ))?;
                if parent.exists() {
                    reject_symlink(parent)?;
                    sync_directory(parent)?;
                }
                sync_directory(&inner.root)?;
                Ok(())
            })
            .await?
    }

    /// Local lifecycle operation, with independently authorized expected owner.
    /// Protocol callers must supply certificate/signature authorization in Phase 5.
    pub async fn delete_for_owner(
        &self,
        id: PlacementId,
        expected_owner: AccountId,
    ) -> Result<bool, HostedStorageError> {
        let inner = self.inner.clone();
        self.workers
            .spawn_blocking(move || {
                let mut inventory = inner.inventory.lock().unwrap_or_else(|e| e.into_inner());
                let path = object_path(&inner.root, id);
                let parent = path.parent().ok_or(HostedStorageError::InvalidObject(
                    "missing object parent directory",
                ))?;
                match reject_symlink(parent) {
                    Ok(()) => {}
                    Err(HostedStorageError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                        return Ok(false);
                    }
                    Err(other) => return Err(other),
                }
                let removed_bytes = match read_object(&path, id, &inner.codec) {
                    Ok(Some(object)) => {
                        if object.owner != expected_owner {
                            return Err(HostedStorageError::Conflict);
                        }
                        inner.codec.stored_size(object.framed_size())
                    }
                    Ok(None) => return Ok(false),
                    Err(HostedStorageError::InvalidObject(reason)) => {
                        // Callers authenticate owner ownership via TABLE_HOST_PLACEMENTS before
                        // invoking delete_for_owner; allow cleaning up a bit-rotted .hosted file.
                        let meta = fs::symlink_metadata(&path)?;
                        if !meta.file_type().is_file() {
                            return Err(HostedStorageError::InvalidObject(
                                "invalid physical object",
                            ));
                        }
                        tracing::warn!(
                            placement = %id,
                            reason,
                            "Removing corrupted .hosted object on authorized owner delete"
                        );
                        meta.len()
                    }
                    Err(other) => return Err(other),
                };
                fs::remove_file(&path)?;
                inventory.bytes = inventory.bytes.saturating_sub(removed_bytes);
                inventory.count = inventory.count.saturating_sub(1);
                sync_directory(parent)?;
                Ok(true)
            })
            .await?
    }

    /// Stores an owner-signed Recovery Capsule at a deterministic locator key.
    ///
    /// Implements atomic in-place supersession:
    /// - Replaces existing capsule if and only if incoming.sequence > stored.sequence.
    /// - Rejects stale or equal sequences with `HostedStorageError::StaleSequence`.
    /// - Verifies header signature and BLAKE3 ciphertext digest prior to commitment.
    pub async fn store_capsule(
        &self,
        locator: [u8; 32],
        capsule: RecoveryCapsule,
    ) -> Result<u64, HostedStorageError> {
        capsule
            .header
            .verify_signature()
            .map_err(|e| HostedStorageError::InvalidCapsule(e.to_string()))?;

        let actual_hash = *blake3::hash(&capsule.ciphertext).as_bytes();
        if actual_hash != capsule.header.ciphertext_hash {
            return Err(HostedStorageError::InvalidCapsule(
                "Ciphertext BLAKE3 hash does not match header commitment".into(),
            ));
        }

        let encoded = capsule.encode();
        let encoded_len = encoded.len() as u64;
        let inner = self.inner.clone();
        let locator_hex = hex::encode(locator);

        self.workers
            .spawn_blocking(move || {
                let mut inventory = inner.inventory.lock().unwrap_or_else(|e| e.into_inner());
                let status = usage(&inner, &inventory)?;

                let capsules_dir = inner.root.join("capsules");
                fs::create_dir_all(&capsules_dir)?;
                let path = capsules_dir.join(format!("{locator_hex}.capsule"));

                let mut old_size = 0u64;
                if path.exists() {
                    let mut file = File::open(&path)?;
                    let mut header_buf = [0u8; HEADER_SIZE];
                    if file.read_exact(&mut header_buf).is_ok()
                        && let Ok(existing_header) = RecoveryCapsuleHeader::decode(&header_buf)
                    {
                        if existing_header.owner_account_id != capsule.header.owner_account_id {
                            return Err(HostedStorageError::Conflict);
                        }
                        if capsule.header.sequence <= existing_header.sequence {
                            return Err(HostedStorageError::StaleSequence {
                                incoming: capsule.header.sequence,
                                stored: existing_header.sequence,
                            });
                        }
                    }
                    old_size = file.metadata().map(|m| m.len()).unwrap_or(0);
                }

                // Charge admission only for net quota growth so superseding an existing
                // capsule on a full or nearly-full host succeeds when net growth <= remaining quota.
                let net_growth = encoded_len.saturating_sub(old_size);
                if net_growth > 0 {
                    check_admission(&status, net_growth, status.physical_available_bytes)?;
                }

                crate::common::fs::atomic_write(&path, &encoded, None)?;
                inventory.bytes = inventory
                    .bytes
                    .saturating_sub(old_size)
                    .saturating_add(encoded_len);
                inventory
                    .capsules
                    .insert(locator, (capsule.header.owner_account_id, encoded_len));
                // Recovery capsules live under capsules/ and are excluded from object_count in
                // reconcile(); keep object_count strictly equal to committed .hosted shards.
                sync_directory(&capsules_dir)?;
                sync_directory(&inner.root)?;
                Ok(old_size)
            })
            .await?
    }

    /// Fast sub-188-byte read of an authenticated Recovery Capsule header.
    pub async fn get_capsule_header(
        &self,
        locator: &[u8; 32],
    ) -> Result<Option<RecoveryCapsuleHeader>, HostedStorageError> {
        let inner = self.inner.clone();
        let locator_hex = hex::encode(locator);
        self.workers
            .spawn_blocking(move || {
                let path = inner
                    .root
                    .join("capsules")
                    .join(format!("{locator_hex}.capsule"));
                if !path.exists() {
                    return Ok(None);
                }
                let mut file = File::open(&path)?;
                let mut buf = [0u8; HEADER_SIZE];
                file.read_exact(&mut buf)?;
                let header = RecoveryCapsuleHeader::decode(&buf)
                    .map_err(|e| HostedStorageError::InvalidCapsule(e.to_string()))?;
                Ok(Some(header))
            })
            .await?
    }

    /// Reads and deserializes a complete Recovery Capsule by its deterministic locator.
    pub async fn get_capsule(
        &self,
        locator: &[u8; 32],
    ) -> Result<Option<RecoveryCapsule>, HostedStorageError> {
        let inner = self.inner.clone();
        let locator_hex = hex::encode(locator);
        self.workers
            .spawn_blocking(move || {
                let path = inner
                    .root
                    .join("capsules")
                    .join(format!("{locator_hex}.capsule"));
                if !path.exists() {
                    return Ok(None);
                }
                let bytes = fs::read(&path)?;
                let capsule = RecoveryCapsule::decode(&bytes)
                    .map_err(|e| HostedStorageError::InvalidCapsule(e.to_string()))?;
                Ok(Some(capsule))
            })
            .await?
    }

    /// Lists deterministic locator keys for all persisted Recovery Capsules on disk.
    pub async fn list_capsule_locators(&self) -> Result<Vec<[u8; 32]>, HostedStorageError> {
        let inner = self.inner.clone();
        self.workers
            .spawn_blocking(move || {
                let capsules_dir = inner.root.join("capsules");
                if !capsules_dir.is_dir() {
                    return Ok(Vec::new());
                }
                let mut locators = Vec::new();
                for entry in fs::read_dir(&capsules_dir)? {
                    let entry = entry?;
                    let path = entry.path();
                    if path.is_file()
                        && let Some(file_name) = path.file_name().and_then(|n| n.to_str())
                        && let Some(hex_str) = file_name.strip_suffix(".capsule")
                        && hex_str.len() == 64
                        && let Ok(bytes) = hex::decode(hex_str)
                        && let Ok(locator) = bytes.try_into()
                    {
                        locators.push(locator);
                    }
                }
                Ok(locators)
            })
            .await?
    }
}
