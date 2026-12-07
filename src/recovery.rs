//! Account-root recovery metadata, independent of the installation's device identity.
//!
//! Two-tier chunked Recovery Capsules use account keys and private, stable DHT
//! locators; device PeerIds are never recovery keys or signing identities.

pub mod capsule;
pub mod checkpoint;
pub mod engine;
pub mod segment;

pub use capsule::{
    RecoveryCapsule, RecoveryCapsuleHeader, RecoveryCapsulePayload, compute_capsule_locator,
    next_capsule_sequence,
};
pub use checkpoint::{
    CHECKPOINT_VERSION_PREFIX, RecoveryCheckpoint, compute_root_body_checkpoint_hash,
};
pub use engine::{
    DiscoveredRecoveryCapsule, RecoveryRestoreOptions, discover_recovery_capsule,
    publish_recovery_capsule, restore_clean_machine,
};
pub use segment::{
    CAPSULE_SEGMENT_KEY_DOMAIN, CapsuleHostDirEntry, CapsuleSegmentKind, CapsuleSegmentRef,
    DEFAULT_CAPSULE_DELTA_COMPACTION_COUNT, DEFAULT_CAPSULE_SEGMENT_TARGET_BYTES,
    MAX_ROOT_CAPSULE_CIPHERTEXT_BYTES, RecoveryPublishConfig, RecoveryRootBody,
    RecoveryRootCapsule, SegmentPayload, SegmentPlacementItem, SegmentPlacementRef,
};

use crate::account::AccountKeys;
use crate::metadata::MetadataError;
use crate::network::NetworkError;
use bip39::Mnemonic;
use thiserror::Error;
use zeroize::Zeroizing;

#[derive(Error, Debug)]
#[non_exhaustive]
pub enum RecoveryError {
    #[error("Account identity: {0}")]
    Identity(#[from] crate::identity::IdentityError),
    #[error("Encryption failed: {0}")]
    EncryptionError(String),
    #[error("Decryption failed: {0}")]
    DecryptionError(String),
    #[error("Serialization error: {0}")]
    SerializationError(String),
    #[error("Network error: {0}")]
    NetworkError(#[from] NetworkError),
    #[error("Metadata error: {0}")]
    MetadataError(#[from] MetadataError),
    #[error("Clock error: {0}")]
    Time(#[from] crate::common::time::TimeError),
    #[error("No valid account backup found in DHT")]
    NoBackupFound,
    #[error("All recovery capsule providers failed or returned invalid data")]
    CapsuleResolutionFailed,
    #[error(
        "Insufficient storage credit or eligible hosts for recovery metadata ({available}/{needed} hosts)"
    )]
    InsufficientCreditOrHosts { available: usize, needed: usize },
    #[error("Capsule sequence rejected: {0}")]
    StaleSequence(String),
    #[error("Invalid backup format: {0}")]
    InvalidBackup(String),
}

/// The recovery key is an independent account-root KDF output.
pub fn derive_master_key(mnemonic: &Mnemonic) -> Result<Zeroizing<[u8; 32]>, RecoveryError> {
    Ok(AccountKeys::from_mnemonic(mnemonic)?.recovery_key())
}
