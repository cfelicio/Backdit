//! Explicit initialization and coherent persistence of a Backdit account/device identity.
//! Missing or alpha identities are never silently converted or regenerated.

use bip39::{Language, Mnemonic};
use libp2p::identity::Keypair;
use sha2::{Digest, Sha256};
use std::{
    io::Read,
    path::{Path, PathBuf},
};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::{
    account::{AccountKeys, MATERIAL_SIZE},
    device::DeviceCertificate,
};

const MAGIC: &[u8; 8] = b"BKDTID01";
const BUNDLE_VERSION: u16 = 2;
const MAX_BUNDLE_SIZE: usize = 16 * 1024;
const MAX_DEVICE_KEY_SIZE: usize = 512;
const MAX_CERTIFICATE_SIZE: usize = 8 * 1024;

#[derive(Error, Debug)]
#[non_exhaustive]
pub enum IdentityError {
    #[error("Identity not found at {path}. Run 'backdit init' to create one.")]
    NotFound { path: PathBuf },
    #[error("Invalid BIP39 mnemonic")]
    InvalidMnemonic,
    #[error("Account key derivation failed")]
    DerivationError,
    #[error("Identity I/O failed: {0}")]
    IoError(#[from] std::io::Error),
    #[error("Invalid or corrupt identity bundle")]
    InvalidBundle,
    #[error("Unsupported identity format; fresh initialization is required")]
    UnsupportedFormat,
    #[error("Mnemonic generation failed")]
    GenerationError,
    #[error("Invalid account signing public key")]
    InvalidAccountKey,
    #[error("Invalid device identity key")]
    InvalidDeviceKey,
    #[error("Account signature failed")]
    SigningError,
    #[error("Invalid device authorization certificate")]
    InvalidCertificate,
    #[error("Device certificate is outside its validity interval")]
    ExpiredCertificate,
    #[error("Device authorization has been revoked")]
    RevokedDevice,
    #[error("Invalid account-signed device revocation")]
    InvalidRevocation,
    #[error("Identity file must be a regular file readable only by its owner")]
    InsecurePermissions,
}

pub fn generate_mnemonic() -> Result<Mnemonic, IdentityError> {
    Mnemonic::generate_in(Language::English, bip39::WordCount::Words24)
        .map_err(|_| IdentityError::GenerationError)
}

pub fn parse_mnemonic(phrase: &str) -> Result<Mnemonic, IdentityError> {
    Mnemonic::parse_in_normalized(Language::English, phrase)
        .map_err(|_| IdentityError::InvalidMnemonic)
}

/// Account secrets and random per-installation device key are installed together.
/// Secret-bearing values are zeroized on drop and redact Debug output.
#[derive(Clone)]
pub struct IdentityBundle {
    account: AccountKeys,
    device: Keypair,
    certificate: DeviceCertificate,
}

impl std::fmt::Debug for IdentityBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentityBundle")
            .field("account", &"[REDACTED]")
            .field("device", &"[REDACTED]")
            .field("peer_id", &self.device.public().to_peer_id())
            .finish()
    }
}

impl IdentityBundle {
    pub fn new(account: AccountKeys, device: Keypair, certificate: DeviceCertificate) -> Self {
        Self {
            account,
            device,
            certificate,
        }
    }
    pub fn from_mnemonic(mnemonic: &Mnemonic, now: u64) -> Result<Self, IdentityError> {
        let account = AccountKeys::from_mnemonic(mnemonic)?;
        let device = Keypair::generate_ed25519();
        let certificate = DeviceCertificate::issue(&account, &device, now)?;
        Ok(Self {
            account,
            device,
            certificate,
        })
    }

    pub fn account(&self) -> &AccountKeys {
        &self.account
    }
    pub fn device_keypair(&self) -> &Keypair {
        &self.device
    }
    pub fn certificate(&self) -> &DeviceCertificate {
        &self.certificate
    }

    /// Local renewal is explicit; it preserves the device and stable account.
    pub fn renew_device_certificate(&mut self, now: u64) -> Result<(), IdentityError> {
        self.certificate = DeviceCertificate::issue(&self.account, &self.device, now)?;
        Ok(())
    }

    fn validate_consistency(&self) -> Result<(), IdentityError> {
        self.device
            .public()
            .try_into_ed25519()
            .map_err(|_| IdentityError::InvalidDeviceKey)?;
        self.certificate
            .validate_binding(self.account.account_id(), self.device.public().to_peer_id())?;
        if self.certificate.storage_recipient_public_key != self.account.storage_recipient_public()
        {
            return Err(IdentityError::InvalidBundle);
        }
        Ok(())
    }

    pub fn save(&self, path: &Path) -> Result<(), IdentityError> {
        self.validate_consistency()?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let device = Zeroizing::new(
            self.device
                .to_protobuf_encoding()
                .map_err(|_| IdentityError::InvalidDeviceKey)?,
        );
        let certificate =
            serde_json::to_vec(&self.certificate).map_err(|_| IdentityError::InvalidCertificate)?;
        if device.len() > MAX_DEVICE_KEY_SIZE || certificate.len() > MAX_CERTIFICATE_SIZE {
            return Err(IdentityError::InvalidBundle);
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(1024));
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&BUNDLE_VERSION.to_be_bytes());
        bytes.extend_from_slice(self.account.material());
        bytes.extend_from_slice(&(device.len() as u16).to_be_bytes());
        bytes.extend_from_slice(&device);
        bytes.extend_from_slice(&(certificate.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&certificate);
        // This checksum detects torn/corrupt storage; permissions protect secrets.
        // It is not an authentication mechanism against a local file writer.
        let checksum = Sha256::digest(bytes.as_slice());
        bytes.extend_from_slice(&checksum);
        crate::common::fs::atomic_write(path, &bytes, Some(0o600))?;
        Ok(())
    }

    pub fn load(path: &Path) -> Result<Self, IdentityError> {
        let metadata = match std::fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(IdentityError::NotFound {
                    path: path.to_path_buf(),
                });
            }
            Err(error) => return Err(error.into()),
        };
        if !metadata.file_type().is_file() {
            return Err(IdentityError::InsecurePermissions);
        }
        let file = std::fs::File::open(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if file.metadata()?.permissions().mode() & 0o077 != 0 {
                return Err(IdentityError::InsecurePermissions);
            }
        }
        let mut bytes = Zeroizing::new(Vec::new());
        file.take((MAX_BUNDLE_SIZE + 1) as u64)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_BUNDLE_SIZE {
            return Err(IdentityError::InvalidBundle);
        }
        if !bytes.starts_with(MAGIC) {
            return Err(IdentityError::UnsupportedFormat);
        }
        if bytes.len() < MAGIC.len() + 2 + MATERIAL_SIZE + 2 + 4 + 32 {
            return Err(IdentityError::InvalidBundle);
        }
        let (body, checksum) = bytes.split_at(bytes.len() - 32);
        if Sha256::digest(body).as_slice() != checksum {
            return Err(IdentityError::InvalidBundle);
        }
        let mut input = &body[MAGIC.len()..];
        let version = u16::from_be_bytes(
            take(&mut input, 2)?
                .try_into()
                .map_err(|_| IdentityError::InvalidBundle)?,
        );
        if version != BUNDLE_VERSION {
            return Err(IdentityError::UnsupportedFormat);
        }
        let account = AccountKeys::from_material(take(&mut input, MATERIAL_SIZE)?)?;
        let key_len = u16::from_be_bytes(
            take(&mut input, 2)?
                .try_into()
                .map_err(|_| IdentityError::InvalidBundle)?,
        ) as usize;
        if key_len > MAX_DEVICE_KEY_SIZE {
            return Err(IdentityError::InvalidBundle);
        }
        let device = Keypair::from_protobuf_encoding(take(&mut input, key_len)?)
            .map_err(|_| IdentityError::InvalidDeviceKey)?;
        let certificate_len = u32::from_be_bytes(
            take(&mut input, 4)?
                .try_into()
                .map_err(|_| IdentityError::InvalidBundle)?,
        ) as usize;
        if certificate_len > MAX_CERTIFICATE_SIZE {
            return Err(IdentityError::InvalidBundle);
        }
        let certificate = serde_json::from_slice(take(&mut input, certificate_len)?)
            .map_err(|_| IdentityError::InvalidCertificate)?;
        if !input.is_empty() {
            return Err(IdentityError::InvalidBundle);
        }
        let bundle = Self {
            account,
            device,
            certificate,
        };
        bundle.validate_consistency()?;
        Ok(bundle)
    }
}

fn take<'a>(input: &mut &'a [u8], size: usize) -> Result<&'a [u8], IdentityError> {
    if input.len() < size {
        return Err(IdentityError::InvalidBundle);
    }
    let (field, rest) = input.split_at(size);
    *input = rest;
    Ok(field)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Mnemonic {
        parse_mnemonic(&format!("{}art", "abandon ".repeat(23))).unwrap()
    }

    #[test]
    fn restored_account_has_fresh_random_device() {
        let mnemonic = fixture();
        let first = IdentityBundle::from_mnemonic(&mnemonic, 100).unwrap();
        let restored = IdentityBundle::from_mnemonic(&mnemonic, 100).unwrap();
        assert_eq!(
            first.account().account_id(),
            restored.account().account_id()
        );
        assert_eq!(
            *first.account().file_root(),
            *restored.account().file_root()
        );
        assert_ne!(
            first.device.public().to_peer_id(),
            restored.device.public().to_peer_id()
        );
        first
            .certificate
            .authorize(
                first.account.account_id(),
                first.device.public().to_peer_id(),
                101,
                &[],
            )
            .unwrap();
    }

    #[test]
    fn bundle_roundtrip_and_explicit_renewal_preserve_account_and_device() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("identity.bundle");
        let original = IdentityBundle::from_mnemonic(&fixture(), 100).unwrap();
        original.save(&path).unwrap();
        let mut loaded = IdentityBundle::load(&path).unwrap();
        assert_eq!(loaded.account.material(), original.account.material());
        assert_eq!(loaded.device.public(), original.device.public());
        assert_eq!(loaded.certificate, original.certificate);
        loaded
            .renew_device_certificate(original.certificate.expires_at)
            .unwrap();
        assert_ne!(loaded.certificate.serial, original.certificate.serial);
        assert_eq!(loaded.device.public(), original.device.public());
        loaded.save(&path).unwrap();
        assert_eq!(
            IdentityBundle::load(&path).unwrap().certificate,
            loaded.certificate
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn missing_legacy_corrupt_and_oversized_identity_fail_closed() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("identity.bundle");
        assert!(matches!(
            IdentityBundle::load(&path),
            Err(IdentityError::NotFound { .. })
        ));
        crate::common::fs::atomic_write(&path, b"alpha identity", Some(0o600)).unwrap();
        assert!(matches!(
            IdentityBundle::load(&path),
            Err(IdentityError::UnsupportedFormat)
        ));
        let bundle = IdentityBundle::from_mnemonic(&fixture(), 100).unwrap();
        bundle.save(&path).unwrap();
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[30] ^= 1;
        crate::common::fs::atomic_write(&path, &bytes, Some(0o600)).unwrap();
        assert!(matches!(
            IdentityBundle::load(&path),
            Err(IdentityError::InvalidBundle)
        ));
        crate::common::fs::atomic_write(&path, &vec![0; MAX_BUNDLE_SIZE + 1], Some(0o600)).unwrap();
        assert!(matches!(
            IdentityBundle::load(&path),
            Err(IdentityError::InvalidBundle)
        ));
    }

    #[test]
    fn bundle_rejects_swapped_device_certificate_and_unknown_certificate_fields() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("identity.bundle");
        let mut bundle = IdentityBundle::from_mnemonic(&fixture(), 100).unwrap();
        let other = IdentityBundle::from_mnemonic(&fixture(), 100).unwrap();
        bundle.save(&path).unwrap();
        bundle.certificate = other.certificate;
        assert!(matches!(
            bundle.save(&path),
            Err(IdentityError::InvalidCertificate)
        ));
        let mut bytes = std::fs::read(&path).unwrap();
        let key_len_position = MAGIC.len() + 2 + MATERIAL_SIZE;
        let key_len = u16::from_be_bytes(
            bytes[key_len_position..key_len_position + 2]
                .try_into()
                .unwrap(),
        ) as usize;
        let cert_len_position = key_len_position + 2 + key_len;
        let cert_start = cert_len_position + 4;
        let mut cert: serde_json::Value =
            serde_json::from_slice(&bytes[cert_start..bytes.len() - 32]).unwrap();
        cert.as_object_mut()
            .unwrap()
            .insert("future_permission".into(), true.into());
        let cert_bytes = serde_json::to_vec(&cert).unwrap();
        bytes.truncate(cert_len_position);
        bytes.extend_from_slice(&(cert_bytes.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&cert_bytes);
        bytes.extend_from_slice(&Sha256::digest(&bytes));
        crate::common::fs::atomic_write(&path, &bytes, Some(0o600)).unwrap();
        assert!(matches!(
            IdentityBundle::load(&path),
            Err(IdentityError::InvalidCertificate)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn insecure_identity_permissions_and_symlinks_are_rejected() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("identity.bundle");
        IdentityBundle::from_mnemonic(&fixture(), 100)
            .unwrap()
            .save(&path)
            .unwrap();
        let link = directory.path().join("link");
        symlink(&path, &link).unwrap();
        assert!(matches!(
            IdentityBundle::load(&link),
            Err(IdentityError::InsecurePermissions)
        ));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            IdentityBundle::load(&path),
            Err(IdentityError::InsecurePermissions)
        ));
    }

    #[test]
    fn invalid_mnemonic_is_rejected() {
        assert!(parse_mnemonic("invalid mnemonic phrase").is_err());
        assert_eq!(generate_mnemonic().unwrap().words().count(), 24);
    }
}
