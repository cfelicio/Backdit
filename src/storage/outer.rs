//! Optional local disk wrapper. Decryption yields an owner-sealed frame only.
//! The local key is intentionally durable, unlike per-object HPKE secrets.
use super::{hosted::HostedStorageError, memory::LockedBuffer};
use crate::{config::StorageConfig, metadata::PlacementId};
use chacha20poly1305::{
    Tag, XChaCha20Poly1305, XNonce,
    aead::{AeadInOut, KeyInit},
};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{Read, Write},
    path::Path,
};

const PROFILE_MAGIC: &[u8; 8] = b"BKDTHDSK";
const KEY_MAGIC: &[u8; 8] = b"BKDTHKEY";
const OUTER_MAGIC: &[u8; 8] = b"BKDTOUTR";
const VERSION: u16 = 1;
const PROFILE_BYTES: usize = 43;
const KEY_BYTES: usize = 42;
const OUTER_HEADER: usize = 66;
pub(super) const OVERHEAD: usize = OUTER_HEADER + 16;

pub(super) enum DiskCodec {
    OwnerSealed,
    HostWrapped { key: LockedBuffer, id: [u8; 32] },
}
impl DiskCodec {
    /// Root lock is held. Never generate a replacement key for an existing profile.
    pub(super) fn open(root: &Path, config: &StorageConfig) -> Result<Self, HostedStorageError> {
        let profile = root.join("disk.profile");
        let existing = read_bounded_regular(&profile, PROFILE_BYTES)?;
        let (mode, expected_id) = if let Some(bytes) = &existing {
            if bytes.len() != PROFILE_BYTES || &bytes[..8] != PROFILE_MAGIC {
                return Err(invalid("invalid hosted disk profile"));
            }
            check_version(&bytes[8..10])?;
            let mode = bytes[10];
            if mode > 1 || (mode == 0 && bytes[11..] != [0; 32]) {
                return Err(invalid("invalid hosted disk mode"));
            }
            if (mode == 1) != config.host_store_encryption {
                return Err(HostedStorageError::DiskProfileMismatch);
            }
            let key_id = crate::common::bytes::read_array::<32>(bytes, 11)
                .ok_or_else(|| invalid("invalid hosted disk key id"))?;
            (mode, Some(key_id))
        } else {
            // Refuse to invent a profile for already persisted/interrupted objects.
            for entry in fs::read_dir(root)? {
                let name = entry?.file_name();
                if name != "store.lock" && name != "store.kind" {
                    return Err(invalid(
                        "existing hosted objects require an explicit disk profile",
                    ));
                }
            }
            (u8::from(config.host_store_encryption), None)
        };
        let codec = if mode == 0 {
            Self::OwnerSealed
        } else {
            let path = config
                .host_store_key_path
                .as_deref()
                .ok_or_else(|| invalid("missing hosted key path"))?;
            if !path.is_absolute() || path.starts_with(root) {
                return Err(invalid(
                    "hosted key must be absolute and outside the object root",
                ));
            }
            let key = load_key(path, existing.is_none())?;
            let id: [u8; 32] = Sha256::digest(key.as_slice()).into();
            if expected_id.is_some_and(|expected| expected != id) {
                return Err(invalid("hosted local key does not match the disk profile"));
            }
            Self::HostWrapped { key, id }
        };
        if existing.is_none() {
            let mut bytes = Vec::with_capacity(PROFILE_BYTES);
            bytes.extend_from_slice(PROFILE_MAGIC);
            bytes.extend_from_slice(&VERSION.to_be_bytes());
            bytes.push(mode);
            bytes.extend_from_slice(match &codec {
                Self::OwnerSealed => &[0; 32],
                Self::HostWrapped { id, .. } => id,
            });
            let mut file = crate::common::fs::create_new_file(&profile, Some(0o600))?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            super::hosted::sync_directory(root)?;
        }
        Ok(codec)
    }
    pub(super) fn stored_size(&self, framed_size: u64) -> u64 {
        framed_size
            + if matches!(self, Self::HostWrapped { .. }) {
                OVERHEAD as u64
            } else {
                0
            }
    }
    pub(super) fn encode(
        &self,
        id: PlacementId,
        mut frame: Vec<u8>,
    ) -> Result<Vec<u8>, HostedStorageError> {
        let Self::HostWrapped { key, id: key_id } = self else {
            return Ok(frame);
        };
        let mut nonce = [0; 24];
        getrandom::fill(&mut nonce).map_err(|_| invalid("hosted disk randomness unavailable"))?;
        let mut bytes = Vec::with_capacity(frame.len() + OVERHEAD);
        bytes.extend_from_slice(OUTER_MAGIC);
        bytes.extend_from_slice(&VERSION.to_be_bytes());
        bytes.extend_from_slice(key_id);
        bytes.extend_from_slice(&nonce);
        let aad = disk_aad(id, &bytes, frame.len());
        let cipher = XChaCha20Poly1305::new_from_slice(key.as_slice())
            .map_err(|_| invalid("invalid hosted local key"))?;
        let tag = cipher
            .encrypt_inout_detached(&XNonce::from(nonce), &aad, frame.as_mut_slice().into())
            .map_err(|_| invalid("hosted disk encryption failed"))?;
        bytes.extend_from_slice(&frame);
        bytes.extend_from_slice(&tag);
        Ok(bytes)
    }
    pub(super) fn decode(
        &self,
        id: PlacementId,
        mut bytes: Vec<u8>,
    ) -> Result<Vec<u8>, HostedStorageError> {
        let Self::HostWrapped { key, id: key_id } = self else {
            return Ok(bytes);
        };
        if bytes.len() < OVERHEAD || &bytes[..8] != OUTER_MAGIC {
            return Err(invalid("missing hosted outer frame"));
        }
        if bytes[10..42] != *key_id {
            return Err(invalid("hosted outer key binding mismatch"));
        }
        let nonce: [u8; 24] = crate::common::bytes::read_array::<24>(&bytes, 42)
            .ok_or_else(|| invalid("missing hosted outer nonce"))?;
        let end = bytes.len() - 16;
        let tag: [u8; 16] = crate::common::bytes::read_array::<16>(&bytes, end)
            .ok_or_else(|| invalid("missing hosted outer tag"))?;
        let aad = disk_aad(id, &bytes[..OUTER_HEADER], end - OUTER_HEADER);
        let cipher = XChaCha20Poly1305::new_from_slice(key.as_slice())
            .map_err(|_| invalid("invalid hosted local key"))?;
        cipher
            .decrypt_inout_detached(
                &XNonce::from(nonce),
                &aad,
                (&mut bytes[OUTER_HEADER..end]).into(),
                &Tag::from(tag),
            )
            .map_err(|_| invalid("hosted outer authentication failed"))?;
        // Verify version only after AEAD authentication so bit-rot in bytes 8..10
        // surfaces as InvalidObject rather than UnsupportedVersion.
        check_version(&bytes[8..10])?;
        bytes.copy_within(OUTER_HEADER..end, 0);
        bytes.truncate(end - OUTER_HEADER);
        Ok(bytes)
    }
}
fn disk_aad(id: PlacementId, header: &[u8], size: usize) -> Vec<u8> {
    let mut aad = b"backdit/host-disk/owner-sealed-frame".to_vec();
    aad.extend_from_slice(id.as_bytes());
    aad.extend_from_slice(header);
    aad.extend_from_slice(&(size as u64).to_be_bytes());
    aad
}
fn check_version(bytes: &[u8]) -> Result<(), HostedStorageError> {
    let version = crate::common::bytes::read_u16_be(bytes, 0)
        .ok_or_else(|| invalid("invalid hosted outer version"))?;
    if version != VERSION {
        return Err(HostedStorageError::UnsupportedVersion(version));
    }
    Ok(())
}
fn invalid(message: &'static str) -> HostedStorageError {
    HostedStorageError::InvalidObject(message)
}
fn read_bounded_regular(path: &Path, max: usize) -> Result<Option<Vec<u8>>, HostedStorageError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_file() || meta.len() > max as u64 {
                return Err(invalid("invalid hosted profile/key file"));
            }
            let mut bytes = Vec::new();
            File::open(path)?
                .take(max as u64 + 1)
                .read_to_end(&mut bytes)?;
            if bytes.len() > max {
                return Err(invalid("hosted profile/key exceeds bounds"));
            }
            Ok(Some(bytes))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}
fn load_key(path: &Path, may_create: bool) -> Result<LockedBuffer, HostedStorageError> {
    // Secret file reads go directly into locked memory, not read_to_end/Vec.
    let mut key = LockedBuffer::new(32)?;
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_file() || meta.len() != KEY_BYTES as u64 {
                return Err(invalid("invalid hosted local key format"));
            }
            check_key_permissions(path)?;
            let mut file = File::open(path)?;
            let mut header = [0; 10];
            file.read_exact(&mut header)?;
            if &header[..8] != KEY_MAGIC {
                return Err(invalid("invalid hosted local key header"));
            }
            check_version(&header[8..])?;
            file.read_exact(key.as_mut_slice())?;
            let mut trailing = [0; 1];
            if file.read(&mut trailing)? != 0 {
                return Err(invalid("trailing hosted key bytes"));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && may_create => {
            let parent = path
                .parent()
                .ok_or_else(|| invalid("invalid hosted key directory"))?;
            fs::create_dir_all(parent)?;
            getrandom::fill(key.as_mut_slice())
                .map_err(|_| invalid("hosted key randomness unavailable"))?;
            // This is the intentionally durable local key, not an ephemeral seal key.
            // CREATE_NEW prevents replacement; a partial file is refused on restart.
            let mut file = crate::common::fs::create_new_file(path, Some(0o600))?;
            file.write_all(KEY_MAGIC)?;
            file.write_all(&VERSION.to_be_bytes())?;
            file.write_all(key.as_slice())?;
            file.sync_all()?;
            super::hosted::sync_directory(parent)?;
        }
        Err(e) => return Err(e.into()),
    }
    if key.as_slice() == [0; 32] {
        return Err(invalid("empty hosted local key"));
    }
    Ok(key)
}
fn check_key_permissions(path: &Path) -> Result<(), HostedStorageError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if fs::metadata(path)?.permissions().mode() & 0o077 != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Hosted key permissions must be private",
            )
            .into());
        }
    }
    #[cfg(not(unix))]
    let _ = path; // Windows create uses owner-only protected DACL.
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{config::BackditConfig, runtime_config::RuntimeConfig};
    fn config(dir: &Path, enabled: bool) -> StorageConfig {
        let mut c = BackditConfig::default();
        c.storage.host_store_encryption = enabled;
        RuntimeConfig::new(c, &dir.join("config.toml"))
            .unwrap()
            .active()
            .storage
    }
    fn root(dir: &Path) -> std::path::PathBuf {
        let root = dir.join("hosted");
        fs::create_dir_all(&root).unwrap();
        root
    }
    #[test]
    fn disk_wrapper_authenticates_placement_header_body_and_exact_length() {
        let dir = tempfile::tempdir().unwrap();
        let codec = DiskCodec::open(&root(dir.path()), &config(dir.path(), true)).unwrap();
        let placement = PlacementId::random();
        // Already owner-encrypted bytes; this private codec has no owner-unseal method.
        let frame = b"BKDTHOST/owner-sealed-frame-fixture".to_vec();
        let bytes = codec.encode(placement, frame.clone()).unwrap();
        assert_eq!(bytes.len(), frame.len() + OVERHEAD);
        assert_eq!(codec.decode(placement, bytes.clone()).unwrap(), frame);
        assert_ne!(bytes, codec.encode(placement, frame.clone()).unwrap());
        assert!(codec.decode(PlacementId::random(), bytes.clone()).is_err());
        for offset in [0, 9, 10, 42, OUTER_HEADER, bytes.len() - 1] {
            let mut altered = bytes.clone();
            altered[offset] ^= 1;
            assert!(codec.decode(placement, altered).is_err());
        }
        let mut trailing = bytes.clone();
        trailing.push(1);
        assert!(codec.decode(placement, trailing).is_err());
        assert!(
            codec
                .decode(placement, bytes[..bytes.len() - 1].to_vec())
                .is_err()
        );
    }
    #[test]
    fn existing_profile_never_rekeys_or_switches_mode_or_adopts_alpha_key() {
        let dir = tempfile::tempdir().unwrap();
        let root = root(dir.path());
        let c = config(dir.path(), true);
        let path = c.host_store_key_path.as_ref().unwrap();
        let codec = DiskCodec::open(&root, &c).unwrap();
        let id = PlacementId::random();
        let bytes = codec.encode(id, b"owner-sealed".to_vec()).unwrap();
        drop(codec);
        assert_eq!(
            DiskCodec::open(&root, &c)
                .unwrap()
                .decode(id, bytes.clone())
                .unwrap(),
            b"owner-sealed"
        );
        assert!(matches!(
            DiskCodec::open(&root, &config(dir.path(), false)),
            Err(HostedStorageError::DiskProfileMismatch)
        ));
        let original = zeroize::Zeroizing::new(fs::read(path).unwrap());
        fs::remove_file(path).unwrap();
        assert!(DiskCodec::open(&root, &c).is_err());
        assert!(!path.exists());
        let mut wrong = zeroize::Zeroizing::new(original.to_vec());
        wrong[10] ^= 1;
        fs::write(path, &*wrong).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(DiskCodec::open(&root, &c).is_err());
        fs::write(path, &original[..32]).unwrap(); // Alpha raw32 key is never adopted.
        assert!(DiskCodec::open(&root, &c).is_err());
        fs::write(path, &*original).unwrap();
        assert_eq!(
            DiskCodec::open(&root, &c)
                .unwrap()
                .decode(id, bytes)
                .unwrap(),
            b"owner-sealed"
        );
        fs::write(root.join("disk.profile"), b"torn").unwrap();
        assert!(DiskCodec::open(&root, &c).is_err());
    }
    #[test]
    fn owner_only_mode_has_no_local_key_and_nonempty_unprofiled_root_fails() {
        let dir = tempfile::tempdir().unwrap();
        let root = root(dir.path());
        let c = config(dir.path(), false);
        let codec = DiskCodec::open(&root, &c).unwrap();
        assert!(!c.host_store_key_path.unwrap().exists());
        let id = PlacementId::random();
        let frame = b"owner-sealed".to_vec();
        assert_eq!(codec.encode(id, frame.clone()).unwrap(), frame);
        assert!(DiskCodec::open(&root, &config(dir.path(), true)).is_err());
        fs::remove_file(root.join("disk.profile")).unwrap();
        fs::write(root.join("legacy.hosted"), b"existing").unwrap();
        assert!(DiskCodec::open(&root, &config(dir.path(), false)).is_err());
    }
}
