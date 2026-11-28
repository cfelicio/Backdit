//! Structurally separate local owned cache and remote hosted object boundaries.
//! Hosted storage admits only a sealed-object capability; remote plaintext
//! admission is supplied exclusively by the receiver sealing layer.
pub(crate) mod audit;
pub mod hosted;
pub use hosted::{
    DISK_FLOOR, HostedObjectStore, HostedStorageError, HostedUsage, SealedHostedObject,
};
pub mod headroom;
pub use headroom::*;
pub mod owned;
pub use owned::OwnedShardStore;

/// Claim a fresh directory or verify its persisted type before any object access.
/// Caller holds the exclusive store lock; existing untyped files are not adopted.
pub(crate) fn claim_root(root: &std::path::Path, kind: &[u8]) -> std::io::Result<()> {
    use std::io::{Read, Write};
    let path = root.join("store.kind");
    match std::fs::symlink_metadata(&path) {
        Ok(meta) => {
            if !meta.file_type().is_file() || meta.len() > 64 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "Invalid store type marker",
                ));
            }
            let mut bytes = Vec::new();
            std::fs::File::open(path)?
                .take(65)
                .read_to_end(&mut bytes)?;
            if bytes != kind {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "Wrong store type",
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            for entry in std::fs::read_dir(root)? {
                if entry?.file_name() != "store.lock" {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "Existing untyped storage requires a fresh directory",
                    ));
                }
            }
            let mut file = crate::common::fs::create_new_file(&path, Some(0o600))?;
            file.write_all(kind)?;
            file.sync_all()?;
            #[cfg(unix)]
            std::fs::File::open(root)?.sync_all()?;
        }
        Err(e) => return Err(e),
    }
    Ok(())
}

pub mod memory;
pub use memory::{BufferLease, StripeBufferPool};
mod outer;
pub use hosted::sealing;
