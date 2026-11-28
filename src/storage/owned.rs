//! Local owner-side encrypted shard cache. Never routed to remote host handlers.
//! Hash verification is enforced here, rather than assumed from callers.

use crate::workers::WorkerSet;
use fs2::FileExt;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

const MAX_SHARD_BYTES: usize = 64 * 1024 * 1024;
struct Inner {
    root: PathBuf,
    serial: Mutex<()>,
    _lock: File,
}
#[derive(Clone)]
pub struct OwnedShardStore {
    inner: Arc<Inner>,
    workers: WorkerSet,
}

impl OwnedShardStore {
    /// An independent root is required; alpha unified shards are not adopted.
    pub async fn open(root: PathBuf, workers: WorkerSet) -> io::Result<Self> {
        let inner = workers
            .spawn_blocking(move || {
                if !root.is_absolute() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "Owned cache root must be absolute",
                    ));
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
                super::claim_root(&root, b"backdit/owned")?;
                Ok::<_, io::Error>(Arc::new(Inner {
                    root,
                    serial: Mutex::new(()),
                    _lock: lock,
                }))
            })
            .await
            .map_err(io::Error::other)??;
        Ok(Self { inner, workers })
    }
    pub fn root(&self) -> &Path {
        &self.inner.root
    }
    /// Persist only hash-matching owned reconstruction inputs, atomically.
    pub async fn put(&self, hash: &[u8; 32], data: &[u8]) -> io::Result<()> {
        let hash = *hash;
        let data = data.to_vec();
        let inner = self.inner.clone();
        self.workers
            .spawn_blocking(move || publish_shard(&inner, &hash, &data))
            .await
            .map_err(io::Error::other)?
    }
    /// Validation/publication and output disposal retain the caller's admission.
    /// Consume the existing verified buffer without another large reactor copy.
    pub(crate) async fn put_retained<G: Send + 'static>(
        &self,
        hash: [u8; 32],
        data: Vec<u8>,
        guard: G,
    ) -> io::Result<(Vec<u8>, G, io::Result<()>)> {
        let inner = self.inner.clone();
        self.workers
            .spawn_blocking(move || {
                let result = publish_shard(&inner, &hash, &data);
                (data, guard, result)
            })
            .await
            .map_err(io::Error::other)
    }
    pub async fn get(&self, hash: &[u8; 32]) -> io::Result<Option<Vec<u8>>> {
        let inner = self.inner.clone();
        let hash = *hash;
        self.workers
            .spawn_blocking(move || {
                let _serial = inner.serial.lock().unwrap_or_else(|e| e.into_inner());
                read_shard(&shard_path(&inner.root, &hash), &hash)
            })
            .await
            .map_err(io::Error::other)?
    }
    pub fn exists(&self, hash: &[u8; 32]) -> bool {
        shard_path(&self.inner.root, hash).is_file()
    }
    pub async fn delete(&self, hash: &[u8; 32]) -> io::Result<bool> {
        let inner = self.inner.clone();
        let hash = *hash;
        self.workers
            .spawn_blocking(move || {
                let _serial = inner.serial.lock().unwrap_or_else(|e| e.into_inner());
                let path = shard_path(&inner.root, &hash);
                match fs::symlink_metadata(&path) {
                    Ok(meta) if meta.file_type().is_file() => {}
                    Ok(_) => return Err(invalid("Invalid owned shard entry")),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
                    Err(e) => return Err(e),
                }
                let parent = path
                    .parent()
                    .ok_or_else(|| invalid("missing owned shard parent directory"))?;
                reject_symlink(parent)?;
                fs::remove_file(&path)?;
                sync_directory(parent)?;
                Ok(true)
            })
            .await
            .map_err(io::Error::other)?
    }
    pub async fn list_all(&self) -> io::Result<Vec<[u8; 32]>> {
        let inner = self.inner.clone();
        self.workers
            .spawn_blocking(move || {
                let _serial = inner.serial.lock().unwrap_or_else(|e| e.into_inner());
                inventory(&inner.root)
                    .map(|entries| entries.into_iter().map(|(hash, _)| hash).collect())
            })
            .await
            .map_err(io::Error::other)?
    }
    /// Owned cache bytes are independent of offered hosted capacity.
    pub async fn storage_used(&self) -> io::Result<u64> {
        let inner = self.inner.clone();
        self.workers
            .spawn_blocking(move || {
                let _serial = inner.serial.lock().unwrap_or_else(|e| e.into_inner());
                inventory(&inner.root)?
                    .into_iter()
                    .try_fold(0_u64, |sum, (_, size)| {
                        sum.checked_add(size)
                            .ok_or_else(|| invalid("Owned byte count overflow"))
                    })
            })
            .await
            .map_err(io::Error::other)?
    }
    /// Startup/maintenance cleanup, serialized with writes. No arbitrary names.
    pub async fn cleanup_stale_temp_files(&self, min_age: Duration) -> io::Result<usize> {
        let inner = self.inner.clone();
        self.workers
            .spawn_blocking(move || {
                let _serial = inner.serial.lock().unwrap_or_else(|e| e.into_inner());
                let cutoff = SystemTime::now()
                    .checked_sub(min_age)
                    .unwrap_or(SystemTime::UNIX_EPOCH);
                let mut removed = 0;
                for bucket in fs::read_dir(&inner.root)? {
                    let bucket = bucket?;
                    if bucket.file_name() == "store.lock" || bucket.file_name() == "store.kind" {
                        continue;
                    }
                    validate_bucket(&bucket)?;
                    for entry in fs::read_dir(bucket.path())? {
                        let entry = entry?;
                        let name = entry.file_name().to_string_lossy().into_owned();
                        let (_, suffix) = parse_name(&name, &bucket.file_name().to_string_lossy())?;
                        if let Some(nonce) = suffix.strip_prefix("tmp.") {
                            uuid::Uuid::parse_str(nonce)
                                .map_err(|_| invalid("Invalid owned temp name"))?;
                            if !entry.file_type()?.is_file() {
                                return Err(invalid("Invalid owned temp entry"));
                            }
                            if entry.metadata()?.modified()? <= cutoff {
                                fs::remove_file(entry.path())?;
                                removed += 1;
                            }
                        } else if suffix != "owned" {
                            return Err(invalid("Unknown owned suffix"));
                        }
                    }
                    sync_directory(&bucket.path())?;
                }
                Ok(removed)
            })
            .await
            .map_err(io::Error::other)?
    }
}
fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn validate(hash: &[u8; 32], bytes: &[u8]) -> io::Result<()> {
    if bytes.is_empty() || bytes.len() > MAX_SHARD_BYTES || Sha256::digest(bytes)[..] != hash[..] {
        return Err(invalid("Owned shard hash or size mismatch"));
    }
    Ok(())
}
fn publish_shard(inner: &Inner, hash: &[u8; 32], data: &[u8]) -> io::Result<()> {
    validate(hash, data)?;
    let _serial = inner.serial.lock().unwrap_or_else(|e| e.into_inner());
    let path = shard_path(&inner.root, hash);
    if read_shard(&path, hash)?.is_some() {
        return Ok(());
    }
    let parent = path
        .parent()
        .ok_or_else(|| invalid("missing owned shard parent directory"))?;
    fs::create_dir_all(parent)?;
    reject_symlink(parent)?;
    let tmp = path.with_extension(format!("tmp.{}", uuid::Uuid::new_v4()));
    let mut file = crate::common::fs::create_new_file(&tmp, Some(0o600))?;
    let guard = TempFile(tmp.clone());
    file.write_all(data)?;
    file.sync_all()?;
    drop(file);
    fs::hard_link(&tmp, &path)?;
    drop(guard);
    sync_directory(parent)?;
    sync_directory(&inner.root)
}
fn shard_path(root: &Path, hash: &[u8; 32]) -> PathBuf {
    let name = hex::encode(hash);
    root.join(&name[..2]).join(format!("{name}.owned"))
}
fn reject_symlink(path: &Path) -> io::Result<()> {
    if fs::symlink_metadata(path)?.file_type().is_symlink() {
        return Err(invalid("Symlink in owned store"));
    }
    Ok(())
}
fn read_shard(path: &Path, hash: &[u8; 32]) -> io::Result<Option<Vec<u8>>> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if !metadata.file_type().is_file() || metadata.len() > MAX_SHARD_BYTES as u64 {
        return Err(invalid("Invalid owned shard file"));
    }
    let parent = path
        .parent()
        .ok_or_else(|| invalid("missing owned shard parent directory"))?;
    reject_symlink(parent)?;
    let mut bytes = Vec::new();
    File::open(path)?
        .take(MAX_SHARD_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    validate(hash, &bytes)?;
    Ok(Some(bytes))
}
fn validate_bucket(entry: &fs::DirEntry) -> io::Result<()> {
    let name = entry.file_name().to_string_lossy().into_owned();
    if !entry.file_type()?.is_dir()
        || name.len() != 2
        || !name
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    {
        return Err(invalid("Invalid owned bucket"));
    }
    Ok(())
}
fn parse_name<'a>(name: &'a str, prefix: &str) -> io::Result<([u8; 32], &'a str)> {
    let (hex, suffix) = name
        .split_once('.')
        .ok_or_else(|| invalid("Invalid owned filename"))?;
    let hash: [u8; 32] = hex::decode(hex)
        .map_err(|_| invalid("Invalid owned hash"))?
        .try_into()
        .map_err(|_| invalid("Invalid owned hash size"))?;
    if hex::encode(hash) != hex || &hex[..2] != prefix {
        return Err(invalid("Owned shard bucket mismatch"));
    }
    Ok((hash, suffix))
}
fn inventory(root: &Path) -> io::Result<Vec<([u8; 32], u64)>> {
    let mut entries = Vec::new();
    for bucket in fs::read_dir(root)? {
        let bucket = bucket?;
        if bucket.file_name() == "store.lock" || bucket.file_name() == "store.kind" {
            continue;
        }
        validate_bucket(&bucket)?;
        for entry in fs::read_dir(bucket.path())? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let (hash, suffix) = parse_name(&name, &bucket.file_name().to_string_lossy())?;
            if suffix == "owned" {
                let metadata = entry.metadata()?;
                if !entry.file_type()?.is_file() || metadata.len() > MAX_SHARD_BYTES as u64 {
                    return Err(invalid("Invalid owned inventory entry"));
                }
                entries.push((hash, metadata.len()));
            } else if let Some(nonce) = suffix.strip_prefix("tmp.") {
                uuid::Uuid::parse_str(nonce).map_err(|_| invalid("Invalid owned temp name"))?;
            } else {
                return Err(invalid("Unexpected owned cache file"));
            }
        }
    }
    Ok(entries)
}
struct TempFile(PathBuf);
impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}
fn sync_directory(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        File::open(path)?.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        account::AccountId, config::BackditConfig, runtime_config::RuntimeConfig,
        storage::HostedObjectStore,
    };
    use tokio_util::sync::CancellationToken;
    #[tokio::test]
    async fn owned_cache_rejects_bad_hash_and_corruption_and_remains_separate() {
        let dir = tempfile::tempdir().unwrap();
        let workers = WorkerSet::new(CancellationToken::new());
        let store = OwnedShardStore::open(dir.path().join("owned"), workers.clone())
            .await
            .unwrap();
        let data = b"owner encrypted reconstruction input";
        let hash: [u8; 32] = Sha256::digest(data).into();
        assert!(store.put(&[0; 32], data).await.is_err());
        let (one, two) = tokio::join!(store.put(&hash, data), store.put(&hash, data));
        one.unwrap();
        two.unwrap();
        assert_eq!(
            store.get(&hash).await.unwrap().as_deref(),
            Some(data.as_slice())
        );
        assert_eq!(store.storage_used().await.unwrap(), data.len() as u64);
        assert_eq!(store.list_all().await.unwrap(), vec![hash]);
        let config = Arc::new(
            RuntimeConfig::new(BackditConfig::default(), &dir.path().join("config.toml")).unwrap(),
        );
        let host = HostedObjectStore::open(dir.path().join("hosted"), config, workers)
            .await
            .unwrap();
        assert_eq!(host.usage().await.unwrap().committed_bytes, 0);
        assert!(
            !host
                .delete_for_owner(
                    crate::metadata::PlacementId::from_bytes(hash),
                    AccountId::from_public_key([1; 32]).unwrap()
                )
                .await
                .unwrap()
        );
        assert!(store.exists(&hash));
        fs::write(shard_path(store.root(), &hash), b"corrupt").unwrap();
        assert!(store.get(&hash).await.is_err());
        assert!(store.delete(&hash).await.unwrap());
        assert!(!store.delete(&hash).await.unwrap());
    }
    #[tokio::test]
    async fn owned_root_lock_and_interrupted_temp_cleanup_are_explicit() {
        let dir = tempfile::tempdir().unwrap();
        let workers = WorkerSet::new(CancellationToken::new());
        let root = dir.path().join("owned");
        let store = OwnedShardStore::open(root.clone(), workers.clone())
            .await
            .unwrap();
        assert!(
            OwnedShardStore::open(root.clone(), workers.clone())
                .await
                .is_err()
        );
        let hash = [0; 32];
        let path = shard_path(&root, &hash);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let tmp = path.with_extension(format!("tmp.{}", uuid::Uuid::new_v4()));
        fs::write(&tmp, b"partial").unwrap();
        assert_eq!(
            store
                .cleanup_stale_temp_files(Duration::from_secs(60))
                .await
                .unwrap(),
            0
        );
        assert_eq!(
            store
                .cleanup_stale_temp_files(Duration::ZERO)
                .await
                .unwrap(),
            1
        );
        assert!(!tmp.exists());
        // Native uses the standard-library lock to observe the fs2 daemon lock.
        // Exercise that exact API interoperability on this supported platform.
        let probe = OpenOptions::new()
            .read(true)
            .write(true)
            .open(root.join("store.lock"))
            .unwrap();
        assert!(matches!(
            probe.try_lock(),
            Err(std::fs::TryLockError::WouldBlock)
        ));
        drop(store);
        probe.try_lock().unwrap();
        probe.unlock().unwrap();
        let config = Arc::new(
            RuntimeConfig::new(BackditConfig::default(), &dir.path().join("config.toml")).unwrap(),
        );
        assert!(
            matches!(HostedObjectStore::open(root.clone(), config, workers.clone()).await, Err(crate::storage::HostedStorageError::Io(e)) if e.kind()==io::ErrorKind::InvalidData)
        );
        OwnedShardStore::open(root, workers).await.unwrap();
    }
}
