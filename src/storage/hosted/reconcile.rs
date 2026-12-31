use super::*;

pub(super) fn usage(
    inner: &Inner,
    inventory: &Inventory,
) -> Result<HostedUsage, HostedStorageError> {
    let active_cfg = inner.config.active();
    let profile = active_cfg.network.profile;
    let storage_cfg = &active_cfg.storage;
    let (offered, reserve, usable) = {
        #[cfg(test)]
        {
            let override_offered = *inner
                .offered_bytes_override
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(offered) = override_offered {
                let reserve =
                    offered.saturating_mul(storage_cfg.reserve_basis_points as u64) / 10_000;
                let usable = offered.saturating_sub(reserve);
                (offered, reserve, usable)
            } else {
                (
                    storage_cfg.total_capacity_bytes_for(profile),
                    storage_cfg.reserve_bytes_for(profile),
                    storage_cfg.usable_capacity_bytes_for(profile),
                )
            }
        }
        #[cfg(not(test))]
        {
            (
                storage_cfg.total_capacity_bytes_for(profile),
                storage_cfg.reserve_bytes_for(profile),
                storage_cfg.usable_capacity_bytes_for(profile),
            )
        }
    };
    let physical_available_bytes = {
        #[cfg(test)]
        {
            let override_avail = *inner
                .physical_available_override
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            match override_avail {
                Some(v) => v,
                None => crate::common::fs::available_space(&inner.root)?,
            }
        }
        #[cfg(not(test))]
        {
            crate::common::fs::available_space(&inner.root)?
        }
    };
    Ok(HostedUsage {
        committed_bytes: inventory.bytes,
        object_count: inventory.count,
        offered_bytes: offered,
        reserve_bytes: reserve,
        usable_bytes: usable,
        available_bytes: usable.saturating_sub(inventory.bytes),
        physical_available_bytes,
    })
}
pub(super) fn check_admission(
    status: &HostedUsage,
    bytes: u64,
    disk_available: u64,
) -> Result<(), HostedStorageError> {
    if bytes > status.available_bytes || status.committed_bytes > status.usable_bytes {
        return Err(HostedStorageError::QuotaExceeded);
    }
    if disk_available < bytes.saturating_add(DISK_FLOOR) {
        return Err(HostedStorageError::DiskFull);
    }
    Ok(())
}
pub(super) fn object_path(root: &Path, id: PlacementId) -> PathBuf {
    let name = id.to_string();
    root.join(&name[..2]).join(format!("{name}.hosted"))
}
pub(super) fn reject_symlink(path: &Path) -> Result<(), HostedStorageError> {
    if fs::symlink_metadata(path)?.file_type().is_symlink() {
        return Err(HostedStorageError::InvalidObject("symlink in object store"));
    }
    Ok(())
}
pub(super) fn read_object(
    path: &Path,
    id: PlacementId,
    codec: &crate::storage::outer::DiskCodec,
) -> Result<Option<SealedHostedObject>, HostedStorageError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if !meta.file_type().is_file()
        || meta.len() > codec.stored_size((MAX_SEALED_BYTES + HEADER_BYTES) as u64)
    {
        return Err(HostedStorageError::InvalidObject("invalid physical object"));
    }
    let parent = path.parent().ok_or(HostedStorageError::InvalidObject(
        "missing object parent directory",
    ))?;
    reject_symlink(parent)?;
    let mut bytes = Vec::new();
    File::open(path)?
        .take(codec.stored_size((MAX_SEALED_BYTES + HEADER_BYTES) as u64) + 1)
        .read_to_end(&mut bytes)?;
    let frame = codec.decode(id, bytes)?;
    let object = SealedHostedObject::decode(&frame)?;
    if object.placement_id != id {
        return Err(HostedStorageError::InvalidObject("placement/path mismatch"));
    }
    Ok(Some(object))
}
pub(super) fn reconcile(
    root: &Path,
    codec: &crate::storage::outer::DiskCodec,
) -> Result<Inventory, HostedStorageError> {
    reject_symlink(root)?;
    let mut inventory = Inventory::default();
    for bucket in fs::read_dir(root)? {
        let bucket = bucket?;
        if bucket.file_name() == "store.lock"
            || bucket.file_name() == "store.kind"
            || bucket.file_name() == "disk.profile"
            || bucket.file_name() == "capsules"
        {
            continue;
        }
        if !bucket.file_type()?.is_dir() {
            return Err(HostedStorageError::InvalidObject("unexpected store entry"));
        }
        let prefix = bucket.file_name().to_string_lossy().into_owned();
        if prefix.len() != 2
            || !prefix
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        {
            return Err(HostedStorageError::InvalidObject("invalid bucket"));
        }
        for entry in fs::read_dir(bucket.path())? {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                return Err(HostedStorageError::InvalidObject("invalid bucket entry"));
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let (id_hex, suffix) = name
                .split_once('.')
                .ok_or(HostedStorageError::InvalidObject("invalid object name"))?;
            let raw = hex::decode(id_hex)
                .map_err(|_| HostedStorageError::InvalidObject("invalid placement name"))?;
            let id = PlacementId::from_bytes(
                raw.try_into()
                    .map_err(|_| HostedStorageError::InvalidObject("invalid placement size"))?,
            );
            if id.to_string() != id_hex || id_hex[..2] != prefix {
                return Err(HostedStorageError::InvalidObject(
                    "invalid placement bucket",
                ));
            }
            if let Some(nonce) = suffix.strip_prefix("tmp.") {
                uuid::Uuid::parse_str(nonce)
                    .map_err(|_| HostedStorageError::InvalidObject("invalid temp name"))?;
                fs::remove_file(entry.path())?;
                continue;
            }
            if suffix != "hosted" {
                return Err(HostedStorageError::InvalidObject("unknown object suffix"));
            }
            match read_object(&entry.path(), id, codec) {
                Ok(Some(object)) => {
                    inventory.bytes = inventory
                        .bytes
                        .checked_add(codec.stored_size(object.framed_size()))
                        .ok_or(HostedStorageError::QuotaExceeded)?;
                    inventory.count += 1;
                }
                Ok(None) => {
                    return Err(HostedStorageError::InvalidObject("object disappeared"));
                }
                Err(HostedStorageError::InvalidObject(reason)) => {
                    // Never brick host startup on a single bit-rotted .hosted shard:
                    // keep its physical size accounted in inventory so the node boots,
                    // Audit/Get return RemoteError::Internal, and the owner's
                    // repair + Delete RPC cleans it up.
                    let physical_len = entry.metadata()?.len();
                    tracing::warn!(
                        placement = %id,
                        reason,
                        bytes = physical_len,
                        "Corrupted .hosted object detected during startup reconciliation; skipping so node can boot"
                    );
                    inventory.bytes = inventory
                        .bytes
                        .checked_add(physical_len)
                        .ok_or(HostedStorageError::QuotaExceeded)?;
                    inventory.count += 1;
                }
                Err(other) => return Err(other),
            }
        }
        sync_directory(&bucket.path())?;
    }
    let capsules_dir = root.join("capsules");
    if capsules_dir.is_dir() {
        for entry in fs::read_dir(&capsules_dir)? {
            let entry = entry?;
            if entry.file_type()?.is_file() {
                if let Some(file_name) = entry.file_name().to_str()
                    && (file_name.starts_with(".tmp-") || file_name.ends_with(".tmp"))
                {
                    let _ = fs::remove_file(entry.path());
                    continue;
                }
                let meta = entry.metadata()?;
                inventory.bytes = inventory
                    .bytes
                    .checked_add(meta.len())
                    .ok_or(HostedStorageError::QuotaExceeded)?;
                let mut header_buf = [0u8; HEADER_SIZE];
                if let Some(file_name) = entry.file_name().to_str()
                    && let Some(stem) = file_name.strip_suffix(".capsule")
                    && let Some((owner_hex, locator_hex)) = stem.split_once('_')
                    && owner_hex.len() == 64
                    && locator_hex.len() == 64
                    && let Ok(loc_bytes) = hex::decode(locator_hex)
                    && let Ok(locator) = <[u8; 32]>::try_from(loc_bytes)
                    && let Ok(mut file) = File::open(entry.path())
                    && file.read_exact(&mut header_buf).is_ok()
                    && let Ok(header) = RecoveryCapsuleHeader::decode(&header_buf)
                    && hex::encode(header.owner_account_id.as_bytes()) == owner_hex
                {
                    inventory
                        .capsules
                        .insert((header.owner_account_id, locator), meta.len());
                }
            }
        }
    }
    Ok(inventory)
}
pub(super) struct TempFile(pub(super) PathBuf);
impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}
pub(in crate::storage) fn sync_directory(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        File::open(path)?.sync_all()
    }
    // Windows File::open cannot open directories for flush. File content is synced
    // before atomic publication; sudden-power-loss directory durability is platform-specific.
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}
