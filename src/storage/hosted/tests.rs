use super::reconcile::object_path;
use super::*;
use crate::config::BackditConfig;
use sha2::Digest;
use tokio_util::sync::CancellationToken;
// Structural storage fixture only; this is not the Phase 4 sealing proof.
fn object(id: PlacementId) -> SealedHostedObject {
    SealedHostedObject {
        placement_id: id,
        owner: AccountId::from_public_key([1; 32]).unwrap(),
        recipient: [2; 32],
        ciphertext: vec![3; 64],
        sealed_root: Sha256::digest([3; 64]).into(),
        sealed_audit_tree: SealedAuditTree::new(&[3; 64]).unwrap(),
    }
}
#[test]
fn frame_commits_separate_roots_and_consuming_get_moves_the_allocation() {
    let object = object(PlacementId::random());
    let root: [u8; 32] = Sha256::digest(object.sealed_bytes()).into();
    assert_eq!(object.sealed_root(), root);
    let bytes = object.encode().unwrap();
    assert_eq!(&bytes[114..146], &root);
    assert_eq!(&bytes[146..178], &object.sealed_audit_root());
    assert_ne!(object.sealed_audit_root(), root);
    let restored = SealedHostedObject::decode(&bytes).unwrap();
    assert_eq!(restored, object);
    assert_eq!(restored.encode().unwrap(), bytes);
    // A valid frame checksum cannot authenticate a forged cached root.
    let mut forged = bytes;
    forged[114] ^= 1;
    let mut checksum = Sha256::new();
    checksum.update(&forged[..CHECKSUM_OFFSET]);
    checksum.update(&forged[HEADER_BYTES..]);
    forged[CHECKSUM_OFFSET..HEADER_BYTES].copy_from_slice(&checksum.finalize());
    assert!(matches!(
        SealedHostedObject::decode(&forged),
        Err(HostedStorageError::InvalidObject(
            "ciphertext digest mismatch"
        ))
    ));
    let allocation = restored.sealed_bytes().as_ptr();
    let ciphertext = restored.into_sealed_bytes();
    assert_eq!(ciphertext.as_ptr(), allocation);
    assert_eq!(Sha256::digest(&ciphertext)[..], root);
}
#[test]
fn audit_blocks_return_actual_sealed_bytes_and_short_tail_after_decode() {
    let ciphertext = (0..audit::BLOCK_BYTES * 2 + 17)
        .map(|i| (i % 251) as u8)
        .collect::<Vec<_>>();
    let mut object = object(PlacementId::random());
    object.sealed_root = Sha256::digest(&ciphertext).into();
    object.sealed_audit_tree = SealedAuditTree::new(&ciphertext).unwrap();
    object.ciphertext = ciphertext;
    let restored = SealedHostedObject::decode(&object.encode().unwrap()).unwrap();
    for index in 0..3 {
        let (block, proof) = restored.audit_block(index).unwrap();
        let start = index as usize * audit::BLOCK_BYTES;
        let end = (start + audit::BLOCK_BYTES).min(object.ciphertext.len());
        assert_eq!(block, object.ciphertext[start..end]);
        audit::verify(
            object.ciphertext.len() as u64,
            index,
            &block,
            &proof,
            object.sealed_audit_root(),
        )
        .unwrap();
    }
    assert_eq!(restored.audit_block(2).unwrap().0.len(), 17);
    for index in [3, u32::MAX] {
        assert!(restored.audit_block(index).is_err());
    }
}
async fn store() -> (HostedObjectStore, Arc<RuntimeConfig>, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let config = Arc::new(
        RuntimeConfig::new(
            {
                let mut c = BackditConfig::default();
                c.storage.host_store_encryption = false;
                c
            },
            &dir.path().join("config.toml"),
        )
        .unwrap(),
    );
    let store = HostedObjectStore::open(
        dir.path().join("hosted"),
        config.clone(),
        WorkerSet::new(CancellationToken::new()),
    )
    .await
    .unwrap();
    (store, config, dir)
}
#[tokio::test]
async fn placements_are_immutable_idempotent_and_owner_bound() {
    let (store, _, _dir) = store().await;
    let a = object(PlacementId::random());
    let b = object(PlacementId::random());
    assert_ne!(a.placement_id, b.placement_id);
    store.put(a.clone()).await.unwrap();
    store.put(a.clone()).await.unwrap();
    assert_eq!(
        store.usage().await.unwrap().committed_bytes,
        a.framed_size()
    );
    let mut changed = a.clone();
    changed.recipient = [4; 32];
    assert!(matches!(
        store.put(changed).await,
        Err(HostedStorageError::Conflict)
    ));
    assert_eq!(
        store.get_sealed(a.placement_id).await.unwrap(),
        Some(a.clone())
    );
    assert!(matches!(
        store
            .delete_for_owner(
                a.placement_id,
                AccountId::from_public_key(
                    libp2p::identity::Keypair::generate_ed25519()
                        .public()
                        .try_into_ed25519()
                        .unwrap()
                        .to_bytes()
                )
                .unwrap()
            )
            .await,
        Err(HostedStorageError::Conflict)
    ));
    assert!(
        store
            .delete_for_owner(a.placement_id, a.owner)
            .await
            .unwrap()
    );
    assert!(
        !store
            .delete_for_owner(a.placement_id, a.owner)
            .await
            .unwrap()
    );
    assert_eq!(store.usage().await.unwrap().committed_bytes, 0);
}
#[tokio::test]
async fn reopen_reconciles_actual_bytes_and_interrupted_temp_and_rejects_corruption() {
    let (store, config, dir) = store().await;
    let a = object(PlacementId::random());
    store.put(a.clone()).await.unwrap();
    let path = object_path(store.root(), a.placement_id);
    let tmp = path.with_extension(format!("tmp.{}", uuid::Uuid::new_v4()));
    fs::write(&tmp, b"partial").unwrap();
    assert!(
        HostedObjectStore::open(
            store.root().to_path_buf(),
            config.clone(),
            WorkerSet::new(CancellationToken::new())
        )
        .await
        .is_err()
    );
    drop(store);
    let reopened = HostedObjectStore::open(
        dir.path().join("hosted"),
        config.clone(),
        WorkerSet::new(CancellationToken::new()),
    )
    .await
    .unwrap();
    assert!(!tmp.exists());
    assert_eq!(
        reopened.usage().await.unwrap().committed_bytes,
        a.framed_size()
    );
    let mut bytes = fs::read(&path).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(&path, &bytes).unwrap();
    assert!(matches!(
        reopened.get_sealed(a.placement_id).await,
        Err(HostedStorageError::InvalidObject(_))
    ));
    drop(reopened);
    // Startup reconciliation must stay resilient to a single bit-rotted .hosted file so the node
    // can boot, report InvalidObject on read/audit, and allow authorized owner deletion to clean it.
    let resilient = HostedObjectStore::open(
        dir.path().join("hosted"),
        config,
        WorkerSet::new(CancellationToken::new()),
    )
    .await
    .unwrap();
    assert_eq!(resilient.usage().await.unwrap().object_count, 1);
    assert!(matches!(
        resilient.get_sealed(a.placement_id).await,
        Err(HostedStorageError::InvalidObject(_))
    ));
    assert!(
        resilient
            .delete_for_owner(a.placement_id, a.owner)
            .await
            .unwrap()
    );
    assert_eq!(resilient.usage().await.unwrap().object_count, 0);
    assert_eq!(resilient.usage().await.unwrap().committed_bytes, 0);
}

#[tokio::test]
async fn test_host_disk_full_rejection_and_temp_cleanup() {
    let (store, _config, _dir) = store().await;
    let obj = object(PlacementId::random());
    let expected_path = object_path(store.root(), obj.placement_id);

    let observed_tmp = Arc::new(std::sync::Mutex::new(None));
    let observed_tmp_clone = observed_tmp.clone();

    // Simulate write failure mid-stream: simulate ENOSPC / StorageFull error
    store.set_before_publish(move |tmp_path| {
        assert!(tmp_path.exists(), "Temp file must exist before publish");
        *observed_tmp_clone.lock().unwrap() = Some(tmp_path.to_path_buf());
        Err(std::io::Error::new(
            std::io::ErrorKind::StorageFull,
            "Simulated ENOSPC: disk full",
        ))
    });

    // Attempting to put the object must fail with Io(StorageFull)
    let result = store.put(obj.clone()).await;
    assert!(result.is_err(), "Store.put must fail when disk is full");
    match result.unwrap_err() {
        HostedStorageError::Io(e) => {
            assert_eq!(e.kind(), std::io::ErrorKind::StorageFull);
        }
        other => panic!(
            "Expected HostedStorageError::Io(StorageFull), got {:?}",
            other
        ),
    }

    // Verify that TempFile guard dropped and cleanly removed the .tmp file
    let tmp = observed_tmp
        .lock()
        .unwrap()
        .take()
        .expect("Temp file path was captured");
    assert!(
        !tmp.exists(),
        "Temp file must be cleaned up on drop after write failure"
    );

    // Verify that target object was NOT published to disk
    assert!(
        !expected_path.exists(),
        "Object must not be published on error"
    );

    // Verify zero inventory committed bytes
    assert_eq!(store.usage().await.unwrap().committed_bytes, 0);
}
#[tokio::test]
async fn forged_audit_root_with_valid_checksum_fails_read_and_reopen() {
    let (store, config, dir) = store().await;
    let object = object(PlacementId::random());
    store.put(object.clone()).await.unwrap();
    let path = object_path(store.root(), object.placement_id);
    let mut frame = fs::read(&path).unwrap();
    frame[146] ^= 1;
    let mut checksum = Sha256::new();
    checksum.update(&frame[..CHECKSUM_OFFSET]);
    checksum.update(&frame[HEADER_BYTES..]);
    frame[CHECKSUM_OFFSET..HEADER_BYTES].copy_from_slice(&checksum.finalize());
    fs::write(path, frame).unwrap();
    assert!(matches!(
        store.get_sealed(object.placement_id).await,
        Err(HostedStorageError::InvalidObject(
            "sealed audit root mismatch"
        ))
    ));
    drop(store);
    let reopened = HostedObjectStore::open(
        dir.path().join("hosted"),
        config,
        WorkerSet::new(CancellationToken::new()),
    )
    .await
    .unwrap();
    assert!(matches!(
        reopened.get_sealed(object.placement_id).await,
        Err(HostedStorageError::InvalidObject(
            "sealed audit root mismatch"
        ))
    ));
}
#[tokio::test]
async fn encrypted_disk_inventory_restart_delete_and_quota_include_outer_overhead() {
    let dir = tempfile::tempdir().unwrap();
    let config = Arc::new(
        RuntimeConfig::new(BackditConfig::default(), &dir.path().join("config.toml")).unwrap(),
    );
    let root = dir.path().join("hosted");
    let workers = WorkerSet::new(CancellationToken::new());
    let store = HostedObjectStore::open(root.clone(), config.clone(), workers.clone())
        .await
        .unwrap();
    let a = object(PlacementId::random());
    let size = a.framed_size() + super::super::outer::OVERHEAD as u64;
    store.put(a.clone()).await.unwrap();
    store.put(a.clone()).await.unwrap();
    let path = object_path(&root, a.placement_id);
    assert_eq!(fs::metadata(&path).unwrap().len(), size);
    assert!(fs::read(&path).unwrap().starts_with(b"BKDTOUTR"));
    assert_eq!(store.usage().await.unwrap().committed_bytes, size);
    let usable = store.usage().await.unwrap().usable_bytes;
    store.inner.inventory.lock().unwrap().bytes = usable - size + 1;
    assert!(matches!(
        store.put(object(PlacementId::random())).await,
        Err(HostedStorageError::QuotaExceeded)
    ));
    workers
        .drain(std::time::Duration::from_secs(10))
        .await
        .unwrap();
    drop(store);
    let reopened = HostedObjectStore::open(root, config, WorkerSet::new(CancellationToken::new()))
        .await
        .unwrap();
    assert_eq!(reopened.usage().await.unwrap().committed_bytes, size);
    assert_eq!(
        reopened.get_sealed(a.placement_id).await.unwrap(),
        Some(a.clone())
    );
    reopened
        .delete_for_owner(a.placement_id, a.owner)
        .await
        .unwrap();
    assert_eq!(reopened.usage().await.unwrap().committed_bytes, 0);
}

#[test]
fn bounds_versions_and_reserve_fail_closed() {
    let a = object(PlacementId::random());
    let bytes = a.encode().unwrap();
    for cut in [0, 8, HEADER_BYTES - 1, bytes.len() - 1] {
        assert!(SealedHostedObject::decode(&bytes[..cut]).is_err());
    }
    let mut future = bytes.clone();
    future[9] = 99;
    let mut future_checksum = Sha256::new();
    future_checksum.update(&future[..CHECKSUM_OFFSET]);
    future_checksum.update(&future[HEADER_BYTES..]);
    future[CHECKSUM_OFFSET..HEADER_BYTES].copy_from_slice(&future_checksum.finalize());
    assert!(matches!(
        SealedHostedObject::decode(&future),
        Err(HostedStorageError::UnsupportedVersion(99))
    ));
    // A checksummed v1 frame has no sealed-block commitment and is not adopted.
    let mut old = bytes.clone();
    old.drain(146..178);
    old[8..10].copy_from_slice(&1u16.to_be_bytes());
    let mut checksum = Sha256::new();
    checksum.update(&old[..146]);
    checksum.update(&old[178..]);
    old[146..178].copy_from_slice(&checksum.finalize());
    assert!(matches!(
        SealedHostedObject::decode(&old),
        Err(HostedStorageError::UnsupportedVersion(1))
    ));
    let mut huge = bytes;
    huge[106..114].copy_from_slice(&u64::MAX.to_be_bytes());
    assert!(SealedHostedObject::decode(&huge).is_err());
    let status = HostedUsage {
        committed_bytes: 80,
        object_count: 1,
        offered_bytes: 100,
        reserve_bytes: 20,
        usable_bytes: 80,
        available_bytes: 0,
        physical_available_bytes: u64::MAX,
    };
    assert!(matches!(
        check_admission(&status, 1, u64::MAX),
        Err(HostedStorageError::QuotaExceeded)
    ));
    let status = HostedUsage {
        committed_bytes: 0,
        available_bytes: 80,
        ..status
    };
    assert!(check_admission(&status, 80, DISK_FLOOR + 80).is_ok());
    assert!(matches!(
        check_admission(&status, 80, DISK_FLOOR + 79),
        Err(HostedStorageError::DiskFull)
    ));
}
#[tokio::test]
async fn concurrent_final_capacity_admission_reserves_full_framed_bytes() {
    let (store, _, _dir) = store().await;
    let a = object(PlacementId::random());
    let b = object(PlacementId::random());
    // Model a nearly full inventory without allocating the offered GiB.
    let usable = store.usage().await.unwrap().usable_bytes;
    store.inner.inventory.lock().unwrap().bytes = usable - a.framed_size();
    let (one, two) = tokio::join!(store.put(a), store.put(b));
    assert_eq!(usize::from(one.is_ok()) + usize::from(two.is_ok()), 1);
    let failed = one.err().or_else(|| two.err()).unwrap();
    assert!(matches!(failed, HostedStorageError::QuotaExceeded));
    let usage = store.usage().await.unwrap();
    assert_eq!(usage.committed_bytes, usable);
    assert_eq!(usage.object_count, 1);
}
#[tokio::test]
async fn live_quota_reduction_retains_data_and_concurrent_retries_charge_once() {
    let (store, config, _dir) = store().await;
    let a = object(PlacementId::random());
    let (one, two) = tokio::join!(store.put(a.clone()), store.put(a.clone()));
    one.unwrap();
    two.unwrap();
    config
        .update(|c| {
            c.storage.max_capacity_gb = 1;
            Ok(())
        })
        .unwrap();
    let offered = store.usage().await.unwrap();
    assert_eq!(offered.offered_bytes, 1024 * 1024 * 1024);
    assert_eq!(offered.reserve_bytes, offered.offered_bytes / 5);
    // Model existing committed physical objects above the reduced quota
    // without allocating a gigabyte in a unit fixture.
    store.inner.inventory.lock().unwrap().bytes = offered.usable_bytes + 1;
    assert!(matches!(
        store.put(object(PlacementId::random())).await,
        Err(HostedStorageError::QuotaExceeded)
    ));
    store.put(a.clone()).await.unwrap();
    assert_eq!(store.get_sealed(a.placement_id).await.unwrap(), Some(a));
    assert_eq!(store.usage().await.unwrap().object_count, 1);
}

#[tokio::test]
async fn capsule_store_and_get_roundtrip() {
    let (store, _, _dir) = store().await;
    let account = crate::account::AccountKeys::from_mnemonic(
        &bip39::Mnemonic::parse(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        )
        .unwrap(),
    )
    .unwrap();
    let locator = crate::recovery::capsule::compute_capsule_locator(&account);
    let capsule = RecoveryCapsule::seal(
        &crate::recovery::capsule::RecoveryCapsulePayload::empty(),
        &account,
        1,
    )
    .unwrap();

    store.store_capsule(locator, capsule.clone()).await.unwrap();

    // Fast header read
    let header = store
        .get_capsule_header(account.account_id(), &locator)
        .await
        .unwrap();
    assert_eq!(header, Some(capsule.header.clone()));

    // Full capsule read
    let retrieved = store
        .get_capsule(account.account_id(), &locator)
        .await
        .unwrap();
    assert_eq!(retrieved, Some(capsule));
}

#[tokio::test]
async fn capsule_inplace_supersession_monotonicity() {
    let (store, _, _dir) = store().await;
    let account = crate::account::AccountKeys::from_mnemonic(
        &bip39::Mnemonic::parse(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        )
        .unwrap(),
    )
    .unwrap();
    let locator = crate::recovery::capsule::compute_capsule_locator(&account);

    let cap10 = RecoveryCapsule::seal(
        &crate::recovery::capsule::RecoveryCapsulePayload::empty(),
        &account,
        10,
    )
    .unwrap();
    store.store_capsule(locator, cap10).await.unwrap();

    // Equal sequence must be rejected
    let cap10_dup = RecoveryCapsule::seal(
        &crate::recovery::capsule::RecoveryCapsulePayload::empty(),
        &account,
        10,
    )
    .unwrap();
    let err = store.store_capsule(locator, cap10_dup).await.unwrap_err();
    assert!(matches!(
        err,
        HostedStorageError::StaleSequence {
            incoming: 10,
            stored: 10
        }
    ));

    // Stale sequence must be rejected
    let cap5 = RecoveryCapsule::seal(
        &crate::recovery::capsule::RecoveryCapsulePayload::empty(),
        &account,
        5,
    )
    .unwrap();
    let err = store.store_capsule(locator, cap5).await.unwrap_err();
    assert!(matches!(
        err,
        HostedStorageError::StaleSequence {
            incoming: 5,
            stored: 10
        }
    ));

    // Monotonic higher sequence supersedes in-place
    let cap20 = RecoveryCapsule::seal(
        &crate::recovery::capsule::RecoveryCapsulePayload::empty(),
        &account,
        20,
    )
    .unwrap();
    store.store_capsule(locator, cap20.clone()).await.unwrap();

    let header = store
        .get_capsule_header(account.account_id(), &locator)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(header.sequence, 20);
    let full = store
        .get_capsule(account.account_id(), &locator)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(full, cap20);
}

#[tokio::test]
async fn capsule_tampered_signature_rejected() {
    let (store, _, _dir) = store().await;
    let account = crate::account::AccountKeys::from_mnemonic(
        &bip39::Mnemonic::parse(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        )
        .unwrap(),
    )
    .unwrap();
    let locator = crate::recovery::capsule::compute_capsule_locator(&account);
    let mut capsule = RecoveryCapsule::seal(
        &crate::recovery::capsule::RecoveryCapsulePayload::empty(),
        &account,
        1,
    )
    .unwrap();

    // Corrupt signature
    capsule.header.signature[0] ^= 0xff;
    let err = store.store_capsule(locator, capsule).await.unwrap_err();
    assert!(matches!(err, HostedStorageError::InvalidCapsule(_)));
}

#[tokio::test]
async fn capsule_cross_owner_locator_isolation_and_zero_ciphertext_rejection() {
    let (store, _, _dir) = store().await;
    let account_a = crate::account::AccountKeys::from_mnemonic(
        &bip39::Mnemonic::parse(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        )
        .unwrap(),
    )
    .unwrap();
    let account_b = crate::account::AccountKeys::from_mnemonic(
        &bip39::Mnemonic::parse(
            "legal winner thank year wave sausage worth useful legal winner thank yellow",
        )
        .unwrap(),
    )
    .unwrap();
    let locator = crate::recovery::capsule::compute_capsule_locator(&account_a);

    let cap_a = RecoveryCapsule::seal(
        &crate::recovery::capsule::RecoveryCapsulePayload::empty(),
        &account_a,
        1,
    )
    .unwrap();
    store.store_capsule(locator, cap_a.clone()).await.unwrap();

    // Account B storing a capsule at Account A's locator must stay isolated in B's namespace
    // and never block or overwrite Account A's capsule (F-02).
    let cap_b = RecoveryCapsule::seal(
        &crate::recovery::capsule::RecoveryCapsulePayload::empty(),
        &account_b,
        2,
    )
    .unwrap();
    store.store_capsule(locator, cap_b.clone()).await.unwrap();
    assert_eq!(
        store
            .get_capsule(account_a.account_id(), &locator)
            .await
            .unwrap(),
        Some(cap_a.clone())
    );
    assert_eq!(
        store
            .get_capsule(account_b.account_id(), &locator)
            .await
            .unwrap(),
        Some(cap_b)
    );

    // Zero-ciphertext (header-only) capsule must be rejected at decode and storage ingestion.
    let mut empty_cap = cap_a;
    empty_cap.ciphertext.clear();
    empty_cap.header.ciphertext_len = 0;
    empty_cap.header.ciphertext_hash = *blake3::hash(&[]).as_bytes();
    let err = store.store_capsule(locator, empty_cap).await.unwrap_err();
    assert!(matches!(err, HostedStorageError::InvalidCapsule(_)));
}

#[tokio::test]
async fn version_header_bitrot_in_bytes_8_9_survives_reconcile_and_owner_delete() {
    use std::time::Duration;
    for encrypted in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("hosted");
        let mut c = BackditConfig::default();
        c.storage.max_capacity_gb = 1;
        c.storage.host_store_encryption = encrypted;
        let cfg = Arc::new(
            crate::runtime_config::RuntimeConfig::new(c, &dir.path().join("config.toml")).unwrap(),
        );
        let workers = WorkerSet::new(CancellationToken::new());
        let store = HostedObjectStore::open(root.clone(), cfg.clone(), workers.clone())
            .await
            .unwrap();
        let id = PlacementId::random();
        let obj = object(id);
        let owner = obj.owner();
        store.put(obj).await.unwrap();
        drop(store);

        // Flip bit in byte 9 (VERSION field) of the persisted .hosted file.
        let path = object_path(&root, id);
        let mut raw = fs::read(&path).unwrap();
        raw[9] ^= 0x04;
        fs::write(&path, &raw).unwrap();

        // Startup reconciliation must not brick on version-byte bit-rot.
        let reopened = HostedObjectStore::open(root.clone(), cfg, workers.clone())
            .await
            .unwrap();
        assert_eq!(reopened.usage().await.unwrap().object_count, 1);

        // Authorized owner delete must clean up the version-byte-corrupted object.
        assert!(reopened.delete_for_owner(id, owner).await.unwrap());
        assert_eq!(reopened.usage().await.unwrap().object_count, 0);
        assert_eq!(reopened.usage().await.unwrap().committed_bytes, 0);
        assert!(!path.exists());

        workers.shutdown(Duration::from_secs(5)).await.unwrap();
    }
}

#[tokio::test]
async fn reconcile_excludes_capsules_from_object_count_across_restart() {
    use std::time::Duration;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("hosted");
    let mut c = BackditConfig::default();
    c.storage.max_capacity_gb = 1;
    let cfg = Arc::new(
        crate::runtime_config::RuntimeConfig::new(c, &dir.path().join("config.toml")).unwrap(),
    );
    let workers = WorkerSet::new(CancellationToken::new());
    let store = HostedObjectStore::open(root.clone(), cfg.clone(), workers.clone())
        .await
        .unwrap();
    let account = crate::account::AccountKeys::from_mnemonic(
        &bip39::Mnemonic::parse(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        )
        .unwrap(),
    )
    .unwrap();
    let locator = crate::recovery::capsule::compute_capsule_locator(&account);
    let cap = RecoveryCapsule::seal(
        &crate::recovery::capsule::RecoveryCapsulePayload::empty(),
        &account,
        1,
    )
    .unwrap();
    store.store_capsule(locator, cap).await.unwrap();
    let usage_before = store.usage().await.unwrap();
    assert_eq!(usage_before.object_count, 0);
    assert!(usage_before.committed_bytes > 0);
    drop(store);

    let reopened = HostedObjectStore::open(root, cfg, workers.clone())
        .await
        .unwrap();
    let usage_after = reopened.usage().await.unwrap();
    assert_eq!(usage_after.object_count, 0);
    assert_eq!(usage_after.committed_bytes, usage_before.committed_bytes);

    workers.shutdown(Duration::from_secs(5)).await.unwrap();
}

#[tokio::test]
async fn delete_for_owner_rejects_symlinked_bucket_even_for_corrupt_object() {
    use std::time::Duration;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("hosted");
    let outside = dir.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    let mut c = BackditConfig::default();
    c.storage.max_capacity_gb = 1;
    let cfg = Arc::new(
        crate::runtime_config::RuntimeConfig::new(c, &dir.path().join("config.toml")).unwrap(),
    );
    let workers = WorkerSet::new(CancellationToken::new());
    let store = HostedObjectStore::open(root.clone(), cfg, workers.clone())
        .await
        .unwrap();

    let id = PlacementId::random();
    let obj = object(id);
    let owner = obj.owner();
    let path = object_path(&root, id);
    let bucket = path.parent().unwrap();
    let victim = outside.join(path.file_name().unwrap());
    fs::write(&victim, b"corrupt-non-hosted-bytes").unwrap();

    #[cfg(unix)]
    let link_res = std::os::unix::fs::symlink(&outside, bucket);
    #[cfg(windows)]
    let link_res = std::os::windows::fs::symlink_dir(&outside, bucket);

    if link_res.is_ok() {
        let err = store.delete_for_owner(id, owner).await.unwrap_err();
        assert!(matches!(err, HostedStorageError::InvalidObject(_)));
        assert!(
            victim.exists(),
            "symlinked bucket target must not be unlinked"
        );
    }

    workers.shutdown(Duration::from_secs(5)).await.unwrap();
}

#[tokio::test]
async fn store_capsule_supersession_succeeds_on_nearly_full_host_when_net_growth_is_zero() {
    use std::time::Duration;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("hosted");
    let mut c = BackditConfig::default();
    c.storage.max_capacity_gb = 1;
    let cfg = Arc::new(
        crate::runtime_config::RuntimeConfig::new(c, &dir.path().join("config.toml")).unwrap(),
    );
    let workers = WorkerSet::new(CancellationToken::new());
    let store = HostedObjectStore::open(root, cfg, workers.clone())
        .await
        .unwrap();
    let account = crate::account::AccountKeys::from_mnemonic(
        &bip39::Mnemonic::parse(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        )
        .unwrap(),
    )
    .unwrap();
    let locator = crate::recovery::capsule::compute_capsule_locator(&account);
    let cap1 = RecoveryCapsule::seal(
        &crate::recovery::capsule::RecoveryCapsulePayload::empty(),
        &account,
        1,
    )
    .unwrap();
    store.store_capsule(locator, cap1).await.unwrap();

    // Simulate a completely full host (remaining available_bytes == 0).
    {
        let mut inv = store.inner.inventory.lock().unwrap();
        inv.bytes = store.inner.config.active().storage.usable_capacity_bytes();
    }
    let cap2 = RecoveryCapsule::seal(
        &crate::recovery::capsule::RecoveryCapsulePayload::empty(),
        &account,
        2,
    )
    .unwrap();
    store
        .store_capsule(locator, cap2)
        .await
        .expect("equal-size capsule supersession must succeed even when usable quota is full");

    workers.shutdown(Duration::from_secs(5)).await.unwrap();
}
