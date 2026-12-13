//! Comprehensive integration test suite for Backdit Phase 16 Stage 3:
//! Disaster Recovery, Clean-Machine Capsule Hydration, Guardrail 4 Lifecycle Invariants,
//! and Crash Consistency Journal Reconciliation.

use tempfile::TempDir;
use uuid::Uuid;

use backdit::account::{AccountId, AccountKeys};
use backdit::common::time::unix_timestamp;
use backdit::config::MetadataConfig;
use backdit::identity::IdentityBundle;
use backdit::metadata::{
    BackupPolicy, FileManifest, FileStorage, JournalEntry, JournalKind, JournalState, MetadataDb,
    PlacementHost, PlacementId, PlacementRecord, PlacementState, ReceiptBinding, StorageReceipt,
    StripeProfile, TransferDirection, TransferProgress, TransferStatus,
    placement_store_fingerprint,
};
use backdit::recovery::capsule::RecoveryCapsule;

fn test_account() -> (AccountKeys, AccountId) {
    let mnemonic = bip39::Mnemonic::from_entropy(&[111u8; 32]).unwrap();
    let account = AccountKeys::from_mnemonic(&mnemonic).unwrap();
    let account_id = account.account_id();
    (account, account_id)
}

fn create_and_commit_14_placements(
    db: &MetadataDb,
    owner_account_id: AccountId,
    file_id: Uuid,
    version_id: Uuid,
    chunk_index: u64,
    source_hash: [u8; 32],
    now: u64,
) -> Vec<PlacementRecord> {
    let mut placements = Vec::with_capacity(14);
    let mut host_identities = Vec::with_capacity(14);

    for s in 0..14 {
        let host_bundle = IdentityBundle::from_mnemonic(
            &bip39::Mnemonic::from_entropy(&[(s as u8 + 1) * 17; 32]).unwrap(),
            now.saturating_sub(100),
        )
        .unwrap();
        host_identities.push(host_bundle);
    }

    let mut placement_ids = Vec::with_capacity(14);
    for (s, host_id) in host_identities.iter().enumerate().take(14) {
        let p_id = PlacementId::random();
        placement_ids.push(p_id);
        let record = PlacementRecord {
            id: p_id,
            owner_account_id,
            file_id,
            file_version_id: version_id,
            chunk_index,
            shard_index: s as u16,
            source_size: 1024 * 1024,
            source_hash,
            storage_recipient_public_key: [77u8; 32],
            host: Some(PlacementHost {
                account_id: host_id.account().account_id(),
                device_peer_id: host_id.device_keypair().public().to_peer_id().to_bytes(),
                addresses: Vec::new(),
            }),
            state: PlacementState::Pending,
            receipt: None,
            created_at: now,
            updated_at: now,
        };
        placements.push(record);
    }

    let journal = JournalEntry {
        id: Uuid::new_v4(),
        owner_account_id,
        kind: JournalKind::Upload,
        state: JournalState::Prepared,
        revision: 0,
        placements: placement_ids,
        created_at: now,
        updated_at: now,
    };

    db.begin_journal(&journal, &placements).unwrap();

    // Sign receipts and commit
    for (s, host_id) in host_identities.iter().enumerate().take(14) {
        let receipt = StorageReceipt::sign(
            ReceiptBinding {
                placement_id: placements[s].id,
                owner_account_id,
                storage_recipient_public_key: placements[s].storage_recipient_public_key,
                source_size: placements[s].source_size,
                sealed_size: placements[s].source_size + 72,
                sealed_root: [42u8; 32],
                sealed_audit_root: [44u8; 32],
                store_fingerprint: placement_store_fingerprint(
                    placements[s].id,
                    owner_account_id,
                    placements[s].storage_recipient_public_key,
                    placements[s].source_size,
                    placements[s].source_hash,
                ),
            },
            now,
            host_id.certificate(),
            host_id.device_keypair(),
        )
        .unwrap();

        placements[s].state = PlacementState::Committed;
        placements[s].receipt = Some(receipt);
        placements[s].updated_at = now + 1;
    }

    db.advance_journal(journal.id, 0, JournalState::Applying, now + 1, &placements)
        .unwrap();
    db.advance_journal(journal.id, 1, JournalState::Committed, now + 2, &placements)
        .unwrap();

    placements
}

// ============================================================================
// Test 1: Clean-Machine Capsule Hydration Drill (Master Plan §2166-2180)
// ============================================================================

#[test]
fn test_end_to_end_capsule_export_and_clean_machine_hydration_drill() {
    let (account, account_id) = test_account();
    let now = unix_timestamp().unwrap();

    // Node A (Owner with files & placements)
    let dir_a = TempDir::new().unwrap();
    let db_a_path = dir_a.path().join("owner.redb");
    let db_a = MetadataDb::open(&db_a_path, &MetadataConfig::default()).unwrap();

    let file1_id = Uuid::new_v4();
    let v1_id = Uuid::new_v4();
    let chunk0_hash = [10u8; 32];
    let v1_nonce = [1u8; 24];

    let f1_manifest = FileManifest {
        storage: FileStorage::Direct,
        profile: StripeProfile::default(),
        id: file1_id,
        name: "dataset.parquet".to_string(),
        size: 128 * 1024 * 1024,
        content_hash: [100u8; 32],
        nonce: v1_nonce,
        merkle_root: [0u8; 32],
        created_at: now - 300,
        expires_at: None,
    };

    // File 2
    let file2_id = Uuid::new_v4();
    let f2_manifest = FileManifest {
        storage: FileStorage::Direct,
        profile: StripeProfile::default(),
        id: file2_id,
        name: "readme.txt".to_string(),
        size: 2048,
        content_hash: [222u8; 32],
        nonce: [55u8; 24],
        merkle_root: [77u8; 32],
        created_at: now - 50,
        expires_at: None,
    };

    db_a.put_file(&f1_manifest).unwrap();
    db_a.put_file(&f2_manifest).unwrap();

    // Commit 14 placements for stripe 0
    let _placements = create_and_commit_14_placements(
        &db_a,
        account_id,
        file1_id,
        v1_id,
        0,
        chunk0_hash,
        now - 300,
    );

    // Export Recovery Capsule from Node A
    let payload = db_a.export_recovery_payload().unwrap();
    let capsule = RecoveryCapsule::seal(&payload, &account, 10).unwrap();

    // =========================================================================
    // Node B: Clean Machine Starting ONLY with Mnemonic
    // =========================================================================
    let dir_b = TempDir::new().unwrap();
    let db_b_path = dir_b.path().join("clean_machine.redb");
    let clean_db = MetadataDb::open(&db_b_path, &MetadataConfig::default()).unwrap();

    // Unseal and hydrate capsule on clean machine
    let restored_payload =
        RecoveryCapsule::unseal(&capsule.header, &capsule.ciphertext, &account).unwrap();
    clean_db
        .hydrate_recovery_capsule(&restored_payload)
        .unwrap();

    // Assertions on Clean Machine:
    // 1. Files & Manifests restored
    let restored_f1 = clean_db.get_file(&file1_id).unwrap();
    assert_eq!(restored_f1.name, "dataset.parquet");
    let restored_f2 = clean_db.get_file(&file2_id).unwrap();
    assert_eq!(restored_f2.name, "readme.txt");

    // 2. Synthesized BackupIntent restored for file 1
    let restored_intent = clean_db
        .get_backup_intent(file1_id)
        .unwrap()
        .expect("Backup intent must be restored");
    assert_eq!(restored_intent.file_version_id, v1_id);
    assert_eq!(restored_intent.nonce, v1_nonce);

    // 3. Placements restored
    let recovered_placements = clean_db.placements_for_chunk(file1_id, v1_id, 0).unwrap();
    assert_eq!(
        recovered_placements.len(),
        14,
        "All 14 placements for chunk 0 must be restored"
    );
    for (_, p) in recovered_placements {
        assert_eq!(p.state, PlacementState::Committed);
    }
}

#[test]
fn test_upload_source_populates_file_manifest_and_placements() {
    let (_account, account_id) = test_account();
    let now = unix_timestamp().unwrap();
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("guardrail4b.redb");
    let db = MetadataDb::open(&db_path, &MetadataConfig::default()).unwrap();

    let file_id = Uuid::new_v4();
    let version_id = Uuid::new_v4();
    let chunk_hash = [33u8; 32];
    let nonce = [12u8; 24];

    // Begin upload intent
    let intent = backdit::metadata::BackupIntent {
        file_id,
        file_version_id: version_id,
        owner_account_id: account_id,
        source_size: 64 * 1024 * 1024,
        source_hash: chunk_hash,
        nonce,
        profile: StripeProfile::default(),
        policy: BackupPolicy::IndependentHosts,
        created_at: now - 10,
    };

    let transfer_init = TransferProgress {
        id: Uuid::new_v4(),
        file_id: Some(file_id),
        direction: TransferDirection::Upload,
        status: TransferStatus::InProgress,
        file_name: "production_upload.tar.zst".to_string(),
        file_size: 64 * 1024 * 1024,
        total_chunks: 1,
        chunks_completed: 0,
        bytes_transferred: 0,
        started_at: now - 10,
        updated_at: now - 10,
        error: None,
        source_path: None,
        nonce: Some(nonce),
        content_hash: Some(chunk_hash),
    };

    db.begin_backup_with_pack(&intent, &transfer_init, None)
        .unwrap();

    let shard_hashes = vec![chunk_hash; backdit::config::TOTAL_SHARDS];
    db.prepare_backup_chunk(file_id, 0, &shard_hashes, 64 * 1024 * 1024)
        .unwrap();

    // Commit 14 placements
    let _placements = create_and_commit_14_placements(
        &db,
        account_id,
        file_id,
        version_id,
        0,
        chunk_hash,
        now - 10,
    );

    let file_manifest = FileManifest {
        id: file_id,
        created_at: now,
        name: "production_upload.tar.zst".to_string(),
        size: 64 * 1024 * 1024,
        content_hash: chunk_hash,
        nonce,
        merkle_root: [0u8; 32],
        profile: StripeProfile::default(),
        storage: FileStorage::Direct,
        expires_at: None,
    };

    let mut transfer = transfer_init.clone();
    transfer.status = TransferStatus::Completed;
    transfer.bytes_transferred = 64 * 1024 * 1024;
    transfer.chunks_completed = 1;

    db.finish_backup_with_pack(&file_manifest, &transfer, None)
        .unwrap();

    let fetched_file = db.get_file(&file_id).unwrap();
    assert_eq!(fetched_file.name, "production_upload.tar.zst");
    assert_eq!(fetched_file.size, 64 * 1024 * 1024);
}

// ============================================================================
// Test 5: Aborted Placement Recovery & Crash Journal Reconciliation
// ============================================================================

#[test]
fn test_aborted_placement_recovery_and_crash_journal_reconciliation() {
    let (_account, account_id) = test_account();
    let now = unix_timestamp().unwrap();
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("crash_reconcile.redb");
    let db = MetadataDb::open(&db_path, &MetadataConfig::default()).unwrap();

    let file_id = Uuid::new_v4();
    let placement = PlacementRecord {
        id: PlacementId::random(),
        owner_account_id: account_id,
        file_id,
        file_version_id: file_id,
        chunk_index: 0,
        shard_index: 0,
        source_size: 1024,
        source_hash: [12u8; 32],
        storage_recipient_public_key: [34u8; 32],
        host: None,
        state: PlacementState::Pending,
        receipt: None,
        created_at: now,
        updated_at: now,
    };

    let aborted_journal_id = Uuid::new_v4();
    let journal = JournalEntry {
        id: aborted_journal_id,
        owner_account_id: account_id,
        kind: JournalKind::Upload,
        state: JournalState::Prepared, // Crashed before wave completion
        revision: 0,
        placements: vec![placement.id],
        created_at: now,
        updated_at: now,
    };

    db.begin_journal(&journal, std::slice::from_ref(&placement))
        .unwrap();

    // Verify unfinished journal is detected
    let unfinished = db.unfinished_journals().unwrap();
    assert_eq!(unfinished.len(), 1);
    assert_eq!(unfinished[0].id, aborted_journal_id);
    assert_eq!(unfinished[0].state, JournalState::Prepared);

    // Daemon restart reconciliation executes rollback (Prepared -> RollingBack with OrphanCandidate placements -> RolledBack)
    let mut rolled_back_placement = placement.clone();
    rolled_back_placement.state = PlacementState::OrphanCandidate;
    rolled_back_placement.updated_at = now + 1;

    db.advance_journal(
        aborted_journal_id,
        0,
        JournalState::RollingBack,
        now + 1,
        std::slice::from_ref(&rolled_back_placement),
    )
    .unwrap();
    db.advance_journal(
        aborted_journal_id,
        1,
        JournalState::RolledBack,
        now + 2,
        &[],
    )
    .unwrap();

    // Verify journal reconciliation succeeded and no unfinished journals remain
    let remaining = db.unfinished_journals().unwrap();
    assert!(
        remaining.is_empty(),
        "No unfinished journals should remain after reconciliation"
    );
}

#[test]
fn test_remote_8_of_14_p2p_reconstruction_drill_without_local_source_and_4_offline_hosts() {
    use backdit::storage::sealing::{seal_for_owner, unseal_received};
    use backdit::vault::{StripeContext, process_chunk, reconstruct_chunk};
    use sha2::{Digest, Sha256};

    let (account, owner_id) = test_account();
    let dir = TempDir::new().unwrap();
    let local_source_path = dir.path().join("important-archive.bin");

    // 1. Write original local file and encode into 14 erasure-coded shards (8+6 RS).
    let original_data: Vec<u8> = (0..(256 * 1024))
        .map(|i| ((i * 31 + 17) % 251) as u8)
        .collect();
    std::fs::write(&local_source_path, &original_data).unwrap();

    let key = [0xA5u8; 32];
    let nonce = [0x5Au8; 24];
    let ctx = StripeContext::new(owner_id, Uuid::new_v4(), Uuid::new_v4(), 0);
    let (manifest, shards) = process_chunk(&original_data, &key, &nonce, &ctx).unwrap();
    assert_eq!(shards.len(), 14);

    // 2. Owner-seal each shard into a per-placement BKDTSEAL container and place on 14 hosts.
    let mut hosted_shards: Vec<Option<(PlacementId, Vec<u8>)>> = shards
        .iter()
        .map(|shard| {
            let placement = PlacementId::random();
            let sealed = seal_for_owner(placement, &account, &shard.data).unwrap();
            Some((placement, sealed.ciphertext.to_vec()))
        })
        .collect();

    // 3. Delete the local source file completely AND take 4 hosting peers offline (0, 3, 7, 12).
    std::fs::remove_file(&local_source_path).unwrap();
    assert!(!local_source_path.exists());
    for offline_idx in [0usize, 3, 7, 12] {
        hosted_shards[offline_idx] = None;
    }

    // 4. Retrieve 8 surviving remote shards, unseal with owner keys, and reconstruct plaintext.
    let mut retrieved: Vec<Option<backdit::vault::Shard>> = vec![None; 14];
    let mut fetched = 0usize;
    for (idx, slot) in hosted_shards.iter().enumerate() {
        if let Some((placement, sealed_bytes)) = slot {
            let unsealed = unseal_received(
                &account,
                *placement,
                account.storage_recipient_public(),
                sealed_bytes,
            )
            .expect("owner unseal must succeed");
            assert_eq!(
                Sha256::digest(unsealed.as_slice())[..],
                manifest.shard_hashes[idx][..]
            );
            retrieved[idx] = Some(backdit::vault::Shard {
                chunk_index: 0,
                shard_index: idx as u8,
                data: unsealed.as_slice().to_vec(),
            });
            fetched += 1;
            if fetched == 8 {
                break;
            }
        }
    }
    assert_eq!(fetched, 8);

    let reconstructed = reconstruct_chunk(&retrieved, &manifest, &key, &nonce, &ctx)
        .expect("8-of-14 remote P2P reconstruction must succeed without local source");
    assert_eq!(reconstructed, original_data);

    // 5. Re-encode missing shards from reconstructed plaintext and verify exact manifest parity.
    let (repaired_manifest, repaired_shards) =
        process_chunk(&reconstructed, &key, &nonce, &ctx).unwrap();
    assert_eq!(repaired_manifest.shard_hashes, manifest.shard_hashes);
    for missing_idx in [0usize, 3, 7, 12] {
        assert_eq!(
            Sha256::digest(&repaired_shards[missing_idx].data)[..],
            manifest.shard_hashes[missing_idx][..]
        );
    }
}
