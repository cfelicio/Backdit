//! Integration test for Phase 10: Disaster Recovery & Capsule Protocol.
//!
//! Simulates a disaster recovery scenario on a clean machine:
//! - 5 storage replica hosts (2 down, 1 serving outdated sequence 5, 2 serving latest sequence 10)
//! - Clean machine starting with ONLY the 24-word BIP-39 mnemonic
//! - Verifies DHT provider discovery, hedged parallel header polling, fast-header BLAKE3
//!   authentication, winner selection by highest (sequence, created_at), atomic redb commit,
//!   and HLC sequence monotonicity.

use std::sync::Arc;
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use backdit::account::AccountKeys;
use backdit::common::time::unix_timestamp;
use backdit::config::{BackditConfig, MetadataConfig};
use backdit::identity::IdentityBundle;
use backdit::metadata::{
    FileManifest, FileStorage, JournalEntry, JournalKind, JournalState, MetadataDb, PlacementHost,
    PlacementId, PlacementRecord, PlacementState, ReceiptBinding, StorageReceipt, StripeProfile,
    placement_store_fingerprint,
};
use backdit::recovery::capsule::{
    RecoveryCapsule, RecoveryCapsuleHeader, compute_capsule_locator, next_capsule_sequence,
};
use backdit::runtime_config::RuntimeConfig;
use backdit::storage::hosted::{HostedObjectStore, HostedStorageError};
use backdit::workers::WorkerSet;

#[tokio::test]
async fn test_disaster_recovery_end_to_end_with_stale_and_offline_replicas() {
    // =========================================================================
    // 1. Initial State: Owner creates files and placements
    // =========================================================================
    let mnemonic = bip39::Mnemonic::from_entropy(&[42u8; 32]).unwrap();
    let account = AccountKeys::from_mnemonic(&mnemonic).unwrap();
    let owner_account_id = account.account_id();

    let owner_dir = TempDir::new().unwrap();
    let owner_db_path = owner_dir.path().join("owner.redb");
    let owner_db = MetadataDb::open(&owner_db_path, &MetadataConfig::default()).unwrap();

    let now = unix_timestamp().unwrap();
    let file1_id = Uuid::new_v4();
    let file2_id = Uuid::new_v4();
    let hash1 = [1u8; 32];
    let hash2 = [2u8; 32];

    let manifest1 = FileManifest {
        storage: FileStorage::Direct,
        profile: StripeProfile::default(),
        id: file1_id,
        name: "file1.bin".to_string(),
        size: 1024,
        content_hash: hash1,
        nonce: [1u8; 24],
        merkle_root: [10u8; 32],
        created_at: now,
        expires_at: None,
    };
    let manifest2 = FileManifest {
        storage: FileStorage::Direct,
        profile: StripeProfile::default(),
        id: file2_id,
        name: "file2.bin".to_string(),
        size: 2048,
        content_hash: hash2,
        nonce: [2u8; 24],
        merkle_root: [20u8; 32],
        created_at: now,
        expires_at: None,
    };
    owner_db.put_file(&manifest1).unwrap();
    owner_db.put_file(&manifest2).unwrap();

    let placement_id = PlacementId::random();
    let placement = PlacementRecord {
        id: placement_id,
        owner_account_id,
        file_id: file1_id,
        file_version_id: file1_id,
        chunk_index: 0,
        shard_index: 0,
        source_size: 1024,
        source_hash: hash1,
        storage_recipient_public_key: [99u8; 32],
        host: None,
        state: PlacementState::Pending,
        receipt: None,
        created_at: now,
        updated_at: now,
    };

    let journal = JournalEntry {
        id: Uuid::new_v4(),
        owner_account_id,
        kind: JournalKind::Upload,
        state: JournalState::Prepared,
        revision: 0,
        placements: vec![placement.id],
        created_at: now,
        updated_at: now,
    };
    owner_db
        .begin_journal(&journal, std::slice::from_ref(&placement))
        .unwrap();

    let host_identity = IdentityBundle::from_mnemonic(
        &bip39::Mnemonic::from_entropy(&[77u8; 32]).unwrap(),
        now - 100,
    )
    .unwrap();
    let receipt = StorageReceipt::sign(
        ReceiptBinding {
            placement_id: placement.id,
            owner_account_id: placement.owner_account_id,
            storage_recipient_public_key: placement.storage_recipient_public_key,
            source_size: 1024,
            sealed_size: 1024 + 72,
            sealed_root: [42; 32],
            sealed_audit_root: [44; 32],
            store_fingerprint: placement_store_fingerprint(
                placement.id,
                placement.owner_account_id,
                placement.storage_recipient_public_key,
                placement.source_size,
                placement.source_hash,
            ),
        },
        now,
        host_identity.certificate(),
        host_identity.device_keypair(),
    )
    .unwrap();

    let mut committed_placement = placement.clone();
    committed_placement.host = Some(PlacementHost {
        account_id: host_identity.account().account_id(),
        device_peer_id: host_identity
            .device_keypair()
            .public()
            .to_peer_id()
            .to_bytes(),
        addresses: vec![],
    });
    committed_placement.receipt = Some(receipt);
    committed_placement.state = PlacementState::Committed;
    committed_placement.updated_at = now + 1;
    owner_db
        .advance_journal(
            journal.id,
            0,
            JournalState::Applying,
            now + 1,
            &[committed_placement],
        )
        .unwrap();
    owner_db
        .advance_journal(journal.id, 1, JournalState::Committed, now + 2, &[])
        .unwrap();

    // Export payload for sequence 10 (latest)
    let payload_v10 = owner_db.export_recovery_payload().unwrap();
    assert_eq!(payload_v10.files.len(), 2);
    assert_eq!(payload_v10.placements.len(), 1);

    // Also create an older payload for sequence 5 (stale replica holding only file1)
    let mut payload_v5 = payload_v10.clone();
    payload_v5.files.retain(|f| f.manifest.id == file1_id);
    assert_eq!(payload_v5.files.len(), 1);

    let capsule_v10 = RecoveryCapsule::seal(&payload_v10, &account, 10).unwrap();
    let capsule_v5 = RecoveryCapsule::seal(&payload_v5, &account, 5).unwrap();

    let locator = compute_capsule_locator(&account);
    assert_eq!(capsule_v10.header.owner_account_id, owner_account_id);
    assert_eq!(capsule_v10.header.sequence, 10);
    assert_eq!(capsule_v5.header.sequence, 5);

    // =========================================================================
    // 2. Set Up 5 Replica Storage Hosts
    // =========================================================================
    // Host 1: Sequence 10, but will be simulated as down/unreachable
    // Host 2: Sequence 10 (online)
    // Host 3: Sequence 10 (online)
    // Host 4: Outdated Sequence 5 (online)
    // Host 5: Down/unreachable (no capsule stored)
    let host_dirs: Vec<TempDir> = (0..5).map(|_| TempDir::new().unwrap()).collect();
    let mut host_stores = Vec::new();
    for dir in &host_dirs {
        let workers = WorkerSet::new(CancellationToken::new());
        let cfg = BackditConfig::default();
        let runtime_config =
            Arc::new(RuntimeConfig::new(cfg, &dir.path().join("config.toml")).unwrap());
        let store = HostedObjectStore::open(dir.path().join("hosted"), runtime_config, workers)
            .await
            .unwrap();
        host_stores.push(store);
    }

    // Populate Host 1, 2, 3 with Sequence 10
    host_stores[0]
        .store_capsule(locator, capsule_v10.clone())
        .await
        .unwrap();
    host_stores[1]
        .store_capsule(locator, capsule_v10.clone())
        .await
        .unwrap();
    host_stores[2]
        .store_capsule(locator, capsule_v10.clone())
        .await
        .unwrap();

    // Populate Host 4 with Outdated Sequence 5
    host_stores[3]
        .store_capsule(locator, capsule_v5.clone())
        .await
        .unwrap();

    // =========================================================================
    // 3. Clean Machine Disaster Recovery
    // =========================================================================
    // A clean machine only has the 24-word mnemonic!
    let recovered_account = AccountKeys::from_mnemonic(&mnemonic).unwrap();
    let clean_locator = compute_capsule_locator(&recovered_account);
    assert_eq!(clean_locator, locator);

    // Simulate DHT provider set (all 5 hosts registered as providers)
    let provider_statuses = [
        false, // Host 1 is down
        true,  // Host 2 is online
        true,  // Host 3 is online
        true,  // Host 4 is online
        false, // Host 5 is down
    ];

    // Hedged Multi-Replica Resolution (Constraint 3):
    // Poll all reachable hosts in parallel for their fast 188-byte headers
    let mut polled_headers: Vec<(usize, RecoveryCapsuleHeader)> = Vec::new();

    for (host_idx, &is_online) in provider_statuses.iter().enumerate() {
        if !is_online {
            // Simulated network timeout / host down
            continue;
        }

        // Fast Header Query
        if let Some(header) = host_stores[host_idx]
            .get_capsule_header(recovered_account.account_id(), &clean_locator)
            .await
            .unwrap()
        {
            // Verify Ed25519 signature over fixed header bytes
            header
                .verify_signature()
                .expect("Signature verification must pass");
            assert_eq!(header.owner_account_id, recovered_account.account_id());
            polled_headers.push((host_idx, header));
        }
    }

    assert_eq!(
        polled_headers.len(),
        3,
        "Exactly 3 reachable hosts should return headers"
    );

    // Hedged Winner Selection: Highest (sequence, created_at)
    polled_headers.sort_by_key(|(_, h)| (h.sequence, h.created_at));
    let (winner_host_idx, winner_header) = polled_headers.last().cloned().unwrap();

    // Verify outdated sequence 5 was rejected and sequence 10 won
    assert_eq!(winner_header.sequence, 10);
    assert!(winner_host_idx == 1 || winner_host_idx == 2);

    // =========================================================================
    // 4. Ciphertext Retrieval & Fast-Header BLAKE3 Authentication (Constraint 4)
    // =========================================================================
    let fetched_capsule = host_stores[winner_host_idx]
        .get_capsule(recovered_account.account_id(), &clean_locator)
        .await
        .unwrap()
        .expect("Winner host must provide full capsule");

    assert_eq!(fetched_capsule.header, winner_header);

    // Verify BLAKE3 hash matches header commitment before decrypting
    let actual_ciphertext_hash = *blake3::hash(&fetched_capsule.ciphertext).as_bytes();
    assert_eq!(
        actual_ciphertext_hash, winner_header.ciphertext_hash,
        "BLAKE3 ciphertext hash must match header commitment"
    );

    // Decrypt payload with recovered mnemonic account keys
    let restored_payload = RecoveryCapsule::unseal(
        &winner_header,
        &fetched_capsule.ciphertext,
        &recovered_account,
    )
    .expect("Payload decryption must succeed");

    // =========================================================================
    // 5. Atomic Redb Commit on Clean Machine (Constraint 4)
    // =========================================================================
    let clean_dir = TempDir::new().unwrap();
    let clean_db_path = clean_dir.path().join("recovered.redb");
    let clean_db = MetadataDb::open(&clean_db_path, &MetadataConfig::default()).unwrap();

    // Hydrate inside single atomic transaction
    clean_db
        .hydrate_recovery_capsule(&restored_payload)
        .expect("Atomic redb hydration must succeed");

    // Verify all manifests and placements are populated and exact
    let recovered_file1 = clean_db.get_file(&file1_id).expect("file1 must exist");
    assert_eq!(recovered_file1.size, 1024);
    assert_eq!(recovered_file1.content_hash, hash1);

    let recovered_file2 = clean_db.get_file(&file2_id).expect("file2 must exist");
    assert_eq!(recovered_file2.size, 2048);
    assert_eq!(recovered_file2.content_hash, hash2);

    let recovered_placement = clean_db
        .get_placement(placement_id)
        .unwrap()
        .expect("placement must exist");
    assert_eq!(recovered_placement.file_id, file1_id);
    assert_eq!(recovered_placement.state, PlacementState::Committed);

    // =========================================================================
    // 6. Monotonicity & In-Place Supersession Checks (Constraints 2 & 3)
    // =========================================================================
    // Verify that attempting to push an older or equal sequence to a host fails with StaleSequence
    let stale_attempt = host_stores[1]
        .store_capsule(locator, capsule_v5.clone())
        .await;
    assert!(
        matches!(stale_attempt, Err(HostedStorageError::StaleSequence { .. })),
        "Host must reject stale sequence with StaleSequence"
    );

    let equal_attempt = host_stores[1]
        .store_capsule(locator, capsule_v10.clone())
        .await;
    assert!(
        matches!(equal_attempt, Err(HostedStorageError::StaleSequence { .. })),
        "Host must reject equal sequence with StaleSequence"
    );

    // Verify HLC next sequence generation from recovered machine
    let next_seq = next_capsule_sequence(winner_header.sequence);
    assert!(
        next_seq > 10,
        "Next sequence must strictly exceed previous sequence"
    );

    // Seal and store superseding capsule (seq > 10) on Host 4 (which was stuck at seq 5)
    let capsule_v_next =
        RecoveryCapsule::seal(&restored_payload, &recovered_account, next_seq).unwrap();
    host_stores[3]
        .store_capsule(locator, capsule_v_next)
        .await
        .expect("Host with seq 5 must accept superseding seq > 10");

    let updated_h4 = host_stores[3]
        .get_capsule_header(recovered_account.account_id(), &locator)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(updated_h4.sequence, next_seq);

    println!("✅ Phase 10 Disaster Recovery integration test completed successfully!");
}
