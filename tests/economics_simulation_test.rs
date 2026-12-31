//! End-to-end integration simulation test for Phase 11: Bilateral GiB-hour economy.
//!
//! Verifies:
//! 1. Symmetric hosting (zero-sum, 0 balance change).
//! 2. Asymmetric hosting and zero-sum credit symmetry.
//! 3. Bootstrap debt cap (512 MiB per account) and t=0 brand new peer enforcement (Constraint 1).
//! 4. Reciprocal repayment: storing for a peer reduces unbacked debt and unlocks further uploads.
//! 5. Bootstrap pool limit (5% host usable capacity) enforcement (Constraint 1).
//! 6. Recovery Capsule admission bypassing bootstrap debt cap (Constraint 4).
//! 7. State-transition guarded byte accounting on placement lifecycle (Constraint 3).
//! 8. Pre-mutation piecewise storage-time accrual (Constraint 2).
//! 9. Atomic disaster recovery capsule hydration restoring ledger baseline (Constraint 5).

use std::path::PathBuf;
use tempfile::TempDir;

use backdit::account::AccountId;
use backdit::config::{MetadataConfig, StorageConfig};
use backdit::identity::IdentityBundle;
use backdit::metadata::bilateral::BilateralAccountLedger;
use backdit::metadata::{
    MetadataDb, PlacementHost, PlacementId, PlacementRecord, PlacementState, ReceiptBinding,
    StorageReceipt, placement_store_fingerprint,
};
use backdit::recovery::capsule::RecoveryCapsulePayload;
use backdit::storage::headroom::{HeadroomError, StorageHeadroomSnapshot};

fn test_account(id: u8) -> AccountId {
    let mut seed = [0u8; 32];
    seed[0] = id.max(1);
    let secret = libp2p::identity::ed25519::SecretKey::try_from_bytes(&mut seed).unwrap();
    let kp = libp2p::identity::ed25519::Keypair::from(secret);
    AccountId::from_public_key(kp.public().to_bytes()).unwrap()
}

fn test_storage_config(quota_gb: u64) -> StorageConfig {
    StorageConfig {
        data_dir: PathBuf::from("/data"),
        chunks_dir: PathBuf::from("/data/chunks"),
        max_capacity_gb: quota_gb,
        offered_storage_gb: None,
        host_store_encryption: true,
        host_store_key_path: None,
        reserve_basis_points: 2000,                 // 20% free reserve
        bootstrap_pool_basis_points: 500,           // 5% bootstrap pool
        max_bootstrap_debt_bytes: 64 * 1024 * 1024, // 64 MiB per-account debt cap
        default_stripe_mib: 64,
        bootstrap_reclaim_threshold_bps: 5000,
        bootstrap_reclaim_target_bps: 3000,
        bootstrap_reclaim_idle_days: 14,
    }
}

#[test]
fn test_symmetric_and_asymmetric_hosting_zero_sum_symmetry() {
    let alice = test_account(1);
    let bob = test_account(2);

    let t0 = 10_000u64;
    let mut alice_ledger = BilateralAccountLedger::new(bob, t0);
    let mut bob_ledger = BilateralAccountLedger::new(alice, t0);

    // --- Scenario 1: Symmetric Hosting ---
    // Both Alice and Bob host 100 MiB for each other
    let hundred_mib = 100 * 1024 * 1024;
    alice_ledger.bytes_hosted_for_peer = hundred_mib;
    alice_ledger.bytes_stored_by_peer = hundred_mib;

    bob_ledger.bytes_hosted_for_peer = hundred_mib;
    bob_ledger.bytes_stored_by_peer = hundred_mib;

    // Advance time by 24 hours (86,400s)
    let t1 = t0 + 86400;
    alice_ledger.accrue(t1);
    bob_ledger.accrue(t1);

    // Symmetric hosting accrues zero net byte-seconds
    assert_eq!(alice_ledger.balance_byte_seconds, 0);
    assert_eq!(bob_ledger.balance_byte_seconds, 0);
    assert_eq!(
        alice_ledger.balance_byte_seconds + bob_ledger.balance_byte_seconds,
        0
    );

    // --- Scenario 2: Asymmetric Hosting ---
    // Bob continues hosting 100 MiB for Alice, but Alice reduces Bob's storage to 0
    alice_ledger.bytes_hosted_for_peer = 0;
    bob_ledger.bytes_stored_by_peer = 0;

    // Advance time by another 1 hour (3600s)
    let t2 = t1 + 3600;
    alice_ledger.accrue(t2);
    bob_ledger.accrue(t2);

    // Over this 1 hour:
    // On Alice: bytes_hosted (0) - bytes_stored (100 MiB) = -100 MiB
    // Alice's balance on Bob: -100 MiB * 3600s
    // On Bob: bytes_hosted (100 MiB) - bytes_stored (0) = +100 MiB
    // Bob's balance on Alice: +100 MiB * 3600s
    let expected_delta = (hundred_mib as i128) * 3600;
    assert_eq!(alice_ledger.balance_byte_seconds, -expected_delta);
    assert_eq!(bob_ledger.balance_byte_seconds, expected_delta);

    // Zero-sum symmetry strictly maintained: balance_A + balance_B == 0
    assert_eq!(
        alice_ledger.balance_byte_seconds + bob_ledger.balance_byte_seconds,
        0
    );
}

#[test]
fn test_bootstrap_debt_cap_enforcement_and_reciprocal_repayment() {
    let storage_cfg = test_storage_config(100); // 100 GB offered -> 80 GB usable -> 4 GB bootstrap pool
    let snapshot = StorageHeadroomSnapshot::compute(&storage_cfg, 0, 0);

    let dave = test_account(4);
    let t0 = 5000;
    // Brand new peer Dave at t=0: balance == 0
    let mut dave_ledger = BilateralAccountLedger::new(dave, t0);

    // 1. Dave attempts to upload 32 MiB (under 64 MiB starter debt cap) -> Admitted
    let chunk_32 = 32 * 1024 * 1024;
    assert!(
        snapshot
            .admit_shard_store(&storage_cfg, &dave_ledger, chunk_32)
            .is_ok()
    );

    // Host commits the 32 MiB
    dave_ledger.bytes_hosted_for_peer = chunk_32;
    dave_ledger.recompute_bootstrap_debt();
    assert_eq!(dave_ledger.bootstrap_debt_bytes, chunk_32);

    // 2. Dave attempts to upload another 40 MiB:
    // Total unbacked = 32 + 40 = 72 MiB > 64 MiB -> Rejected with AccountDebtCapExceeded!
    let chunk_40 = 40 * 1024 * 1024;
    let err = snapshot
        .admit_shard_store(&storage_cfg, &dave_ledger, chunk_40)
        .unwrap_err();
    assert!(
        matches!(err, HeadroomError::AccountDebtCapExceeded { unbacked, cap } if unbacked == 72 * 1024 * 1024 && cap == 64 * 1024 * 1024)
    );

    // 3. Reciprocal Repayment:
    // Dave starts hosting 100 MiB for our host!
    dave_ledger.bytes_stored_by_peer = 100 * 1024 * 1024;
    dave_ledger.recompute_bootstrap_debt();
    // Starter-pool isolation: reciprocating partner has 0 bootstrap debt!
    assert_eq!(dave_ledger.bootstrap_debt_bytes, 0);

    // 4. Now Dave re-attempts the 40 MiB upload:
    // Hosted 32 + 40 = 72 MiB <= 100 MiB stored -> Fully backed and Admitted!
    assert!(
        snapshot
            .admit_shard_store(&storage_cfg, &dave_ledger, chunk_40)
            .is_ok()
    );
}

#[test]
fn test_bootstrap_pool_exhaustion() {
    // 10 GB offered -> 8 GB usable -> 5% bootstrap pool = 429_496_729 bytes limit
    let storage_cfg = test_storage_config(10);
    let pool_limit = storage_cfg.bootstrap_pool_limit_bytes();
    assert_eq!(pool_limit, 429_496_729);

    // Existing bootstrap debt across all peers is 400 MiB (419_430_400 bytes)
    let existing_debt = 400 * 1024 * 1024;
    let snapshot = StorageHeadroomSnapshot::compute(&storage_cfg, 0, existing_debt);

    let charlie = test_account(3);
    let charlie_ledger = BilateralAccountLedger::new(charlie, 1000);

    // Charlie asks to upload 5 MiB (total debt = 400 MiB + 5 MiB = 424_673_280 bytes <= 429_496_729 bytes) -> Admitted
    let admitted_size = 5 * 1024 * 1024;
    assert!(
        snapshot
            .admit_shard_store(&storage_cfg, &charlie_ledger, admitted_size)
            .is_ok()
    );

    // Charlie asks to upload 20 MiB (total debt = 400 MiB + 20 MiB = 440_401_920 bytes > 429_496_729 bytes) -> Rejected!
    let rejected_size = 20 * 1024 * 1024;
    let err = snapshot
        .admit_shard_store(&storage_cfg, &charlie_ledger, rejected_size)
        .unwrap_err();
    assert!(
        matches!(err, HeadroomError::BootstrapPoolExceeded { current, incoming, limit }
        if current == existing_debt && incoming == rejected_size && limit == pool_limit)
    );
}

#[test]
fn test_recovery_capsule_admission_bypasses_bootstrap_debt_cap() {
    let storage_cfg = test_storage_config(100);
    let snapshot = StorageHeadroomSnapshot::compute(&storage_cfg, 0, 0);

    let dave = test_account(4);
    let mut dave_ledger = BilateralAccountLedger::new(dave, 1000);
    // Dave has already exhausted his 512 MiB bootstrap debt cap
    dave_ledger.bytes_hosted_for_peer = 512 * 1024 * 1024;
    dave_ledger.recompute_bootstrap_debt();

    // Normal shard upload of 1 MiB is rejected
    assert!(
        snapshot
            .admit_shard_store(&storage_cfg, &dave_ledger, 1024 * 1024)
            .is_err()
    );

    // Recovery Capsule store of 10 MiB IS ADMITTED (Constraint 4)
    assert!(snapshot.admit_capsule_store(10 * 1024 * 1024).is_ok());
}

#[test]
fn test_database_pre_mutation_accrual_and_lifecycle_transitions() {
    let temp_dir = TempDir::new().unwrap();
    let db_path = temp_dir.path().join("test_economy.redb");
    let db = MetadataDb::open(&db_path, &MetadataConfig::default()).unwrap();

    let remote = test_account(5);
    let t0 = 1000u64;

    // Step 1: Initial state - host 500 MiB for remote peer
    let half_gib = 500 * 1024 * 1024u64;
    db.update_bilateral_ledger(remote, t0, |ledger| {
        ledger.bytes_hosted_for_peer = half_gib;
    })
    .unwrap();

    // Step 2: 2 hours later (7200s), remote peer commits another 500 MiB (total 1000 MiB)
    let t1 = t0 + 7200;
    let updated = db
        .update_bilateral_ledger(remote, t1, |ledger| {
            ledger.bytes_hosted_for_peer += half_gib;
        })
        .unwrap();

    // Accrual invariant: 500 MiB held for 2 hours = 1000 MiB-hours
    let expected_accrued = (half_gib as i128) * 7200;
    assert_eq!(updated.balance_byte_seconds, expected_accrued);
    assert_eq!(updated.bytes_hosted_for_peer, 2 * half_gib);
    assert_eq!(updated.last_accrual_timestamp, t1);

    // Step 3: Tick global accrual 1 hour later (3600s)
    let t2 = t1 + 3600;
    db.tick_bilateral_accrual(t2).unwrap();

    let fetched = db.get_bilateral_ledger(remote).unwrap().unwrap();
    // Over this 1 hour, 1000 MiB held for 1 hour = 1000 MiB-hours
    let additional_accrued = (2 * half_gib as i128) * 3600;
    assert_eq!(
        fetched.balance_byte_seconds,
        expected_accrued + additional_accrued
    );
    assert_eq!(fetched.last_accrual_timestamp, t2);
}

fn make_test_receipt(
    placement_id: PlacementId,
    owner_account: AccountId,
    host_bundle: &IdentityBundle,
    source_size: u64,
    source_hash: [u8; 32],
    storage_recipient_public_key: [u8; 32],
    now: u64,
) -> StorageReceipt {
    let store_fingerprint = placement_store_fingerprint(
        placement_id,
        owner_account,
        storage_recipient_public_key,
        source_size,
        source_hash,
    );
    StorageReceipt::sign(
        ReceiptBinding {
            placement_id,
            owner_account_id: owner_account,
            storage_recipient_public_key,
            source_size,
            sealed_size: source_size + 72,
            sealed_root: [42u8; 32],
            sealed_audit_root: [44u8; 32],
            store_fingerprint,
        },
        now,
        host_bundle.certificate(),
        host_bundle.device_keypair(),
    )
    .unwrap()
}

#[test]
fn test_capsule_hydration_restores_bilateral_ledger_committed_bytes() {
    let temp_dir = TempDir::new().unwrap();
    let db_path = temp_dir.path().join("test_restore.redb");
    let db = MetadataDb::open(&db_path, &MetadataConfig::default()).unwrap();

    let now = 1000u64;
    let owner = test_account(1);
    let host1_bundle = IdentityBundle::from_mnemonic(
        &bip39::Mnemonic::from_entropy(&[71u8; 32]).unwrap(),
        now - 100,
    )
    .unwrap();
    let host2_bundle = IdentityBundle::from_mnemonic(
        &bip39::Mnemonic::from_entropy(&[72u8; 32]).unwrap(),
        now - 100,
    )
    .unwrap();

    let host1 = host1_bundle.account().account_id();
    let host2 = host2_bundle.account().account_id();

    let file_id = uuid::Uuid::new_v4();
    let version_id = uuid::Uuid::new_v4();

    let p1_id = PlacementId::random();
    let p1_source_size = 10 * 1024 * 1024 - 72;
    let p1_source_hash = [1u8; 32];
    let p1_recipient = [1u8; 32];
    let p1_receipt = make_test_receipt(
        p1_id,
        owner,
        &host1_bundle,
        p1_source_size,
        p1_source_hash,
        p1_recipient,
        now,
    );

    let p1 = PlacementRecord {
        id: p1_id,
        owner_account_id: owner,
        file_id,
        file_version_id: version_id,
        chunk_index: 0,
        shard_index: 0,
        source_size: p1_source_size,
        source_hash: p1_source_hash,
        storage_recipient_public_key: p1_recipient,
        host: Some(PlacementHost {
            account_id: host1,
            device_peer_id: host1_bundle
                .device_keypair()
                .public()
                .to_peer_id()
                .to_bytes(),
            addresses: vec![],
        }),
        state: PlacementState::Committed,
        receipt: Some(p1_receipt),
        created_at: now,
        updated_at: now,
    };

    let p2_id = PlacementId::random();
    let p2_source_size = 15 * 1024 * 1024 - 72;
    let p2_source_hash = [2u8; 32];
    let p2_recipient = [2u8; 32];
    let p2_receipt = make_test_receipt(
        p2_id,
        owner,
        &host1_bundle,
        p2_source_size,
        p2_source_hash,
        p2_recipient,
        now,
    );

    let p2 = PlacementRecord {
        id: p2_id,
        owner_account_id: owner,
        file_id,
        file_version_id: version_id,
        chunk_index: 0,
        shard_index: 1,
        source_size: p2_source_size,
        source_hash: p2_source_hash,
        storage_recipient_public_key: p2_recipient,
        host: Some(PlacementHost {
            account_id: host1,
            device_peer_id: host1_bundle
                .device_keypair()
                .public()
                .to_peer_id()
                .to_bytes(),
            addresses: vec![],
        }),
        state: PlacementState::Committed,
        receipt: Some(p2_receipt),
        created_at: now,
        updated_at: now,
    };

    let p3_id = PlacementId::random();
    let p3_source_size = 50 * 1024 * 1024 - 72;
    let p3_source_hash = [3u8; 32];
    let p3_recipient = [3u8; 32];
    let p3_receipt = make_test_receipt(
        p3_id,
        owner,
        &host2_bundle,
        p3_source_size,
        p3_source_hash,
        p3_recipient,
        now,
    );

    let p3 = PlacementRecord {
        id: p3_id,
        owner_account_id: owner,
        file_id,
        file_version_id: version_id,
        chunk_index: 0,
        shard_index: 2,
        source_size: p3_source_size,
        source_hash: p3_source_hash,
        storage_recipient_public_key: p3_recipient,
        host: Some(PlacementHost {
            account_id: host2,
            device_peer_id: host2_bundle
                .device_keypair()
                .public()
                .to_peer_id()
                .to_bytes(),
            addresses: vec![],
        }),
        state: PlacementState::Committed,
        receipt: Some(p3_receipt),
        created_at: now,
        updated_at: now,
    };

    let p4_superseded = PlacementRecord {
        id: PlacementId::random(),
        owner_account_id: owner,
        file_id,
        file_version_id: version_id,
        chunk_index: 0,
        shard_index: 0,
        source_size: 10 * 1024 * 1024 - 72,
        source_hash: [4u8; 32],
        storage_recipient_public_key: [4u8; 32],
        host: Some(PlacementHost {
            account_id: host1,
            device_peer_id: host1_bundle
                .device_keypair()
                .public()
                .to_peer_id()
                .to_bytes(),
            addresses: vec![],
        }),
        state: PlacementState::Superseded, // Not committed, must NOT count
        receipt: None,
        created_at: now - 100,
        updated_at: now - 100,
    };

    let payload = RecoveryCapsulePayload::new(
        vec![],
        vec![],
        vec![p1, p2, p3, p4_superseded],
        vec![],
        vec![],
    );

    // Hydrate disaster recovery capsule atomically (Constraint 5)
    db.hydrate_recovery_capsule(&payload).unwrap();

    // Verify host1 has exactly 25 MiB in bytes_stored_by_peer (10 MiB + 15 MiB)
    let ledger1 = db
        .get_bilateral_ledger(host1)
        .unwrap()
        .expect("host1 ledger present");
    assert_eq!(ledger1.bytes_stored_by_peer, 25 * 1024 * 1024);

    // Verify host2 has exactly 50 MiB in bytes_stored_by_peer
    let ledger2 = db
        .get_bilateral_ledger(host2)
        .unwrap()
        .expect("host2 ledger present");
    assert_eq!(ledger2.bytes_stored_by_peer, 50 * 1024 * 1024);
}

#[test]
fn test_owner_delete_grants_severance_without_repair_or_pool_jam() {
    use backdit::metadata::bilateral::{BANK_HORIZON_SECS, MAX_BOOTSTRAP_DEBT_BYTES};
    use backdit::metadata::{JournalEntry, JournalKind, JournalState};
    use uuid::Uuid;

    let temp_dir = TempDir::new().unwrap();
    let db_path = temp_dir.path().join("severance.redb");
    let db = MetadataDb::open(&db_path, &MetadataConfig::default()).unwrap();

    let now = 1_700_000_000u64;
    let owner_bundle = IdentityBundle::from_mnemonic(
        &bip39::Mnemonic::from_entropy(&[41u8; 16]).unwrap(),
        now - 31 * 86_400,
    )
    .unwrap();
    let owner = owner_bundle.account().account_id();

    let host_bundle = IdentityBundle::from_mnemonic(
        &bip39::Mnemonic::from_entropy(&[42u8; 16]).unwrap(),
        now - 31 * 86_400,
    )
    .unwrap();
    let bob = host_bundle.account().account_id();

    let file_id = Uuid::new_v4();
    let version_id = Uuid::new_v4();
    let placement_id = PlacementId::random();
    let source_size = 64 * 1024 * 1024 - 72;
    let sealed_size = 64 * 1024 * 1024u64;
    let placed_at = now - 30 * 86_400;
    let receipt = make_test_receipt(
        placement_id,
        owner,
        &host_bundle,
        source_size,
        [7u8; 32],
        [8u8; 32],
        placed_at,
    );

    let pending = PlacementRecord {
        id: placement_id,
        owner_account_id: owner,
        file_id,
        file_version_id: version_id,
        chunk_index: 0,
        shard_index: 0,
        source_size,
        source_hash: [7u8; 32],
        storage_recipient_public_key: [8u8; 32],
        host: Some(PlacementHost {
            account_id: bob,
            device_peer_id: host_bundle
                .device_keypair()
                .public()
                .to_peer_id()
                .to_bytes(),
            addresses: vec![],
        }),
        state: PlacementState::Pending,
        receipt: None,
        created_at: placed_at,
        updated_at: placed_at,
    };
    let mut committed = pending.clone();
    committed.state = PlacementState::Committed;
    committed.receipt = Some(receipt);
    committed.updated_at = placed_at + 1;

    let upload_journal = JournalEntry {
        id: Uuid::new_v4(),
        owner_account_id: owner,
        kind: JournalKind::Upload,
        state: JournalState::Prepared,
        revision: 0,
        placements: vec![placement_id],
        created_at: placed_at,
        updated_at: placed_at,
    };
    db.begin_journal(&upload_journal, &[pending]).unwrap();
    db.advance_journal(
        upload_journal.id,
        0,
        JournalState::Applying,
        placed_at + 1,
        &[committed.clone()],
    )
    .unwrap();
    db.advance_journal(
        upload_journal.id,
        1,
        JournalState::Committed,
        placed_at + 2,
        &[],
    )
    .unwrap();

    // Simulate Bob ALSO storing 10 GiB on Alice (established symmetric/large partner) at now + 2.
    let ten_gib = 10 * 1024 * 1024 * 1024u64;
    db.update_bilateral_ledger(bob, now + 2, |l| {
        l.bytes_hosted_for_peer = ten_gib;
        l.balance_byte_seconds = 0;
    })
    .unwrap();

    // Owner (Alice) initiates a Delete on Bob's 30d-old placement at now + 10 (dt = 8s):
    let delete_ts = now + 10;
    let mut delete_pending = committed;
    delete_pending.state = PlacementState::DeletePending;
    delete_pending.updated_at = delete_ts;
    let delete_journal = JournalEntry {
        id: Uuid::new_v4(),
        owner_account_id: owner,
        kind: JournalKind::Delete,
        state: JournalState::Prepared,
        revision: 0,
        placements: vec![placement_id],
        created_at: delete_ts,
        updated_at: delete_ts,
    };
    db.begin_journal(&delete_journal, &[delete_pending])
        .unwrap();

    let after_delete = db.get_bilateral_ledger(bob).unwrap().unwrap();
    assert_eq!(after_delete.bytes_stored_by_peer, 0);
    // Over dt = 8s (now+2 -> now+10) net accrual is +(10 GiB - sealed_size) * 8, followed by
    // -sealed_size * 30d owner-delete severance in Bob's favor.
    let expected_pre_severance = ((ten_gib - sealed_size) as i128) * 8;
    let expected_balance = expected_pre_severance - (sealed_size as i128) * BANK_HORIZON_SECS;
    assert_eq!(after_delete.balance_byte_seconds, expected_balance);
    // Clamped aggregate pool contribution under the MNT-045 Floor formula:
    // prepaid credit backs `|balance| / SPEND_HORIZON_SECS`, leaving only the small
    // pre-delete accrual delta against the 64 MiB floor, and at balance >= 0 it clamps to <= 64 MiB.
    let expected_credit_backed =
        (expected_balance.unsigned_abs() / backdit::metadata::bilateral::SPEND_HORIZON_SECS) as u64;
    assert_eq!(
        after_delete.bootstrap_debt_bytes,
        MAX_BOOTSTRAP_DEBT_BYTES.saturating_sub(expected_credit_backed)
    );
    let mut simulated_day31 = after_delete;
    simulated_day31.balance_byte_seconds = 1;
    simulated_day31.recompute_bootstrap_debt();
    assert_eq!(
        simulated_day31.bootstrap_debt_bytes,
        MAX_BOOTSTRAP_DEBT_BYTES
    );
}

#[test]
fn test_v013_flaky_peer_locked_at_1x_and_elastic_disk_taper() {
    use backdit::metadata::PeerStats;

    // Mature reliable peer (25+ audits, 100% availability) unlocks 3.5x up to 40% disk,
    // tapers smoothly from 40% -> 75%, and fixes at 1.0x above 75%.
    let mut reliable = PeerStats {
        successful_audits: 25,
        full_fetch_audits_pass: 1,
        score: 25,
        ..Default::default()
    };
    for _ in 0..20 {
        reliable.record_availability_sample(true);
    }
    assert!((reliable.rolling_availability() - 1.0).abs() < 1e-9);
    assert!((reliable.elastic_multiplier(1 << 30, 0.30) - 3.5).abs() < 1e-9);
    assert!((reliable.elastic_multiplier(1 << 30, 0.40) - 3.5).abs() < 1e-9);
    // Midpoint 0.575 => 1.0 + 2.5 * ((0.75 - 0.575) / 0.35) = 2.25
    assert!((reliable.elastic_multiplier(1 << 30, 0.575) - 2.25).abs() < 1e-6);
    assert!((reliable.elastic_multiplier(1 << 30, 0.75) - 1.0).abs() < 1e-9);
    assert!((reliable.elastic_multiplier(1 << 30, 0.90) - 1.0).abs() < 1e-9);

    // 35%-uptime flaky peer (7 reachable, 13 unreachable out of 20) is locked at 1.0x
    // even with 25+ successful audits and low host disk utilization.
    let mut flaky = PeerStats {
        successful_audits: 25,
        score: 25,
        ..Default::default()
    };
    for i in 0..20 {
        flaky.record_availability_sample(i < 7);
    }
    assert!((flaky.rolling_availability() - 0.35).abs() < 1e-9);
    assert!((flaky.elastic_multiplier(1 << 30, 0.20) - 1.0).abs() < 1e-9);
}

#[test]
fn test_v013_intern_crypto_ban_store_rejection_and_credit_slash() {
    use backdit::metadata::OutboundAuditOutcome;
    use backdit::storage::PartnerAdmissionContext;

    let db = MetadataDb::open_in_memory(&MetadataConfig::default()).unwrap();
    let now = 1_750_000_000u64;
    let peer_bytes = libp2p::PeerId::random().to_bytes();
    let remote = test_account(77);

    // Intern (< 20 passes) failing a single cryptographic audit receives -25 -> instant SoftBan.
    db.record_outbound_audit(&peer_bytes, OutboundAuditOutcome::MerkleFail, now)
        .unwrap();
    let stats = db.get_peer(&peer_bytes).unwrap().unwrap();
    assert_eq!(stats.score, -25);
    assert!(stats.is_cryptographically_banned(now));

    // Inbound Store admission rejects cryptographically banned peers.
    let cfg = test_storage_config(100);
    let snap = StorageHeadroomSnapshot::compute(&cfg, 0, 0);
    let mut ledger = BilateralAccountLedger::new(remote, now);
    ledger.bytes_stored_by_peer = 100 * 1024 * 1024;
    let err = snap.admit_shard_store_with_context(
        &cfg,
        None,
        &ledger,
        8 * 1024 * 1024,
        PartnerAdmissionContext {
            elastic_multiplier: 1.0,
            starter_loan_eligible: true,
            cryptographically_banned: true,
        },
    );
    assert_eq!(err, Err(HeadroomError::PeerCryptographicallyBanned));

    // Cryptographic-failure credit slash clamps banked prepaid credit (< 0) to 0.
    db.update_bilateral_ledger(remote, now, |l| {
        l.bytes_stored_by_peer = 100 * 1024 * 1024;
        l.balance_byte_seconds = -500_000_000_000;
    })
    .unwrap();
    let slashed = db.slash_partner_prepaid_credit(remote, now).unwrap();
    assert_eq!(slashed.balance_byte_seconds, 0);

    // Offline GiB-hour accrual freeze pauses prepaid credit growth (< 0) while unreachable.
    let mut offline_ledger = BilateralAccountLedger::new(remote, now);
    offline_ledger.bytes_stored_by_peer = 64 * 1024 * 1024;
    offline_ledger.accrue_with_reachability(now + 3600, true);
    assert_eq!(offline_ledger.balance_byte_seconds, 0);
    assert_eq!(offline_ledger.last_accrual_timestamp, now + 3600);
}

#[test]
fn test_v013_starter_pool_isolation_for_reciprocating_partners() {
    use backdit::storage::PartnerAdmissionContext;

    let now = 1_750_000_000u64;
    let cfg = test_storage_config(100); // 80 GiB usable, 4 GiB starter pool, 64 MiB cap
    let snap = StorageHeadroomSnapshot::compute(&cfg, 0, 0);
    let partner = test_account(88);

    // Partner stores 100 MiB for us; previously admitted 250 MiB hosted at 2.5x elastic multiplier.
    let mut ledger = BilateralAccountLedger::new(partner, now);
    ledger.bytes_stored_by_peer = 100 * 1024 * 1024;
    ledger.bytes_hosted_for_peer = 250 * 1024 * 1024;
    ledger.recompute_bootstrap_debt();
    // Starter-pool isolation: reciprocating partner NEVER consumes starter pool debt.
    assert_eq!(ledger.bootstrap_debt_bytes, 0);

    // Even when elastic_multiplier tapers back to 1.0x (or availability < 0.80),
    // recompute_bootstrap_debt stays 0 and new excess uploads cannot spill into the starter pool.
    ledger.accrue(now + 3600);
    assert_eq!(ledger.bootstrap_debt_bytes, 0);
    let err = snap.admit_shard_store_with_context(
        &cfg,
        None,
        &ledger,
        8 * 1024 * 1024,
        PartnerAdmissionContext {
            elastic_multiplier: 1.0,
            starter_loan_eligible: true,
            cryptographically_banned: false,
        },
    );
    assert!(matches!(
        err,
        Err(HeadroomError::AccountDebtCapExceeded { cap: 0, .. })
    ));

    // MNT-045 Floor continuity: a partner reciprocating 1 MiB (< 64 MiB starter floor) has
    // zero `cap: 0` cliff (can upload up to 64 MiB total hosted), monotonically shrinks its
    // starter-pool debt as reciprocation grows, and graduates to 0 starter debt at 64 MiB.
    let small_partner = test_account(89);
    let mib = 1024 * 1024u64;
    let mut small_ledger = BilateralAccountLedger::new(small_partner, now);
    small_ledger.bytes_stored_by_peer = mib;
    small_ledger.bytes_hosted_for_peer = 0;
    small_ledger.recompute_bootstrap_debt();
    assert_eq!(small_ledger.bootstrap_debt_bytes, 0);
    assert!(
        snap.admit_shard_store_with_context(
            &cfg,
            None,
            &small_ledger,
            7 * mib,
            PartnerAdmissionContext {
                elastic_multiplier: 1.0,
                starter_loan_eligible: true,
                cryptographically_banned: false,
            },
        )
        .is_ok(),
        "1 MiB reciprocation must not trigger a cap: 0 cliff on a 7 MiB upload"
    );
    small_ledger.bytes_hosted_for_peer = 20 * mib;
    small_ledger.recompute_bootstrap_debt();
    assert_eq!(small_ledger.bootstrap_debt_bytes, 19 * mib);
    small_ledger.bytes_stored_by_peer = 64 * mib;
    small_ledger.recompute_bootstrap_debt();
    assert_eq!(small_ledger.bootstrap_debt_bytes, 0);
}

#[test]
fn test_v013_alpha_schema_mismatch_fails_fast() {
    use backdit::metadata::{METADATA_SCHEMA_VERSION, MetadataError};
    use redb::TableDefinition;

    let temp = tempfile::tempdir().unwrap();
    let db_path = temp.path().join("old_v012.redb");
    {
        let raw = redb::Database::create(&db_path).unwrap();
        let w = raw.begin_write().unwrap();
        {
            const TABLE_SCHEMA: TableDefinition<u8, u32> = TableDefinition::new("backdit_schema");
            w.open_table(TABLE_SCHEMA).unwrap().insert(0, 1u32).unwrap();
        }
        w.commit().unwrap();
    }
    const { assert!(METADATA_SCHEMA_VERSION >= 2) };
    let err = match MetadataDb::open(&db_path, &MetadataConfig::default()) {
        Ok(_) => panic!("expected old v0.1.2 schema to fail fast"),
        Err(err) => err,
    };
    match err {
        MetadataError::UnsupportedSchema(msg) => {
            assert!(
                msg.contains("Alpha database schema changed in v0.1.19"),
                "unexpected message: {msg}"
            );
        }
        other => panic!("expected UnsupportedSchema, got {other:?}"),
    }
}
