//! Regression tests for v0.1.6 cryptographic binding, anti-substitution,
//! anti-rollback, draining anti-churn, and schema v3 fail-fast invariants.

use backdit::account::AccountId;
use backdit::config::MetadataConfig;
use backdit::device::DeviceCertificate;
use backdit::identity::IdentityBundle;
use backdit::metadata::{
    DRAINING_DEADLINE_MAX_FUTURE_SECS, DRAINING_DEADLINE_PAST_SLACK_SECS,
    DRAINING_PLACEMENT_COOLDOWN_SECS, DrainingDeadlineStatus,
    MAX_DRAINING_MIGRATIONS_PER_HOST_PER_DAY, METADATA_SCHEMA_VERSION, MetadataDb, MetadataError,
    OutboundAuditOutcome, PeerStats, classify_draining_deadline, draining_migration_daily_cap,
};
use backdit::recovery::capsule::{
    CAPSULE_SUBTYPE_MONOLITHIC, CAPSULE_SUBTYPE_ROOT, HEADER_SIZE, RecoveryCapsule,
    RecoveryCapsuleHeader, RecoveryCapsulePayload, compute_capsule_locator,
};
use backdit::recovery::segment::{
    ROOT_BODY_VERSION, RecoveryRootBody, seal_root_capsule, unseal_root_capsule,
};
use bip39::Mnemonic;
use redb::Database;

fn test_identity(seed: u8, now: u64) -> IdentityBundle {
    let mnemonic = Mnemonic::from_entropy(&[seed; 32]).unwrap();
    IdentityBundle::from_mnemonic(&mnemonic, now).unwrap()
}

#[test]
fn schema_v3_rejects_old_schema_v2_database_with_alpha_reset_message() {
    assert_eq!(METADATA_SCHEMA_VERSION, 4);
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("metadata.redb");

    // Seed a database stamped with schema version 2 (v0.1.5).
    {
        let raw = Database::create(&db_path).unwrap();
        let txn = raw.begin_write().unwrap();
        {
            let mut tbl = txn
                .open_table(redb::TableDefinition::<u8, u32>::new("backdit_schema"))
                .unwrap();
            tbl.insert(0u8, 2u32).unwrap();
        }
        txn.commit().unwrap();
    }

    let err = match MetadataDb::open(&db_path, &MetadataConfig::default()) {
        Ok(_) => panic!("expected schema v2 database to be rejected"),
        Err(err) => err,
    };
    let msg = err.to_string();
    assert!(
        matches!(err, MetadataError::UnsupportedSchema(_)),
        "expected UnsupportedSchema error, got: {err:?}"
    );
    assert!(
        msg.contains("v0.1.18") && msg.contains("expected schema 4") && msg.contains("Some(2)"),
        "expected actionable v0.1.18 alpha-reset message, got: {msg}"
    );
}

#[test]
fn capsule_header_binds_221_bytes_locator_and_subtype() {
    assert_eq!(HEADER_SIZE, 261);
    let now = 1_750_000_000;
    let owner = test_identity(11, now);
    let other = test_identity(22, now);

    // 1. Root capsule has subtype = ROOT and exact account locator.
    let body = RecoveryRootBody {
        format_version: ROOT_BODY_VERSION,
        account_id: owner.account().account_id(),
        sequence: 42,
        timestamp: now,
        host_directory: vec![],
        segments: vec![],
    };
    let root_cap = seal_root_capsule(&body, owner.account(), 42, 0, [0u8; 32]).unwrap();
    assert_eq!(root_cap.header.subtype, CAPSULE_SUBTYPE_ROOT);
    assert_eq!(
        root_cap.header.locator,
        compute_capsule_locator(owner.account())
    );
    let encoded = root_cap.header.encode();
    assert_eq!(encoded.len(), 261);
    let decoded = RecoveryCapsuleHeader::decode(&encoded).unwrap();
    assert_eq!(decoded, root_cap.header);

    // Cross-subtype unseal must fail: monolithic unseal rejects ROOT capsule.
    assert!(
        RecoveryCapsule::unseal(&root_cap.header, &root_cap.ciphertext, owner.account()).is_err(),
        "Monolithic unseal must reject CAPSULE_SUBTYPE_ROOT"
    );

    // 2. Monolithic capsule has subtype = MONOLITHIC and cannot unseal as root.
    let payload = RecoveryCapsulePayload::new(vec![], vec![], vec![], vec![], vec![]);
    let mono_cap = RecoveryCapsule::seal(&payload, owner.account(), 43).unwrap();
    assert_eq!(mono_cap.header.subtype, CAPSULE_SUBTYPE_MONOLITHIC);
    assert!(
        unseal_root_capsule(
            &mono_cap.header,
            &mono_cap.ciphertext,
            owner.account(),
            false
        )
        .is_err(),
        "unseal_root_capsule must reject CAPSULE_SUBTYPE_MONOLITHIC"
    );

    // 3. Tampering locator or subtype invalidates header signature.
    let mut bad_locator = root_cap.header.clone();
    bad_locator.locator = compute_capsule_locator(other.account());
    assert!(bad_locator.verify_signature().is_err());

    let mut bad_subtype = root_cap.header.clone();
    bad_subtype.subtype = CAPSULE_SUBTYPE_MONOLITHIC;
    assert!(bad_subtype.verify_signature().is_err());

    // 4. RecoveryRootBody::validate rejects timestamp != header.created_at.
    let mut mismatched_ts = body.clone();
    mismatched_ts.timestamp = now + 1;
    assert!(
        mismatched_ts.validate(&root_cap.header, false).is_err(),
        "RecoveryRootBody::validate must reject timestamp != header.created_at"
    );
}

#[test]
fn canonical_certificate_hash_is_deterministic_and_tamper_evident() {
    let now = 1_750_000_000;
    let id = test_identity(33, now);
    let cert = id.certificate();
    let h1 = cert.canonical_hash().unwrap();
    let h2 = cert.canonical_hash().unwrap();
    assert_eq!(h1, h2);

    let mut tampered: DeviceCertificate = cert.clone();
    tampered.signature[0] ^= 0x01;
    assert_ne!(tampered.canonical_hash().unwrap(), h1);

    let mut truncated = cert.clone();
    truncated.signature.pop();
    assert!(truncated.canonical_hash().is_err());
}

#[test]
fn draining_deadline_bounds_zero_score_reward_cooldown_and_daily_cap() {
    let now = 1_750_000_000;
    assert_eq!(
        classify_draining_deadline(now + 72 * 3600, now),
        DrainingDeadlineStatus::Valid(now + 72 * 3600)
    );
    assert_eq!(
        classify_draining_deadline(now - DRAINING_DEADLINE_PAST_SLACK_SECS - 1, now),
        DrainingDeadlineStatus::Expired
    );
    assert_eq!(
        classify_draining_deadline(0, now),
        DrainingDeadlineStatus::Expired
    );
    assert_eq!(
        classify_draining_deadline(now + DRAINING_DEADLINE_MAX_FUTURE_SECS + 1, now),
        DrainingDeadlineStatus::OutOfBounds
    );
    assert_eq!(
        classify_draining_deadline(u64::MAX, now),
        DrainingDeadlineStatus::OutOfBounds
    );

    let dir = tempfile::tempdir().unwrap();
    let db = MetadataDb::open(&dir.path().join("meta.redb"), &MetadataConfig::default()).unwrap();
    let peer = libp2p::identity::Keypair::generate_ed25519()
        .public()
        .to_peer_id()
        .to_bytes();

    // Dynamic daily draining cap: max(32, ceil(0.03 * active_shards_on_host)).
    assert_eq!(draining_migration_daily_cap(0), 32);
    assert_eq!(draining_migration_daily_cap(1_000), 32);
    assert_eq!(draining_migration_daily_cap(10_000), 300);
    assert_eq!(draining_migration_daily_cap(100_000), 3_000);

    // Draining notices must NOT award +1 reputation score, must set 24h placement cooldown,
    // and must cap migrations at MAX_DRAINING_MIGRATIONS_PER_HOST_PER_DAY for small hosts.
    for i in 0..MAX_DRAINING_MIGRATIONS_PER_HOST_PER_DAY {
        let allowed = db.record_draining_notice(&peer, now, true, 100).unwrap();
        assert!(allowed, "migration #{i} should be allowed under daily cap");
    }
    assert!(
        !db.record_draining_notice(&peer, now, true, 100).unwrap(),
        "migration beyond MAX_DRAINING_MIGRATIONS_PER_HOST_PER_DAY must be throttled"
    );
    // Larger partner (10,000 active shards -> 300/day cap) continues past 32/day so graceful
    // migration outpaces the host's 2%/day forced-trim rate.
    assert!(
        db.record_draining_notice(&peer, now, true, 10_000).unwrap(),
        "large partner should scale dynamically to ceil(3% * active_shards)"
    );

    let stats = db.get_peer(&peer).unwrap().unwrap();
    assert_eq!(stats.score, 0, "draining notice must NOT award +1 score");
    assert_eq!(stats.successful_audits, 0);
    assert!(stats.is_draining_cooldown(now));
    assert!(stats.is_draining_cooldown(now + DRAINING_PLACEMENT_COOLDOWN_SECS - 1));
    assert!(!stats.is_draining_cooldown(now + DRAINING_PLACEMENT_COOLDOWN_SECS));

    // Next UTC day resets daily migration counter.
    let next_day = now + 86_400;
    assert!(
        db.record_draining_notice(&peer, next_day, true, 100)
            .unwrap()
    );
}

#[test]
fn elastic_multiplier_requires_verified_full_fetch_pass() {
    let dir = tempfile::tempdir().unwrap();
    let db = MetadataDb::open(&dir.path().join("meta.redb"), &MetadataConfig::default()).unwrap();
    let peer = libp2p::identity::Keypair::generate_ed25519()
        .public()
        .to_peer_id()
        .to_bytes();
    let now = 1_750_000_000;

    // 25 Merkle-only passes without any FullFetchPass must remain locked at 1.0x.
    db.record_outbound_audit_batch(&peer, 25, 0, 0, 0, 0, now)
        .unwrap();
    let stats: PeerStats = db.get_peer(&peer).unwrap().unwrap();
    assert_eq!(stats.successful_audits, 25);
    assert_eq!(stats.full_fetch_audits_pass, 0);
    assert_eq!(stats.elastic_multiplier(100 * 1024 * 1024, 0.20), 1.0);

    // Crediting a single upload-time get_verified unlocks full 3.5x without changing score.
    let score_before = stats.score;
    db.record_upload_full_verify_pass(&peer, now + 10).unwrap();
    let stats_after = db.get_peer(&peer).unwrap().unwrap();
    assert_eq!(stats_after.score, score_before);
    assert_eq!(stats_after.full_fetch_audits_pass, 1);
    assert_eq!(stats_after.elastic_multiplier(100 * 1024 * 1024, 0.20), 3.5);

    // Also verify OutboundAuditOutcome::FullFetchFail locks elastic multiplier back to 1.0x.
    db.record_outbound_audit(&peer, OutboundAuditOutcome::FullFetchFail, now + 20)
        .unwrap();
    let stats_failed = db.get_peer(&peer).unwrap().unwrap();
    assert_eq!(
        stats_failed.elastic_multiplier(100 * 1024 * 1024, 0.20),
        1.0
    );
    let _ = AccountId::from_public_key([1u8; 32]);
}
