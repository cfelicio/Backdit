use super::*;
use sha2::{Digest, Sha256};

#[test]
fn test_compute_expected_hash() {
    let shard_data = b"test shard data";
    let nonce = [0u8; 32];

    let mut hasher = Sha256::new();
    hasher.update(shard_data);
    hasher.update(nonce);
    let expected: [u8; 32] = hasher.finalize().into();

    // Verify the hash is deterministic
    let mut hasher2 = Sha256::new();
    hasher2.update(shard_data);
    hasher2.update(nonce);
    let expected2: [u8; 32] = hasher2.finalize().into();

    assert_eq!(expected, expected2);
}

#[test]
fn test_audit_shard_index_is_chunk_local() {
    let total_shards = crate::config::TOTAL_SHARDS;
    assert!(total_shards > 0);

    // Build a flat list of hashes representing 10 chunks.
    let mut shard_hashes: Vec<[u8; 32]> = Vec::new();
    for i in 0..(total_shards * 10) {
        shard_hashes.push([(i % 251) as u8; 32]);
    }

    // Pick a position that is not chunk-aligned.
    let shard_pos = total_shards * 6 + 5;
    let shard_hash = shard_hashes[shard_pos];

    let shard_index = (shard_pos % total_shards) as u8;
    assert_eq!(shard_index as usize, 5);

    let chunk_start = shard_pos - (shard_pos % total_shards);
    let chunk_end = chunk_start + total_shards;
    let chunk_hashes = &shard_hashes[chunk_start..chunk_end];

    assert_eq!(chunk_hashes[shard_index as usize], shard_hash);
}

#[test]
fn idle_clean_catalog_does_not_republish_hourly() {
    let safety_secs = RECOVERY_CAPSULE_SAFETY_REFRESH_INTERVAL.as_secs();
    assert_eq!(safety_secs, 24 * 60 * 60);

    let base_ts = 1_700_000_000u64;
    // Empty catalog with no prior root does not publish idly.
    assert!(!should_republish_recovery_capsule(
        false,
        0,
        false,
        0,
        base_ts + 3600,
        safety_secs,
    ));

    // Clean published catalog stays quiet across every hourly tick (1h..23h).
    for hour in 1..24 {
        assert!(
            !should_republish_recovery_capsule(
                false,
                0,
                true,
                base_ts,
                base_ts + hour * 3600,
                safety_secs,
            ),
            "unexpected idle republish at hour {hour}"
        );
    }

    // Dirty catalog change triggers immediate event-driven republish even at +10s.
    assert!(should_republish_recovery_capsule(
        true,
        0,
        true,
        base_ts,
        base_ts + 10,
        safety_secs,
    ));

    // Segment shard repair triggers republish immediately even when dirty flag is false.
    assert!(should_republish_recovery_capsule(
        false,
        1,
        true,
        base_ts,
        base_ts + 60,
        safety_secs,
    ));

    // Conservative 24h safety refresh fires once >= 24h have elapsed.
    assert!(should_republish_recovery_capsule(
        false,
        0,
        true,
        base_ts,
        base_ts + safety_secs,
        safety_secs,
    ));
}

#[test]
fn reconcile_verified_file_health_promotes_audited_direct_and_packed_files() {
    use crate::controller::durability::DurabilityMonitor;
    use crate::identity::{IdentityBundle, generate_mnemonic};
    use crate::metadata::{
        BackupIntent, BackupPolicy, FileManifest, FileStorage, JournalEntry, JournalKind,
        JournalState, PeerStats, PlacementHost, PlacementId, PlacementRecord, PlacementState,
        ReceiptBinding, StorageReceipt, StripeProfile, TransferDirection, TransferProgress,
        TransferStatus,
    };
    use uuid::Uuid;

    let temp = tempfile::tempdir().unwrap();
    let db =
        Arc::new(MetadataDb::open(&temp.path().join("meta.redb"), &Default::default()).unwrap());
    let now = 1_700_000_000u64;

    let owner_words = generate_mnemonic().unwrap();
    let owner = IdentityBundle::from_mnemonic(&owner_words, now - 100).unwrap();
    let owner_acct = owner.account().account_id();

    let mut hosts = Vec::new();
    for _ in 0..crate::config::TOTAL_SHARDS {
        let words = generate_mnemonic().unwrap();
        hosts.push(IdentityBundle::from_mnemonic(&words, now - 100).unwrap());
    }

    let file_id = Uuid::new_v4();
    let version_id = Uuid::new_v4();
    let profile = StripeProfile::new(16).unwrap();
    let source_size = 1024 * 1024;
    let shard_size = 4096u64;
    let intent = BackupIntent {
        file_id,
        file_version_id: version_id,
        owner_account_id: owner_acct,
        source_size,
        source_hash: [7u8; 32],
        nonce: [8u8; 24],
        profile,
        policy: BackupPolicy::IndependentHosts,
        created_at: now - 60,
    };
    let mut transfer = TransferProgress {
        id: Uuid::new_v4(),
        file_id: Some(file_id),
        direction: TransferDirection::Upload,
        status: TransferStatus::InProgress,
        file_name: "photo.jpg".into(),
        file_size: source_size,
        total_chunks: 1,
        chunks_completed: 0,
        bytes_transferred: 0,
        started_at: now - 60,
        updated_at: now - 60,
        error: None,
        source_path: None,
        nonce: Some(intent.nonce),
        content_hash: Some(intent.source_hash),
    };
    db.begin_backup(&intent, &transfer).unwrap();
    db.prepare_backup_chunk(file_id, 0, &[[44u8; 32]; 14], 4096)
        .unwrap();

    let mut pending = Vec::new();
    let mut committed = Vec::new();
    for (idx, host) in hosts.iter().enumerate() {
        let peer_id = host.device_keypair().public().to_peer_id();
        let pid = PlacementId::random();
        let binding = ReceiptBinding {
            placement_id: pid,
            owner_account_id: owner_acct,
            storage_recipient_public_key: [3u8; 32],
            source_size: shard_size,
            sealed_size: shard_size + 72,
            sealed_root: [9u8; 32],
            sealed_audit_root: [10u8; 32],
            store_fingerprint: crate::metadata::placement_store_fingerprint(
                pid, owner_acct, [3u8; 32], shard_size, [44u8; 32],
            ),
        };
        let receipt =
            StorageReceipt::sign(binding, now - 50, host.certificate(), host.device_keypair())
                .unwrap();
        let base = PlacementRecord {
            id: pid,
            owner_account_id: owner_acct,
            file_id,
            file_version_id: version_id,
            chunk_index: 0,
            shard_index: idx as u16,
            source_size: shard_size,
            source_hash: [44u8; 32],
            storage_recipient_public_key: [3u8; 32],
            host: None,
            state: PlacementState::Pending,
            receipt: None,
            created_at: now - 60,
            updated_at: now - 60,
        };
        pending.push(base.clone());
        let mut done_row = base;
        done_row.host = Some(PlacementHost {
            account_id: host.account().account_id(),
            device_peer_id: peer_id.to_bytes(),
            addresses: Vec::new(),
        });
        done_row.state = PlacementState::Committed;
        done_row.receipt = Some(receipt);
        done_row.updated_at = now - 50;
        committed.push(done_row);
    }
    let journal = JournalEntry {
        id: Uuid::new_v4(),
        owner_account_id: owner_acct,
        kind: JournalKind::Upload,
        state: JournalState::Prepared,
        revision: 0,
        placements: pending.iter().map(|r| r.id).collect(),
        created_at: now - 60,
        updated_at: now - 60,
    };
    db.begin_journal(&journal, &pending).unwrap();
    db.advance_journal(journal.id, 0, JournalState::Applying, now - 50, &committed)
        .unwrap();
    db.advance_journal(journal.id, 1, JournalState::Committed, now - 49, &[])
        .unwrap();

    transfer.status = TransferStatus::Completed;
    transfer.chunks_completed = 1;
    transfer.bytes_transferred = source_size;
    transfer.updated_at = now - 49;
    let manifest = FileManifest {
        storage: FileStorage::Direct,
        profile,
        id: file_id,
        name: "photo.jpg".into(),
        size: source_size,
        content_hash: intent.source_hash,
        nonce: intent.nonce,
        merkle_root: [9u8; 32],
        created_at: now - 60,
        expires_at: None,
    };
    db.finish_backup(&manifest, &transfer).unwrap();

    let durability = DurabilityMonitor::default();
    // 1. Before any peer has been audited: must stay unverified (no false TABLE_FILE_HEALTH entry).
    super::audits::reconcile_verified_file_health_with_db(
        &db,
        Some(&durability),
        now,
        &HashSet::from([file_id]),
        &HashSet::new(),
        &HashSet::new(),
    );
    assert!(db.get_file_health(&file_id).unwrap().is_none());
    assert!(!durability.has_fresh_verified(&file_id));

    // 2. Once all 14 host peers have fresh audits, even an empty `touched_files` set transitions the file to Healthy/Durable.
    for host in &hosts {
        let peer_bytes = host.device_keypair().public().to_peer_id().to_bytes();
        db.put_peer(
            &peer_bytes,
            &PeerStats {
                last_successful_audit: now - 10,
                last_seen: now - 10,
                ..Default::default()
            },
        )
        .unwrap();
    }
    super::audits::reconcile_verified_file_health_with_db(
        &db,
        Some(&durability),
        now,
        &HashSet::new(),
        &HashSet::new(),
        &HashSet::new(),
    );
    let cached = db.get_file_health(&file_id).unwrap().unwrap();
    assert_eq!(cached.status, crate::metadata::HealthStatus::Healthy);
    assert_eq!(cached.healthy_shards, crate::config::TOTAL_SHARDS);
    assert!(durability.has_fresh_verified(&file_id));

    // 3. If a host peer is later banned, re-evaluation transitions status to AtRisk (Degraded).
    let banned_peer = hosts[0].device_keypair().public().to_peer_id().to_bytes();
    db.put_peer(
        &banned_peer,
        &PeerStats {
            score: crate::metadata::HARD_BAN_THRESHOLD - 5,
            last_successful_audit: now - 10,
            last_seen: now - 10,
            ..Default::default()
        },
    )
    .unwrap();
    super::audits::reconcile_verified_file_health_with_db(
        &db,
        Some(&durability),
        now,
        &HashSet::from([file_id]),
        &HashSet::new(),
        &HashSet::new(),
    );
    let degraded = db.get_file_health(&file_id).unwrap().unwrap();
    assert_eq!(degraded.status, crate::metadata::HealthStatus::AtRisk);
    assert_eq!(
        degraded.min_chunk_shards as usize,
        crate::config::TOTAL_SHARDS - 1
    );

    // 4. Even a SoftBan with a fresh last_successful_audit (< 24h) immediately marks the file AtRisk.
    let soft_banned_peer = hosts[1].device_keypair().public().to_peer_id().to_bytes();
    let soft_stats = PeerStats {
        score: crate::metadata::BAN_THRESHOLD - 1,
        last_successful_audit: now - 5,
        last_seen: now - 5,
        ..Default::default()
    };
    assert!(matches!(
        soft_stats.ban_state(now),
        crate::metadata::BanReason::SoftBan { .. }
    ));
    db.put_peer(&soft_banned_peer, &soft_stats).unwrap();
    super::audits::reconcile_verified_file_health_with_db(
        &db,
        Some(&durability),
        now,
        &HashSet::from([file_id]),
        &HashSet::new(),
        &HashSet::new(),
    );
    let soft_degraded = db.get_file_health(&file_id).unwrap().unwrap();
    assert_eq!(soft_degraded.status, crate::metadata::HealthStatus::AtRisk);
    assert_eq!(
        soft_degraded.min_chunk_shards as usize,
        crate::config::TOTAL_SHARDS - 2
    );
}

#[test]
fn reconcile_transitions_unreachable_probed_file_from_unknown_to_degraded_and_unavailable() {
    use crate::controller::durability::DurabilityMonitor;
    use crate::identity::{IdentityBundle, generate_mnemonic};
    use crate::metadata::{
        BackupIntent, BackupPolicy, FileManifest, FileStorage, JournalEntry, JournalKind,
        JournalState, PeerStats, PlacementHost, PlacementId, PlacementRecord, PlacementState,
        ReceiptBinding, StorageReceipt, StripeProfile, TransferDirection, TransferProgress,
        TransferStatus,
    };

    let dir = tempfile::tempdir().unwrap();
    let db = MetadataDb::open(
        &dir.path().join("meta.redb"),
        &crate::config::MetadataConfig::default(),
    )
    .unwrap();
    let now = 1_750_000_000u64;
    let owner = IdentityBundle::from_mnemonic(&generate_mnemonic().unwrap(), now - 200).unwrap();
    let owner_acct = owner.account().account_id();
    let mut hosts = Vec::with_capacity(crate::config::TOTAL_SHARDS);
    for _ in 0..crate::config::TOTAL_SHARDS {
        hosts
            .push(IdentityBundle::from_mnemonic(&generate_mnemonic().unwrap(), now - 200).unwrap());
    }

    let file_id = uuid::Uuid::new_v4();
    let version_id = uuid::Uuid::new_v4();
    let profile = StripeProfile::new(16).unwrap();
    let source_size = 1024 * 1024u64;
    let shard_size = 4096u64;
    let intent = BackupIntent {
        file_id,
        file_version_id: version_id,
        owner_account_id: owner_acct,
        source_size,
        source_hash: [21u8; 32],
        nonce: [22u8; 24],
        profile,
        policy: BackupPolicy::IndependentHosts,
        created_at: now - 100,
    };
    let mut transfer = TransferProgress {
        id: uuid::Uuid::new_v4(),
        file_id: Some(file_id),
        direction: TransferDirection::Upload,
        status: TransferStatus::InProgress,
        file_name: "unreachable_test.bin".into(),
        file_size: source_size,
        total_chunks: 1,
        chunks_completed: 0,
        bytes_transferred: 0,
        started_at: now - 100,
        updated_at: now - 100,
        error: None,
        source_path: None,
        nonce: Some(intent.nonce),
        content_hash: Some(intent.source_hash),
    };
    db.begin_backup(&intent, &transfer).unwrap();
    db.prepare_backup_chunk(file_id, 0, &[[31u8; 32]; 14], 4096)
        .unwrap();

    let mut pending = Vec::with_capacity(crate::config::TOTAL_SHARDS);
    let mut committed = Vec::with_capacity(crate::config::TOTAL_SHARDS);
    let mut placement_ids = Vec::with_capacity(crate::config::TOTAL_SHARDS);
    for (idx, host) in hosts.iter().enumerate() {
        let pid = PlacementId::random();
        placement_ids.push(pid);
        let binding = ReceiptBinding {
            placement_id: pid,
            owner_account_id: owner_acct,
            storage_recipient_public_key: [3u8; 32],
            source_size: shard_size,
            sealed_size: shard_size + 72,
            sealed_root: [41u8; 32],
            sealed_audit_root: [42u8; 32],
            store_fingerprint: crate::metadata::placement_store_fingerprint(
                pid, owner_acct, [3u8; 32], shard_size, [31u8; 32],
            ),
        };
        let receipt =
            StorageReceipt::sign(binding, now - 85, host.certificate(), host.device_keypair())
                .unwrap();
        let p = PlacementRecord {
            id: pid,
            owner_account_id: owner_acct,
            file_id,
            file_version_id: version_id,
            chunk_index: 0,
            shard_index: idx as u16,
            source_size: shard_size,
            source_hash: [31u8; 32],
            storage_recipient_public_key: [3u8; 32],
            host: None,
            state: PlacementState::Pending,
            receipt: None,
            created_at: now - 90,
            updated_at: now - 90,
        };
        pending.push(p.clone());
        committed.push(PlacementRecord {
            host: Some(PlacementHost {
                account_id: host.account().account_id(),
                device_peer_id: host.device_keypair().public().to_peer_id().to_bytes(),
                addresses: vec![],
            }),
            state: PlacementState::Committed,
            receipt: Some(receipt),
            updated_at: now - 85,
            ..p
        });
    }
    let journal = JournalEntry {
        id: uuid::Uuid::new_v4(),
        owner_account_id: owner_acct,
        kind: JournalKind::Upload,
        state: JournalState::Prepared,
        revision: 0,
        created_at: now - 90,
        updated_at: now - 90,
        placements: pending.iter().map(|r| r.id).collect(),
    };
    db.begin_journal(&journal, &pending).unwrap();
    db.advance_journal(journal.id, 0, JournalState::Applying, now - 85, &committed)
        .unwrap();
    db.advance_journal(journal.id, 1, JournalState::Committed, now - 84, &[])
        .unwrap();

    transfer.status = TransferStatus::Completed;
    transfer.chunks_completed = 1;
    transfer.bytes_transferred = source_size;
    transfer.updated_at = now - 84;
    let manifest = FileManifest {
        storage: FileStorage::Direct,
        profile,
        id: file_id,
        name: "unreachable_test.bin".into(),
        size: source_size,
        content_hash: intent.source_hash,
        nonce: intent.nonce,
        merkle_root: [41u8; 32],
        created_at: now - 100,
        expires_at: None,
    };
    db.finish_backup(&manifest, &transfer).unwrap();

    // Mark 13 hosts as recently audited, leaving host 13 unaudited (last_successful_audit == 0).
    for host in &hosts[..13] {
        db.put_peer(
            &host.device_keypair().public().to_peer_id().to_bytes(),
            &PeerStats {
                last_successful_audit: now - 10,
                last_seen: now - 10,
                ..Default::default()
            },
        )
        .unwrap();
    }

    let durability = DurabilityMonitor::default();
    // Without probing host 13 (never probed / skipped), the file must stay Unknown.
    super::audits::reconcile_verified_file_health_with_db(
        &db,
        Some(&durability),
        now,
        &HashSet::from([file_id]),
        &HashSet::new(),
        &HashSet::new(),
    );
    assert!(db.get_file_health(&file_id).unwrap().is_none());
    assert!(!durability.has_fresh_verified(&file_id));

    // Once host 13's placement is explicitly probed Unreachable, transition to AtRisk / Degraded.
    super::audits::reconcile_verified_file_health_with_db(
        &db,
        Some(&durability),
        now,
        &HashSet::from([file_id]),
        &HashSet::new(),
        &HashSet::from([placement_ids[13]]),
    );
    let degraded = db.get_file_health(&file_id).unwrap().unwrap();
    assert_eq!(degraded.status, crate::metadata::HealthStatus::AtRisk);
    assert_eq!(degraded.min_chunk_shards, 13);
    assert!(durability.has_fresh_verified(&file_id));

    // When 7 placements are probed Unreachable (leaving < 8 verified), transition to Critical / Unavailable.
    let seven_unreachable: HashSet<_> = placement_ids[7..].iter().copied().collect();
    super::audits::reconcile_verified_file_health_with_db(
        &db,
        Some(&durability),
        now,
        &HashSet::from([file_id]),
        &HashSet::new(),
        &seven_unreachable,
    );
    let unavailable = db.get_file_health(&file_id).unwrap().unwrap();
    assert_eq!(unavailable.status, crate::metadata::HealthStatus::Critical);
    assert_eq!(unavailable.min_chunk_shards, 7);
}

#[test]
fn evicted_audit_error_is_neutral_and_does_not_penalize_score() {
    use super::audits::{AuditErrorClass, classify_audit_rpc_error};
    use crate::network::NetworkError;
    use crate::network::protocol::RemoteError;

    assert_eq!(
        classify_audit_rpc_error(&NetworkError::PlacementRejected(RemoteError::Evicted)),
        AuditErrorClass::Evicted
    );
    assert_eq!(
        classify_audit_rpc_error(&NetworkError::PlacementRejected(RemoteError::NotFound)),
        AuditErrorClass::Failed
    );
    assert_eq!(
        classify_audit_rpc_error(&NetworkError::PlacementRejected(
            RemoteError::ResourceUnavailable
        )),
        AuditErrorClass::Busy
    );
    assert_eq!(
        classify_audit_rpc_error(&NetworkError::PlacementRejected(RemoteError::Internal)),
        AuditErrorClass::Unreadable
    );
    assert_eq!(
        classify_audit_rpc_error(&NetworkError::ResourceUnavailable),
        AuditErrorClass::Unreachable
    );
}

#[test]
fn only_repeated_busy_replies_for_the_same_piece_give_up_on_it() {
    use super::audits::note_busy_audit;
    use crate::metadata::PlacementId;

    let mut busy = std::collections::HashMap::new();
    let (stuck, other) = (PlacementId::random(), PlacementId::random());
    for _ in 1..MAX_CONSECUTIVE_BUSY_AUDITS {
        assert!(!note_busy_audit(&mut busy, stuck));
    }
    assert!(!note_busy_audit(&mut busy, other));
    assert!(note_busy_audit(&mut busy, stuck));
    // The count restarts, so a repair is not re-queued on every following cycle.
    assert!(!note_busy_audit(&mut busy, stuck));
}

#[tokio::test]
async fn delete_reaper_handles_not_found_and_60d_ttl_without_double_severance() {
    use crate::config::BackditConfig;
    use crate::controller::durability::DurabilityMonitor;
    use crate::identity::IdentityBundle;
    use crate::metadata::{
        FileManifest, FileStorage, JournalEntry, JournalKind, JournalState, MetadataDb,
        PlacementHost, PlacementId, PlacementRecord, PlacementState, ReceiptBinding,
        StorageReceipt, StripeProfile, TransferDirection, TransferProgress, TransferStatus,
        placement_store_fingerprint,
    };
    use crate::network::protocol::{RemoteError, Response, ResponseOperation};
    use crate::network::{NetworkCommand, NetworkError, NetworkHandle};
    use std::sync::Arc;
    use tokio::sync::mpsc;

    let temp = tempfile::tempdir().unwrap();
    let cfg = BackditConfig::default();
    let db = Arc::new(MetadataDb::open(&temp.path().join("reaper.redb"), &cfg.metadata).unwrap());
    let now = crate::common::time::unix_timestamp().unwrap();
    let owner = Arc::new(
        IdentityBundle::from_mnemonic(
            &bip39::Mnemonic::from_entropy(&[17u8; 32]).unwrap(),
            now - 200,
        )
        .unwrap(),
    );
    let host_a = IdentityBundle::from_mnemonic(
        &bip39::Mnemonic::from_entropy(&[18u8; 32]).unwrap(),
        now - 200,
    )
    .unwrap();
    let host_b = IdentityBundle::from_mnemonic(
        &bip39::Mnemonic::from_entropy(&[19u8; 32]).unwrap(),
        now - 200,
    )
    .unwrap();

    let file_id = uuid::Uuid::new_v4();
    let version_id = uuid::Uuid::new_v4();
    let profile = StripeProfile::new(64).unwrap();
    let init_transfer = TransferProgress {
        id: file_id,
        file_id: Some(file_id),
        file_name: "gone.bin".into(),
        file_size: 4096,
        total_chunks: 1,
        chunks_completed: 0,
        bytes_transferred: 0,
        direction: TransferDirection::Upload,
        status: TransferStatus::InProgress,
        error: None,
        source_path: None,
        nonce: Some([5u8; 24]),
        content_hash: Some([4u8; 32]),
        started_at: now - 100,
        updated_at: now - 100,
    };
    let intent = crate::metadata::BackupIntent {
        file_id,
        file_version_id: version_id,
        owner_account_id: owner.account().account_id(),
        source_size: 4096,
        source_hash: [4u8; 32],
        nonce: [5u8; 24],
        profile,
        policy: crate::metadata::BackupPolicy::DegradedPrivate,
        created_at: now - 100,
    };
    db.begin_backup(&intent, &init_transfer).unwrap();
    let make_committed = |shard_idx: u16, host: &IdentityBundle| -> PlacementRecord {
        let pid = PlacementId::random();
        let receipt = StorageReceipt::sign(
            ReceiptBinding {
                placement_id: pid,
                owner_account_id: owner.account().account_id(),
                storage_recipient_public_key: owner.account().storage_recipient_public(),
                source_size: 512,
                sealed_size: 584,
                sealed_root: [8u8; 32],
                sealed_audit_root: [9u8; 32],
                store_fingerprint: placement_store_fingerprint(
                    pid,
                    owner.account().account_id(),
                    owner.account().storage_recipient_public(),
                    512,
                    [7u8; 32],
                ),
            },
            now - 100,
            host.certificate(),
            host.device_keypair(),
        )
        .unwrap();
        PlacementRecord {
            id: pid,
            owner_account_id: owner.account().account_id(),
            file_id,
            file_version_id: version_id,
            chunk_index: 0,
            shard_index: shard_idx,
            source_size: 512,
            source_hash: [7u8; 32],
            storage_recipient_public_key: owner.account().storage_recipient_public(),
            host: Some(PlacementHost {
                account_id: host.account().account_id(),
                device_peer_id: host.device_keypair().public().to_peer_id().to_bytes(),
                addresses: vec![],
            }),
            state: PlacementState::Pending,
            receipt: None,
            created_at: now - 100,
            updated_at: now - 100,
        }
        .with_receipt(receipt)
    };
    trait WithReceipt {
        fn with_receipt(self, r: StorageReceipt) -> Self;
    }
    impl WithReceipt for PlacementRecord {
        fn with_receipt(mut self, r: StorageReceipt) -> Self {
            self.state = PlacementState::Committed;
            self.receipt = Some(r);
            self
        }
    }

    let p_notfound = make_committed(0, &host_a);
    let p_expired = make_committed(1, &host_b);
    let mut all_committed = vec![p_notfound.clone(), p_expired.clone()];
    for shard_idx in 2..(crate::config::TOTAL_SHARDS as u16) {
        all_committed.push(make_committed(shard_idx, &host_a));
    }
    let up_j = JournalEntry {
        id: uuid::Uuid::new_v4(),
        owner_account_id: owner.account().account_id(),
        kind: JournalKind::Upload,
        state: JournalState::Prepared,
        revision: 0,
        placements: all_committed.iter().map(|p| p.id).collect(),
        created_at: now - 100,
        updated_at: now - 100,
    };
    let all_init: Vec<PlacementRecord> = all_committed
        .iter()
        .cloned()
        .map(|mut p| {
            p.state = PlacementState::Pending;
            p.receipt = None;
            p
        })
        .collect();
    db.begin_journal(&up_j, &all_init).unwrap();
    db.advance_journal(
        up_j.id,
        0,
        JournalState::Applying,
        now - 100,
        &all_committed,
    )
    .unwrap();
    db.advance_journal(up_j.id, 1, JournalState::Committed, now - 100, &[])
        .unwrap();

    let mut transfer = init_transfer;
    transfer.status = TransferStatus::Completed;
    transfer.chunks_completed = 1;
    transfer.bytes_transferred = 4096;
    let manifest = FileManifest {
        storage: FileStorage::Direct,
        profile,
        id: file_id,
        name: "gone.bin".into(),
        size: 4096,
        content_hash: [4u8; 32],
        nonce: [5u8; 24],
        merkle_root: [6u8; 32],
        created_at: now - 100,
        expires_at: None,
    };
    db.finish_backup(&manifest, &transfer).unwrap();

    // Mark backup Deleting -> list_files() hides it immediately!
    db.mark_backup_deleting(&intent, now).unwrap();
    assert!(db.is_backup_deleting(file_id).unwrap());
    assert!(db.list_files().unwrap().is_empty());

    // Begin Delete journals (applying severance once).
    let mut dp_nf = p_notfound.clone();
    dp_nf.state = PlacementState::DeletePending;
    let j_nf = JournalEntry {
        id: uuid::Uuid::new_v4(),
        owner_account_id: owner.account().account_id(),
        kind: JournalKind::Delete,
        state: JournalState::Prepared,
        revision: 0,
        placements: vec![dp_nf.id],
        created_at: now - 10,
        updated_at: now - 10,
    };
    db.begin_journal(&j_nf, &[dp_nf]).unwrap();

    let mut dp_exp = p_expired.clone();
    dp_exp.state = PlacementState::DeletePending;
    let j_exp = JournalEntry {
        id: uuid::Uuid::new_v4(),
        owner_account_id: owner.account().account_id(),
        kind: JournalKind::Delete,
        state: JournalState::Prepared,
        revision: 0,
        placements: vec![dp_exp.id],
        created_at: now - super::DELETE_JOURNAL_TTL_SECS - 10,
        updated_at: now - super::DELETE_JOURNAL_TTL_SECS - 10,
    };
    db.begin_journal(&j_exp, &[dp_exp]).unwrap();

    let host_a_acct = host_a.account().account_id();
    let ledger_a_before = db.get_bilateral_ledger(host_a_acct).unwrap().unwrap();
    let ledger_b_before = db
        .get_bilateral_ledger(host_b.account().account_id())
        .unwrap()
        .unwrap();

    // Mock network: host_a returns RemoteError::NotFound cleanly; host_b is unreachable.
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<NetworkCommand>(32);
    let network = NetworkHandle { cmd_tx };
    let host_a_peer = host_a.device_keypair().public().to_peer_id();
    let owner_peer = owner.device_keypair().public().to_peer_id();
    let adm_a =
        crate::network::protocol::Admission::new(host_a.account().account_id(), vec![]).unwrap();
    let resp_task = tokio::spawn(async move {
        while let Some(cmd) = cmd_rx.recv().await {
            if let NetworkCommand::ConnectPlacementPeer { response, .. } = cmd {
                let _ = response.send(Ok(()));
            } else if let NetworkCommand::Placement {
                peer,
                request,
                response,
                ..
            } = cmd
            {
                let ts = crate::common::time::unix_timestamp().unwrap_or(now);
                if peer == host_a_peer {
                    let reply = match &request.control.body {
                        crate::network::protocol::RequestOperation::Hello => {
                            let ch = adm_a.hello(&request.control, owner_peer, ts).unwrap();
                            Response::signed(
                                &host_a,
                                &request.control,
                                ch.session,
                                ResponseOperation::Challenge { challenge: ch },
                                vec![],
                                ts,
                            )
                        }
                        crate::network::protocol::RequestOperation::Prove { .. } => {
                            let exp = adm_a.prove(&request.control, owner_peer, ts).unwrap();
                            Response::signed(
                                &host_a,
                                &request.control,
                                request.control.auth.session,
                                ResponseOperation::Ready {
                                    expires_at: exp,
                                    pool_open: Some(true),
                                },
                                vec![],
                                ts,
                            )
                        }
                        _ => Response::signed(
                            &host_a,
                            &request.control,
                            request.control.auth.session,
                            ResponseOperation::Error {
                                code: RemoteError::NotFound,
                            },
                            vec![],
                            ts,
                        ),
                    };
                    let _ = response.send(Ok(reply.unwrap()));
                } else {
                    let _ = response.send(Err(NetworkError::PeerUnreachable("offline".into())));
                }
            }
        }
    });

    let workers = crate::workers::WorkerSet::new(tokio_util::sync::CancellationToken::new());
    let clients = Arc::new(crate::network::protocol::PlacementClientPool::new(
        owner.clone(),
        network.clone(),
        workers.clone(),
    ));
    let sentinel = super::Sentinel::new(
        db.clone(),
        network.clone(),
        Arc::new(
            crate::runtime_config::RuntimeConfig::new(cfg, &temp.path().join("cfg.toml")).unwrap(),
        ),
    )
    .with_identity_bundle(owner.clone())
    .with_placement_pool(clients)
    .with_durability_monitor(Arc::new(DurabilityMonitor::default()));

    sentinel
        .reap_pending_deletes(now, tokio_util::sync::CancellationToken::new())
        .await;

    assert!(db.unfinished_journals().unwrap().is_empty());
    assert_eq!(
        db.get_placement(p_notfound.id).unwrap().unwrap().state,
        PlacementState::Deleted
    );
    assert_eq!(
        db.get_placement(p_expired.id).unwrap().unwrap().state,
        PlacementState::Deleted
    );
    // Reaping must NEVER duplicate severance or double-subtract bytes_stored_by_peer.
    let ledger_a_after = db.get_bilateral_ledger(host_a_acct).unwrap().unwrap();
    let ledger_b_after = db
        .get_bilateral_ledger(host_b.account().account_id())
        .unwrap()
        .unwrap();
    assert_eq!(
        ledger_a_after.bytes_stored_by_peer,
        ledger_a_before.bytes_stored_by_peer
    );
    assert_eq!(
        ledger_a_after.balance_byte_seconds,
        ledger_a_before.balance_byte_seconds
    );
    assert_eq!(
        ledger_b_after.bytes_stored_by_peer,
        ledger_b_before.bytes_stored_by_peer
    );
    assert_eq!(
        ledger_b_after.balance_byte_seconds,
        ledger_b_before.balance_byte_seconds
    );

    drop(sentinel);
    drop(network);
    let _ = workers.shutdown(std::time::Duration::from_secs(2)).await;
    let _ = resp_task.await;
}

#[test]
fn reconcile_flips_repaired_file_to_healthy_immediately_after_replacement_audit() {
    use crate::controller::durability::DurabilityMonitor;
    use crate::identity::{IdentityBundle, generate_mnemonic};
    use crate::metadata::{
        BackupIntent, BackupPolicy, FileManifest, FileStorage, JournalEntry, JournalKind,
        JournalState, OutboundAuditOutcome, PeerStats, PlacementHost, PlacementId, PlacementRecord,
        PlacementState, ReceiptBinding, StorageReceipt, StripeProfile, TransferDirection,
        TransferProgress, TransferStatus,
    };
    use uuid::Uuid;

    let temp = tempfile::tempdir().unwrap();
    let db =
        Arc::new(MetadataDb::open(&temp.path().join("meta.redb"), &Default::default()).unwrap());
    let now = 1_750_000_000u64;

    let owner_words = generate_mnemonic().unwrap();
    let owner = IdentityBundle::from_mnemonic(&owner_words, now - 100).unwrap();
    let owner_acct = owner.account().account_id();

    let mut hosts = Vec::new();
    for _ in 0..crate::config::TOTAL_SHARDS {
        let words = generate_mnemonic().unwrap();
        hosts.push(IdentityBundle::from_mnemonic(&words, now - 100).unwrap());
    }

    let file_id = Uuid::new_v4();
    let version_id = Uuid::new_v4();
    let profile = StripeProfile::new(16).unwrap();
    let source_size = 1024 * 1024;
    let shard_size = 4096u64;
    let intent = BackupIntent {
        file_id,
        file_version_id: version_id,
        owner_account_id: owner_acct,
        source_size,
        source_hash: [4u8; 32],
        nonce: [5u8; 24],
        profile,
        policy: BackupPolicy::IndependentHosts,
        created_at: now - 60,
    };
    let mut transfer = TransferProgress {
        id: Uuid::new_v4(),
        file_id: Some(file_id),
        direction: TransferDirection::Upload,
        status: TransferStatus::InProgress,
        file_name: "healed.bin".into(),
        file_size: source_size,
        total_chunks: 1,
        chunks_completed: 0,
        bytes_transferred: 0,
        started_at: now - 60,
        updated_at: now - 60,
        error: None,
        source_path: None,
        nonce: Some(intent.nonce),
        content_hash: Some(intent.source_hash),
    };
    db.begin_backup(&intent, &transfer).unwrap();
    db.prepare_backup_chunk(file_id, 0, &[[44u8; 32]; 14], 4096)
        .unwrap();

    let mut pending = Vec::new();
    let mut committed = Vec::new();
    for (idx, host) in hosts.iter().enumerate() {
        let peer_id = host.device_keypair().public().to_peer_id();
        let pid = PlacementId::random();
        let binding = ReceiptBinding {
            placement_id: pid,
            owner_account_id: owner_acct,
            storage_recipient_public_key: [3u8; 32],
            source_size: shard_size,
            sealed_size: shard_size + 72,
            sealed_root: [9u8; 32],
            sealed_audit_root: [10u8; 32],
            store_fingerprint: crate::metadata::placement_store_fingerprint(
                pid, owner_acct, [3u8; 32], shard_size, [44u8; 32],
            ),
        };
        let receipt =
            StorageReceipt::sign(binding, now - 50, host.certificate(), host.device_keypair())
                .unwrap();
        let base = PlacementRecord {
            id: pid,
            owner_account_id: owner_acct,
            file_id,
            file_version_id: version_id,
            chunk_index: 0,
            shard_index: idx as u16,
            source_size: shard_size,
            source_hash: [44u8; 32],
            storage_recipient_public_key: [3u8; 32],
            host: None,
            state: PlacementState::Pending,
            receipt: None,
            created_at: now - 60,
            updated_at: now - 60,
        };
        pending.push(base.clone());
        let mut done_row = base;
        done_row.host = Some(PlacementHost {
            account_id: host.account().account_id(),
            device_peer_id: peer_id.to_bytes(),
            addresses: Vec::new(),
        });
        done_row.state = PlacementState::Committed;
        done_row.receipt = Some(receipt);
        done_row.updated_at = now - 50;
        committed.push(done_row);
    }
    let journal = JournalEntry {
        id: Uuid::new_v4(),
        owner_account_id: owner_acct,
        kind: JournalKind::Upload,
        state: JournalState::Prepared,
        revision: 0,
        placements: pending.iter().map(|r| r.id).collect(),
        created_at: now - 60,
        updated_at: now - 60,
    };
    db.begin_journal(&journal, &pending).unwrap();
    db.advance_journal(journal.id, 0, JournalState::Applying, now - 50, &committed)
        .unwrap();
    db.advance_journal(journal.id, 1, JournalState::Committed, now - 49, &[])
        .unwrap();

    for host in &hosts[1..] {
        db.put_peer(
            &host.device_keypair().public().to_peer_id().to_bytes(),
            &PeerStats {
                last_successful_audit: now - 30,
                last_seen: now - 30,
                ..Default::default()
            },
        )
        .unwrap();
    }

    transfer.status = TransferStatus::Completed;
    transfer.chunks_completed = 1;
    transfer.bytes_transferred = source_size;
    transfer.updated_at = now - 49;
    let manifest = FileManifest {
        storage: FileStorage::Direct,
        profile,
        id: file_id,
        name: "healed.bin".into(),
        size: source_size,
        content_hash: intent.source_hash,
        nonce: intent.nonce,
        merkle_root: [8u8; 32],
        created_at: now - 60,
        expires_at: None,
    };
    db.finish_backup(&manifest, &transfer).unwrap();

    let durability = DurabilityMonitor::default();
    // Simulate pre-repair degraded state (shard 0 failed; host 0 never audited yet).
    super::audits::reconcile_verified_file_health_with_db(
        &db,
        Some(&durability),
        now,
        &HashSet::from([file_id]),
        &HashSet::from([committed[0].id]),
        &HashSet::new(),
    );
    assert_eq!(
        db.get_file_health(&file_id).unwrap().unwrap().status,
        crate::metadata::HealthStatus::AtRisk
    );

    // Record the post-repair Merkle audit pass for shard 0's host and reconcile with no failed IDs.
    let repaired_peer = hosts[0].device_keypair().public().to_peer_id().to_bytes();
    db.record_outbound_audit(&repaired_peer, OutboundAuditOutcome::MerklePass, now + 5)
        .unwrap();
    super::audits::reconcile_verified_file_health_with_db(
        &db,
        Some(&durability),
        now + 5,
        &HashSet::from([file_id]),
        &HashSet::new(),
        &HashSet::new(),
    );
    let healed = db.get_file_health(&file_id).unwrap().unwrap();
    assert_eq!(healed.status, crate::metadata::HealthStatus::Healthy);
    assert_eq!(healed.healthy_shards, crate::config::TOTAL_SHARDS);
    assert!(durability.has_fresh_verified(&file_id));
}

#[tokio::test]
async fn degraded_alpha_diversity_rebalance_ignores_bootnodes_and_never_clamps_14_to_13() {
    use crate::controller::durability::DurabilityMonitor;
    use crate::identity::IdentityBundle;
    use crate::metadata::{
        BackupIntent, BackupPolicy, FileManifest, FileStorage, JournalEntry, JournalKind,
        JournalState, MetadataDb, PeerStats, PlacementHost, PlacementId, PlacementRecord,
        PlacementState, ReceiptBinding, StorageReceipt, StripeProfile, TransferDirection,
        TransferProgress, TransferStatus, repair_policy::RepairKey,
    };
    use crate::network::{NetworkCommand, NetworkHandle};
    use std::collections::HashSet;
    use std::sync::Arc;
    use uuid::Uuid;

    let temp = tempfile::tempdir().unwrap();
    let db = Arc::new(
        MetadataDb::open(
            &temp.path().join("metadata.redb"),
            &crate::config::MetadataConfig::default(),
        )
        .unwrap(),
    );
    let now = crate::common::time::unix_timestamp().unwrap();

    let owner_words = crate::identity::generate_mnemonic().unwrap();
    let owner = IdentityBundle::from_mnemonic(&owner_words, now - 100).unwrap();
    let owner_acct = owner.account().account_id();
    let storage_hosts: Vec<IdentityBundle> = (0..6)
        .map(|_| {
            let words = crate::identity::generate_mnemonic().unwrap();
            IdentityBundle::from_mnemonic(&words, now - 100).unwrap()
        })
        .collect();
    let bootnodes: Vec<PeerId> = (0..2)
        .map(|_| {
            libp2p::identity::Keypair::generate_ed25519()
                .public()
                .to_peer_id()
        })
        .collect();

    let file_id = Uuid::new_v4();
    let version_id = Uuid::new_v4();
    let profile = StripeProfile::default();
    let source_size = 1024u64;
    let shard_size = 128u64;
    let intent = BackupIntent {
        file_id,
        file_version_id: version_id,
        owner_account_id: owner_acct,
        source_size,
        source_hash: [4u8; 32],
        nonce: [5u8; 24],
        profile,
        policy: BackupPolicy::DegradedAlpha,
        created_at: now - 60,
    };
    let mut transfer = TransferProgress {
        id: Uuid::new_v4(),
        file_id: Some(file_id),
        direction: TransferDirection::Upload,
        status: TransferStatus::InProgress,
        file_name: "alpha-14-shards.bin".into(),
        file_size: source_size,
        total_chunks: 1,
        chunks_completed: 0,
        bytes_transferred: 0,
        started_at: now - 60,
        updated_at: now - 60,
        error: None,
        source_path: None,
        nonce: Some(intent.nonce),
        content_hash: Some(intent.source_hash),
    };
    db.begin_backup(&intent, &transfer).unwrap();

    let mut pending = Vec::new();
    let mut committed = Vec::new();
    for idx in 0..crate::config::TOTAL_SHARDS {
        let host = &storage_hosts[idx % storage_hosts.len()];
        let peer_id = host.device_keypair().public().to_peer_id();
        let pid = PlacementId::random();
        let binding = ReceiptBinding {
            placement_id: pid,
            owner_account_id: owner_acct,
            storage_recipient_public_key: [3u8; 32],
            source_size: shard_size,
            sealed_size: shard_size + 72,
            sealed_root: [9u8; 32],
            sealed_audit_root: [10u8; 32],
            store_fingerprint: crate::metadata::placement_store_fingerprint(
                pid, owner_acct, [3u8; 32], shard_size, [44u8; 32],
            ),
        };
        let receipt =
            StorageReceipt::sign(binding, now - 50, host.certificate(), host.device_keypair())
                .unwrap();
        let base = PlacementRecord {
            id: pid,
            owner_account_id: owner_acct,
            file_id,
            file_version_id: version_id,
            chunk_index: 0,
            shard_index: idx as u16,
            source_size: shard_size,
            source_hash: [44u8; 32],
            storage_recipient_public_key: [3u8; 32],
            host: None,
            state: PlacementState::Pending,
            receipt: None,
            created_at: now - 60,
            updated_at: now - 60,
        };
        pending.push(base.clone());
        let mut done_row = base;
        done_row.host = Some(PlacementHost {
            account_id: host.account().account_id(),
            device_peer_id: peer_id.to_bytes(),
            addresses: Vec::new(),
        });
        done_row.state = PlacementState::Committed;
        done_row.receipt = Some(receipt);
        done_row.updated_at = now - 50;
        committed.push(done_row);
    }
    let journal = JournalEntry {
        id: Uuid::new_v4(),
        owner_account_id: owner_acct,
        kind: JournalKind::Upload,
        state: JournalState::Prepared,
        revision: 0,
        placements: pending.iter().map(|r| r.id).collect(),
        created_at: now - 60,
        updated_at: now - 60,
    };
    db.begin_journal(&journal, &pending).unwrap();
    db.advance_journal(journal.id, 0, JournalState::Applying, now - 50, &committed)
        .unwrap();
    db.advance_journal(journal.id, 1, JournalState::Committed, now - 49, &[])
        .unwrap();

    for host in &storage_hosts {
        db.put_peer(
            &host.device_keypair().public().to_peer_id().to_bytes(),
            &PeerStats {
                last_successful_audit: now - 30,
                last_seen: now - 30,
                ..Default::default()
            },
        )
        .unwrap();
    }

    transfer.status = TransferStatus::Completed;
    transfer.chunks_completed = 1;
    transfer.bytes_transferred = source_size;
    transfer.updated_at = now - 49;
    let manifest = FileManifest {
        storage: FileStorage::Direct,
        profile,
        id: file_id,
        name: "alpha-14-shards.bin".into(),
        size: source_size,
        content_hash: intent.source_hash,
        nonce: intent.nonce,
        merkle_root: [8u8; 32],
        created_at: now - 60,
        expires_at: None,
    };
    db.finish_backup(&manifest, &transfer).unwrap();

    // 1. Connected zero-storage bootnodes (6 storage + 2 bootnodes = 8 > 6) must NOT trigger
    //    `run_open_mesh_diversity_rebalance` when all storage peers already hold shards.
    let mut connected_all: Vec<PeerId> = storage_hosts
        .iter()
        .map(|h| h.device_keypair().public().to_peer_id())
        .collect();
    connected_all.extend(bootnodes.iter().copied());
    let zero_storage_set: HashSet<PeerId> = bootnodes.iter().copied().collect();

    let (cmd_tx, mut cmd_rx) = tokio::sync::mpsc::channel::<NetworkCommand>(16);
    let mock_net = tokio::spawn(async move {
        while let Some(cmd) = cmd_rx.recv().await {
            match cmd {
                NetworkCommand::GetConnectedPeers { response } => {
                    let _ = response.send(connected_all.clone());
                }
                NetworkCommand::GetZeroStoragePeers { response } => {
                    let _ = response.send(zero_storage_set.clone());
                }
                NetworkCommand::GetRelayedOnlyPeers { response } => {
                    let _ = response.send(HashSet::new());
                }
                _ => {}
            }
        }
    });

    let cfg = Arc::new(
        crate::runtime_config::RuntimeConfig::new(
            crate::config::BackditConfig::default(),
            &temp.path().join("config.toml"),
        )
        .unwrap(),
    );
    let sentinel = Sentinel::new(Arc::clone(&db), NetworkHandle { cmd_tx }, cfg);
    sentinel.run_open_mesh_diversity_rebalance(now).await;
    mock_net.abort();

    let key = RepairKey {
        file: file_id,
        version: version_id,
        stripe: 0,
    };
    assert!(
        db.repair_job(key).unwrap().is_none(),
        "zero-storage bootnodes must not queue diversity rebalance jobs"
    );

    // 2. Even if a diversity-rebalance repair job IS active on a healthy 14/14 DegradedAlpha
    //    stripe, `reconcile_verified_file_health_with_db` must never clamp it down to 13/14.
    let policy = crate::metadata::repair_policy::RepairPolicy::default();
    db.request_manual_repair(key, now, &policy).unwrap();
    assert!(db.repair_job(key).unwrap().is_some());

    let durability = DurabilityMonitor::default();
    super::audits::reconcile_verified_file_health_with_db(
        &db,
        Some(&durability),
        now,
        &HashSet::from([file_id]),
        &HashSet::new(),
        &HashSet::new(),
    );
    let health = db.get_file_health(&file_id).unwrap().unwrap();
    assert_eq!(
        health.min_chunk_shards as usize,
        crate::config::TOTAL_SHARDS,
        "14/14 DegradedAlpha stripe must not be clamped to 13/14"
    );
    assert_eq!(health.healthy_shards, crate::config::TOTAL_SHARDS);
    let cached_facts = durability
        .cached_facts_for_test(&file_id)
        .expect("durability entry recorded");
    assert!(
        cached_facts.is_intentional_small_swarm(),
        "14/14 DegradedAlpha file must report intentional small-swarm durability, not degraded"
    );
}

#[test]
fn lra_plus_random_sweep_covers_all_placements_includes_random_slot_and_prunes_deleted() {
    use super::audits::{prune_last_audited_map, select_lra_plus_random_placements};
    use crate::account::AccountId;
    use crate::metadata::{PlacementId, PlacementRecord, PlacementState};
    use rand::SeedableRng;
    use std::collections::{HashMap, HashSet};

    let owner_acct = AccountId::from_public_key(
        ed25519_dalek::SigningKey::from_bytes(&[1u8; 32])
            .verifying_key()
            .to_bytes(),
    )
    .unwrap();
    let make_placement = |idx: u16| PlacementRecord {
        id: PlacementId::random(),
        owner_account_id: owner_acct,
        file_id: uuid::Uuid::new_v4(),
        file_version_id: uuid::Uuid::new_v4(),
        chunk_index: 0,
        shard_index: idx,
        source_size: 4096,
        source_hash: [idx as u8; 32],
        storage_recipient_public_key: [2u8; 32],
        host: None,
        state: PlacementState::Committed,
        receipt: None,
        created_at: 100,
        updated_at: 100,
    };

    // 1. Over repeated cycles with intensity=3 over 10 placements (2 LRA + 1 random),
    //    every placement must be covered within ceil(10 / 2) = 5 cycles deterministically.
    let placements: Vec<PlacementRecord> = (0..10).map(make_placement).collect();
    let mut last_audited: HashMap<PlacementId, u64> = HashMap::new();
    let mut rng = rand::rngs::StdRng::seed_from_u64(42);
    for cycle in 1u64..=5 {
        let picked =
            select_lra_plus_random_placements(placements.clone(), 3, &last_audited, &mut rng);
        assert_eq!(picked.len(), 3);
        let unique: HashSet<PlacementId> = picked.iter().map(|p| p.id).collect();
        assert_eq!(unique.len(), 3, "selected placements must be distinct");
        for p in picked {
            last_audited.insert(p.id, cycle * 100);
        }
    }
    assert_eq!(
        last_audited.len(),
        placements.len(),
        "LRA + 1 random must cover every placement deterministically without starvation"
    );

    // 2. When 2 oldest placements have timestamp 10 and the rest have timestamp 1000,
    //    intensity=3 must pick both oldest (LRA) plus 1 non-LRA random slot from the rest.
    let mut skewed_map: HashMap<PlacementId, u64> = HashMap::new();
    for (i, p) in placements.iter().enumerate() {
        skewed_map.insert(p.id, if i < 2 { 10 } else { 1000 });
    }
    let picked = select_lra_plus_random_placements(placements.clone(), 3, &skewed_map, &mut rng);
    assert_eq!(picked.len(), 3);
    let picked_ids: HashSet<PlacementId> = picked.iter().map(|p| p.id).collect();
    assert!(picked_ids.contains(&placements[0].id));
    assert!(picked_ids.contains(&placements[1].id));
    assert!(
        picked.iter().any(|p| skewed_map[&p.id] == 1000),
        "must include 1 random non-LRA placement when peer_placements.len() > intensity"
    );

    // 3. When peer_placements.len() <= intensity, all placements are returned.
    let small_picked =
        select_lra_plus_random_placements(placements[..2].to_vec(), 3, &skewed_map, &mut rng);
    assert_eq!(small_picked.len(), 2);

    // 4. Pruned/deleted placements are evicted from the in-memory map.
    let active: HashSet<PlacementId> = placements[..4].iter().map(|p| p.id).collect();
    prune_last_audited_map(&mut last_audited, &active);
    assert_eq!(last_audited.len(), 4);
    assert!(last_audited.keys().all(|id| active.contains(id)));
}

#[test]
fn adaptive_tenured_audit_plan_scales_for_1yr_lra_and_wakes_large_peers_under_12h() {
    use crate::metadata::{
        AUDIT_INTERVAL_TENURED_SECS, MAX_TENURED_AUDIT_INTENSITY, MIN_TENURED_AUDIT_INTERVAL_SECS,
        PeerStats, RiskLevel, adaptive_tenured_audit_plan,
    };

    // 50 MB (2 shards) -> base (3, 12h)
    assert_eq!(
        adaptive_tenured_audit_plan(2),
        (3, AUDIT_INTERVAL_TENURED_SECS)
    );
    // 500 GB (2_400 shards) -> ceil(2400/730) = 4, 12h
    assert_eq!(
        adaptive_tenured_audit_plan(2_400),
        (4, AUDIT_INTERVAL_TENURED_SECS)
    );
    // 1 TB (4_800 shards) -> ceil(4800/730) = 7, 12h
    assert_eq!(
        adaptive_tenured_audit_plan(4_800),
        (7, AUDIT_INTERVAL_TENURED_SECS)
    );
    // 4 TB (19_115 shards) -> needed=27 > 24 -> (24, 43_200 * 24 / 27 = 38_400s)
    assert_eq!(
        adaptive_tenured_audit_plan(19_115),
        (MAX_TENURED_AUDIT_INTENSITY, 38_400)
    );
    // 10 TB (47_787 shards) -> needed=66 > 24 -> (24, 43_200 * 24 / 66 = 15_709s)
    assert_eq!(
        adaptive_tenured_audit_plan(47_787),
        (MAX_TENURED_AUDIT_INTENSITY, 15_709)
    );
    // Extreme (200_000 shards) -> clamped to (24, 7_200s = 2h floor)
    assert_eq!(
        adaptive_tenured_audit_plan(200_000),
        (MAX_TENURED_AUDIT_INTENSITY, MIN_TENURED_AUDIT_INTERVAL_SECS)
    );

    // Guardrail: > 3.7 TB Tenured peer evaluates as due at its shortened < 12h interval
    // (not blocked by static 43_200s `should_audit`).
    let stats = PeerStats {
        successful_audits: 25,
        score: 10,
        last_audit_timestamp: 1_750_000_000,
        ..Default::default()
    };
    assert_eq!(stats.risk_level(), RiskLevel::Tenured);
    assert!(!stats.should_audit(1_750_000_000 + 38_400));
    assert!(!stats.should_audit_for_host(1_750_000_000 + 38_399, 19_115));
    assert!(stats.should_audit_for_host(1_750_000_000 + 38_400, 19_115));
}

#[tokio::test]
async fn banned_peer_with_non_repairable_files_settles_offline_repairs_queued() {
    use crate::identity::IdentityBundle;
    use crate::metadata::{
        BackupIntent, BackupPolicy, FileManifest, FileStorage, JournalEntry, JournalKind,
        JournalState, PeerStats, PlacementHost, PlacementId, PlacementRecord, PlacementState,
        ReceiptBinding, StorageReceipt, StripeProfile, TransferDirection, TransferProgress,
        TransferStatus,
    };
    use crate::network::NetworkHandle;
    use std::collections::HashSet;
    use tokio::sync::mpsc;

    let tmp = tempfile::tempdir().unwrap();
    let db =
        Arc::new(MetadataDb::open_in_memory(&crate::config::MetadataConfig::default()).unwrap());
    let (cmd_tx, _cmd_rx) = mpsc::channel(4);
    let cfg = Arc::new(
        crate::runtime_config::RuntimeConfig::new(
            crate::config::BackditConfig::default(),
            &tmp.path().join("config.toml"),
        )
        .unwrap(),
    );
    let sentinel = Sentinel::new(Arc::clone(&db), NetworkHandle { cmd_tx }, cfg);

    let now = 1_750_000_000u64;
    let owner_words = crate::identity::generate_mnemonic().unwrap();
    let owner = IdentityBundle::from_mnemonic(&owner_words, now - 400_000).unwrap();
    let owner_acct = owner.account().account_id();
    let host_words = crate::identity::generate_mnemonic().unwrap();
    let host = IdentityBundle::from_mnemonic(&host_words, now - 400_000).unwrap();
    let peer_bytes = host.device_keypair().public().to_peer_id().to_bytes();

    // 1. Uncommitted file (has a Committed placement on banned peer, but no TABLE_FILES manifest).
    let uncommitted_file = uuid::Uuid::new_v4();
    let uncommitted_ver = uuid::Uuid::new_v4();
    let pid1 = PlacementId::random();
    let binding = ReceiptBinding {
        placement_id: pid1,
        owner_account_id: owner_acct,
        storage_recipient_public_key: [3u8; 32],
        source_size: 128,
        sealed_size: 200,
        sealed_root: [9u8; 32],
        sealed_audit_root: [10u8; 32],
        store_fingerprint: crate::metadata::placement_store_fingerprint(
            pid1, owner_acct, [3u8; 32], 128, [1u8; 32],
        ),
    };
    let receipt1 = StorageReceipt::sign(
        binding,
        now - 400_000,
        host.certificate(),
        host.device_keypair(),
    )
    .unwrap();
    let pending1 = PlacementRecord {
        id: pid1,
        owner_account_id: owner_acct,
        file_id: uncommitted_file,
        file_version_id: uncommitted_ver,
        chunk_index: 0,
        shard_index: 0,
        source_size: 128,
        source_hash: [1u8; 32],
        storage_recipient_public_key: [3u8; 32],
        host: None,
        state: PlacementState::Pending,
        receipt: None,
        created_at: now - 400_000,
        updated_at: now - 400_000,
    };
    let mut committed1 = pending1.clone();
    committed1.host = Some(PlacementHost {
        account_id: host.account().account_id(),
        device_peer_id: peer_bytes.clone(),
        addresses: Vec::new(),
    });
    committed1.state = PlacementState::Committed;
    committed1.receipt = Some(receipt1);
    let j1 = JournalEntry {
        id: uuid::Uuid::new_v4(),
        owner_account_id: owner_acct,
        kind: JournalKind::Upload,
        state: JournalState::Prepared,
        revision: 0,
        placements: vec![pid1],
        created_at: now - 400_000,
        updated_at: now - 400_000,
    };
    db.begin_journal(&j1, &[pending1]).unwrap();
    let j1 = db
        .advance_journal(j1.id, 0, JournalState::Applying, now - 400_000, &[])
        .unwrap();
    db.advance_journal(
        j1.id,
        j1.revision,
        JournalState::Committed,
        now - 400_000,
        &[committed1],
    )
    .unwrap();

    // 2. Deleting file (marked in TABLE_BACKUP_DELETIONS).
    let deleting_file = uuid::Uuid::new_v4();
    let deleting_ver = uuid::Uuid::new_v4();
    let intent = BackupIntent {
        file_id: deleting_file,
        file_version_id: deleting_ver,
        owner_account_id: owner_acct,
        source_size: 1024,
        source_hash: [2u8; 32],
        nonce: [2u8; 24],
        profile: StripeProfile::new(64).unwrap(),
        policy: BackupPolicy::DegradedAlpha,
        created_at: now - 400_000,
    };
    let transfer = TransferProgress {
        id: uuid::Uuid::new_v4(),
        file_id: Some(deleting_file),
        direction: TransferDirection::Upload,
        status: TransferStatus::InProgress,
        file_name: "del.bin".into(),
        file_size: 1024,
        total_chunks: 1,
        chunks_completed: 0,
        bytes_transferred: 0,
        started_at: now - 400_000,
        updated_at: now - 400_000,
        error: None,
        source_path: None,
        nonce: Some(intent.nonce),
        content_hash: Some(intent.source_hash),
    };
    db.begin_backup(&intent, &transfer).unwrap();
    db.put_file(&FileManifest {
        storage: FileStorage::Direct,
        profile: StripeProfile::new(64).unwrap(),
        id: deleting_file,
        name: "del.bin".into(),
        size: 1024,
        content_hash: [2u8; 32],
        nonce: [2u8; 24],
        merkle_root: [0; 32],
        created_at: now - 400_000,
        expires_at: None,
    })
    .unwrap();
    db.mark_backup_deleting(&intent, now - 10).unwrap();

    // Mark peer offline long enough to trigger offline ban.
    let stats = PeerStats {
        last_seen: now - 200 * 3600,
        last_successful_audit: now - 200 * 3600,
        ..Default::default()
    };
    db.put_peer(&peer_bytes, &stats).unwrap();
    db.set_peer_next_offline_check_due(&peer_bytes, now - 1)
        .unwrap();

    let mut repairs_queued = HashSet::new();
    sentinel.check_offline_bans(now, &mut repairs_queued).await;

    let updated = db.get_peer(&peer_bytes).unwrap().unwrap();
    assert!(
        updated.offline_repairs_queued,
        "non-repairable/deleting files must not prevent offline_repairs_queued from settling"
    );
}

#[test]
fn select_pending_delete_journals_rotates_failed_applying_behind_newer_deletes() {
    use crate::metadata::{JournalEntry, JournalKind, JournalState};
    let mut entries = Vec::new();
    let owner = crate::account::AccountKeys::from_mnemonic(
        &bip39::Mnemonic::from_entropy(&[1u8; 32]).unwrap(),
    )
    .unwrap()
    .account_id();
    // 70 older Applying journals stuck on offline hosts (updated_at 1_000..1_069).
    for i in 0..70u64 {
        entries.push(JournalEntry {
            id: uuid::Uuid::from_u128((1000 + i) as u128),
            owner_account_id: owner,
            kind: JournalKind::Delete,
            state: JournalState::Applying,
            revision: 2,
            created_at: 100 + i,
            updated_at: 1_000 + i,
            placements: vec![],
        });
    }
    // Newer Prepared delete created strictly later (updated_at 2_000) for a reachable host.
    let newer_reachable = uuid::Uuid::from_u128(u128::MAX);
    entries.push(JournalEntry {
        id: newer_reachable,
        owner_account_id: owner,
        kind: JournalKind::Delete,
        state: JournalState::Prepared,
        revision: 1,
        created_at: 2_000,
        updated_at: 2_000,
        placements: vec![],
    });

    // Cycle 1: no prior attempts recorded yet; selects the oldest 64 Applying journals.
    let mut attempts = std::collections::HashMap::new();
    let cycle1 = super::maintenance::select_pending_delete_journals(entries.clone(), &attempts, 64);
    assert_eq!(cycle1.len(), 64);
    assert!(!cycle1.iter().any(|e| e.id == newer_reachable));

    // All 64 offline Applying journals fail and are marked with attempt sequence 1.
    for e in &cycle1 {
        attempts.insert(e.id, 1);
    }

    // Cycle 2: the remaining 6 untried older journals + the newer reachable delete (attempt 0)
    // must be selected ahead of all 64 previously failed Applying journals.
    let cycle2 = super::maintenance::select_pending_delete_journals(entries, &attempts, 64);
    assert_eq!(cycle2.len(), 64);
    assert!(
        cycle2[..7].iter().any(|e| e.id == newer_reachable),
        "newer untried delete must not be starved behind 64 failed Applying journals"
    );
    assert_eq!(cycle2[6].id, newer_reachable);
}
