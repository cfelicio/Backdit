use super::*;

// ========================================================================

#[test]
fn test_record_online_hour_idempotent() {
    let mut stats = PeerStats::default();
    let now = 86400 * 100; // Arbitrary timestamp

    // Recording at same hour should only increment once
    stats.record_online_hour(now);
    assert_eq!(stats.online_hours_today, 1);

    stats.record_online_hour(now + 100); // Same hour
    assert_eq!(
        stats.online_hours_today, 1,
        "Should be idempotent within same hour"
    );

    // New hour should increment
    stats.record_online_hour(now + 3600); // Next hour
    assert_eq!(stats.online_hours_today, 2);
}

#[test]
fn test_retention_credit_welcome_phase() {
    // Simulate 24 hours online (full day)
    let mut stats = PeerStats {
        online_hours_today: 24,
        ..Default::default()
    };
    stats.update_retention_credit(86400); // Day 1

    // Welcome phase: 1:1 accrual, 0.5x decay
    // 24h online, 0h offline → +24 credit, -0 loss = 24
    assert_eq!(stats.retention_credit, 24);
    assert_eq!(stats.compute_retention_days(), 1); // 24h = 1 day
}

#[test]
fn test_retention_8h_breakeven() {
    let mut stats = PeerStats {
        retention_credit: 100, // Some starting credit (in Welcome phase)
        ..Default::default()
    };

    // Simulate 8h online, 16h offline (the "8h Wall")
    stats.online_hours_today = 8;
    stats.update_retention_credit(86400); // Day 1

    // Welcome phase: +8 gain, 16h / 2 = -8 loss → net 0
    assert_eq!(stats.retention_credit, 100, "8h online should break even");
}

#[test]
fn test_retention_tenure_phase_slow_accrual() {
    let mut stats = PeerStats {
        retention_credit: 400, // Beyond Welcome phase (336h)
        ..Default::default()
    };

    // Simulate 24 hours online (full day)
    stats.online_hours_today = 24;
    stats.update_retention_credit(86400); // Day 1

    // Tenure phase: 0.2x accrual (24h / 5 = +4), 0.1x decay (0h / 10 = 0)
    assert_eq!(stats.retention_credit, 404);
}

#[test]
fn test_retention_credit_decay_offline() {
    let mut stats = PeerStats {
        retention_credit: 240, // 10 days credit (in Welcome phase)
        ..Default::default()
    };

    // Simulate 0 hours online (fully offline day)
    stats.online_hours_today = 0;
    stats.update_retention_credit(86400);

    // Welcome phase: 0 gain, 24h / 2 = -12 loss
    assert_eq!(stats.retention_credit, 228);
}

#[test]
fn test_retention_credit_max_cap() {
    use crate::metadata::MAX_RETENTION_HOURS;

    // Start at 1438 (Tenure phase). Gain = 24/5 = 4, would be 1442, capped at 1440.
    let mut stats = PeerStats {
        retention_credit: MAX_RETENTION_HOURS - 2,
        ..Default::default()
    };
    stats.online_hours_today = 24;

    stats.update_retention_credit(86400);

    // Should cap at MAX_RETENTION_HOURS (1440)
    assert_eq!(stats.retention_credit, MAX_RETENTION_HOURS);
}

#[test]
fn test_retention_credit_no_floor() {
    // New peers start with 0 retention (no free grace period)
    let stats = PeerStats::default();
    assert_eq!(stats.retention_credit, 0);
    assert_eq!(stats.compute_retention_days(), 0);
}

#[test]
fn test_retention_credit_hard_ban_override() {
    // Proven malicious actors (hard-banned) get 0 retention regardless of credit
    let mut stats = PeerStats {
        retention_credit: 1440, // Max credit (60 days in hours)
        score: 50,              // Good standing
        ..Default::default()
    };
    assert_eq!(stats.compute_retention_days(), 60);

    // Hard-banned (score < -50) → 0 days
    stats.score = -55;
    assert_eq!(
        stats.compute_retention_days(),
        0,
        "Hard-banned = 0 retention"
    );

    // Just above hard-ban threshold keeps retention
    stats.score = -50;
    assert_eq!(
        stats.compute_retention_days(),
        60,
        "At threshold = keeps retention"
    );
}

#[test]
fn test_retention_aware_file_health() {
    let db = temp_db();
    let now =
        crate::common::time::unix_timestamp().expect("system clock should be after UNIX epoch");

    let (mut journal, seed_rows, _) = journal_fixture();
    let pending: Vec<_> = (0..14)
        .map(|shard| {
            let mut row = seed_rows[0].clone();
            row.id = PlacementId::random();
            row.shard_index = shard;
            row
        })
        .collect();
    journal.placements = pending.iter().map(|p| p.id).collect();
    let file_id = seed_rows[0].file_id;
    let version = seed_rows[0].file_version_id;
    let intent = BackupIntent {
        file_id,
        file_version_id: version,
        owner_account_id: seed_rows[0].owner_account_id,
        source_size: 1024 * 1024,
        source_hash: [7; 32],
        nonce: [8; 24],
        profile: StripeProfile::new(16).unwrap(),
        policy: BackupPolicy::IndependentHosts,
        created_at: 10,
    };
    let mut transfer = TransferProgress {
        id: Uuid::new_v4(),
        file_id: Some(file_id),
        direction: TransferDirection::Upload,
        status: TransferStatus::InProgress,
        file_name: "retention.bin".into(),
        file_size: intent.source_size,
        total_chunks: 1,
        chunks_completed: 0,
        bytes_transferred: 0,
        started_at: 10,
        updated_at: 10,
        error: None,
        source_path: None,
        nonce: Some(intent.nonce),
        content_hash: Some(intent.source_hash),
    };
    db.begin_backup(&intent, &transfer).unwrap();
    db.prepare_backup_chunk(file_id, 0, &[[44; 32]; 14], (8192 - 72) * 8)
        .unwrap();
    db.begin_journal(&journal, &pending).unwrap();
    let rows: Vec<_> = pending
        .into_iter()
        .map(|p| {
            let host = crate::identity::IdentityBundle::from_mnemonic(
                &crate::identity::generate_mnemonic().unwrap(),
                10,
            )
            .unwrap();
            commit_placement(p, &host)
        })
        .collect();
    db.advance_journal(journal.id, 0, JournalState::Applying, 20, &rows)
        .unwrap();
    db.advance_journal(journal.id, 1, JournalState::Committed, 21, &[])
        .unwrap();
    transfer.status = TransferStatus::Completed;
    transfer.chunks_completed = 1;
    transfer.bytes_transferred = intent.source_size;
    transfer.updated_at = 21;
    db.finish_backup(
        &FileManifest {
            storage: FileStorage::Direct,
            profile: intent.profile,
            id: file_id,
            name: "retention.bin".into(),
            size: intent.source_size,
            content_hash: intent.source_hash,
            nonce: intent.nonce,
            merkle_root: [9; 32],
            created_at: 10,
            expires_at: None,
        },
        &transfer,
    )
    .unwrap();

    // Case 1: All 14 shards hosted on matured peers (100h credit)
    for row in &rows {
        let peer_id = row.host.as_ref().unwrap().device_peer_id.as_slice();
        let stats = PeerStats {
            retention_credit: 100,
            last_seen: now,
            last_successful_audit: now,
            score: 100,
            ..Default::default()
        };
        db.put_peer(peer_id, &stats).unwrap();
    }

    let health = db.compute_file_health(&file_id).unwrap();
    assert_eq!(health.min_chunk_shards, 14, "Should have 14 shards");
    assert_eq!(
        health.min_retention_hours, 100,
        "Should show 100h with all matured peers"
    );

    // Case 2: One shard (14th) is on an intern with 0h credit
    let p13_id = rows[13].host.as_ref().unwrap().device_peer_id.as_slice();
    let stats_intern = PeerStats {
        retention_credit: 0,
        last_seen: now,
        last_successful_audit: now,
        score: 100,
        ..Default::default()
    };
    db.put_peer(p13_id, &stats_intern).unwrap();

    let health = db.compute_file_health(&file_id).unwrap();
    assert_eq!(
        health.min_retention_hours, 0,
        "Pessimistic: 14th shard has 0h → file HAS 0h"
    );

    // Case 3: Drop one shard (<14 healthy -> 0h retention)
    db.put_peer(
        p13_id,
        &PeerStats {
            retention_credit: 100,
            last_seen: now,
            last_successful_audit: now,
            score: 100,
            ..Default::default()
        },
    )
    .unwrap();
    let p0_id = rows[0].host.as_ref().unwrap().device_peer_id.as_slice();
    db.put_peer(
        p0_id,
        &PeerStats {
            retention_credit: 100,
            last_seen: now.saturating_sub(7200),
            last_successful_audit: now.saturating_sub(7200),
            score: 100,
            ..Default::default()
        },
    )
    .unwrap();

    let health = db.compute_file_health(&file_id).unwrap();
    assert_eq!(health.min_chunk_shards, 13, "Should have 13 shards");
    assert_eq!(
        health.min_retention_hours, 0,
        "Pessimistic: <14 shards → 0h"
    );
}

#[test]
fn test_growth_pool_weight() {
    // New eligible peer: base weight = 1.0
    let mut stats = PeerStats {
        retention_credit: 0,
        score: 0,
        successful_audits: 0,
        ..Default::default()
    };
    assert!((stats.growth_pool_weight() - 1.0).abs() < 0.001);

    // 240 hours credit: base weight = 2.0
    stats.retention_credit = 240;
    assert!((stats.growth_pool_weight() - 2.0).abs() < 0.001);

    // Max credit (1440h): base weight = 7.0
    stats.retention_credit = 1440;
    assert!((stats.growth_pool_weight() - 7.0).abs() < 0.001);

    // Maturity tier: 20+ audits => 2x
    stats.retention_credit = 240; // base 2.0
    stats.successful_audits = 20;
    assert!((stats.growth_pool_weight() - 4.0).abs() < 0.001);

    // Higher tier: 50+ audits => 4x
    stats.successful_audits = 50;
    assert!((stats.growth_pool_weight() - 8.0).abs() < 0.001);

    // Suspect exclusion: score < 0 => 0
    stats.score = -1;
    assert_eq!(stats.growth_pool_weight(), 0.0);
}

// Fresh v2 schema and crash boundaries use disposable directories, never the
// installation's default runtime paths.
