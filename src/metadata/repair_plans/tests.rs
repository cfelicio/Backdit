use super::*;
use crate::config::MetadataConfig;
use tempfile::TempDir;

#[test]
fn redundancy_repair_pressure_tracks_jobs_subtarget_stripes_and_audit_coverage() {
    let tmp = TempDir::new().unwrap();
    let db = MetadataDb::open(&tmp.path().join("meta.redb"), &MetadataConfig::default()).unwrap();
    let now = 1_700_000_000u64;

    let empty = db
        .redundancy_repair_pressure_summary(now, 86_400, &HashSet::new())
        .unwrap();
    assert_eq!(empty.shards_pending_repair, 0);
    assert_eq!(empty.stripes_below_target_redundancy, 0);
    assert_eq!(empty.percent_recently_audited, 0.0);

    let file_a = Uuid::new_v4();
    let file_b = Uuid::new_v4();
    for fid in [file_a, file_b] {
        db.put_file(&FileManifest {
            storage: FileStorage::Direct,
            profile: StripeProfile::default(),
            id: fid,
            name: format!("{fid}.bin"),
            size: 1024,
            content_hash: [1; 32],
            nonce: [2; 24],
            merkle_root: [3; 32],
            created_at: now - 1000,
            expires_at: None,
        })
        .unwrap();
    }

    // Write a recent StripeRepairState for file_a (below target 10/14) + queued repair job.
    let key_a = RepairKey {
        file: file_a,
        version: Uuid::new_v4(),
        stripe: 0,
    };
    let state_a = super::super::repair_policy::StripeRepairState {
        key: key_a,
        revision: 1,
        updated_at: now - 60,
        condition: Some(super::super::repair_policy::RepairCondition::Watch),
        evidence: Some(super::super::repair_policy::RepairEvidence {
            verified_pieces: 10,
            independent_accounts: 10,
            require_independent: true,
        }),
        confirmed_at: Some(now - 60),
        deficit_since: Some(now - 60),
        severity_since: Some(now - 60),
        confirmations: 2,
        counted_at: Some(now - 60),
        stable_since: None,
        cooldown_until: 0,
        retry_at: now,
        failed_attempts: 0,
        flaps: 0,
    };
    let job_a = PersistedRepairJob {
        key: key_a,
        revision: 1,
        created_at: now - 60,
        updated_at: now - 60,
        manual_requested: false,
        condition: super::super::repair_policy::RepairCondition::Watch,
        due_at: now,
    };
    {
        let tx = db.begin_write_critical().unwrap();
        tx.open_table(TABLE_STRIPE_REPAIR_STATE)
            .unwrap()
            .insert(
                key_bytes(key_a).as_slice(),
                serialize(&state_a).unwrap().as_slice(),
            )
            .unwrap();
        tx.open_table(TABLE_REPAIR_JOBS)
            .unwrap()
            .insert(
                key_bytes(key_a).as_slice(),
                serialize(&job_a).unwrap().as_slice(),
            )
            .unwrap();
        tx.commit().unwrap();
    }

    // 1 of 2 files audited recently -> 50%, 1 stripe below target (10/14), 4 shards pending repair.
    let snap = db
        .redundancy_repair_pressure_summary(now, 86_400, &HashSet::new())
        .unwrap();
    assert_eq!(snap.shards_pending_repair, 4);
    assert_eq!(snap.stripes_below_target_redundancy, 1);
    assert!((snap.percent_recently_audited - 50.0).abs() < 1e-6);

    // Live in-memory verification on file_b lifts recent audit coverage to 100%.
    let mut live = HashSet::new();
    live.insert(file_b);
    let snap2 = db
        .redundancy_repair_pressure_summary(now, 86_400, &live)
        .unwrap();
    assert!((snap2.percent_recently_audited - 100.0).abs() < 1e-6);
}

#[test]
fn offline_reachability_delta_freezes_credit_accrual_on_supersede() {
    let tmp = TempDir::new().unwrap();
    let db = MetadataDb::open(&tmp.path().join("meta.redb"), &MetadataConfig::default()).unwrap();
    let now = 1_750_000_000u64;
    let acct = crate::identity::IdentityBundle::from_mnemonic(
        &bip39::Mnemonic::from_entropy(&[77u8; 32]).unwrap(),
        now,
    )
    .unwrap()
    .account()
    .account_id();
    let mib = 1024 * 1024u64;

    // Seed partner storing 10 MiB for us at t = now.
    db.update_bilateral_ledger(acct, now, |l| {
        l.bytes_stored_by_peer = 10 * mib;
    })
    .unwrap();

    // Supersede 4 MiB an hour later while partner is unreachable (`partner_unreachable = true`):
    // balance must remain 0 (no reachable prepaid credit minted while offline), while
    // last_accrual_timestamp advances and bytes_stored_by_peer drops to 6 MiB.
    {
        let tx = db.begin_write_critical().unwrap();
        let mut table = tx.open_table(TABLE_BILATERAL_LEDGER).unwrap();
        let (updated, _) =
            crate::metadata::bilateral::update_bilateral_ledger_in_table_with_reachability_delta(
                &mut table,
                acct,
                now + 3600,
                true,
                |l| {
                    l.bytes_stored_by_peer = l.bytes_stored_by_peer.saturating_sub(4 * mib);
                },
            )
            .unwrap();
        assert_eq!(updated.balance_byte_seconds, 0);
        assert_eq!(updated.last_accrual_timestamp, now + 3600);
        assert_eq!(updated.bytes_stored_by_peer, 6 * mib);
        drop(table);
        tx.commit().unwrap();
    }
}
