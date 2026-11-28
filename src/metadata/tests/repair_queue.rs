use super::*;

pub(crate) fn repair_metadata_fixture(
    db: &MetadataDb,
) -> (super::repair_policy::RepairKey, Vec<PlacementRecord>) {
    let (mut journal, rows, host) = journal_fixture();
    let pending: Vec<_> = (0..14)
        .map(|shard| {
            let mut row = rows[0].clone();
            row.id = PlacementId::random();
            row.shard_index = shard;
            row
        })
        .collect();
    journal.placements = pending.iter().map(|p| p.id).collect();
    let key = super::repair_policy::RepairKey {
        file: rows[0].file_id,
        version: rows[0].file_version_id,
        stripe: 0,
    };
    let intent = BackupIntent {
        file_id: key.file,
        file_version_id: key.version,
        owner_account_id: rows[0].owner_account_id,
        source_size: 1024 * 1024,
        source_hash: [7; 32],
        nonce: [8; 24],
        profile: StripeProfile::new(16).unwrap(),
        policy: BackupPolicy::DegradedPrivate,
        created_at: 10,
    };
    let mut transfer = TransferProgress {
        id: Uuid::new_v4(),
        file_id: Some(key.file),
        direction: TransferDirection::Upload,
        status: TransferStatus::InProgress,
        file_name: "repair.bin".into(),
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
    db.prepare_backup_chunk(key.file, 0, &[[44; 32]; 14], (8192 - 72) * 8)
        .unwrap();
    db.begin_journal(&journal, &pending).unwrap();
    let committed: Vec<_> = pending
        .into_iter()
        .map(|p| commit_placement(p, &host))
        .collect();
    db.advance_journal(journal.id, 0, JournalState::Applying, 20, &committed)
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
            id: key.file,
            name: "repair.bin".into(),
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
    (key, committed)
}
pub(super) fn repair_probes(
    rows: &[PlacementRecord],
    present: usize,
    at: u64,
) -> Vec<super::repair_records::PlacementObservation> {
    use super::repair_records::*;
    rows.iter()
        .enumerate()
        .map(|(index, row)| PlacementObservation {
            placement: row.clone(),
            observed_at: at,
            outcome: if index < present {
                ProbeOutcome::VerifiedAudit
            } else {
                ProbeOutcome::Unavailable
            },
        })
        .collect()
}

#[test]
fn repair_complete_lagged_assessments_reopen_and_transient_recovery_removes_only_automatic_job() {
    use super::repair_policy::*;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("repair.redb");
    let db = MetadataDb::open(&path, &Default::default()).unwrap();
    let (key, rows) = repair_metadata_fixture(&db);
    let policy = RepairPolicy::default();
    let first = db
        .record_repair_assessment(key, &repair_probes(&rows, 14, 100), 102, &policy)
        .unwrap();
    assert_eq!(first.confirmed_at, Some(100));
    assert_eq!(first.evidence.unwrap().verified_pieces, 14);
    assert_eq!(first.evidence.unwrap().independent_accounts, 1);
    db.record_repair_assessment(key, &repair_probes(&rows, 11, 200), 202, &policy)
        .unwrap();
    assert!(db.repair_job(key).unwrap().is_none());
    db.record_repair_assessment(key, &repair_probes(&rows, 11, 230), 232, &policy)
        .unwrap();
    let queued = db.repair_job(key).unwrap().unwrap();
    assert_eq!(queued.due_at, 200 + policy.watch_grace_secs);
    drop(db);
    let db = MetadataDb::open(&path, &Default::default()).unwrap();
    assert_eq!(db.repair_job(key).unwrap(), Some(queued));
    assert_eq!(db.repair_state(key).unwrap().unwrap().confirmations, 2);
    let recovered = db
        .record_repair_assessment(key, &repair_probes(&rows, 14, 250), 252, &policy)
        .unwrap();
    assert_eq!(recovered.flaps, 1);
    assert!(db.repair_job(key).unwrap().is_none());
    assert!(db.due_repairs(u64::MAX, 10).unwrap().is_empty());
    assert_eq!(db.get_placement(rows[0].id).unwrap().unwrap(), rows[0]);
}

#[test]
fn repair_late_invalid_probe_rolls_back_all_observations_state_and_queue() {
    use super::repair_policy::*;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("repair.redb");
    let db = MetadataDb::open(&path, &Default::default()).unwrap();
    let (key, rows) = repair_metadata_fixture(&db);
    let policy = RepairPolicy::default();
    let probes = repair_probes(&rows, 11, 100);
    assert!(
        db.record_repair_assessment(key, &probes[..13], 102, &policy)
            .is_err()
    );
    let mut bad = probes;
    bad[13].placement.source_hash[0] ^= 1;
    assert!(
        db.record_repair_assessment(key, &bad, 102, &policy)
            .is_err()
    );
    drop(db);
    let db = MetadataDb::open(&path, &Default::default()).unwrap();
    assert!(db.repair_state(key).unwrap().is_none());
    assert!(db.repair_job(key).unwrap().is_none());
    assert_eq!(
        db.db
            .begin_read()
            .unwrap()
            .open_table(TABLE_PLACEMENT_OBSERVATIONS)
            .unwrap()
            .len()
            .unwrap(),
        0
    );
}

#[test]
fn repair_unknown_sweeps_do_not_refresh_loss_and_expired_automatic_work_is_removed_after_reopen() {
    use super::repair_policy::*;
    use super::repair_records::*;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("repair.redb");
    let db = MetadataDb::open(&path, &Default::default()).unwrap();
    let (key, rows) = repair_metadata_fixture(&db);
    let policy = RepairPolicy::default();
    db.record_repair_assessment(key, &repair_probes(&rows, 11, 100), 102, &policy)
        .unwrap();
    let original = db
        .record_repair_assessment(key, &repair_probes(&rows, 11, 130), 132, &policy)
        .unwrap();
    let mut unknown = repair_probes(&rows, 0, 200);
    unknown[0].outcome = ProbeOutcome::Unknown;
    assert_eq!(
        db.record_repair_assessment(key, &unknown, 202, &policy)
            .unwrap(),
        original
    );
    drop(db);
    let db = MetadataDb::open(&path, &Default::default()).unwrap();
    for p in &mut unknown {
        p.observed_at = 2000;
    }
    assert_eq!(
        db.record_repair_assessment(key, &unknown, 2002, &policy)
            .unwrap(),
        original
    );
    assert!(db.repair_job(key).unwrap().is_none());
    assert!(db.due_repairs(u64::MAX, 10).unwrap().is_empty());
}

#[test]
fn repair_manual_requests_coalesce_with_automatic_work_and_survive_unknown_assessments() {
    use super::repair_policy::*;
    use super::repair_records::*;
    let dir = tempfile::tempdir().unwrap();
    let db = std::sync::Arc::new(
        MetadataDb::open(&dir.path().join("repair.redb"), &Default::default()).unwrap(),
    );
    let (key, rows) = repair_metadata_fixture(&db);
    let policy = RepairPolicy::default();
    db.record_repair_assessment(key, &repair_probes(&rows, 11, 100), 102, &policy)
        .unwrap();
    db.record_repair_assessment(key, &repair_probes(&rows, 11, 130), 132, &policy)
        .unwrap();
    std::thread::scope(|scope| {
        for _ in 0..2 {
            let db = db.clone();
            let policy = &policy;
            scope.spawn(move || db.request_manual_repair(key, 150, policy).unwrap());
        }
    });
    let job = db.repair_job(key).unwrap().unwrap();
    assert!(job.manual_requested);
    assert_eq!(job.due_at, 150);
    let mut unknown = repair_probes(&rows, 0, 2000);
    unknown[0].outcome = ProbeOutcome::Unknown;
    db.record_repair_assessment(key, &unknown, 2002, &policy)
        .unwrap();
    let due = db.due_repairs(2002, 10).unwrap();
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].key, key);
    assert!(due[0].manual_requested);
    assert_eq!(due[0].due_at, 150);
}

#[test]
fn repair_assessment_requires_live_placements_in_index() {
    use super::repair_policy::*;
    let dir = tempfile::tempdir().unwrap();
    let db = MetadataDb::open(&dir.path().join("repair.redb"), &Default::default()).unwrap();
    let (key, rows) = repair_metadata_fixture(&db);
    let tx = db.begin_write_critical().unwrap();
    tx.open_table(TABLE_PLACEMENT_INDEX)
        .unwrap()
        .remove(super::backup_ops::placement_index_key(&rows[13]).as_slice())
        .unwrap();
    tx.commit().unwrap();
    let policy = RepairPolicy::default();
    assert!(
        db.record_repair_assessment(key, &repair_probes(&rows[..13], 0, 100), 102, &policy)
            .is_ok()
    );
    let tx = db.begin_write_critical().unwrap();
    for row in &rows[..13] {
        tx.open_table(TABLE_PLACEMENT_INDEX)
            .unwrap()
            .remove(super::backup_ops::placement_index_key(row).as_slice())
            .unwrap();
    }
    tx.commit().unwrap();
    assert!(db.record_repair_assessment(key, &[], 102, &policy).is_err());
}

#[test]
fn repair_due_queue_orders_due_priorities_and_rejects_corrupted_index_values() {
    use super::repair_policy::*;
    use super::repair_records::*;
    let db = temp_db();
    let keys: Vec<_> = (1..=3)
        .map(|id| RepairKey {
            file: Uuid::from_u128(id),
            version: Uuid::from_u128(20),
            stripe: 0,
        })
        .collect();
    let jobs: Vec<_> = keys
        .iter()
        .zip([
            (RepairCondition::Critical, 1000),
            (RepairCondition::Watch, 100),
            (RepairCondition::Critical, 200),
        ])
        .map(|(key, (condition, due_at))| PersistedRepairJob {
            key: *key,
            revision: 0,
            created_at: 0,
            updated_at: 0,
            manual_requested: false,
            condition,
            due_at,
        })
        .collect();
    let tx = db.begin_write_critical().unwrap();
    for job in &jobs {
        tx.open_table(TABLE_REPAIR_JOBS)
            .unwrap()
            .insert(
                key_bytes(job.key).as_slice(),
                super::envelope::serialize(job).unwrap().as_slice(),
            )
            .unwrap();
        tx.open_table(TABLE_REPAIR_DUE)
            .unwrap()
            .insert(due_key(job).as_slice(), &[] as &[u8])
            .unwrap();
    }
    tx.commit().unwrap();
    let due = db.due_repairs(250, 10).unwrap();
    assert_eq!(
        due.iter().map(|j| j.key).collect::<Vec<_>>(),
        vec![keys[2], keys[1]]
    );
    assert_eq!(db.due_repairs(250, 1).unwrap(), vec![jobs[2].clone()]);
    let tx = db.begin_write_critical().unwrap();
    tx.open_table(TABLE_REPAIR_DUE)
        .unwrap()
        .insert(due_key(&jobs[2]).as_slice(), b"bad".as_slice())
        .unwrap();
    tx.commit().unwrap();
    assert!(db.due_repairs(250, 10).is_err());
}

#[test]
fn repair_deletion_intent_survives_restart_cancels_work_and_rejects_new_assessments() {
    use super::repair_policy::*;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("repair.redb");
    let db = MetadataDb::open(&path, &Default::default()).unwrap();
    let (key, rows) = repair_metadata_fixture(&db);
    let policy = RepairPolicy::default();
    db.record_repair_assessment(key, &repair_probes(&rows, 11, 100), 102, &policy)
        .unwrap();
    let original = db
        .record_repair_assessment(key, &repair_probes(&rows, 11, 130), 132, &policy)
        .unwrap();
    db.request_manual_repair(key, 150, &policy).unwrap();
    let intent = db.get_backup_intent(key.file).unwrap().unwrap();
    db.mark_backup_deleting(&intent, 160).unwrap();
    drop(db);
    let db = MetadataDb::open(&path, &Default::default()).unwrap();
    db.mark_backup_deleting(&intent, 170).unwrap();
    assert!(db.repair_job(key).unwrap().is_none());
    assert!(db.due_repairs(u64::MAX, 10).unwrap().is_empty());
    assert!(db.request_manual_repair(key, 180, &policy).is_err());
    assert!(
        db.record_repair_assessment(key, &repair_probes(&rows, 0, 200), 202, &policy)
            .is_err()
    );
    assert!(db.record_repair_assessment(key, &[], 202, &policy).is_err());
    assert_eq!(db.repair_state(key).unwrap().unwrap(), original);
    assert_eq!(db.get_placement(rows[0].id).unwrap().unwrap(), rows[0]);
}

#[test]
fn repair_first_unknown_lagged_sweep_has_no_health_and_later_definitive_evidence_uses_probe_time() {
    use super::repair_policy::*;
    use super::repair_records::*;
    let db = temp_db();
    let (key, rows) = repair_metadata_fixture(&db);
    let policy = RepairPolicy::default();
    let mut unknown = repair_probes(&rows, 14, 100);
    unknown[0].outcome = ProbeOutcome::Unknown;
    let state = db
        .record_repair_assessment(key, &unknown, 105, &policy)
        .unwrap();
    assert_eq!(state.confirmed_at, None);
    assert_eq!(state.confirmations, 0);
    assert_eq!(state.revision, 0);
    let state = db
        .record_repair_assessment(key, &repair_probes(&rows, 11, 110), 115, &policy)
        .unwrap();
    assert_eq!(state.confirmed_at, Some(110));
    assert_eq!(state.deficit_since, Some(110));
    assert_eq!(state.confirmations, 1);
    assert!(db.repair_job(key).unwrap().is_none());
}

#[test]
fn repair_invalid_encoded_length_cannot_become_loss_evidence() {
    use super::repair_policy::*;
    let db = temp_db();
    let (key, mut rows) = repair_metadata_fixture(&db);
    rows[0].source_size = crate::storage::sealing::MAX_REMOTE_BYTES as u64;
    let tx = db.begin_write_critical().unwrap();
    tx.open_table(TABLE_PLACEMENTS)
        .unwrap()
        .insert(
            rows[0].id.as_bytes().as_slice(),
            super::envelope::serialize(&rows[0]).unwrap().as_slice(),
        )
        .unwrap();
    tx.commit().unwrap();
    assert!(
        db.record_repair_assessment(
            key,
            &repair_probes(&rows, 0, 100),
            102,
            &RepairPolicy::default()
        )
        .is_err()
    );
    assert!(db.repair_state(key).unwrap().is_none());
    assert_eq!(
        db.db
            .begin_read()
            .unwrap()
            .open_table(TABLE_PLACEMENT_OBSERVATIONS)
            .unwrap()
            .len()
            .unwrap(),
        0
    );
}

#[test]
fn repair_late_queue_corruption_rolls_back_deletion_marker_and_prior_cancellation_pages() {
    use super::repair_policy::*;
    use super::repair_records::*;
    let db = temp_db();
    let (key, _) = repair_metadata_fixture(&db);
    let tx = db.begin_write_critical().unwrap();
    for stripe in 0..300 {
        let job = PersistedRepairJob {
            key: RepairKey { stripe, ..key },
            revision: 0,
            created_at: 100,
            updated_at: 100,
            manual_requested: true,
            condition: RepairCondition::Watch,
            due_at: 100,
        };
        tx.open_table(TABLE_REPAIR_JOBS)
            .unwrap()
            .insert(
                key_bytes(job.key).as_slice(),
                super::envelope::serialize(&job).unwrap().as_slice(),
            )
            .unwrap();
        tx.open_table(TABLE_REPAIR_DUE)
            .unwrap()
            .insert(
                due_key(&job).as_slice(),
                if stripe == 299 {
                    b"bad".as_slice()
                } else {
                    &[]
                },
            )
            .unwrap();
    }
    tx.commit().unwrap();
    let intent = db.get_backup_intent(key.file).unwrap().unwrap();
    assert!(db.mark_backup_deleting(&intent, 150).is_err());
    let tx = db.db.begin_read().unwrap();
    assert_eq!(
        tx.open_table(TABLE_REPAIR_JOBS).unwrap().len().unwrap(),
        300
    );
    assert_eq!(tx.open_table(TABLE_REPAIR_DUE).unwrap().len().unwrap(), 300);
    assert_eq!(
        tx.open_table(TABLE_BACKUP_DELETIONS)
            .unwrap()
            .len()
            .unwrap(),
        0
    );
}
