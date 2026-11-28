use super::*;

#[test]
fn repair_claim_preserves_owned_work_across_recovery_and_manual_coalescing_then_fences_renewal() {
    use crate::config::RepairConfig;
    let db = temp_db();
    let (key, rows) = repair_metadata_fixture(&db);
    let config = RepairConfig::default();
    db.record_repair_assessment(key, &repair_probes(&rows, 11, 100), 102, &config.policy)
        .unwrap();
    db.record_repair_assessment(key, &repair_probes(&rows, 11, 130), 132, &config.policy)
        .unwrap();
    let queued = db.repair_job(key).unwrap().unwrap();
    let guard = db
        .repair_runtime
        .try_admit(key, config.max_concurrent_jobs)
        .unwrap();
    let claim = db
        .claim_repair(&queued, &guard, 1900, &config)
        .unwrap()
        .unwrap();
    let owned = db.repair_job(key).unwrap().unwrap();
    let recovered = db
        .record_repair_assessment(key, &repair_probes(&rows, 14, 1905), 1906, &config.policy)
        .unwrap();
    assert_eq!(db.repair_job(key).unwrap().unwrap(), owned);
    let manual = db.request_manual_repair(key, 1907, &config.policy).unwrap();
    assert!(manual.manual_requested);
    assert_eq!(manual.due_at, owned.due_at);
    let renewed = db
        .renew_repair_claim(&claim, &guard, 1908, config.lease_secs)
        .unwrap();
    assert_eq!(renewed.revision, claim.revision + 1);
    assert_eq!(renewed.token, claim.token);
    assert!(
        db.retry_repair_claim(&claim, &guard, 1909, false, &config.policy)
            .is_err()
    );
    assert_eq!(db.repair_claim(key).unwrap(), Some(renewed.clone()));
    db.retry_repair_claim(&renewed, &guard, 1909, false, &config.policy)
        .unwrap();
    assert_eq!(db.repair_state(key).unwrap().unwrap(), recovered);
    assert!(db.repair_claim(key).unwrap().is_none());
}

#[test]
fn repair_manual_reclaim_preserves_new_cooldown_after_expiry_and_exclusive_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("repair.redb");
    let db = MetadataDb::open(&path, &Default::default()).unwrap();
    let (key, rows) = repair_metadata_fixture(&db);
    let config = crate::config::RepairConfig::default();
    db.record_repair_assessment(key, &repair_probes(&rows, 11, 100), 102, &config.policy)
        .unwrap();
    let job = db.request_manual_repair(key, 110, &config.policy).unwrap();
    let guard = db.repair_runtime.try_admit(key, 2).unwrap();
    let claim = db
        .claim_repair(&job, &guard, 110, &config)
        .unwrap()
        .unwrap();
    let recovered = db
        .record_repair_assessment(key, &repair_probes(&rows, 14, 120), 122, &config.policy)
        .unwrap();
    assert!(recovered.cooldown_until > claim.lease_until);
    let owned = db.repair_job(key).unwrap().unwrap();
    drop(guard);
    let guard = db.repair_runtime.try_admit(key, 2).unwrap();
    assert!(
        db.claim_repair(&owned, &guard, 500, &config)
            .unwrap()
            .is_none()
    );
    assert_eq!(db.repair_claim(key).unwrap(), Some(claim.clone()));
    assert_eq!(db.repair_job(key).unwrap(), Some(owned.clone()));
    drop(guard);
    drop(db);
    let db = MetadataDb::open(&path, &Default::default()).unwrap();
    let guard = db.repair_runtime.try_admit(key, 2).unwrap();
    assert!(
        db.claim_repair(&owned, &guard, 500, &config)
            .unwrap()
            .is_none()
    );
    assert_eq!(db.repair_claim(key).unwrap(), Some(claim));
    assert_eq!(db.repair_job(key).unwrap(), Some(owned.clone()));
    let reclaimed = db
        .claim_repair(&owned, &guard, recovered.cooldown_until, &config)
        .unwrap()
        .unwrap();
    assert_eq!(reclaimed.claimed_at, recovered.cooldown_until);
}

#[test]
fn repair_expiry_cannot_reclaim_the_same_producer_but_new_admission_fences_the_old_claim() {
    use crate::config::RepairConfig;
    let db = temp_db();
    let (key, _) = repair_metadata_fixture(&db);
    let config = RepairConfig::default();
    let job = db.request_manual_repair(key, 100, &config.policy).unwrap();
    let guard = db.repair_runtime.try_admit(key, 1).unwrap();
    let claim = db
        .claim_repair(&job, &guard, 100, &config)
        .unwrap()
        .unwrap();
    let owned = db.repair_job(key).unwrap().unwrap();
    assert!(
        db.claim_repair(&owned, &guard, 500, &config)
            .unwrap()
            .is_none()
    );
    assert!(db.repair_runtime.try_admit(key, 1).is_none());
    drop(guard);
    let new_guard = db.repair_runtime.try_admit(key, 1).unwrap();
    let next = db
        .claim_repair(&owned, &new_guard, 500, &config)
        .unwrap()
        .unwrap();
    assert_ne!(next.token, claim.token);
    assert_eq!(next.run, claim.run);
    assert_eq!(next.revision, claim.revision + 1);
    assert!(
        db.retry_repair_claim(&claim, &new_guard, 501, false, &config.policy)
            .is_err()
    );
    assert_eq!(db.repair_claim(key).unwrap(), Some(next));
}

#[test]
fn repair_exclusive_reopen_reclaims_old_run_without_waiting_for_its_lease() {
    use crate::config::RepairConfig;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("claims.redb");
    let db = MetadataDb::open(&path, &Default::default()).unwrap();
    let (key, _) = repair_metadata_fixture(&db);
    let config = RepairConfig::default();
    let queued = db.request_manual_repair(key, 100, &config.policy).unwrap();
    let guard = db.repair_runtime.try_admit(key, 1).unwrap();
    let old = db
        .claim_repair(&queued, &guard, 100, &config)
        .unwrap()
        .unwrap();
    drop(guard);
    drop(db);
    let db = MetadataDb::open(&path, &Default::default()).unwrap();
    assert_eq!(db.repair_claim(key).unwrap(), Some(old.clone()));
    let guard = db.repair_runtime.try_admit(key, 1).unwrap();
    let owned = db.repair_job(key).unwrap().unwrap();
    let next = db
        .claim_repair(&owned, &guard, 110, &config)
        .unwrap()
        .unwrap();
    assert_ne!(next.run, old.run);
    assert_ne!(next.token, old.token);
    assert_eq!(next.revision, old.revision + 1);
    assert!(db.renew_repair_claim(&old, &guard, 111, 300).is_err());
}

#[test]
fn repair_stale_candidate_clock_pause_and_foreign_admission_leave_claim_state_unchanged() {
    use crate::config::RepairConfig;
    let db = temp_db();
    let (key, _) = repair_metadata_fixture(&db);
    let config = RepairConfig::default();
    let queued = db.request_manual_repair(key, 100, &config.policy).unwrap();
    let oversized = db.repair_runtime.try_admit(key, 8).unwrap();
    assert!(db.claim_repair(&queued, &oversized, 100, &config).is_err());
    drop(oversized);
    let foreign = temp_db();
    let foreign_guard = foreign.repair_runtime.try_admit(key, 1).unwrap();
    assert!(
        db.claim_repair(&queued, &foreign_guard, 100, &config)
            .is_err()
    );
    let guard = db.repair_runtime.try_admit(key, 1).unwrap();
    let mut paused = config.clone();
    paused.enabled = false;
    assert!(
        db.claim_repair(&queued, &guard, 100, &paused)
            .unwrap()
            .is_none()
    );
    assert_eq!(db.repair_job(key).unwrap(), Some(queued.clone()));
    let claim = db
        .claim_repair(&queued, &guard, 100, &config)
        .unwrap()
        .unwrap();
    let owned = db.repair_job(key).unwrap().unwrap();
    assert!(db.claim_repair(&queued, &guard, 110, &config).is_err());
    assert!(db.renew_repair_claim(&claim, &guard, 99, 300).is_err());
    assert!(
        db.retry_repair_claim(&claim, &guard, 99, true, &config.policy)
            .is_err()
    );
    assert_eq!(db.repair_job(key).unwrap(), Some(owned));
    assert_eq!(db.repair_claim(key).unwrap(), Some(claim));
}

#[test]
fn repair_deletion_revokes_claim_but_does_not_release_real_producer_admission() {
    use crate::config::RepairConfig;
    let db = temp_db();
    let (key, _) = repair_metadata_fixture(&db);
    let config = RepairConfig::default();
    let queued = db.request_manual_repair(key, 100, &config.policy).unwrap();
    let guard = db.repair_runtime.try_admit(key, 1).unwrap();
    let claim = db
        .claim_repair(&queued, &guard, 100, &config)
        .unwrap()
        .unwrap();
    let intent = db.get_backup_intent(key.file).unwrap().unwrap();
    db.mark_backup_deleting(&intent, 110).unwrap();
    assert!(db.repair_job(key).unwrap().is_none());
    assert!(db.repair_claim(key).unwrap().is_none());
    assert!(db.repair_runtime.try_admit(key, 1).is_none());
    assert!(db.renew_repair_claim(&claim, &guard, 120, 300).is_err());
    assert!(
        db.retry_repair_claim(&claim, &guard, 120, false, &config.policy)
            .is_err()
    );
    drop(guard);
    assert!(db.repair_runtime.try_admit(key, 1).is_some());
}

#[test]
fn repair_local_retry_is_neutral_and_remote_retry_survives_reopen_without_fabricated_health() {
    use crate::config::RepairConfig;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("claims.redb");
    let db = MetadataDb::open(&path, &Default::default()).unwrap();
    let (key, rows) = repair_metadata_fixture(&db);
    let config = RepairConfig::default();
    let evidence = db
        .record_repair_assessment(key, &repair_probes(&rows, 11, 100), 102, &config.policy)
        .unwrap();
    let queued = db.request_manual_repair(key, 110, &config.policy).unwrap();
    let guard = db.repair_runtime.try_admit(key, 1).unwrap();
    let claim = db
        .claim_repair(&queued, &guard, 110, &config)
        .unwrap()
        .unwrap();
    let retried = db
        .retry_repair_claim(&claim, &guard, 120, false, &config.policy)
        .unwrap();
    assert_eq!(db.repair_state(key).unwrap(), Some(evidence));
    assert_eq!(retried.due_at, 150);
    drop(guard);
    let guard = db.repair_runtime.try_admit(key, 1).unwrap();
    let claim = db
        .claim_repair(&retried, &guard, 150, &config)
        .unwrap()
        .unwrap();
    db.retry_repair_claim(&claim, &guard, 160, true, &config.policy)
        .unwrap();
    let history = db.repair_state(key).unwrap().unwrap();
    assert_eq!(history.failed_attempts, 1);
    assert_eq!(history.confirmed_at, Some(100));
    assert_eq!(history.evidence.unwrap().verified_pieces, 11);
    drop(guard);
    drop(db);
    let db = MetadataDb::open(&path, &Default::default()).unwrap();
    assert_eq!(db.repair_state(key).unwrap(), Some(history));
    assert_eq!(db.repair_job(key).unwrap().unwrap().due_at, 190);
    assert!(db.repair_claim(key).unwrap().is_none());

    // Background claim cannot run during retry backoff (165 < 190),
    // but an explicit manual Repair Now request clears prior retry backoff immediately.
    let backed_off = db.repair_job(key).unwrap().unwrap();
    let guard = db.repair_runtime.try_admit(key, 1).unwrap();
    assert!(
        db.claim_repair(&backed_off, &guard, 165, &config)
            .unwrap()
            .is_none()
    );
    let manual = db.request_manual_repair(key, 165, &config.policy).unwrap();
    assert!(manual.manual_requested);
    assert_eq!(manual.due_at, 165);
    let manual_claim = db
        .claim_repair(&manual, &guard, 165, &config)
        .unwrap()
        .expect("manual repair should clear prior automatic retry backoff");
    let retried_again = db
        .retry_repair_claim(&manual_claim, &guard, 166, true, &config.policy)
        .unwrap();
    assert!(retried_again.due_at > 166);
    assert!(
        db.claim_repair(&retried_again, &guard, 167, &config)
            .unwrap()
            .is_none()
    );
}

#[test]
fn repair_plan_preparation_and_discovery_tracks_active_state() {
    use super::repair_plans::*;
    use crate::config::RepairConfig;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("repair.redb");
    let db = MetadataDb::open(&path, &Default::default()).unwrap();
    let (key, rows) = repair_metadata_fixture(&db);
    let config = RepairConfig::default();
    let intent = db.get_backup_intent(key.file).unwrap().unwrap();
    let observations = repair_probes(&rows, 11, 100);
    db.record_repair_assessment(key, &observations, 102, &config.policy)
        .unwrap();
    let queued = db.request_manual_repair(key, 110, &config.policy).unwrap();
    let guard = db.repair_runtime.try_admit(key, 1).unwrap();
    let claim = db
        .claim_repair(&queued, &guard, 110, &config)
        .unwrap()
        .unwrap();

    let new_host_bundle = crate::identity::IdentityBundle::from_mnemonic(
        &crate::identity::generate_mnemonic().unwrap(),
        10,
    )
    .unwrap();
    let mut replacement_placement = rows[13].clone();
    replacement_placement.id = PlacementId::random();
    replacement_placement.state = PlacementState::Pending;
    replacement_placement.host = Some(PlacementHost {
        account_id: new_host_bundle.account().account_id(),
        device_peer_id: new_host_bundle
            .device_keypair()
            .public()
            .to_peer_id()
            .to_bytes(),
        addresses: vec!["/ip4/127.0.0.1/tcp/9000".into()],
    });
    replacement_placement.receipt = None;
    replacement_placement.created_at = 110;
    replacement_placement.updated_at = 110;
    let journal = JournalEntry {
        id: Uuid::new_v4(),
        owner_account_id: intent.owner_account_id,
        kind: JournalKind::Repair,
        state: JournalState::Prepared,
        revision: 0,
        created_at: 110,
        updated_at: 110,
        placements: vec![replacement_placement.id],
    };
    let plan = RepairPlan {
        id: Uuid::new_v4(),
        key,
        backup: intent.clone(),
        revision: 0,
        created_at: 110,
        updated_at: 110,
        replacements: vec![RepairReplacement {
            original: vec![rows[13].clone()],
            pending: replacement_placement.clone(),
            journal,
            outcome: ReplacementOutcome::Pending,
        }],
    };

    let prepared = db
        .prepare_repair_plan(&claim, &guard, &plan, 110, &config)
        .unwrap();
    assert_eq!(prepared, plan);
    let loaded = db.repair_plan(plan.id).unwrap().unwrap();
    assert_eq!(loaded, plan);
    let active = db.unfinished_repair_plans(None, 10).unwrap();
    assert_eq!(active.len(), 1);
    assert_eq!(active[0], plan);

    let binding = ReceiptBinding {
        placement_id: replacement_placement.id,
        owner_account_id: intent.owner_account_id,
        storage_recipient_public_key: replacement_placement.storage_recipient_public_key,
        source_size: replacement_placement.source_size,
        store_fingerprint: placement_store_fingerprint(
            replacement_placement.id,
            intent.owner_account_id,
            replacement_placement.storage_recipient_public_key,
            replacement_placement.source_size,
            replacement_placement.source_hash,
        ),
        sealed_size: replacement_placement.source_size + 72,
        sealed_root: [1; 32],
        sealed_audit_root: [2; 32],
    };
    let receipt = StorageReceipt::sign(
        binding,
        110,
        new_host_bundle.certificate(),
        new_host_bundle.device_keypair(),
    )
    .unwrap();
    let mut committed_replacement = replacement_placement.clone();
    committed_replacement.receipt = Some(receipt);
    committed_replacement.state = PlacementState::Committed;
    committed_replacement.updated_at = 110;

    let committed_plan = db
        .commit_repair_replacement(
            &claim,
            &guard,
            plan.id,
            &committed_replacement,
            110,
            &config.policy,
        )
        .unwrap();
    assert!(!committed_plan.unfinished());
    assert_eq!(
        committed_plan.replacements[0].outcome,
        ReplacementOutcome::Published
    );
    assert!(db.unfinished_repair_plans(None, 10).unwrap().is_empty());
    assert!(db.repair_job(key).unwrap().is_none());
    assert_eq!(
        db.get_placement(rows[13].id).unwrap().unwrap().state,
        PlacementState::Superseded
    );
    assert_eq!(
        db.get_placement(committed_replacement.id)
            .unwrap()
            .unwrap()
            .state,
        PlacementState::Committed
    );
}

#[test]
fn retarget_repair_replacement_preserves_created_at_and_commits_cleanly() {
    use super::repair_plans::*;
    use crate::config::RepairConfig;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("retarget.redb");
    let db = MetadataDb::open(&path, &Default::default()).unwrap();
    let (key, rows) = repair_metadata_fixture(&db);
    let config = RepairConfig::default();
    let intent = db.get_backup_intent(key.file).unwrap().unwrap();
    let observations = repair_probes(&rows, 11, 100);
    db.record_repair_assessment(key, &observations, 102, &config.policy)
        .unwrap();
    let queued = db.request_manual_repair(key, 110, &config.policy).unwrap();
    let guard = db.repair_runtime.try_admit(key, 1).unwrap();
    let claim = db
        .claim_repair(&queued, &guard, 110, &config)
        .unwrap()
        .unwrap();

    let host_first = crate::identity::IdentityBundle::from_mnemonic(
        &crate::identity::generate_mnemonic().unwrap(),
        10,
    )
    .unwrap();
    let host_failover = crate::identity::IdentityBundle::from_mnemonic(
        &crate::identity::generate_mnemonic().unwrap(),
        10,
    )
    .unwrap();

    let mut initial_pending = rows[13].clone();
    initial_pending.id = PlacementId::random();
    initial_pending.state = PlacementState::Pending;
    initial_pending.host = Some(PlacementHost {
        account_id: host_first.account().account_id(),
        device_peer_id: host_first.device_keypair().public().to_peer_id().to_bytes(),
        addresses: vec!["/ip4/127.0.0.1/tcp/9001".into()],
    });
    initial_pending.receipt = None;
    initial_pending.created_at = 110;
    initial_pending.updated_at = 110;
    let journal = JournalEntry {
        id: Uuid::new_v4(),
        owner_account_id: intent.owner_account_id,
        kind: JournalKind::Repair,
        state: JournalState::Prepared,
        revision: 0,
        created_at: 110,
        updated_at: 110,
        placements: vec![initial_pending.id],
    };
    let plan = RepairPlan {
        id: Uuid::new_v4(),
        key,
        backup: intent.clone(),
        revision: 0,
        created_at: 110,
        updated_at: 110,
        replacements: vec![RepairReplacement {
            original: vec![rows[13].clone()],
            pending: initial_pending.clone(),
            journal: journal.clone(),
            outcome: ReplacementOutcome::Pending,
        }],
    };
    let prepared = db
        .prepare_repair_plan(&claim, &guard, &plan, 110, &config)
        .unwrap();
    assert_eq!(prepared.created_at, 110);

    // Retarget at a later timestamp (now = 125) to failover host.
    let failover_host = PlacementHost {
        account_id: host_failover.account().account_id(),
        device_peer_id: host_failover
            .device_keypair()
            .public()
            .to_peer_id()
            .to_bytes(),
        addresses: vec!["/ip4/127.0.0.1/tcp/9002".into()],
    };
    let retargeted = db
        .retarget_repair_replacement(
            &claim,
            &guard,
            plan.id,
            initial_pending.id,
            failover_host,
            125,
        )
        .unwrap();
    assert_eq!(retargeted.created_at, 110);
    assert_eq!(retargeted.updated_at, 125);
    assert_eq!(retargeted.revision, 1);

    let new_pending = &retargeted.replacements[0].pending;
    assert_ne!(new_pending.id, initial_pending.id);
    assert_eq!(new_pending.created_at, 110);
    assert_eq!(new_pending.updated_at, 110);
    assert_eq!(retargeted.replacements[0].journal.created_at, 110);
    assert_eq!(retargeted.replacements[0].journal.updated_at, 110);

    // Old placement must be marked OrphanCandidate and old journal RolledBack.
    assert_eq!(
        db.get_placement(initial_pending.id).unwrap().unwrap().state,
        PlacementState::OrphanCandidate
    );
    let loaded_old_j = db.get_journal(journal.id).unwrap().unwrap();
    assert_eq!(loaded_old_j.state, JournalState::RolledBack);

    // Sign a receipt with the failover host and commit cleanly at 130.
    let binding = ReceiptBinding {
        placement_id: new_pending.id,
        owner_account_id: intent.owner_account_id,
        storage_recipient_public_key: new_pending.storage_recipient_public_key,
        source_size: new_pending.source_size,
        store_fingerprint: placement_store_fingerprint(
            new_pending.id,
            intent.owner_account_id,
            new_pending.storage_recipient_public_key,
            new_pending.source_size,
            new_pending.source_hash,
        ),
        sealed_size: new_pending.source_size + 72,
        sealed_root: [3; 32],
        sealed_audit_root: [4; 32],
    };
    let receipt = StorageReceipt::sign(
        binding,
        130,
        host_failover.certificate(),
        host_failover.device_keypair(),
    )
    .unwrap();
    let mut committed_rep = new_pending.clone();
    committed_rep.receipt = Some(receipt);
    committed_rep.state = PlacementState::Committed;
    committed_rep.updated_at = 130;

    let committed = db
        .commit_repair_replacement(&claim, &guard, plan.id, &committed_rep, 130, &config.policy)
        .unwrap();
    assert!(!committed.unfinished());
    assert_eq!(
        db.get_placement(committed_rep.id).unwrap().unwrap().state,
        PlacementState::Committed
    );
}

#[test]
fn complete_healthy_repair_claim_abandons_plan_and_clears_job_and_pressure() {
    use super::repair_plans::*;
    use crate::config::RepairConfig;
    let db = temp_db();
    let (key, rows) = repair_metadata_fixture(&db);
    let config = RepairConfig::default();
    let intent = db.get_backup_intent(key.file).unwrap().unwrap();
    db.record_repair_assessment(key, &repair_probes(&rows, 11, 100), 102, &config.policy)
        .unwrap();
    db.record_repair_assessment(key, &repair_probes(&rows, 11, 130), 132, &config.policy)
        .unwrap();
    let queued = db.repair_job(key).unwrap().unwrap();
    let guard = db.repair_runtime.try_admit(key, 1).unwrap();
    let claim_now = queued.due_at;
    let claim = db
        .claim_repair(&queued, &guard, claim_now, &config)
        .unwrap()
        .unwrap();

    let host_pending = crate::identity::IdentityBundle::from_mnemonic(
        &crate::identity::generate_mnemonic().unwrap(),
        10,
    )
    .unwrap();
    let mut pending = rows[13].clone();
    pending.id = PlacementId::random();
    pending.state = PlacementState::Pending;
    pending.host = Some(PlacementHost {
        account_id: host_pending.account().account_id(),
        device_peer_id: host_pending
            .device_keypair()
            .public()
            .to_peer_id()
            .to_bytes(),
        addresses: vec!["/ip4/127.0.0.1/tcp/9011".into()],
    });
    pending.receipt = None;
    pending.created_at = claim_now;
    pending.updated_at = claim_now;
    let journal = JournalEntry {
        id: Uuid::new_v4(),
        owner_account_id: intent.owner_account_id,
        kind: JournalKind::Repair,
        state: JournalState::Prepared,
        revision: 0,
        created_at: claim_now,
        updated_at: claim_now,
        placements: vec![pending.id],
    };
    let plan = RepairPlan {
        id: Uuid::new_v4(),
        key,
        backup: intent,
        revision: 0,
        created_at: claim_now,
        updated_at: claim_now,
        replacements: vec![RepairReplacement {
            original: vec![rows[13].clone()],
            pending: pending.clone(),
            journal: journal.clone(),
            outcome: ReplacementOutcome::Pending,
        }],
    };
    db.prepare_repair_plan(&claim, &guard, &plan, claim_now, &config)
        .unwrap();

    let before_pressure = db
        .redundancy_repair_pressure_summary(
            claim_now + 5,
            86_400,
            &std::collections::HashSet::new(),
        )
        .unwrap();
    assert!(before_pressure.shards_pending_repair > 0);
    assert_eq!(before_pressure.stripes_below_target_redundancy, 1);
    assert_eq!(
        db.placements_for_chunk(key.file, key.version, u64::from(key.stripe))
            .unwrap()
            .len(),
        15
    );
    // Refusing to clear while stripe is still below target redundancy preserves state.
    assert!(
        db.complete_healthy_repair_claim(&claim, &guard, claim_now + 6, &config.policy)
            .is_err()
    );

    // Probing all 14 hosts healthy while holding the claim lets complete_healthy_repair_claim
    // atomically release the claim, abandon the un-published plan, and clear the job/pressure.
    db.record_repair_assessment(
        key,
        &repair_probes(&rows, 14, claim_now + 10),
        claim_now + 10,
        &config.policy,
    )
    .unwrap();
    db.complete_healthy_repair_claim(&claim, &guard, claim_now + 11, &config.policy)
        .unwrap();

    assert!(db.repair_claim(key).unwrap().is_none());
    assert!(db.repair_job(key).unwrap().is_none());
    assert!(db.unfinished_repair_plans(None, 10).unwrap().is_empty());
    let finalized = db.repair_plan(plan.id).unwrap().unwrap();
    assert!(!finalized.unfinished());
    assert_eq!(
        finalized.replacements[0].outcome,
        ReplacementOutcome::Abandoned
    );
    assert_eq!(
        db.get_placement(pending.id).unwrap().unwrap().state,
        PlacementState::OrphanCandidate
    );
    assert_eq!(
        db.get_journal(journal.id).unwrap().unwrap().state,
        JournalState::RolledBack
    );
    let rows_after = db
        .placements_for_chunk(key.file, key.version, u64::from(key.stripe))
        .unwrap();
    assert_eq!(rows_after.len(), 14);
    assert!(!rows_after.iter().any(|(_, r)| r.id == pending.id));

    let after_pressure = db
        .redundancy_repair_pressure_summary(
            claim_now + 12,
            86_400,
            &std::collections::HashSet::new(),
        )
        .unwrap();
    assert_eq!(after_pressure.shards_pending_repair, 0);
    assert_eq!(after_pressure.stripes_below_target_redundancy, 0);
}

#[test]
fn reconcile_healthy_stripe_from_audit_clears_unclaimed_and_preserves_claimed() {
    use crate::config::RepairConfig;
    let config = RepairConfig::default();

    // Unclaimed stale repair job clears cleanly upon full 14/14 audit reconciliation.
    let db_unclaimed = temp_db();
    let (key, rows) = repair_metadata_fixture(&db_unclaimed);
    db_unclaimed
        .record_repair_assessment(key, &repair_probes(&rows, 11, 100), 102, &config.policy)
        .unwrap();
    db_unclaimed
        .record_repair_assessment(key, &repair_probes(&rows, 11, 130), 132, &config.policy)
        .unwrap();
    assert!(db_unclaimed.repair_job(key).unwrap().is_some());
    assert_eq!(
        db_unclaimed
            .redundancy_repair_pressure_summary(135, 86_400, &std::collections::HashSet::new())
            .unwrap()
            .stripes_below_target_redundancy,
        1
    );

    let cleared = db_unclaimed
        .reconcile_healthy_stripe_from_audit(
            key,
            &repair_probes(&rows, 14, 140),
            140,
            &config.policy,
        )
        .unwrap();
    assert!(cleared);
    assert!(db_unclaimed.repair_job(key).unwrap().is_none());
    let pressure = db_unclaimed
        .redundancy_repair_pressure_summary(141, 86_400, &std::collections::HashSet::new())
        .unwrap();
    assert_eq!(pressure.shards_pending_repair, 0);
    assert_eq!(pressure.stripes_below_target_redundancy, 0);

    // Actively claimed stripe must never be clobbered by a concurrent manual audit sweep.
    let db_claimed = temp_db();
    let (key2, rows2) = repair_metadata_fixture(&db_claimed);
    db_claimed
        .record_repair_assessment(key2, &repair_probes(&rows2, 11, 100), 102, &config.policy)
        .unwrap();
    db_claimed
        .record_repair_assessment(key2, &repair_probes(&rows2, 11, 130), 132, &config.policy)
        .unwrap();
    let queued = db_claimed.repair_job(key2).unwrap().unwrap();
    let guard = db_claimed.repair_runtime.try_admit(key2, 1).unwrap();
    let claim_now = queued.due_at;
    let claim = db_claimed
        .claim_repair(&queued, &guard, claim_now, &config)
        .unwrap()
        .unwrap();

    let cleared_claimed = db_claimed
        .reconcile_healthy_stripe_from_audit(
            key2,
            &repair_probes(&rows2, 14, claim_now + 5),
            claim_now + 5,
            &config.policy,
        )
        .unwrap();
    assert!(!cleared_claimed);
    assert_eq!(db_claimed.repair_claim(key2).unwrap(), Some(claim));
    assert!(db_claimed.repair_job(key2).unwrap().is_some());
}
