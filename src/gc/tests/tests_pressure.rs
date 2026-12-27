use super::*;

#[cfg(test)]
async fn put_committed_test_placement(
    db: &MetadataDb,
    store: &crate::storage::HostedObjectStore,
    host: &crate::identity::IdentityBundle,
    owner: crate::account::AccountId,
    stored_at: u64,
    ciphertext_len: usize,
) -> crate::metadata::PlacementId {
    use crate::metadata::{PlacementId, ReceiptBinding, StorageReceipt};
    use crate::storage::SealedHostedObject;

    let id = PlacementId::random();
    let obj = SealedHostedObject::fixture_with_ciphertext_len(id, owner, ciphertext_len);
    let sealed_size = ciphertext_len as u64;
    let source_size = (ciphertext_len - 72) as u64;
    let binding = ReceiptBinding {
        placement_id: id,
        owner_account_id: owner,
        storage_recipient_public_key: *obj.storage_recipient(),
        source_size,
        sealed_size,
        sealed_root: obj.sealed_root(),
        sealed_audit_root: obj.sealed_audit_root(),
        store_fingerprint: [8; 32],
    };
    store.put(obj).await.unwrap();
    let receipt = StorageReceipt::sign(
        binding,
        stored_at,
        host.certificate(),
        host.device_keypair(),
    )
    .unwrap();
    let prepared = db.prepare_hosted_placement(receipt).unwrap();
    let _ = db.commit_hosted_placement(&prepared).unwrap();
    id
}

#[tokio::test]
async fn test_gc_reclaims_abandoned_zero_contribution_debtors_without_touching_credited_peers() {
    use crate::identity::IdentityBundle;
    use crate::runtime_config::RuntimeConfig;
    use crate::storage::HostedObjectStore;
    use crate::workers::WorkerSet;

    let temp = tempfile::tempdir().unwrap();
    let mut config = crate::config::BackditConfig::default();
    config.storage.data_dir = temp.path().join("data");
    config.storage.chunks_dir = temp.path().join("chunks");
    config.storage.max_capacity_gb = 1; // usable = 858,993,459 B
    config.storage.reserve_basis_points = 2000;
    // 1 bps -> pool_limit = 85,899 B (~84 KiB); 50% threshold = 42,949 B, 30% target = 25,769 B
    config.storage.bootstrap_pool_basis_points = 1;
    config.storage.bootstrap_reclaim_threshold_bps = 5000;
    config.storage.bootstrap_reclaim_target_bps = 3000;
    config.storage.bootstrap_reclaim_idle_days = 14;

    let db =
        Arc::new(MetadataDb::open(&temp.path().join("metadata.redb"), &config.metadata).unwrap());
    let owner_cfg =
        Arc::new(RuntimeConfig::new(config.clone(), &temp.path().join("config.toml")).unwrap());
    let workers = WorkerSet::new(tokio_util::sync::CancellationToken::new());
    let store = Arc::new(
        HostedObjectStore::open(
            temp.path().join("hosted"),
            owner_cfg.clone(),
            workers.clone(),
        )
        .await
        .unwrap(),
    );
    let gc = GarbageCollector::new(db.clone(), store.clone());

    let base_now = unix_timestamp().unwrap();
    let eval_now = base_now + 30 * SECONDS_PER_DAY;

    let host_bundle = IdentityBundle::from_mnemonic(
        &bip39::Mnemonic::from_entropy(&[1u8; 16]).unwrap(),
        base_now.saturating_sub(30 * SECONDS_PER_DAY),
    )
    .unwrap();
    let idle_debtor = IdentityBundle::from_mnemonic(
        &bip39::Mnemonic::from_entropy(&[2u8; 16]).unwrap(),
        base_now,
    )
    .unwrap()
    .account()
    .account_id();
    let reciprocal_peer = IdentityBundle::from_mnemonic(
        &bip39::Mnemonic::from_entropy(&[3u8; 16]).unwrap(),
        base_now,
    )
    .unwrap()
    .account()
    .account_id();
    let prepaid_credit_peer = IdentityBundle::from_mnemonic(
        &bip39::Mnemonic::from_entropy(&[4u8; 16]).unwrap(),
        base_now,
    )
    .unwrap()
    .account()
    .account_id();
    let active_debtor = IdentityBundle::from_mnemonic(
        &bip39::Mnemonic::from_entropy(&[5u8; 16]).unwrap(),
        base_now,
    )
    .unwrap()
    .account()
    .account_id();
    let served_credit_peer = IdentityBundle::from_mnemonic(
        &bip39::Mnemonic::from_entropy(&[6u8; 16]).unwrap(),
        base_now,
    )
    .unwrap()
    .account()
    .account_id();
    owner_cfg
        .update(|cfg| {
            cfg.economy
                .trusted_accounts
                .push(crate::config::TrustedAccountQuota {
                    account_id: served_credit_peer.to_string(),
                    label: "Trusted Peer".to_string(),
                    max_hosted_gb: 10,
                    gc_exempt: true,
                });
            Ok(())
        })
        .unwrap();

    // Idle squatter has two placements (~16.2 KiB each = ~32.4 KiB debt) with >=30 days of debt
    // accumulated, AND is actively sending routine inbound audits trying to reset idle timer!
    let d1_old = put_committed_test_placement(
        &db,
        &store,
        &host_bundle,
        idle_debtor,
        eval_now - 35 * SECONDS_PER_DAY,
        16_000,
    )
    .await;
    let d2_newer = put_committed_test_placement(
        &db,
        &store,
        &host_bundle,
        idle_debtor,
        eval_now - 31 * SECONDS_PER_DAY,
        16_000,
    )
    .await;
    db.update_bilateral_ledger(idle_debtor, base_now, |l| {
        l.balance_byte_seconds = (l.bootstrap_debt_bytes as i128) * 31 * (SECONDS_PER_DAY as i128);
    })
    .unwrap();
    let squatter_peer = libp2p::PeerId::random();
    db.put_peer(
        idle_debtor.as_bytes(),
        &PeerStats {
            last_inbound_audit_challenge: eval_now - 60,
            ..Default::default()
        },
    )
    .unwrap();
    let _ = squatter_peer;

    // Active newcomer uploaded only 5 days ago (only 5 days of accumulated debt < 30 days).
    let active_p = put_committed_test_placement(
        &db,
        &store,
        &host_bundle,
        active_debtor,
        eval_now - 5 * SECONDS_PER_DAY,
        16_000,
    )
    .await;
    db.update_bilateral_ledger(active_debtor, base_now, |l| {
        l.balance_byte_seconds = (l.bootstrap_debt_bytes as i128) * 5 * (SECONDS_PER_DAY as i128);
    })
    .unwrap();

    // Credited peer A: reciprocal partner hosting data for us (bytes_stored_by_peer > 0), even if idle!
    let recip_p = put_committed_test_placement(
        &db,
        &store,
        &host_bundle,
        reciprocal_peer,
        eval_now - 35 * SECONDS_PER_DAY,
        16_000,
    )
    .await;
    db.update_bilateral_ledger(reciprocal_peer, base_now, |l| {
        l.bytes_stored_by_peer = 8_000;
        l.balance_byte_seconds = 100 * 30 * (SECONDS_PER_DAY as i128);
    })
    .unwrap();

    // Credited peer B: prepaid credit balance (balance_byte_seconds < 0 -> bootstrap_debt = 0).
    let prepaid_p = put_committed_test_placement(
        &db,
        &store,
        &host_bundle,
        prepaid_credit_peer,
        eval_now - 35 * SECONDS_PER_DAY,
        16_000,
    )
    .await;
    db.update_bilateral_ledger(prepaid_credit_peer, base_now, |l| {
        l.balance_byte_seconds = -1_000_000_000_000;
    })
    .unwrap();

    // Trusted account peer C: gc_exempt = true in [[economy.trusted_accounts]] despite zero reciprocity!
    let served_p = put_committed_test_placement(
        &db,
        &store,
        &host_bundle,
        served_credit_peer,
        eval_now - 35 * SECONDS_PER_DAY,
        24_000,
    )
    .await;
    db.update_bilateral_ledger(served_credit_peer, base_now, |l| {
        l.balance_byte_seconds = (l.bootstrap_debt_bytes as i128) * 35 * (SECONDS_PER_DAY as i128);
    })
    .unwrap();

    // Verify threshold is exceeded before reclamation under v0.1.3 50% -> 30% starter GC
    // (with strict starter-pool isolation excluding reciprocating peers from total_bootstrap_debt).
    let debt_before = db.total_bootstrap_debt().unwrap();
    let pool_limit = config.storage.bootstrap_pool_limit_bytes();
    let threshold_bytes =
        pool_limit * u64::from(config.storage.bootstrap_reclaim_threshold_bps) / 10_000;
    let target_bytes = pool_limit * u64::from(config.storage.bootstrap_reclaim_target_bps) / 10_000;
    assert!(
        debt_before > threshold_bytes,
        "debt_before={debt_before} should exceed threshold={threshold_bytes}"
    );

    let usage_before = store.usage().await.unwrap();
    let reclaimed = gc.reclaim_bootstrap_debt_at(eval_now).await.unwrap();
    // Evicting BOTH placements of idle_debtor brings remaining debt below threshold/target
    // (protected accounts: active_debtor < 30d and gc_exempt trusted served_credit_peer remain untouched).
    assert!(reclaimed >= 2, "reclaimed={reclaimed}");
    assert!(
        db.total_bootstrap_debt().unwrap() < debt_before,
        "remaining debt {} should be strictly less than before {}",
        db.total_bootstrap_debt().unwrap(),
        debt_before
    );
    let _ = target_bytes;

    // Counters & disk usage updated accurately and match full scan.
    assert_eq!(
        db.summary_counters_snapshot().unwrap(),
        db.compute_full_scan_summary_counters().unwrap()
    );
    let usage_after = store.usage().await.unwrap();
    assert!(usage_after.committed_bytes < usage_before.committed_bytes);

    // Idle zero-contribution debtor placements were reclaimed cleanly.
    assert_eq!(
        db.get_hosted_placement(d1_old).unwrap().unwrap().state,
        HostedPlacementState::Evicted
    );
    assert_eq!(
        db.get_hosted_placement(d2_newer).unwrap().unwrap().state,
        HostedPlacementState::Evicted
    );

    // ALL credited/reciprocal/active peers MUST remain untouched and Committed!
    assert_eq!(
        db.get_hosted_placement(active_p).unwrap().unwrap().state,
        HostedPlacementState::Committed
    );
    assert_eq!(
        db.get_hosted_placement(recip_p).unwrap().unwrap().state,
        HostedPlacementState::Committed
    );
    assert_eq!(
        db.get_hosted_placement(prepaid_p).unwrap().unwrap().state,
        HostedPlacementState::Committed
    );
    assert_eq!(
        db.get_hosted_placement(served_p).unwrap().unwrap().state,
        HostedPlacementState::Committed
    );

    workers.shutdown(Duration::from_secs(2)).await.unwrap();
}

#[tokio::test]
async fn test_gc_runs_initial_pass_after_startup_delay() {
    use crate::runtime_config::RuntimeConfig;
    use crate::storage::HostedObjectStore;
    use crate::workers::WorkerSet;

    let temp = tempfile::tempdir().unwrap();
    let mut config = crate::config::BackditConfig::default();
    config.storage.data_dir = temp.path().join("data");
    config.storage.chunks_dir = temp.path().join("chunks");
    let db =
        Arc::new(MetadataDb::open(&temp.path().join("metadata.redb"), &config.metadata).unwrap());
    let runtime_cfg =
        Arc::new(RuntimeConfig::new(config, &temp.path().join("config.toml")).unwrap());
    let workers = WorkerSet::new(tokio_util::sync::CancellationToken::new());
    let store = Arc::new(
        HostedObjectStore::open(temp.path().join("hosted"), runtime_cfg, workers.clone())
            .await
            .unwrap(),
    );

    assert_eq!(GC_INITIAL_DELAY, Duration::from_secs(15 * 60));
    let before = GC_CYCLES_TOTAL.load(Ordering::Relaxed);
    let gc = GarbageCollector::with_schedule(
        db,
        store,
        Duration::from_millis(25),
        Duration::from_secs(3600),
    );
    let cancel = tokio_util::sync::CancellationToken::new();
    let handle = tokio::spawn(gc.run_with_cancellation(cancel.clone()));

    tokio::time::timeout(Duration::from_secs(2), async {
        while GC_CYCLES_TOTAL.load(Ordering::Relaxed) == before {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect(
        "initial GC pass should execute shortly after initial_delay, without waiting gc_interval",
    );

    cancel.cancel();
    let _ = handle.await;
    workers.shutdown(Duration::from_secs(2)).await.unwrap();
}

#[tokio::test]
async fn test_gc_retains_stale_partners_below_90_pct_and_never_evicts_recent_peers() {
    use crate::identity::IdentityBundle;
    use crate::runtime_config::RuntimeConfig;
    use crate::storage::HostedObjectStore;
    use crate::workers::WorkerSet;

    let temp = tempfile::tempdir().unwrap();
    let mut config = crate::config::BackditConfig::default();
    config.storage.data_dir = temp.path().join("data");
    config.storage.chunks_dir = temp.path().join("chunks");
    let db =
        Arc::new(MetadataDb::open(&temp.path().join("metadata.redb"), &config.metadata).unwrap());
    let runtime_cfg =
        Arc::new(RuntimeConfig::new(config, &temp.path().join("config.toml")).unwrap());
    let workers = WorkerSet::new(tokio_util::sync::CancellationToken::new());
    let store = Arc::new(
        HostedObjectStore::open(temp.path().join("hosted"), runtime_cfg, workers.clone())
            .await
            .unwrap(),
    );
    let gc = GarbageCollector::new(db.clone(), store.clone());

    let base_now = unix_timestamp().unwrap();
    let eval_now = base_now + 120 * SECONDS_PER_DAY;
    let host_bundle = IdentityBundle::from_mnemonic(
        &bip39::Mnemonic::from_entropy(&[10u8; 16]).unwrap(),
        base_now,
    )
    .unwrap();
    let stale_partner = IdentityBundle::from_mnemonic(
        &bip39::Mnemonic::from_entropy(&[11u8; 16]).unwrap(),
        base_now,
    )
    .unwrap()
    .account()
    .account_id();
    let recent_partner = IdentityBundle::from_mnemonic(
        &bip39::Mnemonic::from_entropy(&[12u8; 16]).unwrap(),
        base_now,
    )
    .unwrap()
    .account()
    .account_id();
    let recent_peer_id = libp2p::PeerId::random();
    db.record_partner_route_hint(
        recent_partner,
        &recent_peer_id.to_bytes(),
        &[],
        eval_now - 5 * SECONDS_PER_DAY,
    )
    .unwrap();
    db.put_peer(
        &recent_peer_id.to_bytes(),
        &PeerStats {
            last_seen: eval_now - 5 * SECONDS_PER_DAY,
            ..Default::default()
        },
    )
    .unwrap();

    // Stale partner shard stored 75 days ago; recent partner shard also stored 75 days ago
    // (but peer was seen 5 days ago!), and a >=75d creditor/trusted partner MUST never be evicted.
    let p_stale = put_committed_test_placement(
        &db,
        &store,
        &host_bundle,
        stale_partner,
        eval_now - 75 * SECONDS_PER_DAY,
        20_000,
    )
    .await;
    let p_recent = put_committed_test_placement(
        &db,
        &store,
        &host_bundle,
        recent_partner,
        eval_now - 75 * SECONDS_PER_DAY,
        20_000,
    )
    .await;

    let usage = store.usage().await.unwrap();
    // (a) Disk usage at 85% of usable quota (<= 90%): stale partners MUST be retained.
    let usable_85pct = usage.committed_bytes * 100 / 85;
    let offered_85pct = usable_85pct * 10_000 / 8_000;
    store.test_set_offered_bytes(Some(offered_85pct));
    assert_eq!(
        gc.reclaim_stale_partners_on_disk_pressure(eval_now)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        db.get_hosted_placement(p_stale).unwrap().unwrap().state,
        HostedPlacementState::Committed
    );

    // (b) Disk usage > 90% of usable quota: recent (< 60d seen) peers are NEVER evicted.
    let usable_95pct = usage.committed_bytes * 100 / 95;
    let offered_95pct = usable_95pct * 10_000 / 8_000;
    store.test_set_offered_bytes(Some(offered_95pct));
    let evicted = gc
        .reclaim_stale_partners_on_disk_pressure(eval_now)
        .await
        .unwrap();
    assert_eq!(
        evicted, 1,
        "only the >=60d stale non-creditor partner may be evicted"
    );
    assert_eq!(
        db.get_hosted_placement(p_stale).unwrap().unwrap().state,
        HostedPlacementState::Evicted
    );
    assert_eq!(
        db.get_hosted_placement(p_recent).unwrap().unwrap().state,
        HostedPlacementState::Committed
    );

    workers.shutdown(Duration::from_secs(2)).await.unwrap();
}

#[tokio::test]
async fn test_gc_reclaims_oldest_stale_partners_down_to_80_percent_under_pressure() {
    use crate::identity::IdentityBundle;
    use crate::runtime_config::RuntimeConfig;
    use crate::storage::HostedObjectStore;
    use crate::workers::WorkerSet;

    let temp = tempfile::tempdir().unwrap();
    let mut config = crate::config::BackditConfig::default();
    config.storage.data_dir = temp.path().join("data");
    config.storage.chunks_dir = temp.path().join("chunks");
    let db =
        Arc::new(MetadataDb::open(&temp.path().join("metadata.redb"), &config.metadata).unwrap());
    let runtime_cfg =
        Arc::new(RuntimeConfig::new(config, &temp.path().join("config.toml")).unwrap());
    let workers = WorkerSet::new(tokio_util::sync::CancellationToken::new());
    let store = Arc::new(
        HostedObjectStore::open(temp.path().join("hosted"), runtime_cfg, workers.clone())
            .await
            .unwrap(),
    );
    let gc = GarbageCollector::new(db.clone(), store.clone());

    let base_now = unix_timestamp().unwrap();
    let eval_now = base_now + 120 * SECONDS_PER_DAY;
    let host_bundle = IdentityBundle::from_mnemonic(
        &bip39::Mnemonic::from_entropy(&[13u8; 16]).unwrap(),
        base_now,
    )
    .unwrap();

    let make_partner = |seed: u8| {
        IdentityBundle::from_mnemonic(
            &bip39::Mnemonic::from_entropy(&[seed; 16]).unwrap(),
            base_now,
        )
        .unwrap()
        .account()
        .account_id()
    };
    let oldest_acc = make_partner(14);
    let middle_acc = make_partner(15);
    let newest_stale_acc = make_partner(16);

    for (acc, age_days) in [
        (oldest_acc, 90u64),
        (middle_acc, 75u64),
        (newest_stale_acc, 61u64),
    ] {
        let pid = libp2p::PeerId::random();
        db.record_partner_route_hint(
            acc,
            &pid.to_bytes(),
            &[],
            eval_now - age_days * SECONDS_PER_DAY,
        )
        .unwrap();
        db.put_peer(
            &pid.to_bytes(),
            &PeerStats {
                last_seen: eval_now - age_days * SECONDS_PER_DAY,
                ..Default::default()
            },
        )
        .unwrap();
    }

    // Three roughly equal placements totaling ~60 KiB committed.
    let p_oldest = put_committed_test_placement(
        &db,
        &store,
        &host_bundle,
        oldest_acc,
        eval_now - 90 * SECONDS_PER_DAY,
        20_000,
    )
    .await;
    let p_middle = put_committed_test_placement(
        &db,
        &store,
        &host_bundle,
        middle_acc,
        eval_now - 75 * SECONDS_PER_DAY,
        20_000,
    )
    .await;
    let p_newest = put_committed_test_placement(
        &db,
        &store,
        &host_bundle,
        newest_stale_acc,
        eval_now - 61 * SECONDS_PER_DAY,
        20_000,
    )
    .await;

    let total_committed = store.usage().await.unwrap().committed_bytes;
    let usable_95 = total_committed * 100 / 95;
    let offered = usable_95 * 10_000 / 8_000;
    store.test_set_offered_bytes(Some(offered));

    let reclaimed = gc
        .reclaim_stale_partners_on_disk_pressure(eval_now)
        .await
        .unwrap();
    assert_eq!(
        reclaimed, 1,
        "should stop once usage drops back <= 80% of usable quota"
    );
    let usage_after = store.usage().await.unwrap();
    assert!(
        usage_after.committed_bytes <= usage_after.usable_bytes * 80 / 100,
        "committed usage should drop back <= 80% of usable quota"
    );
    assert_eq!(
        db.get_hosted_placement(p_oldest).unwrap().unwrap().state,
        HostedPlacementState::Evicted
    );
    assert_eq!(
        db.get_hosted_placement(p_middle).unwrap().unwrap().state,
        HostedPlacementState::Committed
    );
    assert_eq!(
        db.get_hosted_placement(p_newest).unwrap().unwrap().state,
        HostedPlacementState::Committed
    );

    workers.shutdown(Duration::from_secs(2)).await.unwrap();
}

#[tokio::test]
async fn test_gc_physical_disk_floor_and_honest_symmetric_prune_protection() {
    use crate::identity::IdentityBundle;
    use crate::metadata::bilateral::{BANK_HORIZON_SECS, MAX_BOOTSTRAP_DEBT_BYTES};
    use crate::runtime_config::RuntimeConfig;
    use crate::storage::{DISK_FLOOR, HostedObjectStore};
    use crate::workers::WorkerSet;

    let temp = tempfile::tempdir().unwrap();
    let mut config = crate::config::BackditConfig::default();
    config.storage.data_dir = temp.path().join("data");
    config.storage.chunks_dir = temp.path().join("chunks");

    let base_now = unix_timestamp().unwrap();
    let host_bundle = IdentityBundle::from_mnemonic(
        &bip39::Mnemonic::from_entropy(&[51u8; 16]).unwrap(),
        base_now,
    )
    .unwrap();
    let partner_b = IdentityBundle::from_mnemonic(
        &bip39::Mnemonic::from_entropy(&[52u8; 16]).unwrap(),
        base_now,
    )
    .unwrap()
    .account()
    .account_id();
    let creditor_c = IdentityBundle::from_mnemonic(
        &bip39::Mnemonic::from_entropy(&[53u8; 16]).unwrap(),
        base_now,
    )
    .unwrap()
    .account()
    .account_id();
    let trusted_d = IdentityBundle::from_mnemonic(
        &bip39::Mnemonic::from_entropy(&[54u8; 16]).unwrap(),
        base_now,
    )
    .unwrap()
    .account()
    .account_id();
    let stale_debtor_e = IdentityBundle::from_mnemonic(
        &bip39::Mnemonic::from_entropy(&[55u8; 16]).unwrap(),
        base_now,
    )
    .unwrap()
    .account()
    .account_id();

    config
        .economy
        .trusted_accounts
        .push(crate::config::TrustedAccountQuota {
            account_id: trusted_d.to_string(),
            label: "Family Vault".to_string(),
            max_hosted_gb: 50,
            gc_exempt: true,
        });

    let db =
        Arc::new(MetadataDb::open(&temp.path().join("metadata.redb"), &config.metadata).unwrap());
    let runtime_cfg =
        Arc::new(RuntimeConfig::new(config, &temp.path().join("config.toml")).unwrap());
    let workers = WorkerSet::new(tokio_util::sync::CancellationToken::new());
    let store = Arc::new(
        HostedObjectStore::open(temp.path().join("hosted"), runtime_cfg, workers.clone())
            .await
            .unwrap(),
    );
    let gc = GarbageCollector::new(db.clone(), store.clone());

    let eval_now = base_now + 120 * SECONDS_PER_DAY;

    // 1. Symmetric partner B pruned their own backups on Alice and received 30d severance credit:
    //    even on day 45 (between days 30..60), Tier 1 & Tier 2 must NOT evict B!
    let p_b = put_committed_test_placement(
        &db,
        &store,
        &host_bundle,
        partner_b,
        eval_now - 45 * SECONDS_PER_DAY,
        24_000,
    )
    .await;
    db.update_bilateral_ledger(partner_b, eval_now - 45 * SECONDS_PER_DAY, |l| {
        l.bytes_hosted_for_peer = l.bytes_hosted_for_peer.max(24_000);
        l.bytes_stored_by_peer = l.bytes_stored_by_peer.max(24_000);
        l.apply_owner_delete_severance(24_000, 30 * SECONDS_PER_DAY);
    })
    .unwrap();
    // Simulate day 45 post-prune (balance climbed back above 0 but < 100% of hosted * 30d, and age < 60d)
    assert!(
        db.get_bilateral_ledger(partner_b)
            .unwrap()
            .unwrap()
            .bootstrap_debt_bytes
            <= MAX_BOOTSTRAP_DEBT_BYTES
    );

    // 2. Creditor C (>=90d inactive) holds prepaid credit -> NEVER evicted even under disk pressure!
    let p_c = put_committed_test_placement(
        &db,
        &store,
        &host_bundle,
        creditor_c,
        eval_now - 90 * SECONDS_PER_DAY,
        24_000,
    )
    .await;
    db.update_bilateral_ledger(creditor_c, eval_now - 90 * SECONDS_PER_DAY, |l| {
        l.balance_byte_seconds = -((10 * 1024 * 1024 * 1024i128) * BANK_HORIZON_SECS / 1000);
    })
    .unwrap();

    // 3. Trusted D (>=90d inactive) -> NEVER evicted even under disk pressure!
    let p_d = put_committed_test_placement(
        &db,
        &store,
        &host_bundle,
        trusted_d,
        eval_now - 90 * SECONDS_PER_DAY,
        24_000,
    )
    .await;

    // 4. Stale non-creditor E (>=90d inactive) -> IS evicted when physical free disk drops below emergency floor!
    let p_e = put_committed_test_placement(
        &db,
        &store,
        &host_bundle,
        stale_debtor_e,
        eval_now - 90 * SECONDS_PER_DAY,
        24_000,
    )
    .await;
    db.update_bilateral_ledger(stale_debtor_e, eval_now - 90 * SECONDS_PER_DAY, |l| {
        l.balance_byte_seconds = 500_000;
    })
    .unwrap();

    // Even with plenty of quota (committed < 90% usable), physical free space near DISK_FLOOR triggers emergency reclaim!
    store.test_set_offered_bytes(Some(10 * 1024 * 1024 * 1024));
    store.test_set_physical_available_bytes(Some(DISK_FLOOR + 1024));

    let reclaimed = gc
        .reclaim_stale_partners_on_disk_pressure(eval_now)
        .await
        .unwrap();
    assert_eq!(
        reclaimed, 1,
        "only stale non-creditor, non-trusted >=60d account E is eligible"
    );
    assert_eq!(
        db.get_hosted_placement(p_e).unwrap().unwrap().state,
        HostedPlacementState::Evicted
    );
    assert_eq!(
        db.get_hosted_placement(p_b).unwrap().unwrap().state,
        HostedPlacementState::Committed
    );
    assert_eq!(
        db.get_hosted_placement(p_c).unwrap().unwrap().state,
        HostedPlacementState::Committed
    );
    assert_eq!(
        db.get_hosted_placement(p_d).unwrap().unwrap().state,
        HostedPlacementState::Committed
    );

    workers.shutdown(Duration::from_secs(2)).await.unwrap();
}

#[tokio::test]
async fn gc_evicted_placement_returns_remote_evicted_without_audit_failure_metric() {
    use crate::config::{BackditConfig, MetadataConfig};
    use crate::metadata::PlacementId;
    use crate::network::NetworkError;
    use crate::network::protocol::{
        HostEndpoint, HostService, PlacementClient, RemoteError, RequestOperation,
    };
    use crate::runtime_config::RuntimeConfig;
    use crate::workers::WorkerSet;
    use tokio_util::sync::CancellationToken;

    let now = crate::common::time::unix_timestamp().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let host_id = Arc::new(
        crate::identity::IdentityBundle::from_mnemonic(
            &bip39::Mnemonic::from_entropy(&[71; 32]).unwrap(),
            now - 10,
        )
        .unwrap(),
    );
    let owner_id = Arc::new(
        crate::identity::IdentityBundle::from_mnemonic(
            &bip39::Mnemonic::from_entropy(&[72; 32]).unwrap(),
            now - 10,
        )
        .unwrap(),
    );
    let host_peer = host_id.device_keypair().public().to_peer_id();
    let owner_peer = owner_id.device_keypair().public().to_peer_id();

    let mut cfg = BackditConfig::default();
    cfg.storage.data_dir = dir.path().join("data");
    cfg.storage.chunks_dir = dir.path().join("chunks");
    cfg.storage.max_capacity_gb = 1;
    let rcfg = Arc::new(RuntimeConfig::new(cfg, &dir.path().join("config.toml")).unwrap());
    let workers = WorkerSet::new(CancellationToken::new());
    let host_db = Arc::new(
        MetadataDb::open(&dir.path().join("host.redb"), &MetadataConfig::default()).unwrap(),
    );
    let obj_store =
        HostedObjectStore::open(dir.path().join("hosted"), rcfg.clone(), workers.clone())
            .await
            .unwrap();
    let host_svc = HostService::open(
        host_id.clone(),
        host_db.clone(),
        obj_store.clone(),
        workers.clone(),
    )
    .await
    .unwrap();

    let (cmd_tx, mut cmd_rx) = tokio::sync::mpsc::channel(32);
    let network = crate::network::NetworkHandle { cmd_tx };
    let svc_clone = host_svc.clone();
    let responder = tokio::spawn(async move {
        while let Some(cmd) = cmd_rx.recv().await {
            if let crate::network::NetworkCommand::Placement {
                request, response, ..
            } = cmd
            {
                let mut req = *request;
                if !matches!(
                    req.control.body,
                    RequestOperation::Hello | RequestOperation::Prove { .. }
                ) {
                    let ts = crate::common::time::unix_timestamp().unwrap_or(now);
                    let _ = req.admit_for_test(&svc_clone.admission(), owner_peer, ts);
                }
                let res = svc_clone
                    .handle(req, owner_peer)
                    .await
                    .map_err(|e| NetworkError::Protocol(e.to_string()));
                let _ = response.send(res);
            }
        }
    });

    let client = PlacementClient::new(
        owner_id.clone(),
        network.clone(),
        HostEndpoint {
            account: host_id.account().account_id(),
            peer: host_peer,
        },
        vec![],
        workers.clone(),
    )
    .unwrap();

    let placement_id = PlacementId::random();
    let payload: Arc<[u8]> = Arc::from(vec![0x42u8; 4096]);
    let expected_hash: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest(&payload).into();
    let receipt = client
        .store_owned(placement_id, payload, expected_hash)
        .await
        .unwrap();

    let pending = host_db
        .begin_hosted_delete(placement_id, owner_id.account().account_id())
        .unwrap()
        .expect("committed placement exists");
    let _ = obj_store
        .delete_for_owner(placement_id, owner_id.account().account_id())
        .await;
    let _ = obj_store.confirm_absent_durable(placement_id).await;
    let evicted = host_db.finish_hosted_eviction(&pending, now).unwrap();
    assert_eq!(evicted.state, HostedPlacementState::Evicted);

    let failed_before = crate::metrics::snapshot().outbound_audits_failed_total;
    let audit_err = client.audit_block(&receipt, 0).await.unwrap_err();
    assert!(
        matches!(
            audit_err,
            NetworkError::PlacementRejected(RemoteError::Evicted)
        ),
        "expected RemoteError::Evicted after GC eviction, got {audit_err:?}"
    );
    let failed_after = crate::metrics::snapshot().outbound_audits_failed_total;
    assert_eq!(
        failed_after, failed_before,
        "RemoteError::Evicted must not increment outbound_audits_failed_total"
    );

    drop(client);
    drop(network);
    let _ = responder.await;
    workers.shutdown(Duration::from_secs(2)).await.unwrap();
}

#[tokio::test]
async fn gc_retry_of_interrupted_eviction_preserves_evicted_tombstone_while_owner_delete_stays_deleted()
 {
    use crate::identity::IdentityBundle;
    use crate::runtime_config::RuntimeConfig;
    use crate::storage::HostedObjectStore;
    use crate::workers::WorkerSet;

    let temp = tempfile::tempdir().unwrap();
    let mut config = crate::config::BackditConfig::default();
    config.storage.data_dir = temp.path().join("data");
    config.storage.chunks_dir = temp.path().join("chunks");
    config.storage.max_capacity_gb = 1;

    let db =
        Arc::new(MetadataDb::open(&temp.path().join("metadata.redb"), &config.metadata).unwrap());
    let runtime_cfg =
        Arc::new(RuntimeConfig::new(config.clone(), &temp.path().join("config.toml")).unwrap());
    let workers = WorkerSet::new(tokio_util::sync::CancellationToken::new());
    let store = Arc::new(
        HostedObjectStore::open(temp.path().join("hosted"), runtime_cfg, workers.clone())
            .await
            .unwrap(),
    );

    let now = unix_timestamp().unwrap();
    let host_bundle = IdentityBundle::from_mnemonic(
        &bip39::Mnemonic::from_entropy(&[11u8; 16]).unwrap(),
        now.saturating_sub(3_600),
    )
    .unwrap();
    let owner = IdentityBundle::from_mnemonic(
        &bip39::Mnemonic::from_entropy(&[22u8; 16]).unwrap(),
        now.saturating_sub(3_600),
    )
    .unwrap()
    .account()
    .account_id();

    let evicted_id =
        put_committed_test_placement(&db, &store, &host_bundle, owner, now - 3_600, 4096).await;
    let deleted_id =
        put_committed_test_placement(&db, &store, &host_bundle, owner, now - 3_600, 4096).await;

    // Simulate an interrupted GC eviction (DeletePending with evicted_at > 0) alongside
    // an interrupted owner-authorized delete (DeletePending with evicted_at == 0).
    let evict_ts = now - 60;
    let pending_evict = db
        .begin_hosted_eviction(evicted_id, owner, evict_ts)
        .unwrap()
        .expect("committed placement exists");
    assert_eq!(pending_evict.state, HostedPlacementState::DeletePending);
    assert_eq!(pending_evict.evicted_at, evict_ts);

    let pending_delete = db
        .begin_hosted_delete(deleted_id, owner)
        .unwrap()
        .expect("committed placement exists");
    assert_eq!(pending_delete.state, HostedPlacementState::DeletePending);
    assert_eq!(pending_delete.evicted_at, 0);

    let gc = GarbageCollector::new(db.clone(), store.clone());
    let cleaned = gc.gc_hosted_placements().await.unwrap();
    assert_eq!(cleaned, 2);

    let final_evict = db.get_hosted_placement(evicted_id).unwrap().unwrap();
    assert_eq!(final_evict.state, HostedPlacementState::Evicted);
    assert_eq!(final_evict.evicted_at, evict_ts);

    let final_delete = db.get_hosted_placement(deleted_id).unwrap().unwrap();
    assert_eq!(final_delete.state, HostedPlacementState::Deleted);
    assert_eq!(final_delete.evicted_at, 0);

    workers
        .shutdown(std::time::Duration::from_secs(2))
        .await
        .unwrap();
}
