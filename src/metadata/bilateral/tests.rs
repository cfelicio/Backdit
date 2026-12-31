use super::*;
use crate::config::MetadataConfig;
use tempfile::TempDir;

fn test_account(seed_byte: u8) -> AccountId {
    let mut seed = [0u8; 32];
    seed[0] = seed_byte.max(1);
    let secret = libp2p::identity::ed25519::SecretKey::try_from_bytes(&mut seed).unwrap();
    let kp = libp2p::identity::ed25519::Keypair::from(secret);
    AccountId::from_public_key(kp.public().to_bytes()).unwrap()
}

#[test]
fn test_storage_time_accrual_and_zero_sum_symmetry() {
    let alice_account = test_account(1);
    let bob_account = test_account(2);

    let t0 = 1000;
    let mut alice_ledger = BilateralAccountLedger::new(bob_account, t0);
    let mut bob_ledger = BilateralAccountLedger::new(alice_account, t0);

    // Alice hosts 10 GiB (10 * 1024^3 bytes) for Bob
    // Bob hosts 0 bytes for Alice
    let ten_gib = 10 * 1024 * 1024 * 1024;
    alice_ledger.bytes_hosted_for_peer = ten_gib;
    bob_ledger.bytes_stored_by_peer = ten_gib;

    // Advance 1 day (86400 seconds) in 6h steps
    for step in 1..=4 {
        let tick = t0 + step * MAX_ACCRUAL_STEP_SECS;
        alice_ledger.accrue(tick);
        bob_ledger.accrue(tick);
    }
    let t1 = t0 + 86400;

    // Alice should have accrued +10 GiB-days
    // Bob should have debited -10 GiB-days
    assert_eq!(
        alice_ledger.balance_byte_seconds,
        -bob_ledger.balance_byte_seconds
    );
    let alice_gib_days = alice_ledger.gib_days(t1);
    let bob_gib_days = bob_ledger.gib_days(t1);
    assert!((alice_gib_days - 10.0).abs() < 1e-4);
    assert!((bob_gib_days - (-10.0)).abs() < 1e-4);

    // Zero-sum balance verified
    assert_eq!(
        alice_ledger.balance_byte_seconds + bob_ledger.balance_byte_seconds,
        0
    );
}

#[test]
fn test_pre_mutation_accrual_invariant() {
    let temp_dir = TempDir::new().unwrap();
    let db_path = temp_dir.path().join("test.redb");
    let db = MetadataDb::open(&db_path, &MetadataConfig::default()).unwrap();

    let remote_account = test_account(9);
    let t0 = 1000;

    // Initialize: host 1 GiB for remote account
    let one_gib = 1024 * 1024 * 1024;
    db.update_bilateral_ledger(remote_account, t0, |ledger| {
        ledger.bytes_hosted_for_peer = one_gib;
    })
    .unwrap();

    // 1 hour later (3600s), remote account stores another 1 GiB (total 2 GiB)
    let t1 = t0 + 3600;
    let updated = db
        .update_bilateral_ledger(remote_account, t1, |ledger| {
            ledger.bytes_hosted_for_peer += one_gib;
        })
        .unwrap();

    // Over the first hour, 1 GiB for 1 hour accrued = 1 GiB-hour
    assert_eq!(updated.balance_byte_seconds, BYTE_SECONDS_PER_GIB_HOUR);
    assert_eq!(updated.bytes_hosted_for_peer, 2 * one_gib);
    assert_eq!(updated.last_accrual_timestamp, t1);
}

#[test]
fn test_bootstrap_debt_recomputation() {
    let account = test_account(5);
    let mut ledger = BilateralAccountLedger::new(account, 1000);
    let mib = 1024 * 1024u64;

    // Brand new peer: we host 100 MiB for them, balance = 0 -> clamped at 64 MiB MAX_BOOTSTRAP_DEBT_BYTES
    ledger.bytes_hosted_for_peer = 100 * mib;
    ledger.recompute_bootstrap_debt();
    assert_eq!(ledger.bootstrap_debt_bytes, MAX_BOOTSTRAP_DEBT_BYTES);

    // Smooth Floor (MNT-045): reciprocating 40 MiB reduces starter debt to 64 - 40 = 24 MiB
    // and clears any prior non-reciprocity eviction flag; reaching 64 MiB graduates debt to 0.
    ledger.evicted_for_non_recip = true;
    ledger.bytes_stored_by_peer = 40 * mib;
    ledger.recompute_bootstrap_debt();
    assert!(!ledger.evicted_for_non_recip);
    assert_eq!(ledger.bootstrap_debt_bytes, 24 * mib);

    ledger.bytes_stored_by_peer = 64 * mib;
    ledger.recompute_bootstrap_debt();
    assert_eq!(ledger.bootstrap_debt_bytes, 0);

    // A tiny negative balance (-1000 byte-seconds) does not cover 64 MiB, so it never zeroes
    // starter debt; only sufficient prepaid credit (>= 64 MiB * SPEND_HORIZON_SECS) does.
    ledger.bytes_stored_by_peer = 0;
    ledger.balance_byte_seconds = -1000;
    ledger.recompute_bootstrap_debt();
    assert_eq!(ledger.bootstrap_debt_bytes, MAX_BOOTSTRAP_DEBT_BYTES);

    ledger.balance_byte_seconds = -((64 * mib) as i128 * SPEND_HORIZON_SECS as i128);
    ledger.recompute_bootstrap_debt();
    assert_eq!(ledger.bootstrap_debt_bytes, 0);
}

#[test]
fn test_bilateral_ledger_long_term_overflow_protection() {
    let account = test_account(7);
    let t0 = 1_000_000u64;
    let mut ledger = BilateralAccountLedger::new(account, t0);

    // Host 10 TiB for 365 days
    // 10 TiB = 10 * 1024^4 = 10,995,116,277,760 bytes
    // 365 days = 31,536,000 seconds
    // Expected byte-seconds = ~3.467 * 10^20, which vastly exceeds i64::MAX (9.223 * 10^18)
    let ten_tib = 10 * 1024 * 1024 * 1024 * 1024u64;
    let one_year_secs = 365 * 86400u64;
    ledger.bytes_hosted_for_peer = ten_tib;
    ledger.bytes_stored_by_peer = 0;

    let ticks = one_year_secs / MAX_ACCRUAL_STEP_SECS;
    for step in 1..=ticks {
        ledger.accrue(t0 + step * MAX_ACCRUAL_STEP_SECS);
    }
    let t1 = t0 + one_year_secs;

    // Verify balance is positive and matches expected i128 value without overflowing
    let expected_byte_seconds = (ten_tib as i128) * (one_year_secs as i128);
    assert_eq!(ledger.balance_byte_seconds, expected_byte_seconds);
    assert!(
        ledger.balance_byte_seconds > (i64::MAX as i128),
        "Balance byte-seconds must safely exceed i64::MAX without overflow wrapping"
    );

    // Verify fractional GiB-days conversion is accurate
    let expected_gib_days = 10.0 * 1024.0 * 365.0; // 10 TiB = 10240 GiB * 365 days = 3,737,600 GiB-days
    let actual_gib_days = ledger.gib_days(t1);
    assert!(
        (actual_gib_days - expected_gib_days).abs() < 1.0,
        "Expected ~{} GiB-days, got {}",
        expected_gib_days,
        actual_gib_days
    );
}

#[test]
fn test_bilateral_ledger_clock_rollback_safety() {
    let account = test_account(8);
    let t0 = 100_000u64;
    let mut ledger = BilateralAccountLedger::new(account, t0);
    ledger.bytes_hosted_for_peer = 5 * 1024 * 1024 * 1024; // 5 GiB

    // Accrue 1 hour forward
    let t1 = t0 + 3600;
    ledger.accrue(t1);
    let balance_at_t1 = ledger.balance_byte_seconds;
    assert!(balance_at_t1 > 0);
    assert_eq!(ledger.last_accrual_timestamp, t1);
    assert_eq!(ledger.updated_at, t1);

    // Clock jump backward by 3600 seconds (e.g. NTP step or recovery after forward clock jump)
    let t_rollback = t0; // earlier than last_accrual_timestamp
    ledger.accrue(t_rollback);

    // Zero delta accrued, updated_at stays monotonic, and last_accrual_timestamp rebases
    // so subsequent real time passage continues accruing cleanly instead of freezing.
    assert_eq!(
        ledger.balance_byte_seconds, balance_at_t1,
        "Clock rollback must not alter balance_byte_seconds"
    );
    assert_eq!(
        ledger.last_accrual_timestamp, t_rollback,
        "Last accrual timestamp must rebase on rollback so future ticks do not freeze"
    );
    assert_eq!(
        ledger.updated_at, t1,
        "Updated_at must remain monotonically non-decreasing"
    );

    // Subsequent forward tick from rebased timestamp resumes accrual properly
    ledger.accrue(t_rollback + 3600);
    assert_eq!(
        ledger.balance_byte_seconds,
        balance_at_t1 + (5i128 * 1024 * 1024 * 1024 * 3600)
    );
}

#[test]
fn test_single_accrual_step_capped_and_patient_banker_clamped() {
    let account = test_account(15);
    let t0 = 1_000_000u64;
    let one_gib = 1024 * 1024 * 1024u64;
    let s = 10 * one_gib;

    // Forward clock jump of 365 days in a single tick must cap dt to MAX_ACCRUAL_STEP_SECS (6 hours)
    let mut jump_ledger = BilateralAccountLedger::new(account, t0);
    jump_ledger.bytes_hosted_for_peer = s;
    jump_ledger.accrue(t0 + 365 * 86_400);
    assert_eq!(
        jump_ledger.balance_byte_seconds,
        (s as i128) * (MAX_ACCRUAL_STEP_SECS as i128)
    );

    // Patient 1-year banker (peer hosts S = 10 GiB for us for 365 days in 6h steps):
    // credit stops growing once balance hits -(S.max(MIN_BANK_BASIS) * 30 days)
    let mut banker = BilateralAccountLedger::new(account, t0);
    banker.bytes_stored_by_peer = s;
    let steps = (365 * 86_400) / MAX_ACCRUAL_STEP_SECS;
    for step in 1..=steps {
        banker.accrue(t0 + step * MAX_ACCRUAL_STEP_SECS);
    }
    let expected_floor = -((s.max(MIN_BANK_BASIS) as i128) * BANK_HORIZON_SECS);
    assert_eq!(banker.balance_byte_seconds, expected_floor);

    // Shrinking S to 0 afterwards does NOT claw back previously banked credit!
    let prev_balance = banker.balance_byte_seconds;
    banker.bytes_stored_by_peer = 0;
    banker.accrue(t0 + (steps + 1) * MAX_ACCRUAL_STEP_SECS);
    assert_eq!(banker.balance_byte_seconds, prev_balance);
}

#[test]
fn test_partner_route_hints_ranking_and_ban_exclusion() {
    let temp_dir = TempDir::new().unwrap();
    let db = MetadataDb::open(
        &temp_dir.path().join("partners.redb"),
        &MetadataConfig::default(),
    )
    .unwrap();

    let peer_a = PeerId::random();
    let peer_b = PeerId::random();
    let peer_c = PeerId::random();
    let peer_banned = PeerId::random();

    let acc_a = test_account(11);
    let acc_b = test_account(12);
    let acc_c = test_account(13);
    let acc_banned = test_account(14);

    let t0 = 10_000u64;
    let t1 = t0 + 100;

    // acc_a: positive credit (+2000 * 100 = +200_000)
    db.update_bilateral_ledger(acc_a, t0, |l| l.bytes_hosted_for_peer = 2_000)
        .unwrap();
    // acc_b: higher positive credit (+5000 * 100 = +500_000)
    db.update_bilateral_ledger(acc_b, t0, |l| l.bytes_hosted_for_peer = 5_000)
        .unwrap();
    // acc_c: zero net balance, but active stored bytes (symmetric)
    db.update_bilateral_ledger(acc_c, t0, |l| {
        l.bytes_hosted_for_peer = 1_000;
        l.bytes_stored_by_peer = 1_000;
    })
    .unwrap();
    // acc_banned: highest credit, but score-banned in TABLE_PEERS
    db.update_bilateral_ledger(acc_banned, t0, |l| l.bytes_hosted_for_peer = 10_000)
        .unwrap();

    db.record_partner_route_hint(
        acc_a,
        &peer_a.to_bytes(),
        &["/ip4/198.51.100.1/tcp/9010".into()],
        t0,
    )
    .unwrap();
    // Updating with empty addresses must preserve existing addresses for the same peer.
    db.record_partner_route_hint(acc_a, &peer_a.to_bytes(), &[], t0 + 10)
        .unwrap();
    db.record_partner_route_hint(acc_b, &peer_b.to_bytes(), &[], t0)
        .unwrap();
    db.record_partner_route_hint(
        acc_c,
        &peer_c.to_bytes(),
        &["/ip4/198.51.100.3/tcp/9010".into()],
        t0,
    )
    .unwrap();
    db.record_partner_route_hint(
        acc_banned,
        &peer_banned.to_bytes(),
        &["/ip4/198.51.100.4/tcp/9010".into()],
        t0,
    )
    .unwrap();

    // Mark peer_banned with score < -20 (SoftBan) in TABLE_PEERS.
    {
        let stats = PeerStats {
            score: -25,
            ..PeerStats::default()
        };
        let txn = db.begin_write_critical().unwrap();
        {
            let mut peers = txn.open_table(TABLE_PEERS).unwrap();
            peers
                .insert(
                    peer_banned.to_bytes().as_slice(),
                    serialize(&stats).unwrap().as_slice(),
                )
                .unwrap();
        }
        txn.commit().unwrap();
    }

    let balances = db
        .get_bilateral_balances(&[acc_a, acc_b, acc_c, test_account(99)], t1)
        .unwrap();
    assert_eq!(balances.get(&acc_a), Some(&200_000));
    assert_eq!(balances.get(&acc_b), Some(&500_000));
    assert_eq!(balances.get(&acc_c), Some(&0));
    assert_eq!(balances.get(&test_account(99)), Some(&0));

    let ranked = db.list_sticky_bilateral_partners(t1, 10).unwrap();
    let ranked_accounts: Vec<AccountId> = ranked.iter().map(|c| c.account_id).collect();
    assert_eq!(ranked_accounts, vec![acc_c, acc_b, acc_a]);
    assert_eq!(ranked[2].addresses, vec!["/ip4/198.51.100.1/tcp/9010"]);
}

#[test]
fn test_bilateral_traffic_accumulates_and_flushes_on_accrual() {
    let temp_dir = TempDir::new().unwrap();
    let db = MetadataDb::open(
        &temp_dir.path().join("traffic.redb"),
        &MetadataConfig::default(),
    )
    .unwrap();
    let acct_a = test_account(21);
    let acct_b = test_account(22);

    db.update_bilateral_ledger(acct_a, 1_000, |l| l.bytes_hosted_for_peer = 4096)
        .unwrap();
    db.record_bilateral_traffic(acct_a, 128, 65_536);
    db.record_bilateral_traffic(acct_b, 512, 1_024);

    // Unflushed traffic is visible on read before tick_bilateral_accrual runs.
    let preview = db.list_bilateral_ledgers().unwrap();
    let a_prev = preview.iter().find(|l| l.remote_account == acct_a).unwrap();
    assert_eq!(a_prev.total_bytes_served, 128);
    assert_eq!(a_prev.total_bytes_received, 65_536);
    let b_prev = preview.iter().find(|l| l.remote_account == acct_b).unwrap();
    assert_eq!(b_prev.total_bytes_served, 512);
    assert_eq!(b_prev.total_bytes_received, 1_024);

    // Accrual tick flushes pending deltas to redb and clears the in-memory queue.
    db.tick_bilateral_accrual(1_100).unwrap();
    assert!(db.pending_ledger_traffic.lock().unwrap().is_empty());

    let persisted = db.list_bilateral_ledgers().unwrap();
    let a_saved = persisted
        .iter()
        .find(|l| l.remote_account == acct_a)
        .unwrap();
    assert_eq!(a_saved.total_bytes_served, 128);
    assert_eq!(a_saved.total_bytes_received, 65_536);
    let b_saved = persisted
        .iter()
        .find(|l| l.remote_account == acct_b)
        .unwrap();
    assert_eq!(b_saved.total_bytes_served, 512);
    assert_eq!(b_saved.total_bytes_received, 1_024);
}

#[test]
fn test_tick_bilateral_accrual_preserves_drained_traffic_on_write_error() {
    let temp_dir = TempDir::new().unwrap();
    let db = MetadataDb::open(
        &temp_dir.path().join("rollback.redb"),
        &MetadataConfig::default(),
    )
    .unwrap();
    let acct_a = test_account(0x01);
    let acct_new = test_account(0x02);

    db.update_bilateral_ledger(acct_a, 1_000, |l| l.bytes_hosted_for_peer = 1024)
        .unwrap();
    // Corrupt row sorting strictly after acct_a forces deserialize failure after acct_a is read.
    {
        let txn = db.begin_write_critical().unwrap();
        {
            let mut table = txn.open_table(TABLE_BILATERAL_LEDGER).unwrap();
            table
                .insert([0xFFu8; 32].as_slice(), [0xFFu8; 3].as_slice())
                .unwrap();
        }
        txn.commit().unwrap();
    }

    db.record_bilateral_traffic(acct_a, 111, 222);
    db.record_bilateral_traffic(acct_new, 333, 444);

    assert!(db.tick_bilateral_accrual(1_100).is_err());

    let pending = db.pending_ledger_traffic.lock().unwrap();
    assert_eq!(pending.get(&acct_a), Some(&(111, 222)));
    assert_eq!(pending.get(&acct_new), Some(&(333, 444)));
}

#[test]
fn test_retention_estimate_saturates_and_delta_updated_at_is_monotonic() {
    let acct = test_account(0x42);
    let mut ledger = BilateralAccountLedger::new(acct, 5_000);
    ledger.bytes_stored_by_peer = 1;
    ledger.balance_byte_seconds = (u64::MAX as i128) * 10;
    assert_eq!(ledger.retention_estimate_seconds(5_000), Some(u64::MAX));

    let temp_dir = TempDir::new().unwrap();
    let db = MetadataDb::open(
        &temp_dir.path().join("mono.redb"),
        &MetadataConfig::default(),
    )
    .unwrap();
    db.update_bilateral_ledger(acct, 5_000, |l| l.bytes_hosted_for_peer = 100)
        .unwrap();
    db.update_bilateral_ledger(acct, 4_000, |l| l.bytes_hosted_for_peer = 200)
        .unwrap();
    assert_eq!(
        db.get_bilateral_ledger(acct).unwrap().unwrap().updated_at,
        5_000
    );
}

#[test]
fn starter_expiry_estimate_matches_the_host_side_and_needs_zero_reciprocity() {
    let day = 86_400u64;
    let size = 8 * 1024 * 1024u64;
    let start = 1_750_000_000u64;
    let account = test_account(1);
    // Both sides of one starter placement: the host's ledger and the owner's.
    let mut host = BilateralAccountLedger::new(account, start);
    host.bytes_hosted_for_peer = size;
    let mut owner = BilateralAccountLedger::new(account, start);
    owner.bytes_stored_by_peer = size;
    assert_eq!(
        owner.starter_expiry_estimate_secs(start),
        Some(STARTER_EXPIRY_SECS)
    );

    let host_expires = |l: &BilateralAccountLedger| {
        l.balance_byte_seconds >= i128::from(size) * i128::from(STARTER_EXPIRY_SECS)
    };
    let mut now = start;
    while !host_expires(&host) {
        assert!(owner.starter_expiry_estimate_secs(now).unwrap() > 0);
        now += MAX_ACCRUAL_STEP_SECS;
        host.accrue(now);
        owner.accrue(now);
    }
    assert_eq!(now, start + 60 * day);
    assert_eq!(owner.starter_expiry_estimate_secs(now), Some(0));

    owner.bytes_hosted_for_peer = 1;
    assert_eq!(owner.starter_expiry_estimate_secs(now), None);
}
