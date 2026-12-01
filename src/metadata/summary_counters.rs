//! Incremental in-memory summary counters for O(1) dashboard, bilateral, and peer queries.
//!
//! Lazily hydrated from one consistent read snapshot on first access and maintained
//! strictly post-commit across mutating metadata transactions, falling back to full
//! recomputation only after disaster-recovery hydration (`hydrate_recovery_capsule`),
//! or explicit reconciliation.

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use redb::{Database, ReadableDatabase, ReadableTable};

use super::bilateral::{
    BYTE_SECONDS_PER_GIB_HOUR, BilateralAccountLedger, MAX_ACCRUAL_STEP_SECS,
    MAX_BOOTSTRAP_DEBT_BYTES,
};
use super::db::MetadataDb;
use super::envelope::deserialize;
use super::host_placement::{HostedPlacementState, decode_record};
use super::placement::PlacementId;
use super::tables::{TABLE_BILATERAL_LEDGER, TABLE_FILES, TABLE_HOST_PLACEMENTS, TABLE_PEERS};
use super::types::{FileManifest, FileStorage, MetadataError, PeerStats};

/// Per-owner hosted shard aggregate returned to API peer handlers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HostedOwnerAggregate {
    pub shards: u64,
    pub bytes: u64,
    pub verified_shards: u64,
    pub verified_bytes: u64,
}

/// Snapshot of a single bilateral ledger's algebraic summary terms.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LedgerCounterValues {
    pub bootstrap_debt_bytes: u64,
    pub bytes_stored_by_peer: u64,
    pub net_rate_bytes: i128,
    pub base_byte_seconds: i128,
    pub last_accrual_timestamp: u64,
}

impl LedgerCounterValues {
    pub fn from_ledger(ledger: &BilateralAccountLedger) -> Self {
        let net_rate_bytes =
            (ledger.bytes_hosted_for_peer as i128) - (ledger.bytes_stored_by_peer as i128);
        let base_byte_seconds = ledger
            .balance_byte_seconds
            .saturating_sub(net_rate_bytes.saturating_mul(ledger.last_accrual_timestamp as i128));
        let bootstrap_debt_bytes =
            if ledger.bytes_stored_by_peer == 0 && ledger.balance_byte_seconds >= 0 {
                ledger.bootstrap_debt_bytes.min(MAX_BOOTSTRAP_DEBT_BYTES)
            } else {
                0
            };
        Self {
            bootstrap_debt_bytes,
            bytes_stored_by_peer: ledger.bytes_stored_by_peer,
            net_rate_bytes,
            base_byte_seconds,
            last_accrual_timestamp: ledger.last_accrual_timestamp,
        }
    }
}

/// Pre/post ledger terms captured across a write transaction.
#[derive(Clone, Copy, Debug)]
pub(crate) struct LedgerDelta {
    pub old: Option<LedgerCounterValues>,
    pub new: LedgerCounterValues,
}

/// Incrementally maintained in-memory counters matching full redb table scans.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SummaryCounters {
    pub files_count: u64,
    pub storage_used_bytes: u64,
    pub zero_chunk_files_count: u64,

    pub total_bootstrap_debt_bytes: u64,
    pub total_stored_by_peer_bytes: u64,
    pub bilateral_base_byte_seconds: i128,
    pub bilateral_net_rate_bytes: i128,
    pub bilateral_max_timestamp: u64,

    pub inbound_audits_passed: u64,

    pub hosted_committed_by_owner: HashMap<[u8; 32], (u64, u64)>,
}

fn file_contribution(manifest: &FileManifest) -> Option<(u64, bool)> {
    if manifest.storage == FileStorage::PackData {
        return None;
    }
    Some((
        manifest.size,
        manifest.storage.source_size(manifest.size) == 0,
    ))
}

impl SummaryCounters {
    pub(crate) fn apply_file_upsert(&mut self, old: Option<&FileManifest>, new: &FileManifest) {
        self.apply_file_remove(old);
        if let Some((size, zero_chunk)) = file_contribution(new) {
            self.files_count = self.files_count.saturating_add(1);
            self.storage_used_bytes = self.storage_used_bytes.saturating_add(size);
            if zero_chunk {
                self.zero_chunk_files_count = self.zero_chunk_files_count.saturating_add(1);
            }
        }
    }

    pub(crate) fn apply_file_remove(&mut self, old: Option<&FileManifest>) {
        if let Some(old_manifest) = old
            && let Some((size, zero_chunk)) = file_contribution(old_manifest)
        {
            self.files_count = self.files_count.saturating_sub(1);
            self.storage_used_bytes = self.storage_used_bytes.saturating_sub(size);
            if zero_chunk {
                self.zero_chunk_files_count = self.zero_chunk_files_count.saturating_sub(1);
            }
        }
    }

    pub(crate) fn apply_ledger_delta(&mut self, delta: LedgerDelta) {
        if let Some(o) = delta.old {
            self.total_bootstrap_debt_bytes = self
                .total_bootstrap_debt_bytes
                .saturating_sub(o.bootstrap_debt_bytes);
            self.total_stored_by_peer_bytes = self
                .total_stored_by_peer_bytes
                .saturating_sub(o.bytes_stored_by_peer);
            self.bilateral_net_rate_bytes -= o.net_rate_bytes;
            self.bilateral_base_byte_seconds -= o.base_byte_seconds;
        }
        self.total_bootstrap_debt_bytes = self
            .total_bootstrap_debt_bytes
            .saturating_add(delta.new.bootstrap_debt_bytes);
        self.total_stored_by_peer_bytes = self
            .total_stored_by_peer_bytes
            .saturating_add(delta.new.bytes_stored_by_peer);
        self.bilateral_net_rate_bytes += delta.new.net_rate_bytes;
        self.bilateral_base_byte_seconds += delta.new.base_byte_seconds;
        self.bilateral_max_timestamp = self
            .bilateral_max_timestamp
            .max(delta.new.last_accrual_timestamp);
    }

    pub(crate) fn apply_hosted_transition(
        &mut self,
        owner: [u8; 32],
        old_committed_size: Option<u64>,
        new_committed_size: Option<u64>,
    ) {
        if let Some(old_size) = old_committed_size {
            let remove_owner =
                if let Some((shards, bytes)) = self.hosted_committed_by_owner.get_mut(&owner) {
                    *shards = shards.saturating_sub(1);
                    *bytes = bytes.saturating_sub(old_size);
                    *shards == 0
                } else {
                    false
                };
            if remove_owner {
                self.hosted_committed_by_owner.remove(&owner);
            }
        }
        if let Some(new_size) = new_committed_size {
            let entry = self
                .hosted_committed_by_owner
                .entry(owner)
                .or_insert((0, 0));
            entry.0 = entry.0.saturating_add(1);
            entry.1 = entry.1.saturating_add(new_size);
        }
    }

    pub(crate) fn add_inbound_audits_passed(&mut self, count: u64) {
        self.inbound_audits_passed = self.inbound_audits_passed.saturating_add(count);
    }

    /// Exact accrued aggregate balance at `now` whenever `now >= bilateral_max_timestamp`
    /// and elapsed step `now - bilateral_max_timestamp` is within `MAX_ACCRUAL_STEP_SECS`.
    pub fn bilateral_total_balance_byte_seconds(&self, now: u64) -> Option<i128> {
        if now < self.bilateral_max_timestamp
            || now.saturating_sub(self.bilateral_max_timestamp) > MAX_ACCRUAL_STEP_SECS
        {
            return None;
        }
        Some(
            self.bilateral_base_byte_seconds
                .saturating_add(self.bilateral_net_rate_bytes.saturating_mul(now as i128)),
        )
    }

    /// Aggregate hosted shard counts per owner matching `list_hosted_peers`.
    pub fn aggregate_hosted_peers(&self, _now: u64) -> HashMap<Vec<u8>, HostedOwnerAggregate> {
        let mut per_owner: HashMap<Vec<u8>, HostedOwnerAggregate> = HashMap::new();
        for (account_bytes, &(shards, bytes)) in &self.hosted_committed_by_owner {
            per_owner.insert(
                account_bytes.to_vec(),
                HostedOwnerAggregate {
                    shards,
                    bytes,
                    verified_shards: shards,
                    verified_bytes: bytes,
                },
            );
        }
        per_owner
    }
}

pub(crate) struct CommitToken<'a> {
    cell: &'a SummaryCountersCell,
    completed: bool,
}

impl Drop for CommitToken<'_> {
    fn drop(&mut self) {
        if !self.completed {
            self.cell.in_flight.fetch_sub(1, Ordering::Release);
        }
    }
}

/// Synchronizes lazy full-scan hydration with concurrent post-commit counter deltas.
pub(crate) struct SummaryCountersCell {
    in_flight: AtomicU64,
    commit_seq: AtomicU64,
    full_scans: AtomicU64,
    state: Mutex<Option<SummaryCounters>>,
}

impl SummaryCountersCell {
    pub fn new() -> Self {
        Self {
            in_flight: AtomicU64::new(0),
            commit_seq: AtomicU64::new(0),
            full_scans: AtomicU64::new(0),
            state: Mutex::new(None),
        }
    }

    pub fn begin_commit(&self) -> CommitToken<'_> {
        self.in_flight.fetch_add(1, Ordering::AcqRel);
        CommitToken {
            cell: self,
            completed: false,
        }
    }

    pub fn finish_commit<F>(&self, mut token: CommitToken<'_>, delta: F)
    where
        F: FnOnce(&mut SummaryCounters),
    {
        {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(ref mut counters) = *guard {
                delta(counters);
            }
        }
        self.commit_seq.fetch_add(1, Ordering::AcqRel);
        self.in_flight.fetch_sub(1, Ordering::Release);
        token.completed = true;
    }

    pub fn invalidate_commit(&self, mut token: CommitToken<'_>) {
        {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            *guard = None;
        }
        self.commit_seq.fetch_add(1, Ordering::AcqRel);
        self.in_flight.fetch_sub(1, Ordering::Release);
        token.completed = true;
    }

    pub fn reset(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        *guard = None;
    }

    pub fn full_scan_count(&self) -> u64 {
        self.full_scans.load(Ordering::Acquire)
    }

    pub fn snapshot_or_hydrate(
        &self,
        full_scan: impl Fn() -> Result<SummaryCounters, MetadataError>,
    ) -> Result<SummaryCounters, MetadataError> {
        {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(ref counters) = *guard {
                return Ok(counters.clone());
            }
        }
        self.hydrate_loop(full_scan)
    }

    pub fn reconcile(
        &self,
        full_scan: impl Fn() -> Result<SummaryCounters, MetadataError>,
    ) -> Result<SummaryCounters, MetadataError> {
        self.reset();
        self.hydrate_loop(full_scan)
    }

    fn hydrate_loop(
        &self,
        full_scan: impl Fn() -> Result<SummaryCounters, MetadataError>,
    ) -> Result<SummaryCounters, MetadataError> {
        loop {
            while self.in_flight.load(Ordering::Acquire) > 0 {
                std::thread::yield_now();
            }
            let seq_before = self.commit_seq.load(Ordering::Acquire);
            let scanned = full_scan()?;
            self.full_scans.fetch_add(1, Ordering::AcqRel);
            if self.in_flight.load(Ordering::Acquire) == 0
                && self.commit_seq.load(Ordering::Acquire) == seq_before
            {
                let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(ref existing) = *guard {
                    return Ok(existing.clone());
                }
                *guard = Some(scanned.clone());
                return Ok(scanned);
            }
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(ref existing) = *guard {
                return Ok(existing.clone());
            }
        }
    }
}

pub(crate) fn compute_full_scan_summary_counters_on_db(
    db: &Database,
) -> Result<SummaryCounters, MetadataError> {
    let mut counters = SummaryCounters::default();
    let read_txn = db.begin_read()?;

    {
        let files_table = read_txn.open_table(TABLE_FILES)?;
        for entry in files_table.iter()? {
            let (_, val) = entry?;
            let manifest: FileManifest = deserialize(val.value())?;
            counters.apply_file_upsert(None, &manifest);
        }
    }

    {
        let ledger_table = read_txn.open_table(TABLE_BILATERAL_LEDGER)?;
        for entry in ledger_table.iter()? {
            let (_, val) = entry?;
            let ledger: BilateralAccountLedger = deserialize(val.value())?;
            counters.apply_ledger_delta(LedgerDelta {
                old: None,
                new: LedgerCounterValues::from_ledger(&ledger),
            });
        }
    }

    {
        let peers_table = read_txn.open_table(TABLE_PEERS)?;
        for entry in peers_table.iter()? {
            let (key, val) = entry?;
            if key.value().len() == 32 {
                let stats: PeerStats = deserialize(val.value())?;
                counters.add_inbound_audits_passed(stats.inbound_audit_challenges_pass);
            }
        }
    }

    {
        let hosted_table = read_txn.open_table(TABLE_HOST_PLACEMENTS)?;
        for entry in hosted_table.iter()? {
            let (key, val) = entry?;
            let id = PlacementId::from_bytes(
                key.value()
                    .try_into()
                    .map_err(|_| MetadataError::InvalidRecord("invalid placement id".into()))?,
            );
            let record = decode_record(val.value(), id)?;
            if record.state == HostedPlacementState::Committed {
                counters.apply_hosted_transition(
                    *record.receipt.owner_account_id.as_bytes(),
                    None,
                    Some(record.receipt.sealed_size),
                );
            }
        }
    }

    Ok(counters)
}

impl MetadataDb {
    /// Scans metadata tables inside a single read snapshot to build exact summary counters.
    pub fn compute_full_scan_summary_counters(&self) -> Result<SummaryCounters, MetadataError> {
        compute_full_scan_summary_counters_on_db(&self.db)
    }

    /// Returns O(1) incrementally maintained summary counters, hydrating once on first access.
    pub fn summary_counters_snapshot(&self) -> Result<SummaryCounters, MetadataError> {
        self.summary_counters
            .snapshot_or_hydrate(|| self.compute_full_scan_summary_counters())
    }

    /// Recomputes and refreshes the incremental summary counters from the database.
    pub fn reconcile_summary_counters(&self) -> Result<SummaryCounters, MetadataError> {
        self.summary_counters
            .reconcile(|| self.compute_full_scan_summary_counters())
    }

    /// Drops cached incremental summary counters so the next query re-hydrates lazily.
    pub fn reset_summary_counters(&self) {
        self.summary_counters.reset();
    }

    /// Returns the number of full-table summary hydrations performed since open.
    pub fn full_summary_scan_count(&self) -> u64 {
        self.summary_counters.full_scan_count()
    }

    /// Returns per-owner hosted shard totals using incremental counters.
    pub fn list_hosted_peers_summary(
        &self,
        now: u64,
    ) -> Result<HashMap<Vec<u8>, HostedOwnerAggregate>, MetadataError> {
        Ok(self
            .summary_counters_snapshot()?
            .aggregate_hosted_peers(now))
    }

    /// Returns the number of `Committed` hosted shard objects for `owner` in O(1).
    pub fn hosted_object_count_for_owner(
        &self,
        owner: crate::account::AccountId,
    ) -> Result<u64, MetadataError> {
        Ok(self
            .summary_counters_snapshot()?
            .hosted_committed_by_owner
            .get(owner.as_bytes())
            .map_or(0, |(shards, _)| *shards))
    }

    /// Computes total bilateral GiB-hours at `now` in O(1), falling back to a ledger
    /// scan only if clocks moved backwards past the latest ledger timestamp.
    pub fn total_gib_hours_summary(&self, now: u64) -> Result<f64, MetadataError> {
        let counters = self.summary_counters_snapshot()?;
        if let Some(total_byte_seconds) = counters.bilateral_total_balance_byte_seconds(now) {
            return Ok((total_byte_seconds as f64) / (BYTE_SECONDS_PER_GIB_HOUR as f64));
        }
        let ledgers = self.list_bilateral_ledgers()?;
        Ok(ledgers.iter().map(|l| l.gib_hours(now)).sum())
    }
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use crate::account::{AccountId, AccountKeys};
    use crate::config::MetadataConfig;
    use crate::identity::IdentityBundle;
    use crate::metadata::{
        FileManifest, FileStorage, HostedPlacementState, MetadataDb, PlacementId, ReceiptBinding,
        StorageReceipt, StripeProfile,
    };

    fn test_account(seed_byte: u8) -> AccountKeys {
        let mnemonic = bip39::Mnemonic::from_entropy(&[seed_byte.max(1); 16]).unwrap();
        AccountKeys::from_mnemonic(&mnemonic).unwrap()
    }

    fn sign_receipt(
        owner: AccountId,
        host_bundle: &IdentityBundle,
        placement_id: PlacementId,
        source_size: u64,
        sealed_size: u64,
        stored_at: u64,
    ) -> StorageReceipt {
        let binding = ReceiptBinding {
            placement_id,
            owner_account_id: owner,
            storage_recipient_public_key: [7u8; 32],
            source_size,
            sealed_size,
            sealed_root: [9u8; 32],
            sealed_audit_root: [10u8; 32],
            store_fingerprint: [11u8; 32],
        };
        StorageReceipt::sign(
            binding,
            stored_at,
            host_bundle.certificate(),
            host_bundle.device_keypair(),
        )
        .unwrap()
    }

    fn assert_counters_match_full_scan(db: &MetadataDb, expected_scans: u64, now: u64) {
        let inc = db.summary_counters_snapshot().unwrap();
        let full = db.compute_full_scan_summary_counters().unwrap();
        assert_eq!(inc, full);
        assert_eq!(db.full_summary_scan_count(), expected_scans);
        assert_eq!(
            db.total_bootstrap_debt().unwrap(),
            full.total_bootstrap_debt_bytes
        );
        let ledgers = db.list_bilateral_ledgers().unwrap();
        let expected_gib_hours: f64 = ledgers.iter().map(|l| l.gib_hours(now)).sum();
        let actual_gib_hours = db.total_gib_hours_summary(now).unwrap();
        assert!(
            (actual_gib_hours - expected_gib_hours).abs() < 1e-6,
            "gib_hours mismatch: actual={actual_gib_hours} expected={expected_gib_hours}"
        );
        assert_eq!(
            db.list_hosted_peers_summary(now).unwrap(),
            full.aggregate_hosted_peers(now)
        );
    }

    #[test]
    fn test_api_summary_incremental_counters_match_full_scan() {
        let mut cfg = MetadataConfig::default();
        cfg.soft_state.enabled = false;
        let db = MetadataDb::open_in_memory(&cfg).unwrap();

        let base_ts = 1_700_000_000u64;
        // First snapshot triggers the sole initial lazy hydration scan.
        assert_counters_match_full_scan(&db, 1, base_ts);
        // Repeated queries never trigger additional full scans.
        assert_counters_match_full_scan(&db, 1, base_ts + 5);

        let f1 = Uuid::new_v4();
        let f_empty = Uuid::new_v4();
        let f_pack_data = Uuid::new_v4();
        db.put_file(&FileManifest {
            storage: FileStorage::Direct,
            profile: StripeProfile::default(),
            id: f1,
            name: "alpha.bin".into(),
            size: 4096,
            content_hash: [1u8; 32],
            nonce: [2u8; 24],
            merkle_root: [3u8; 32],
            created_at: base_ts,
            expires_at: None,
        })
        .unwrap();
        db.put_file(&FileManifest {
            storage: FileStorage::Direct,
            profile: StripeProfile::default(),
            id: f_empty,
            name: "empty.bin".into(),
            size: 0,
            content_hash: [4u8; 32],
            nonce: [5u8; 24],
            merkle_root: [6u8; 32],
            created_at: base_ts,
            expires_at: None,
        })
        .unwrap();
        db.put_file(&FileManifest {
            storage: FileStorage::PackData,
            profile: StripeProfile::default(),
            id: f_pack_data,
            name: "internal.pack".into(),
            size: 16384,
            content_hash: [7u8; 32],
            nonce: [8u8; 24],
            merkle_root: [9u8; 32],
            created_at: base_ts,
            expires_at: None,
        })
        .unwrap();
        assert_counters_match_full_scan(&db, 1, base_ts + 10);

        // Overwrite existing file size + rename + delete empty file.
        db.put_file(&FileManifest {
            storage: FileStorage::Direct,
            profile: StripeProfile::default(),
            id: f1,
            name: "alpha.bin".into(),
            size: 8192,
            content_hash: [10u8; 32],
            nonce: [2u8; 24],
            merkle_root: [3u8; 32],
            created_at: base_ts,
            expires_at: None,
        })
        .unwrap();
        db.update_file_name(&f1, "alpha_renamed.bin".into())
            .unwrap();
        db.delete_file(&f_empty).unwrap();
        assert_counters_match_full_scan(&db, 1, base_ts + 20);

        // Additional file overwrite + delete lifecycle.
        let fv = Uuid::new_v4();
        db.put_file(&FileManifest {
            storage: FileStorage::Direct,
            profile: StripeProfile::default(),
            id: fv,
            name: "doc.txt".into(),
            size: 12_345,
            content_hash: [11u8; 32],
            nonce: [12u8; 24],
            merkle_root: [0u8; 32],
            created_at: base_ts + 25,
            expires_at: None,
        })
        .unwrap();
        assert_counters_match_full_scan(&db, 1, base_ts + 30);
        db.delete_file(&fv).unwrap();
        assert_counters_match_full_scan(&db, 1, base_ts + 40);

        // Bilateral debt + accrual tick (crossing prepaid credit -> bootstrap debt sign flip).
        let owner_keys = test_account(1);
        let host_mnemonic = bip39::Mnemonic::parse(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        )
        .unwrap();
        let host_bundle = IdentityBundle::from_mnemonic(&host_mnemonic, base_ts).unwrap();
        let debtor = test_account(3).account_id();
        let creditor = test_account(4).account_id();
        db.update_bilateral_ledger(debtor, base_ts, |l| {
            l.bytes_hosted_for_peer = 10_000_000;
            l.bytes_stored_by_peer = 1_000_000;
        })
        .unwrap();
        db.update_bilateral_ledger(creditor, base_ts, |l| {
            l.bytes_hosted_for_peer = 20_000;
            l.bytes_stored_by_peer = 10_000;
            l.balance_byte_seconds = -50_000;
        })
        .unwrap();
        assert_counters_match_full_scan(&db, 1, base_ts + 3600);
        // After 10 seconds with net_rate = +10_000 B/s, creditor flips from -50_000 to +50_000!
        db.tick_bilateral_accrual(base_ts + 10).unwrap();
        assert_counters_match_full_scan(&db, 1, base_ts + 3600);

        // Host placement transitions + bilateral updates.
        let p_id = PlacementId::from_bytes([21u8; 32]);
        let receipt = sign_receipt(
            owner_keys.account_id(),
            &host_bundle,
            p_id,
            1024,
            1096,
            base_ts + 50,
        );
        let rec = db.prepare_hosted_placement(receipt).unwrap();
        assert_eq!(rec.state, HostedPlacementState::Prepared);
        assert_counters_match_full_scan(&db, 1, base_ts + 3600);
        let committed = db.commit_hosted_placement(&rec).unwrap();
        assert_counters_match_full_scan(&db, 1, base_ts + 3600);
        db.begin_hosted_delete(committed.receipt.placement_id, owner_keys.account_id())
            .unwrap();
        assert_counters_match_full_scan(&db, 1, base_ts + 3600);
        let p2_id = PlacementId::from_bytes([22u8; 32]);
        let rec2 = db
            .prepare_hosted_placement(sign_receipt(
                owner_keys.account_id(),
                &host_bundle,
                p2_id,
                2048,
                2120,
                base_ts + 60,
            ))
            .unwrap();
        db.commit_hosted_placement(&rec2).unwrap();
        db.delete_hosted_placement_record(p2_id).unwrap();
        assert_counters_match_full_scan(&db, 1, base_ts + 3600);

        // Explicit reconciliation increments scan count cleanly to 2.
        let reconciled = db.reconcile_summary_counters().unwrap();
        assert_eq!(reconciled, db.compute_full_scan_summary_counters().unwrap());
        assert_eq!(db.full_summary_scan_count(), 2);
    }
}
