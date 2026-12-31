//! Bilateral GiB-hour economy and storage-time accounting.
//!
//! Account-to-account bilateral storage balance tracking, time-integrated storage accrual,
//! and bounded bootstrap debt accounting.

use std::collections::HashMap;

use libp2p::PeerId;
use redb::{ReadableDatabase, ReadableTable};
use serde::{Deserialize, Serialize};

use crate::account::AccountId;
use crate::metadata::envelope::{Record, deserialize, serialize};
use crate::metadata::placement::{PlacementRecord, PlacementState};
use crate::metadata::tables::{
    TABLE_BILATERAL_LEDGER, TABLE_PEERS, TABLE_PLACEMENTS, TABLE_STORAGE_METRICS,
};
use crate::metadata::types::{BanReason, PeerStats};
use crate::metadata::{MetadataDb, MetadataError};

pub const BYTE_SECONDS_PER_GIB_HOUR: i128 = 1024 * 1024 * 1024 * 3600;
pub const BYTE_SECONDS_PER_GIB_DAY: i128 = BYTE_SECONDS_PER_GIB_HOUR * 24;
/// Per-account ceiling on aggregate bootstrap pool contribution (64 MiB).
pub const MAX_BOOTSTRAP_DEBT_BYTES: u64 = 64 * 1024 * 1024;
/// Spend horizon used to convert prepaid credit into backed bytes (30 days).
pub const SPEND_HORIZON_SECS: u128 = 30 * 86_400;
/// Bank horizon capping earned credit accumulation per peer (30 days).
pub const BANK_HORIZON_SECS: i128 = 30 * 86_400;
/// Minimum storage basis (1 GiB) for the accrual-time credit bank floor.
pub const MIN_BANK_BASIS: u64 = 1 << 30;
/// A host deletes starter pieces of an account that stores nothing for it after this long.
pub const STARTER_EXPIRY_SECS: u64 = 60 * 86_400;
/// Maximum single accrual step duration (6 hours) to bound clock-jump minting.
pub const MAX_ACCRUAL_STEP_SECS: u64 = 6 * 3_600;
/// Maximum number of persistent storage partner connections proactively maintained at startup/idle.
pub const MAX_STICKY_PARTNERS: usize = 48;
/// Maximum number of disconnected positive-credit partners dialed on-demand per upload discovery pass.
pub const MAX_ON_DEMAND_PARTNERS: usize = 16;

const PARTNER_HINT_PREFIX: &[u8] = b"partner_hint:";
const PARTNER_HINT_END: &[u8] = b"partner_hint;";
const PARTNER_HINT_REFRESH_SECS: u64 = 3_600;

/// Cached PeerId and routing hints persisted per partner `AccountId` in `TABLE_STORAGE_METRICS`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartnerRouteHint {
    pub account_id: AccountId,
    pub peer_id: Vec<u8>,
    pub addresses: Vec<String>,
    pub updated_at: u64,
}

impl Record for PartnerRouteHint {
    const KIND: u16 = 41;
}

/// Ranked bilateral storage partner candidate eligible for cohort affinity dialing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StickyPartnerCandidate {
    pub account_id: AccountId,
    pub peer_id: PeerId,
    pub addresses: Vec<String>,
    pub balance_byte_seconds: i128,
    pub bytes_stored_by_peer: u64,
    pub active_bytes: u64,
}

/// Bilateral account-to-account ledger record.
///
/// Tracks exact time-integrated storage-time balance in byte-seconds (i128)
/// between the local account and a remote account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BilateralAccountLedger {
    pub remote_account: AccountId,
    /// Current physical bytes we are hosting for this peer (from Committed hosted placements).
    pub bytes_hosted_for_peer: u64,
    /// Current physical bytes this peer is hosting for us (from our Committed placements).
    pub bytes_stored_by_peer: u64,
    /// Net accrued storage-time balance in byte-seconds.
    /// Positive: We hosted more for them than they for us (they owe us credit).
    /// Negative: We consumed more storage on their host than we provided (we owe them).
    pub balance_byte_seconds: i128,
    /// Unix timestamp (seconds) of the last accrual step.
    pub last_accrual_timestamp: u64,
    /// Bounded unbacked bootstrap debt in bytes currently consumed by this peer on our host.
    pub bootstrap_debt_bytes: u64,
    /// Cumulative lifetime bytes served to this remote account.
    pub total_bytes_served: u64,
    /// Cumulative lifetime bytes received from this remote account.
    pub total_bytes_received: u64,
    /// Set to `true` when GC evicts this account for zero-reciprocity or cryptographic ban.
    /// Denies free unbacked starter loans until `bytes_stored_by_peer > 0` clears it.
    pub evicted_for_non_recip: bool,
    pub created_at: u64,
    pub updated_at: u64,
}

impl Record for BilateralAccountLedger {
    const KIND: u16 = 36;
}

impl BilateralAccountLedger {
    pub fn new(remote_account: AccountId, now: u64) -> Self {
        Self {
            remote_account,
            bytes_hosted_for_peer: 0,
            bytes_stored_by_peer: 0,
            balance_byte_seconds: 0,
            last_accrual_timestamp: now,
            bootstrap_debt_bytes: 0,
            total_bytes_served: 0,
            total_bytes_received: 0,
            evicted_for_non_recip: false,
            created_at: now,
            updated_at: now,
        }
    }

    /// Piecewise accrual step: integrates storage-time over elapsed time dt.
    ///
    /// - Caps single-step `dt` at `MAX_ACCRUAL_STEP_SECS` (6h).
    /// - Rebases `last_accrual_timestamp = now` on clock rollback without altering balance.
    /// - Clamps negative credit growth at `-(S.max(MIN_BANK_BASIS) * BANK_HORIZON_SECS)` while
    ///   never clawing back existing earned credit.
    pub fn accrue(&mut self, now: u64) {
        self.accrue_with_reachability(now, false);
    }

    /// Piecewise accrual step with offline accrual freeze.
    ///
    /// When `partner_unreachable == true`, freezes prepaid credit accrual in the partner's favor
    /// (`delta < 0` when `bytes_stored_by_peer > bytes_hosted_for_peer`) while still advancing
    /// `last_accrual_timestamp` so offline intervals cannot be retroactively claimed later.
    pub fn accrue_with_reachability(&mut self, now: u64, partner_unreachable: bool) {
        if now < self.last_accrual_timestamp {
            self.last_accrual_timestamp = now;
            self.recompute_bootstrap_debt();
            return;
        }
        let raw_dt = now - self.last_accrual_timestamp;
        if raw_dt > 0 {
            let dt = raw_dt.min(MAX_ACCRUAL_STEP_SECS);
            let net_rate =
                (self.bytes_hosted_for_peer as i128) - (self.bytes_stored_by_peer as i128);
            let delta = net_rate.saturating_mul(dt as i128);
            if !(partner_unreachable && delta < 0) {
                let mut next = self.balance_byte_seconds.saturating_add(delta);
                if delta < 0 {
                    let basis = self.bytes_stored_by_peer.max(MIN_BANK_BASIS) as i128;
                    let floor = -basis.saturating_mul(BANK_HORIZON_SECS);
                    next = next.max(self.balance_byte_seconds.min(floor));
                }
                self.balance_byte_seconds = next;
            }
            self.last_accrual_timestamp = now;
        }
        self.recompute_bootstrap_debt();
        self.updated_at = self.updated_at.max(now);
    }

    /// Recomputes instantaneous unbacked bootstrap debt under the smooth starter **Floor**
    /// formula (`max(backed, MAX_BOOTSTRAP_DEBT_BYTES)`), clamped per-account at
    /// `MAX_BOOTSTRAP_DEBT_BYTES`.
    ///
    /// Small reciprocation (`0 < bytes_stored_by_peer < 64 MiB`) clears `evicted_for_non_recip`
    /// and monotonically reduces starter-pool consumption without a `cap: 0` cliff, while
    /// established partners (`backed >= 64 MiB`) graduate completely out of the 5% starter pool
    /// (`bootstrap_debt_bytes == 0`), preserving isolation on elastic taper.
    pub fn recompute_bootstrap_debt(&mut self) {
        if self.bytes_stored_by_peer > 0 {
            self.evicted_for_non_recip = false;
        }
        let credit_backed: u64 = if self.balance_byte_seconds < 0 {
            (self.balance_byte_seconds.unsigned_abs() / SPEND_HORIZON_SECS).min(u64::MAX as u128)
                as u64
        } else {
            0
        };
        let backed = self.bytes_stored_by_peer.saturating_add(credit_backed);
        self.bootstrap_debt_bytes = self
            .bytes_hosted_for_peer
            .min(MAX_BOOTSTRAP_DEBT_BYTES)
            .saturating_sub(backed);
    }

    /// Cryptographic-failure credit slash: clamps banked prepaid credit (`balance_byte_seconds < 0`)
    /// to `0` so a cheating partner cannot spend previously banked credit.
    pub fn slash_prepaid_credit(&mut self) {
        if self.balance_byte_seconds < 0 {
            self.balance_byte_seconds = 0;
        }
        self.recompute_bootstrap_debt();
    }

    /// Applies owner-initiated deletion/pruning of `size` bytes stored on this partner:
    /// decrements `bytes_stored_by_peer` and grants 30 days of severance credit (`size * 30d`
    /// in the peer's favor, respecting the bank floor).
    ///
    /// Must NOT be called when superseding placements because the partner failed a Sentinel audit.
    /// Account for an owner deleting a placed shard before its 30-day banking horizon expires.
    ///
    /// Bounds severance by both the overlapping bytes hosted for that peer and the placement's
    /// actual age (`min(placement_age_secs, BANK_HORIZON_SECS)`). This protects established
    /// symmetric partners when backups are pruned while preventing immediate upload-and-delete
    /// churn or zero-overlap deletes from minting unearned credit.
    pub fn apply_owner_delete_severance(&mut self, size: u64, placement_age_secs: u64) {
        let prev_stored = self.bytes_stored_by_peer;
        let next_stored = prev_stored.saturating_sub(size);
        self.bytes_stored_by_peer = next_stored;

        let prev_overlap = prev_stored.min(self.bytes_hosted_for_peer);
        let next_overlap = next_stored.min(self.bytes_hosted_for_peer);
        let exposed_overlap = prev_overlap.saturating_sub(next_overlap);
        let capped_age = (placement_age_secs as i128).min(BANK_HORIZON_SECS);
        let severance = (exposed_overlap as i128).saturating_mul(capped_age);

        let basis = self
            .bytes_hosted_for_peer
            .max(prev_stored)
            .max(MIN_BANK_BASIS) as i128;
        let floor = -basis.saturating_mul(BANK_HORIZON_SECS);
        self.balance_byte_seconds = self
            .balance_byte_seconds
            .saturating_sub(severance)
            .max(self.balance_byte_seconds.min(floor));
    }

    /// Returns current balance in GiB-hours (fractional).
    pub fn gib_hours(&self, now: u64) -> f64 {
        let mut copy = self.clone();
        copy.accrue(now);
        (copy.balance_byte_seconds as f64) / (BYTE_SECONDS_PER_GIB_HOUR as f64)
    }

    /// Returns current balance in GiB-days (fractional).
    pub fn gib_days(&self, now: u64) -> f64 {
        self.gib_hours(now) / 24.0
    }

    /// Estimates how long this host will still keep our pieces when we store nothing for it.
    ///
    /// Mirrors the host's Tier 2 starter expiry ([`STARTER_EXPIRY_SECS`]) from our side of the
    /// ledger. `None` when the host holds nothing for us or we store something for it. The host
    /// keeps its own ledger, so this can be off by some days, and a host may exempt us entirely.
    pub fn starter_expiry_estimate_secs(&self, now: u64) -> Option<u64> {
        let mut copy = self.clone();
        copy.accrue(now);
        if copy.bytes_stored_by_peer == 0 || copy.bytes_hosted_for_peer > 0 {
            return None;
        }
        let left = i128::from(STARTER_EXPIRY_SECS)
            .saturating_add(copy.balance_byte_seconds / i128::from(copy.bytes_stored_by_peer));
        Some(u64::try_from(left.max(0)).unwrap_or(u64::MAX))
    }

    /// Computes estimated backup survival window in seconds given current consumption.
    pub fn retention_estimate_seconds(&self, now: u64) -> Option<u64> {
        let mut copy = self.clone();
        copy.accrue(now);
        if copy.bytes_stored_by_peer == 0 {
            return None;
        }
        if copy.balance_byte_seconds <= 0 {
            return Some(0);
        }
        Some(
            u64::try_from(copy.balance_byte_seconds as u128 / copy.bytes_stored_by_peer as u128)
                .unwrap_or(u64::MAX),
        )
    }
}

impl MetadataDb {
    /// Retrieve the bilateral ledger for a remote account, if one exists.
    pub fn get_bilateral_ledger(
        &self,
        remote_account: AccountId,
    ) -> Result<Option<BilateralAccountLedger>, MetadataError> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(TABLE_BILATERAL_LEDGER)?;
        let Some(val) = table.get(remote_account.as_bytes().as_slice())? else {
            return Ok(None);
        };
        let ledger: BilateralAccountLedger = deserialize(val.value())?;
        Ok(Some(ledger))
    }

    /// Retrieve or create the bilateral ledger for a remote account, accrued to `now`.
    pub fn get_or_create_bilateral_ledger(
        &self,
        remote_account: AccountId,
        now: u64,
    ) -> Result<BilateralAccountLedger, MetadataError> {
        let ledger = self
            .get_bilateral_ledger(remote_account)?
            .unwrap_or_else(|| BilateralAccountLedger::new(remote_account, now));
        let mut accrued = ledger;
        accrued.accrue(now);
        Ok(accrued)
    }

    /// Update a bilateral ledger under a write transaction with pre-mutation accrual.
    ///
    /// Enforces Constraint 2:
    /// 1. Accrue elapsed storage-time dt *before* mutating byte counters.
    /// 2. Apply closure f(&mut ledger).
    /// 3. Recompute bootstrap debt and updated_at.
    /// 4. Commit updated ledger to database.
    pub fn update_bilateral_ledger<F>(
        &self,
        remote_account: AccountId,
        now: u64,
        f: F,
    ) -> Result<BilateralAccountLedger, MetadataError>
    where
        F: FnOnce(&mut BilateralAccountLedger),
    {
        let txn = self.begin_write_critical()?;
        let (ledger, delta) = {
            let mut table = txn.open_table(TABLE_BILATERAL_LEDGER)?;
            update_bilateral_ledger_in_table_with_delta(&mut table, remote_account, now, f)?
        };
        let commit_token = self.summary_counters.begin_commit();
        txn.commit()?;
        self.summary_counters
            .finish_commit(commit_token, |counters| {
                counters.apply_ledger_delta(delta);
            });
        Ok(ledger)
    }

    /// Accumulate per-account served/received transfer bytes in memory (zero disk writes).
    ///
    /// Flushed into `TABLE_BILATERAL_LEDGER` inside `tick_bilateral_accrual` and on shutdown.
    pub fn record_bilateral_traffic(
        &self,
        remote_account: AccountId,
        served_bytes: u64,
        received_bytes: u64,
    ) {
        if served_bytes == 0 && received_bytes == 0 {
            return;
        }
        let mut pending = self
            .pending_ledger_traffic
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let entry = pending.entry(remote_account).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(served_bytes);
        entry.1 = entry.1.saturating_add(received_bytes);
    }

    /// List all tracked bilateral account ledgers, including unflushed in-memory traffic deltas.
    pub fn list_bilateral_ledgers(&self) -> Result<Vec<BilateralAccountLedger>, MetadataError> {
        let pending_snapshot = self
            .pending_ledger_traffic
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let txn = self.db.begin_read()?;
        let table = txn.open_table(TABLE_BILATERAL_LEDGER)?;
        let mut ledgers = Vec::new();
        let mut seen_accounts = std::collections::HashSet::new();
        for row in table.iter()? {
            let (_, val) = row?;
            let mut ledger: BilateralAccountLedger = deserialize(val.value())?;
            if let Some(&(served, received)) = pending_snapshot.get(&ledger.remote_account) {
                ledger.total_bytes_served = ledger.total_bytes_served.saturating_add(served);
                ledger.total_bytes_received = ledger.total_bytes_received.saturating_add(received);
            }
            seen_accounts.insert(ledger.remote_account);
            ledgers.push(ledger);
        }
        if !pending_snapshot.is_empty() {
            let now = crate::common::time::unix_timestamp().unwrap_or(0);
            for (account, (served, received)) in pending_snapshot {
                if !seen_accounts.contains(&account) && (served > 0 || received > 0) {
                    let mut ledger = BilateralAccountLedger::new(account, now);
                    ledger.total_bytes_served = served;
                    ledger.total_bytes_received = received;
                    ledgers.push(ledger);
                }
            }
        }
        Ok(ledgers)
    }

    /// Computes the aggregate unbacked bootstrap debt across all accounts on this host.
    pub fn total_bootstrap_debt(&self) -> Result<u64, MetadataError> {
        Ok(self.summary_counters_snapshot()?.total_bootstrap_debt_bytes)
    }

    /// Periodic accrual tick: integrates storage-time and flushes queued per-peer traffic.
    pub fn tick_bilateral_accrual(&self, now: u64) -> Result<(), MetadataError> {
        let drained_traffic = {
            let mut pending = self
                .pending_ledger_traffic
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *pending)
        };
        let txn = match self.begin_write_critical() {
            Ok(txn) => txn,
            Err(err) => {
                for (account, (s, r)) in drained_traffic {
                    self.record_bilateral_traffic(account, s, r);
                }
                return Err(err);
            }
        };
        let mut deltas = Vec::new();
        let write_result: Result<(), MetadataError> = (|| {
            // Map partner AccountId -> unreachable flag from route hints + TABLE_PEERS
            // so offline partners do not accrue prepaid credit while unreachable.
            let mut unreachable_accounts = std::collections::HashSet::new();
            {
                let metrics_table = txn.open_table(TABLE_STORAGE_METRICS)?;
                let peers_table = txn.open_table(TABLE_PEERS)?;
                for row in metrics_table.range(PARTNER_HINT_PREFIX..PARTNER_HINT_END)? {
                    let (_, val) = row?;
                    if let Ok(hint) = deserialize::<PartnerRouteHint>(val.value())
                        && let Some(peer_row) = peers_table.get(hint.peer_id.as_slice())?
                        && let Ok(stats) = deserialize::<PeerStats>(peer_row.value())
                        && stats.is_currently_unreachable
                    {
                        unreachable_accounts.insert(hint.account_id);
                    }
                }
            }

            let mut table = txn.open_table(TABLE_BILATERAL_LEDGER)?;

            let mut entries = Vec::new();
            let mut matched_accounts = std::collections::HashSet::new();
            for row in table.iter()? {
                let (key, val) = row?;
                let mut ledger: BilateralAccountLedger = deserialize(val.value())?;
                let old_vals = super::summary_counters::LedgerCounterValues::from_ledger(&ledger);
                let partner_unreachable = unreachable_accounts.contains(&ledger.remote_account);
                ledger.accrue_with_reachability(now, partner_unreachable);
                if let Some(&(served, received)) = drained_traffic.get(&ledger.remote_account) {
                    matched_accounts.insert(ledger.remote_account);
                    ledger.total_bytes_served = ledger.total_bytes_served.saturating_add(served);
                    ledger.total_bytes_received =
                        ledger.total_bytes_received.saturating_add(received);
                }
                let new_vals = super::summary_counters::LedgerCounterValues::from_ledger(&ledger);
                entries.push((key.value().to_vec(), ledger));
                deltas.push(super::summary_counters::LedgerDelta {
                    old: Some(old_vals),
                    new: new_vals,
                });
            }

            for (key, ledger) in entries {
                table.insert(key.as_slice(), serialize(&ledger)?.as_slice())?;
            }
            for (&account, &(served, received)) in &drained_traffic {
                if matched_accounts.contains(&account) || (served == 0 && received == 0) {
                    continue;
                }
                let mut ledger = BilateralAccountLedger::new(account, now);
                ledger.total_bytes_served = served;
                ledger.total_bytes_received = received;
                let new_vals = super::summary_counters::LedgerCounterValues::from_ledger(&ledger);
                table.insert(
                    account.as_bytes().as_slice(),
                    serialize(&ledger)?.as_slice(),
                )?;
                deltas.push(super::summary_counters::LedgerDelta {
                    old: None,
                    new: new_vals,
                });
            }
            Ok(())
        })();
        if let Err(err) = write_result {
            for (account, (s, r)) in drained_traffic {
                self.record_bilateral_traffic(account, s, r);
            }
            return Err(err);
        }
        let commit_token = self.summary_counters.begin_commit();
        if let Err(err) = txn.commit() {
            for (account, (s, r)) in drained_traffic {
                self.record_bilateral_traffic(account, s, r);
            }
            return Err(err.into());
        }
        self.summary_counters
            .finish_commit(commit_token, |counters| {
                for delta in deltas {
                    counters.apply_ledger_delta(delta);
                }
            });
        Ok(())
    }

    /// Persist a lightweight `AccountId -> (PeerId, addresses)` hint in `TABLE_STORAGE_METRICS`,
    /// deduplicated in memory for 1 hour unless new address hints are learned.
    pub fn record_partner_route_hint(
        &self,
        account_id: AccountId,
        peer_id: &[u8],
        addresses: &[String],
        now: u64,
    ) -> Result<(), MetadataError> {
        if PeerId::from_bytes(peer_id).is_err() {
            return Err(MetadataError::InvalidRecord(
                "invalid peer id bytes for partner hint".into(),
            ));
        }
        let sanitized = sanitize_partner_addresses(addresses);
        {
            let cache = self
                .partner_hint_seen
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some((cached_peer, cached_addrs, last_ts)) = cache.get(&account_id)
                && cached_peer.as_slice() == peer_id
                && (sanitized.is_empty() || sanitized == *cached_addrs)
                && now.saturating_sub(*last_ts) < PARTNER_HINT_REFRESH_SECS
            {
                return Ok(());
            }
        }

        let txn = self.begin_write_critical()?;
        let stored = {
            let mut table = txn.open_table(TABLE_STORAGE_METRICS)?;
            upsert_partner_route_hint_in_table(&mut table, account_id, peer_id, &sanitized, now)?
        };
        txn.commit()?;

        if let Some(hint) = stored {
            let mut cache = self
                .partner_hint_seen
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            cache.insert(account_id, (hint.peer_id, hint.addresses, hint.updated_at));
        }
        Ok(())
    }

    /// Read cached `AccountId -> (PeerId, addresses)` routing hint if present.
    pub fn get_partner_route_hint(
        &self,
        account_id: AccountId,
    ) -> Result<Option<PartnerRouteHint>, MetadataError> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(TABLE_STORAGE_METRICS)?;
        let key = partner_hint_key(account_id);
        Ok(table
            .get(key.as_slice())?
            .and_then(|v| deserialize::<PartnerRouteHint>(v.value()).ok()))
    }

    /// Look up `PeerStats` for a partner account via its cached partner route hint (or fallback
    /// peer-id lookup by account bytes).
    pub fn get_peer_stats_for_account(
        &self,
        account_id: AccountId,
    ) -> Result<Option<PeerStats>, MetadataError> {
        let txn = self.db.begin_read()?;
        let metrics = txn.open_table(TABLE_STORAGE_METRICS)?;
        let peers = txn.open_table(TABLE_PEERS)?;
        let key = partner_hint_key(account_id);
        if let Some(val) = metrics.get(key.as_slice())?
            && let Ok(hint) = deserialize::<PartnerRouteHint>(val.value())
            && let Some(peer_row) = peers.get(hint.peer_id.as_slice())?
            && let Ok(stats) = deserialize::<PeerStats>(peer_row.value())
        {
            return Ok(Some(stats));
        }
        if let Some(peer_row) = peers.get(account_id.as_bytes().as_slice())?
            && let Ok(stats) = deserialize::<PeerStats>(peer_row.value())
        {
            return Ok(Some(stats));
        }
        Ok(None)
    }

    /// Cryptographic-failure credit slash: clamp a cheating partner's banked prepaid credit
    /// (`balance_byte_seconds < 0`) to `0`.
    pub fn slash_partner_prepaid_credit(
        &self,
        remote_account: AccountId,
        now: u64,
    ) -> Result<BilateralAccountLedger, MetadataError> {
        self.update_bilateral_ledger(remote_account, now, |ledger| {
            ledger.slash_prepaid_credit();
        })
    }

    /// Mark an account's bilateral ledger as evicted for zero-reciprocity or cryptographic ban,
    /// denying free unbacked starter loans until `bytes_stored_by_peer > 0`.
    pub fn mark_ledger_evicted_for_non_recip(
        &self,
        remote_account: AccountId,
        now: u64,
    ) -> Result<BilateralAccountLedger, MetadataError> {
        self.update_bilateral_ledger(remote_account, now, |ledger| {
            if ledger.bytes_stored_by_peer == 0 {
                ledger.evicted_for_non_recip = true;
            }
        })
    }

    /// Batch-lookup bilateral balances accrued to `now` inside a single read transaction.
    pub fn get_bilateral_balances(
        &self,
        accounts: &[AccountId],
        now: u64,
    ) -> Result<HashMap<AccountId, i128>, MetadataError> {
        let mut out = HashMap::with_capacity(accounts.len());
        if accounts.is_empty() {
            return Ok(out);
        }
        let txn = self.db.begin_read()?;
        let table = txn.open_table(TABLE_BILATERAL_LEDGER)?;
        for &account in accounts {
            if out.contains_key(&account) {
                continue;
            }
            let balance = match table.get(account.as_bytes().as_slice())? {
                Some(val) => {
                    let mut ledger: BilateralAccountLedger = deserialize(val.value())?;
                    ledger.accrue(now);
                    ledger.balance_byte_seconds
                }
                None => 0,
            };
            out.insert(account, balance);
        }
        Ok(out)
    }

    /// Returns ranked non-banned bilateral storage partners across ledgers, active placements,
    /// `partner_hint:*` cache, and Phase D Recovery Capsule host directory.
    pub fn list_sticky_bilateral_partners(
        &self,
        now: u64,
        limit: usize,
    ) -> Result<Vec<StickyPartnerCandidate>, MetadataError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let txn = self.db.begin_read()?;
        let ledger_table = txn.open_table(TABLE_BILATERAL_LEDGER)?;

        let mut eligible_ledgers = Vec::new();
        for row in ledger_table.iter()? {
            let (_, val) = row?;
            let mut ledger: BilateralAccountLedger = deserialize(val.value())?;
            ledger.accrue(now);
            let active_bytes = ledger
                .bytes_hosted_for_peer
                .saturating_add(ledger.bytes_stored_by_peer);
            if ledger.balance_byte_seconds > 0 || active_bytes > 0 {
                eligible_ledgers.push((ledger, active_bytes));
            }
        }
        if eligible_ledgers.is_empty() {
            return Ok(Vec::new());
        }

        let mut hints: HashMap<AccountId, (PeerId, Vec<String>)> = HashMap::new();
        let metrics_table = txn.open_table(TABLE_STORAGE_METRICS)?;
        for row in metrics_table.range(PARTNER_HINT_PREFIX..PARTNER_HINT_END)? {
            let (_, val) = row?;
            if let Ok(hint) = deserialize::<PartnerRouteHint>(val.value())
                && let Ok(peer_id) = PeerId::from_bytes(&hint.peer_id)
            {
                hints.insert(hint.account_id, (peer_id, hint.addresses));
            }
        }

        let placements_table = txn.open_table(TABLE_PLACEMENTS)?;
        for row in placements_table.iter()? {
            let (_, val) = row?;
            if let Ok(record) = deserialize::<PlacementRecord>(val.value())
                && record.state != PlacementState::Deleted
                && let Some(host) = record.host
                && let Ok(peer_id) = PeerId::from_bytes(&host.device_peer_id)
            {
                merge_partner_hint(&mut hints, host.account_id, peer_id, host.addresses);
            }
        }

        if let Ok(recovery_state) =
            super::capsule_ops::read_local_recovery_state_in_table(&metrics_table)
            && let Some(root) = recovery_state.published_root
        {
            for entry in root.host_directory {
                if let Ok(peer_id) = PeerId::from_bytes(&entry.device_peer_id) {
                    merge_partner_hint(&mut hints, entry.account_id, peer_id, entry.address_hints);
                }
            }
        }

        let peers_table = txn.open_table(TABLE_PEERS)?;
        let mut candidates = Vec::new();
        for (ledger, active_bytes) in eligible_ledgers {
            let Some((peer_id, addresses)) = hints.get(&ledger.remote_account).cloned() else {
                continue;
            };
            if let Some(peer_row) = peers_table.get(peer_id.to_bytes().as_slice())?
                && let Ok(stats) = deserialize::<PeerStats>(peer_row.value())
                && matches!(
                    stats.ban_state(now),
                    BanReason::SoftBan { .. } | BanReason::HardBan { .. }
                )
            {
                continue;
            }
            candidates.push(StickyPartnerCandidate {
                account_id: ledger.remote_account,
                peer_id,
                addresses,
                balance_byte_seconds: ledger.balance_byte_seconds,
                bytes_stored_by_peer: ledger.bytes_stored_by_peer,
                active_bytes,
            });
        }

        candidates.sort_by(|a, b| {
            (b.bytes_stored_by_peer > 0)
                .cmp(&(a.bytes_stored_by_peer > 0))
                .then_with(|| (b.balance_byte_seconds > 0).cmp(&(a.balance_byte_seconds > 0)))
                .then_with(|| b.balance_byte_seconds.cmp(&a.balance_byte_seconds))
                .then_with(|| b.bytes_stored_by_peer.cmp(&a.bytes_stored_by_peer))
                .then_with(|| b.active_bytes.cmp(&a.active_bytes))
                .then_with(|| (!b.addresses.is_empty()).cmp(&(!a.addresses.is_empty())))
                .then_with(|| a.account_id.as_bytes().cmp(b.account_id.as_bytes()))
        });
        candidates.truncate(limit);
        Ok(candidates)
    }
}

fn partner_hint_key(account_id: AccountId) -> Vec<u8> {
    let mut key = Vec::with_capacity(PARTNER_HINT_PREFIX.len() + 32);
    key.extend_from_slice(PARTNER_HINT_PREFIX);
    key.extend_from_slice(account_id.as_bytes());
    key
}

fn sanitize_partner_addresses(addresses: &[String]) -> Vec<String> {
    crate::network::sanitize_and_bound_address_strings(
        addresses,
        crate::network::MAX_PEER_ADDRESS_HINTS,
    )
}

fn merge_partner_hint(
    hints: &mut HashMap<AccountId, (PeerId, Vec<String>)>,
    account_id: AccountId,
    peer_id: PeerId,
    addresses: Vec<String>,
) {
    let clean = sanitize_partner_addresses(&addresses);
    hints
        .entry(account_id)
        .and_modify(|(existing_peer, existing_addrs)| {
            if *existing_peer != peer_id {
                *existing_peer = peer_id;
                *existing_addrs = clean.clone();
            } else if existing_addrs.is_empty() && !clean.is_empty() {
                *existing_addrs = clean.clone();
            }
        })
        .or_insert((peer_id, clean));
}

pub(crate) fn upsert_partner_route_hint_in_table(
    table: &mut redb::Table<&[u8], &[u8]>,
    account_id: AccountId,
    peer_id: &[u8],
    addresses: &[String],
    now: u64,
) -> Result<Option<PartnerRouteHint>, MetadataError> {
    if PeerId::from_bytes(peer_id).is_err() {
        return Err(MetadataError::InvalidRecord(
            "invalid peer id bytes for partner hint".into(),
        ));
    }
    let key = partner_hint_key(account_id);
    let sanitized = sanitize_partner_addresses(addresses);
    let existing = table
        .get(key.as_slice())?
        .and_then(|v| deserialize::<PartnerRouteHint>(v.value()).ok());

    let effective_addresses = if !sanitized.is_empty() {
        sanitized
    } else if let Some(prev) = &existing
        && prev.peer_id.as_slice() == peer_id
    {
        prev.addresses.clone()
    } else {
        Vec::new()
    };

    if let Some(prev) = &existing
        && prev.peer_id.as_slice() == peer_id
        && prev.addresses == effective_addresses
        && now.saturating_sub(prev.updated_at) < PARTNER_HINT_REFRESH_SECS
    {
        return Ok(Some(prev.clone()));
    }

    let hint = PartnerRouteHint {
        account_id,
        peer_id: peer_id.to_vec(),
        addresses: effective_addresses,
        updated_at: now,
    };
    table.insert(key.as_slice(), serialize(&hint)?.as_slice())?;
    Ok(Some(hint))
}

/// Update a bilateral ledger within an already opened table and return its counter delta.
pub(crate) fn update_bilateral_ledger_in_table_with_delta<F>(
    table: &mut redb::Table<&[u8], &[u8]>,
    remote_account: AccountId,
    now: u64,
    f: F,
) -> Result<(BilateralAccountLedger, super::summary_counters::LedgerDelta), MetadataError>
where
    F: FnOnce(&mut BilateralAccountLedger),
{
    update_bilateral_ledger_in_table_with_reachability_delta(table, remote_account, now, false, f)
}

/// Variant of [`update_bilateral_ledger_in_table_with_delta`] that honors
/// `partner_unreachable` during pre-mutation piecewise accrual so unreachable partners
/// do not retroactively accrue reachable credit when placements are superseded.
pub(crate) fn update_bilateral_ledger_in_table_with_reachability_delta<F>(
    table: &mut redb::Table<&[u8], &[u8]>,
    remote_account: AccountId,
    now: u64,
    partner_unreachable: bool,
    f: F,
) -> Result<(BilateralAccountLedger, super::summary_counters::LedgerDelta), MetadataError>
where
    F: FnOnce(&mut BilateralAccountLedger),
{
    let key = remote_account.as_bytes().as_slice();

    let (old_values, mut ledger) = match table.get(key)? {
        Some(val) => {
            let existing = deserialize::<BilateralAccountLedger>(val.value())?;
            let old = Some(super::summary_counters::LedgerCounterValues::from_ledger(
                &existing,
            ));
            (old, existing)
        }
        None => (None, BilateralAccountLedger::new(remote_account, now)),
    };

    // 1. Pre-mutation piecewise accrual (Constraint 2), honoring offline reachability freeze.
    ledger.accrue_with_reachability(now, partner_unreachable);

    // 2. Apply closure mutation
    f(&mut ledger);

    // 3. Post-mutation debt recomputation & timestamping
    ledger.recompute_bootstrap_debt();
    ledger.updated_at = ledger.updated_at.max(now);

    // 4. Save to database
    table.insert(key, serialize(&ledger)?.as_slice())?;
    let new_values = super::summary_counters::LedgerCounterValues::from_ledger(&ledger);
    Ok((
        ledger,
        super::summary_counters::LedgerDelta {
            old: old_values,
            new: new_values,
        },
    ))
}

#[cfg(test)]
mod tests;
