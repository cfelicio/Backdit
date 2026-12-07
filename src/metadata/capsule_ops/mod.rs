//! Atomic Redb hydration and export for Recovery Capsules (Phase 10 & 15).

mod hydrate;
#[cfg(test)]
mod tests;

use super::{
    BilateralAccountLedger, FileManifest, FileStorage, JournalEntry, JournalKind, JournalState,
    MetadataDb, MetadataError, PlacementHost, PlacementId, PlacementRecord, PlacementState,
    StorageReceipt, TABLE_BACKUP_INTENTS, TABLE_BILATERAL_LEDGER, TABLE_DEVICE_REVOCATIONS,
    TABLE_FILES, TABLE_JOURNAL, TABLE_PACKS, TABLE_PLACEMENT_INDEX, TABLE_PLACEMENTS,
    TABLE_STORAGE_METRICS,
    envelope::{deserialize, serialize},
};
use crate::{
    account::AccountId,
    recovery::capsule::{CapsuleFileEntry, RecoveryCapsulePayload},
    recovery::segment::{
        CapsuleSegmentRef, MAX_SEGMENT_UNCOMPRESSED_BYTES, RecoveryRootBody, SegmentPayload,
        placement_to_segment_item,
    },
};
use redb::{Durability, ReadableDatabase, ReadableTable, WriteTransaction};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::io::Read;
use uuid::Uuid;

pub(super) const RECOVERY_DIRTY_PREFIX: &[u8] = b"rec:dirty:";
pub(super) const RECOVERY_DIRTY_END: &[u8] = b"rec:dirty;";
pub(super) const RECOVERY_DIRTY_GEN_KEY: &[u8] = b"rec:dirty_gen";
pub(super) const RECOVERY_STATE_KEY: &[u8] = b"rec:state";
pub(super) const RECOVERY_STATE_MAGIC: &[u8; 8] = b"BKDTRST1";

/// Granular entity key tracked in `TABLE_STORAGE_METRICS` (`rec:dirty:*`) for Delta capsules.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DirtyRecoveryKey {
    File(Uuid),
    Pack(Uuid),
    Placement(PlacementId),
    DeviceRevocation(Vec<u8>),
    BilateralLedger(AccountId),
}

impl DirtyRecoveryKey {
    fn encode_key(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(RECOVERY_DIRTY_PREFIX.len() + 33);
        out.extend_from_slice(RECOVERY_DIRTY_PREFIX);
        match self {
            Self::File(id) => {
                out.push(0x01);
                out.extend_from_slice(id.as_bytes());
            }
            Self::Pack(id) => {
                out.push(0x03);
                out.extend_from_slice(id.as_bytes());
            }
            Self::Placement(id) => {
                out.push(0x04);
                out.extend_from_slice(id.as_bytes());
            }
            Self::DeviceRevocation(bytes) => {
                out.push(0x07);
                out.extend_from_slice(bytes);
            }
            Self::BilateralLedger(account) => {
                out.push(0x08);
                out.extend_from_slice(account.as_bytes());
            }
        }
        out
    }

    fn decode_suffix(suffix: &[u8]) -> Result<Self, MetadataError> {
        let Some((&tag, rest)) = suffix.split_first() else {
            return Err(MetadataError::InvalidRecord(
                "empty dirty recovery key".into(),
            ));
        };
        match tag {
            0x01 if rest.len() == 16 => Uuid::from_slice(rest)
                .map(Self::File)
                .map_err(|_| MetadataError::InvalidRecord("invalid file uuid in dirty key".into())),
            0x03 if rest.len() == 16 => Uuid::from_slice(rest)
                .map(Self::Pack)
                .map_err(|_| MetadataError::InvalidRecord("invalid pack uuid in dirty key".into())),
            0x04 if rest.len() == 32 => Ok(Self::Placement(PlacementId::from_bytes(
                crate::common::bytes::read_array::<32>(rest, 0).ok_or_else(|| {
                    MetadataError::InvalidRecord("invalid placement id in dirty key".into())
                })?,
            ))),
            0x07 if !rest.is_empty() => Ok(Self::DeviceRevocation(rest.to_vec())),
            0x08 if rest.len() == 32 => {
                let mut id = [0u8; 32];
                id.copy_from_slice(rest);
                Ok(Self::BilateralLedger(
                    AccountId::from_public_key(id).map_err(|_| {
                        MetadataError::InvalidRecord(
                            "invalid account_id in dirty ledger key".into(),
                        )
                    })?,
                ))
            }
            _ => Err(MetadataError::InvalidRecord(
                "corrupted dirty recovery key suffix".into(),
            )),
        }
    }
}

/// Locally persisted host + receipt metadata for one active erasure-coded catalog segment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalSegmentRecord {
    pub segment_ref: CapsuleSegmentRef,
    pub shard_receipts: Vec<(PlacementHost, StorageReceipt)>,
    pub repair_needed: bool,
}

/// Queued segment shard deletion pending acknowledgement during/after compaction or repair.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetiringSegmentPlacement {
    pub placement_id: PlacementId,
    pub host: PlacementHost,
    pub sealed_size: u64,
}

/// Local two-tier Recovery Capsule publication state persisted in `TABLE_STORAGE_METRICS`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalRecoveryState {
    pub published_root: Option<RecoveryRootBody>,
    pub active_segments: Vec<LocalSegmentRecord>,
    pub retiring_placements: Vec<RetiringSegmentPlacement>,
    /// Newly uploaded segments staged prior to confirmed `StoreCapsule`.
    pub staged_segments: Vec<LocalSegmentRecord>,
    /// Pre-registered shard placements for an in-flight segment upload, ensuring mid-upload
    /// crashes clean up any committed shards on remote hosts idempotently on restart.
    pub unconfirmed_staged_placements: Vec<RetiringSegmentPlacement>,
    /// Exact Phase D segment byte totals currently reconciled into `TABLE_BILATERAL_LEDGER`.
    pub accounted_segment_bytes_by_host: HashMap<AccountId, u64>,
    pub last_published_sequence: u64,
    /// Canonical SHA-256 digest (`RecoveryCapsuleHeader::canonical_hash`) of the latest
    /// published or restored Recovery Capsule header for `prev_capsule_hash` chaining.
    pub last_published_capsule_hash: Option<[u8; 32]>,
}

pub(super) fn encode_local_recovery_state(
    state: &LocalRecoveryState,
) -> Result<Vec<u8>, MetadataError> {
    let serialized = postcard::to_allocvec(state)
        .map_err(|e| MetadataError::SerializationError(e.to_string()))?;
    if serialized.len() as u64 > MAX_SEGMENT_UNCOMPRESSED_BYTES {
        return Err(MetadataError::SerializationError(
            "local recovery state exceeds size limit".into(),
        ));
    }
    let compressed = zstd::encode_all(serialized.as_slice(), 3)
        .map_err(|e| MetadataError::SerializationError(e.to_string()))?;
    let mut framed = Vec::with_capacity(RECOVERY_STATE_MAGIC.len() + compressed.len());
    framed.extend_from_slice(RECOVERY_STATE_MAGIC);
    framed.extend_from_slice(&compressed);
    Ok(framed)
}

pub(crate) fn compute_segment_bytes_by_host(state: &LocalRecoveryState) -> HashMap<AccountId, u64> {
    let mut totals: HashMap<AccountId, u64> = HashMap::new();
    let mut seen: HashSet<PlacementId> = HashSet::new();
    for seg in state
        .active_segments
        .iter()
        .chain(state.staged_segments.iter())
    {
        for (host, receipt) in &seg.shard_receipts {
            if seen.insert(receipt.placement_id) {
                *totals.entry(host.account_id).or_default() += receipt.sealed_size;
            }
        }
    }
    for ret in &state.retiring_placements {
        if seen.insert(ret.placement_id) {
            *totals.entry(ret.host.account_id).or_default() += ret.sealed_size;
        }
    }
    totals
}

/// Atomically records changed recovery entity keys and bumps `rec:dirty_gen` inside the
/// caller's active `WriteTransaction`.
pub(crate) fn record_dirty_keys_in_txn(
    txn: &WriteTransaction,
    keys: &[DirtyRecoveryKey],
) -> Result<(), MetadataError> {
    if keys.is_empty() {
        return Ok(());
    }
    let mut table = txn.open_table(TABLE_STORAGE_METRICS)?;
    let next_gen = table
        .get(RECOVERY_DIRTY_GEN_KEY)?
        .and_then(|v| {
            let bytes: [u8; 8] = v.value().try_into().ok()?;
            Some(u64::from_be_bytes(bytes))
        })
        .unwrap_or(0)
        .saturating_add(1);
    table.insert(RECOVERY_DIRTY_GEN_KEY, next_gen.to_be_bytes().as_slice())?;
    let dirty_val = next_gen.to_be_bytes();
    for key in keys {
        let raw_key = key.encode_key();
        table.insert(raw_key.as_slice(), dirty_val.as_slice())?;
    }
    table.insert(b"recovery_capsule_dirty".as_slice(), [1u8].as_slice())?;
    Ok(())
}

pub(crate) fn read_local_recovery_state_in_table(
    table: &redb::ReadOnlyTable<&[u8], &[u8]>,
) -> Result<LocalRecoveryState, MetadataError> {
    let Some(val) = table.get(RECOVERY_STATE_KEY)? else {
        return Ok(LocalRecoveryState::default());
    };
    let raw = val.value();
    if !raw.starts_with(RECOVERY_STATE_MAGIC) {
        return Ok(LocalRecoveryState::default());
    }
    let mut decoder = zstd::stream::read::Decoder::new(&raw[RECOVERY_STATE_MAGIC.len()..])
        .map_err(|e| MetadataError::InvalidRecord(e.to_string()))?;
    let mut decompressed = Vec::new();
    decoder
        .by_ref()
        .take(MAX_SEGMENT_UNCOMPRESSED_BYTES + 1)
        .read_to_end(&mut decompressed)
        .map_err(|e| MetadataError::InvalidRecord(e.to_string()))?;
    if decompressed.len() as u64 > MAX_SEGMENT_UNCOMPRESSED_BYTES {
        return Err(MetadataError::InvalidRecord(
            "local recovery state exceeds size limit".into(),
        ));
    }
    let (state, trailing): (LocalRecoveryState, &[u8]) =
        postcard::take_from_bytes(&decompressed)
            .map_err(|e| MetadataError::InvalidRecord(e.to_string()))?;
    if !trailing.is_empty() {
        return Err(MetadataError::InvalidRecord(
            "trailing bytes in local recovery state".into(),
        ));
    }
    Ok(state)
}

impl MetadataDb {
    /// Atomically persists updated `LocalRecoveryState`, reconciles Phase D segment shard bytes
    /// into `TABLE_BILATERAL_LEDGER` (`bytes_stored_by_peer`) and `SummaryCounters`, persists
    /// partner route hints, and clears `rec:dirty:*` entries `<= clear_dirty_up_to_gen`.
    pub fn commit_recovery_publish(
        &self,
        next_state: &mut LocalRecoveryState,
        clear_dirty_up_to_gen: Option<u64>,
    ) -> Result<(), MetadataError> {
        let desired_by_host = compute_segment_bytes_by_host(next_state);
        let prev_by_host = &next_state.accounted_segment_bytes_by_host;
        let now = crate::common::time::unix_timestamp().unwrap_or(0);

        let mut changed_accounts: HashSet<AccountId> = HashSet::new();
        for (&acc, &prev) in prev_by_host {
            if desired_by_host.get(&acc).copied().unwrap_or(0) != prev {
                changed_accounts.insert(acc);
            }
        }
        for (&acc, &new_val) in &desired_by_host {
            if prev_by_host.get(&acc).copied().unwrap_or(0) != new_val {
                changed_accounts.insert(acc);
            }
        }

        let mut persisted_state = next_state.clone();
        persisted_state.accounted_segment_bytes_by_host = desired_by_host.clone();
        let framed = encode_local_recovery_state(&persisted_state)?;

        let mut partner_hints: HashMap<AccountId, (Vec<u8>, Vec<String>)> = HashMap::new();
        for seg in persisted_state
            .active_segments
            .iter()
            .chain(persisted_state.staged_segments.iter())
        {
            for (host, _) in &seg.shard_receipts {
                partner_hints
                    .entry(host.account_id)
                    .and_modify(|(pb, addrs)| {
                        if pb != &host.device_peer_id {
                            *pb = host.device_peer_id.clone();
                            *addrs = host.addresses.clone();
                        } else if addrs.is_empty() && !host.addresses.is_empty() {
                            *addrs = host.addresses.clone();
                        }
                    })
                    .or_insert_with(|| (host.device_peer_id.clone(), host.addresses.clone()));
            }
        }

        let write_txn = self.begin_write_critical()?;
        let mut ledger_deltas = Vec::new();
        let mut stored_hints = Vec::new();
        {
            if !changed_accounts.is_empty() {
                let mut bilateral_table = write_txn.open_table(TABLE_BILATERAL_LEDGER)?;
                for acc in changed_accounts {
                    let prev_bytes = prev_by_host.get(&acc).copied().unwrap_or(0);
                    let new_bytes = desired_by_host.get(&acc).copied().unwrap_or(0);
                    let (_, delta) = super::bilateral::update_bilateral_ledger_in_table_with_delta(
                        &mut bilateral_table,
                        acc,
                        now,
                        |l| {
                            l.bytes_stored_by_peer = l
                                .bytes_stored_by_peer
                                .saturating_sub(prev_bytes)
                                .saturating_add(new_bytes);
                        },
                    )?;
                    ledger_deltas.push(delta);
                }
            }

            let mut table = write_txn.open_table(TABLE_STORAGE_METRICS)?;
            table.insert(RECOVERY_STATE_KEY, framed.as_slice())?;
            table.insert(
                b"recovery_capsule_last_published_seq".as_slice(),
                persisted_state
                    .last_published_sequence
                    .to_be_bytes()
                    .as_slice(),
            )?;

            if !partner_hints.is_empty() {
                let cache_snapshot: Vec<_> = {
                    let cache = self
                        .partner_hint_seen
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    partner_hints
                        .into_iter()
                        .filter(|(acc, (peer_bytes, addrs))| {
                            !matches!(
                                cache.get(acc),
                                Some((cp, ca, ts))
                                    if cp == peer_bytes
                                        && (addrs.is_empty() || ca == addrs)
                                        && now.saturating_sub(*ts) < 3_600
                            )
                        })
                        .collect()
                };
                for (acc, (peer_bytes, addrs)) in cache_snapshot {
                    if let Ok(Some(stored)) = super::bilateral::upsert_partner_route_hint_in_table(
                        &mut table,
                        acc,
                        &peer_bytes,
                        &addrs,
                        now,
                    ) {
                        stored_hints.push((acc, stored));
                    }
                }
            }

            if let Some(watermark) = clear_dirty_up_to_gen {
                let mut to_remove = Vec::new();
                for entry in table.range(RECOVERY_DIRTY_PREFIX..RECOVERY_DIRTY_END)? {
                    let (k, v) = entry?;
                    let gen_val = v
                        .value()
                        .try_into()
                        .ok()
                        .map(u64::from_be_bytes)
                        .unwrap_or(0);
                    if gen_val <= watermark {
                        to_remove.push(k.value().to_vec());
                    }
                }
                for key in to_remove {
                    table.remove(key.as_slice())?;
                }
            }

            let still_dirty = table
                .range(RECOVERY_DIRTY_PREFIX..RECOVERY_DIRTY_END)?
                .next()
                .is_some();
            table.insert(
                b"recovery_capsule_dirty".as_slice(),
                [u8::from(still_dirty)].as_slice(),
            )?;
        }
        let commit_token = self.summary_counters.begin_commit();
        write_txn.commit()?;
        next_state.accounted_segment_bytes_by_host = desired_by_host;
        if !stored_hints.is_empty() {
            let mut cache = self
                .partner_hint_seen
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for (acc, hint) in stored_hints {
                cache.insert(acc, (hint.peer_id, hint.addresses, hint.updated_at));
            }
        }
        if !ledger_deltas.is_empty() {
            self.summary_counters
                .finish_commit(commit_token, |counters| {
                    for delta in ledger_deltas {
                        counters.apply_ledger_delta(delta);
                    }
                });
        } else {
            self.summary_counters.invalidate_commit(commit_token);
        }
        Ok(())
    }
}
