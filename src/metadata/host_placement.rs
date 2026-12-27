//! Host-owned placement records. No unsealed payload or global shard digest.
use redb::{Durability, ReadableDatabase, ReadableTable, ReadableTableMetadata};
use serde::{Deserialize, Serialize};

use super::{
    MetadataDb, MetadataError, PlacementId, StorageReceipt, TABLE_DEVICE_REVOCATIONS,
    TABLE_HOST_PLACEMENTS,
    envelope::{deserialize, serialize},
};
use crate::{account::AccountId, device::DeviceRevocation};

pub const MAX_HOST_REVOCATIONS: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum HostedPlacementState {
    Prepared,
    Committed,
    DeletePending,
    Deleted,
    /// Reclaimed by host GC (bootstrap-debt or stale-partner disk-pressure valve).
    /// Appended last to preserve existing `postcard` discriminants (`METADATA_SCHEMA_VERSION = 1`).
    Evicted,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostedPlacementRecord {
    pub receipt: StorageReceipt,
    pub state: HostedPlacementState,
    /// Optional Unix timestamp deadline when this surplus shard entered graceful `Draining`
    /// (72h grace period before rate-limited forced eviction).
    pub draining_deadline: Option<u64>,
    /// Unix timestamp when this placement transitioned to `HostedPlacementState::Evicted`
    /// (`0` for non-evicted records). Used to enforce the 90-day `RemoteError::Evicted`
    /// tombstone retention window independent of original `receipt.stored_at`.
    pub evicted_at: u64,
}
impl HostedPlacementRecord {
    pub fn validate(&self) -> Result<(), MetadataError> {
        self.receipt.validate()
    }
    pub fn matches_store(&self, receipt: &StorageReceipt) -> bool {
        self.receipt.placement_id == receipt.placement_id
            && self.receipt.owner_account_id == receipt.owner_account_id
            && self.receipt.host_account_id == receipt.host_account_id
            && self.receipt.storage_recipient_public_key == receipt.storage_recipient_public_key
            && self.receipt.source_size == receipt.source_size
            && self.receipt.store_fingerprint == receipt.store_fingerprint
    }
}

fn conflict() -> MetadataError {
    MetadataError::JournalConflict("hosted placement state or binding conflict".into())
}
pub(super) fn decode_record(
    bytes: &[u8],
    id: PlacementId,
) -> Result<HostedPlacementRecord, MetadataError> {
    let record: HostedPlacementRecord = deserialize(bytes)?;
    record.validate()?;
    if record.receipt.placement_id != id {
        return Err(conflict());
    }
    Ok(record)
}

impl MetadataDb {
    pub fn get_hosted_placement(
        &self,
        id: PlacementId,
    ) -> Result<Option<HostedPlacementRecord>, MetadataError> {
        let transaction = self.db.begin_read()?;
        let table = transaction.open_table(TABLE_HOST_PLACEMENTS)?;
        table
            .get(id.as_bytes().as_slice())?
            .map(|value| decode_record(value.value(), id))
            .transpose()
    }

    /// Record the exact sealed binding before filesystem publication. An existing
    /// matching preparation/commit is returned unchanged, never resealed here.
    pub fn prepare_hosted_placement(
        &self,
        receipt: StorageReceipt,
    ) -> Result<HostedPlacementRecord, MetadataError> {
        receipt.validate()?;
        let candidate = HostedPlacementRecord {
            receipt,
            state: HostedPlacementState::Prepared,
            draining_deadline: None,
            evicted_at: 0,
        };
        let mut transaction = self.begin_write_critical()?;
        transaction.set_durability(Durability::Immediate)?;
        let result;
        {
            let mut table = transaction.open_table(TABLE_HOST_PLACEMENTS)?;
            let existing = table
                .get(candidate.receipt.placement_id.as_bytes().as_slice())?
                .map(|value| decode_record(value.value(), candidate.receipt.placement_id))
                .transpose()?;
            if let Some(existing) = existing {
                if !existing.matches_store(&candidate.receipt)
                    || matches!(
                        existing.state,
                        HostedPlacementState::DeletePending
                            | HostedPlacementState::Deleted
                            | HostedPlacementState::Evicted
                    )
                {
                    return Err(conflict());
                }
                result = existing;
            } else {
                table.insert(
                    candidate.receipt.placement_id.as_bytes().as_slice(),
                    serialize(&candidate)?.as_slice(),
                )?;
                result = candidate;
            }
        }
        transaction.commit()?;
        Ok(result)
    }

    /// Caller must hold the lifecycle lock and confirm no object was published.
    /// Only a never-committed preparation may acquire a new random sealed binding.
    pub fn replace_hosted_preparation(
        &self,
        expected: &HostedPlacementRecord,
        receipt: StorageReceipt,
    ) -> Result<HostedPlacementRecord, MetadataError> {
        expected.validate()?;
        receipt.validate()?;
        if expected.state != HostedPlacementState::Prepared || !expected.matches_store(&receipt) {
            return Err(conflict());
        }
        self.change_hosted_record(
            expected,
            HostedPlacementRecord {
                receipt,
                state: HostedPlacementState::Prepared,
                draining_deadline: None,
                evicted_at: 0,
            },
        )
    }

    /// Called only after durable filesystem publication of this exact sealed binding.
    pub fn commit_hosted_placement(
        &self,
        expected: &HostedPlacementRecord,
    ) -> Result<HostedPlacementRecord, MetadataError> {
        if !matches!(
            expected.state,
            HostedPlacementState::Prepared | HostedPlacementState::Committed
        ) {
            return Err(conflict());
        }
        self.change_hosted_record(
            expected,
            HostedPlacementRecord {
                receipt: expected.receipt.clone(),
                state: HostedPlacementState::Committed,
                draining_deadline: expected.draining_deadline,
                evicted_at: 0,
            },
        )
    }

    /// Owner is obtained from a proven request permit, not a caller-supplied field.
    /// Persist intent before removing bytes; retain the binding after deletion.
    pub fn begin_hosted_delete(
        &self,
        id: PlacementId,
        owner: AccountId,
    ) -> Result<Option<HostedPlacementRecord>, MetadataError> {
        self.begin_hosted_delete_inner(id, owner, None)
    }

    /// Persist GC eviction intent before removing bytes so any subsequent retry of
    /// `DeletePending` preserves `HostedPlacementState::Evicted` (and `RemoteError::Evicted`)
    /// rather than misclassifying the tombstone as an owner-initiated `Deleted`.
    pub fn begin_hosted_eviction(
        &self,
        id: PlacementId,
        owner: AccountId,
        now: u64,
    ) -> Result<Option<HostedPlacementRecord>, MetadataError> {
        self.begin_hosted_delete_inner(id, owner, Some(now.max(1)))
    }

    fn begin_hosted_delete_inner(
        &self,
        id: PlacementId,
        owner: AccountId,
        eviction_timestamp: Option<u64>,
    ) -> Result<Option<HostedPlacementRecord>, MetadataError> {
        let mut transaction = self.begin_write_critical()?;
        transaction.set_durability(Durability::Immediate)?;
        let result;
        let mut ledger_delta = None;
        let mut transition: Option<([u8; 32], Option<u64>, Option<u64>)> = None;
        {
            let mut table = transaction.open_table(TABLE_HOST_PLACEMENTS)?;
            let mut bilateral_table =
                transaction.open_table(super::tables::TABLE_BILATERAL_LEDGER)?;
            let existing = table
                .get(id.as_bytes().as_slice())?
                .map(|value| decode_record(value.value(), id))
                .transpose()?;
            if let Some(mut record) = existing {
                if record.receipt.owner_account_id != owner {
                    return Err(conflict());
                }
                if eviction_timestamp.is_some() && record.state == HostedPlacementState::Deleted {
                    result = None;
                } else if eviction_timestamp.is_some()
                    && record.state == HostedPlacementState::Evicted
                {
                    result = Some(record);
                } else if record.state != HostedPlacementState::Deleted {
                    if record.state == HostedPlacementState::Committed {
                        let now = eviction_timestamp.unwrap_or_else(|| {
                            std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map(|d| d.as_secs())
                                .unwrap_or(record.receipt.stored_at)
                        });
                        let (_, delta) =
                            super::bilateral::update_bilateral_ledger_in_table_with_delta(
                                &mut bilateral_table,
                                record.receipt.owner_account_id,
                                now,
                                |l| {
                                    l.bytes_hosted_for_peer = l
                                        .bytes_hosted_for_peer
                                        .saturating_sub(record.receipt.sealed_size);
                                },
                            )?;
                        ledger_delta = Some(delta);
                        transition = Some((
                            *record.receipt.owner_account_id.as_bytes(),
                            Some(record.receipt.sealed_size),
                            None,
                        ));
                    }
                    record.state = HostedPlacementState::DeletePending;
                    record.evicted_at = match eviction_timestamp {
                        Some(ts) if record.evicted_at > 0 => record.evicted_at.min(ts),
                        Some(ts) => ts,
                        None => 0,
                    };
                    table.insert(id.as_bytes().as_slice(), serialize(&record)?.as_slice())?;
                    result = Some(record);
                } else {
                    result = Some(record);
                }
            } else {
                result = None;
            }
        }
        let commit_token = self.summary_counters.begin_commit();
        transaction.commit()?;
        self.summary_counters
            .finish_commit(commit_token, |counters| {
                if let Some(delta) = ledger_delta {
                    counters.apply_ledger_delta(delta);
                }
                if let Some((owner_bytes, old_sz, new_sz)) = transition {
                    counters.apply_hosted_transition(owner_bytes, old_sz, new_sz);
                }
            });
        Ok(result)
    }

    pub fn finish_hosted_delete(
        &self,
        expected: &HostedPlacementRecord,
    ) -> Result<HostedPlacementRecord, MetadataError> {
        if !matches!(
            expected.state,
            HostedPlacementState::DeletePending | HostedPlacementState::Deleted
        ) {
            return Err(conflict());
        }
        self.change_hosted_record(
            expected,
            HostedPlacementRecord {
                receipt: expected.receipt.clone(),
                state: HostedPlacementState::Deleted,
                draining_deadline: None,
                evicted_at: 0,
            },
        )
    }

    pub fn finish_hosted_eviction(
        &self,
        expected: &HostedPlacementRecord,
        now: u64,
    ) -> Result<HostedPlacementRecord, MetadataError> {
        if !matches!(
            expected.state,
            HostedPlacementState::DeletePending | HostedPlacementState::Evicted
        ) {
            return Err(conflict());
        }
        let evicted_at = if expected.evicted_at > 0 {
            expected.evicted_at
        } else {
            now
        };
        self.change_hosted_record(
            expected,
            HostedPlacementRecord {
                receipt: expected.receipt.clone(),
                state: HostedPlacementState::Evicted,
                draining_deadline: None,
                evicted_at,
            },
        )
    }

    /// Mark a `Committed` hosted placement as `Draining` with a graceful eviction deadline.
    /// Returns `Ok(true)` if the deadline was newly set (idempotent if already draining).
    pub fn mark_hosted_placement_draining(
        &self,
        id: PlacementId,
        deadline: u64,
    ) -> Result<bool, MetadataError> {
        let mut transaction = self.begin_write_critical()?;
        transaction.set_durability(Durability::Immediate)?;
        let mut changed = false;
        {
            let mut table = transaction.open_table(TABLE_HOST_PLACEMENTS)?;
            let existing = table
                .get(id.as_bytes().as_slice())?
                .map(|value| decode_record(value.value(), id))
                .transpose()?;
            if let Some(mut record) = existing
                && record.state == HostedPlacementState::Committed
                && record.draining_deadline.is_none()
            {
                record.draining_deadline = Some(deadline);
                table.insert(id.as_bytes().as_slice(), serialize(&record)?.as_slice())?;
                changed = true;
            }
        }
        transaction.commit()?;
        Ok(changed)
    }

    /// Count currently `Committed` placements marked `Draining` per owner account.
    pub fn draining_hosted_counts_by_owner(
        &self,
    ) -> Result<std::collections::HashMap<AccountId, usize>, MetadataError> {
        let mut counts = std::collections::HashMap::new();
        for record in self.list_hosted_placements()? {
            if record.state == HostedPlacementState::Committed && record.draining_deadline.is_some()
            {
                *counts.entry(record.receipt.owner_account_id).or_insert(0) += 1;
            }
        }
        Ok(counts)
    }

    /// Prune `Evicted` tombstones older than `retention_secs` so `TABLE_HOST_PLACEMENTS`
    /// stays bounded while still serving `RemoteError::Evicted` to returning owners.
    pub fn prune_expired_evicted_placements(
        &self,
        now: u64,
        retention_secs: u64,
    ) -> Result<usize, MetadataError> {
        let records = self.list_hosted_placements()?;
        let expired: Vec<PlacementId> = records
            .into_iter()
            .filter(|r| {
                if r.state != HostedPlacementState::Evicted {
                    return false;
                }
                let anchor = if r.evicted_at > 0 {
                    r.evicted_at
                } else {
                    r.receipt.stored_at
                };
                now.saturating_sub(anchor) >= retention_secs
            })
            .map(|r| r.receipt.placement_id)
            .collect();
        if expired.is_empty() {
            return Ok(0);
        }
        let transaction = self.begin_write_critical()?;
        {
            let mut table = transaction.open_table(TABLE_HOST_PLACEMENTS)?;
            for id in &expired {
                table.remove(id.as_bytes().as_slice())?;
            }
        }
        transaction.commit()?;
        Ok(expired.len())
    }

    fn change_hosted_record(
        &self,
        expected: &HostedPlacementRecord,
        next: HostedPlacementRecord,
    ) -> Result<HostedPlacementRecord, MetadataError> {
        expected.validate()?;
        next.validate()?;
        let id = expected.receipt.placement_id;
        let mut transaction = self.begin_write_critical()?;
        transaction.set_durability(Durability::Immediate)?;
        let mut ledger_delta = None;
        let mut transition: Option<([u8; 32], Option<u64>, Option<u64>)> = None;
        {
            let mut table = transaction.open_table(TABLE_HOST_PLACEMENTS)?;
            let mut bilateral_table =
                transaction.open_table(super::tables::TABLE_BILATERAL_LEDGER)?;
            let existing = table
                .get(id.as_bytes().as_slice())?
                .map(|value| decode_record(value.value(), id))
                .transpose()?
                .ok_or_else(conflict)?;
            if existing != *expected || next.receipt.placement_id != id {
                return Err(conflict());
            }
            if existing.state != HostedPlacementState::Committed
                && next.state == HostedPlacementState::Committed
            {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(next.receipt.stored_at);
                let (_, delta) = super::bilateral::update_bilateral_ledger_in_table_with_delta(
                    &mut bilateral_table,
                    next.receipt.owner_account_id,
                    now,
                    |l| {
                        l.bytes_hosted_for_peer = l
                            .bytes_hosted_for_peer
                            .saturating_add(next.receipt.sealed_size);
                        l.total_bytes_received = l
                            .total_bytes_received
                            .saturating_add(next.receipt.sealed_size);
                    },
                )?;
                ledger_delta = Some(delta);
                transition = Some((
                    *next.receipt.owner_account_id.as_bytes(),
                    None,
                    Some(next.receipt.sealed_size),
                ));
            } else if existing.state == HostedPlacementState::Committed
                && next.state != HostedPlacementState::Committed
            {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(existing.receipt.stored_at);
                let (_, delta) = super::bilateral::update_bilateral_ledger_in_table_with_delta(
                    &mut bilateral_table,
                    existing.receipt.owner_account_id,
                    now,
                    |l| {
                        l.bytes_hosted_for_peer = l
                            .bytes_hosted_for_peer
                            .saturating_sub(existing.receipt.sealed_size);
                    },
                )?;
                ledger_delta = Some(delta);
                transition = Some((
                    *existing.receipt.owner_account_id.as_bytes(),
                    Some(existing.receipt.sealed_size),
                    None,
                ));
            }
            table.insert(id.as_bytes().as_slice(), serialize(&next)?.as_slice())?;
        }
        let commit_token = self.summary_counters.begin_commit();
        transaction.commit()?;
        self.summary_counters
            .finish_commit(commit_token, |counters| {
                if let Some(delta) = ledger_delta {
                    counters.apply_ledger_delta(delta);
                }
                if let Some((owner_bytes, old_sz, new_sz)) = transition {
                    counters.apply_hosted_transition(owner_bytes, old_sz, new_sz);
                }
            });
        Ok(next)
    }

    /// Lists all hosted placement records stored by this node.
    pub fn list_hosted_placements(&self) -> Result<Vec<HostedPlacementRecord>, MetadataError> {
        let transaction = self.db.begin_read()?;
        let table = transaction.open_table(TABLE_HOST_PLACEMENTS)?;
        let mut records = Vec::new();
        for row in table.iter()? {
            let (key, value) = row?;
            let id = PlacementId::from_bytes(
                key.value()
                    .try_into()
                    .map_err(|_| MetadataError::InvalidRecord("invalid placement id".into()))?,
            );
            records.push(decode_record(value.value(), id)?);
        }
        Ok(records)
    }

    /// Removes a hosted placement record from the database (e.g. after expired reservation cleanup).
    pub fn delete_hosted_placement_record(&self, id: PlacementId) -> Result<(), MetadataError> {
        let mut transaction = self.begin_write_critical()?;
        transaction.set_durability(Durability::Immediate)?;
        let removed_committed = {
            let mut table = transaction.open_table(TABLE_HOST_PLACEMENTS)?;
            table
                .remove(id.as_bytes().as_slice())?
                .map(|val| decode_record(val.value(), id))
                .transpose()?
                .filter(|r| r.state == HostedPlacementState::Committed)
                .map(|r| {
                    (
                        *r.receipt.owner_account_id.as_bytes(),
                        r.receipt.sealed_size,
                    )
                })
        };
        let commit_token = self.summary_counters.begin_commit();
        transaction.commit()?;
        self.summary_counters
            .finish_commit(commit_token, |counters| {
                if let Some((owner_bytes, sealed_size)) = removed_committed {
                    counters.apply_hosted_transition(owner_bytes, Some(sealed_size), None);
                }
            });
        Ok(())
    }

    /// Permanent revocations are keyed by account + device. Keep the earliest
    /// signed cutoff so a later announcement cannot authorize a revoked device.
    pub fn persist_device_revocation(
        &self,
        revocation: DeviceRevocation,
    ) -> Result<DeviceRevocation, MetadataError> {
        let key = revocation_key(&revocation)?;
        let mut transaction = self.begin_write_critical()?;
        transaction.set_durability(Durability::Immediate)?;
        let result;
        {
            let mut table = transaction.open_table(TABLE_DEVICE_REVOCATIONS)?;
            let existing = table
                .get(key.as_slice())?
                .map(|value| decode_revocation(key.as_slice(), value.value()))
                .transpose()?;
            if let Some(existing) = existing {
                result = if existing.revoked_at <= revocation.revoked_at {
                    existing
                } else {
                    revocation
                };
            } else {
                if table.len()? >= MAX_HOST_REVOCATIONS as u64 {
                    return Err(MetadataError::RevocationCapacity);
                }
                result = revocation;
            }
            table.insert(key.as_slice(), serialize(&result)?.as_slice())?;
        }
        super::capsule_ops::record_dirty_keys_in_txn(
            &transaction,
            &[super::DirtyRecoveryKey::DeviceRevocation(key)],
        )?;
        transaction.commit()?;
        Ok(result)
    }

    pub fn device_revocations(&self) -> Result<Vec<DeviceRevocation>, MetadataError> {
        let transaction = self.db.begin_read()?;
        let table = transaction.open_table(TABLE_DEVICE_REVOCATIONS)?;
        if table.len()? > MAX_HOST_REVOCATIONS as u64 {
            return Err(MetadataError::InvalidRecord(
                "host revocation capacity exhausted".into(),
            ));
        }
        let mut records = Vec::with_capacity(table.len()? as usize);
        for row in table.iter()? {
            let (key, value) = row?;
            records.push(decode_revocation(key.value(), value.value())?);
        }
        Ok(records)
    }
}

pub(crate) fn revocation_key(revocation: &DeviceRevocation) -> Result<Vec<u8>, MetadataError> {
    if revocation.peer_id.len() > 128 || revocation.signature.len() != 64 {
        return Err(MetadataError::InvalidRecord(
            "invalid device revocation".into(),
        ));
    }
    revocation
        .validate(revocation.account_id)
        .map_err(|_| MetadataError::InvalidRecord("invalid device revocation signature".into()))?;
    let peer: libp2p::PeerId = revocation
        .peer_id
        .parse()
        .map_err(|_| MetadataError::InvalidRecord("invalid revoked device".into()))?;
    let mut key = revocation.account_id.as_bytes().to_vec();
    key.extend_from_slice(&peer.to_bytes());
    Ok(key)
}
fn decode_revocation(key: &[u8], bytes: &[u8]) -> Result<DeviceRevocation, MetadataError> {
    let revocation: DeviceRevocation = deserialize(bytes)?;
    if revocation_key(&revocation)? != key {
        return Err(MetadataError::InvalidRecord(
            "device revocation key mismatch".into(),
        ));
    }
    Ok(revocation)
}

#[cfg(test)]
mod eviction_retention_tests {
    use super::*;
    use crate::identity::IdentityBundle;
    use crate::metadata::{PlacementId, ReceiptBinding, StorageReceipt};

    #[test]
    fn evicted_at_retains_tombstone_for_old_shard_within_90d_window() {
        let db = MetadataDb::open_in_memory(&crate::config::MetadataConfig::default()).unwrap();
        let stored_at = 1_700_000_000u64;
        let owner_m = bip39::Mnemonic::parse(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        )
        .unwrap();
        let host_m = bip39::Mnemonic::parse(
            "legal winner thank year wave sausage worth useful legal winner thank yellow",
        )
        .unwrap();
        let owner = IdentityBundle::from_mnemonic(&owner_m, stored_at).unwrap();
        let host = IdentityBundle::from_mnemonic(&host_m, stored_at).unwrap();
        let pid = PlacementId::random();
        let binding = ReceiptBinding {
            placement_id: pid,
            owner_account_id: owner.account().account_id(),
            storage_recipient_public_key: owner.account().storage_recipient_public(),
            source_size: 4096,
            sealed_size: 4168,
            sealed_root: [10u8; 32],
            sealed_audit_root: [11u8; 32],
            store_fingerprint: [9u8; 32],
        };
        let receipt = StorageReceipt::sign(
            binding,
            stored_at,
            host.certificate(),
            host.device_keypair(),
        )
        .unwrap();
        let prep = db.prepare_hosted_placement(receipt).unwrap();
        let committed = db.commit_hosted_placement(&prep).unwrap();
        let del = db
            .begin_hosted_delete(committed.receipt.placement_id, owner.account().account_id())
            .unwrap()
            .unwrap();
        // Evict the shard 120 days after it was originally stored.
        let evict_now = stored_at + 120 * 86_400;
        let evicted = db.finish_hosted_eviction(&del, evict_now).unwrap();
        assert_eq!(evicted.state, HostedPlacementState::Evicted);
        assert_eq!(evicted.evicted_at, evict_now);

        // Pruning in the same GC cycle (or 89 days later) MUST keep the tombstone alive.
        assert_eq!(
            db.prune_expired_evicted_placements(evict_now, 90 * 86_400)
                .unwrap(),
            0
        );
        assert_eq!(
            db.prune_expired_evicted_placements(evict_now + 89 * 86_400, 90 * 86_400)
                .unwrap(),
            0
        );
        assert!(db.get_hosted_placement(pid).unwrap().is_some());

        // Pruning >= 90 days after eviction removes the tombstone cleanly.
        assert_eq!(
            db.prune_expired_evicted_placements(evict_now + 90 * 86_400, 90 * 86_400)
                .unwrap(),
            1
        );
        assert!(db.get_hosted_placement(pid).unwrap().is_none());
    }

    #[test]
    fn begin_hosted_eviction_marks_evicted_at_while_begin_hosted_delete_clears_it() {
        let db = MetadataDb::open_in_memory(&crate::config::MetadataConfig::default()).unwrap();
        let stored_at = 1_700_000_000u64;
        let owner_m = bip39::Mnemonic::parse(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        )
        .unwrap();
        let host_m = bip39::Mnemonic::parse(
            "legal winner thank year wave sausage worth useful legal winner thank yellow",
        )
        .unwrap();
        let owner = IdentityBundle::from_mnemonic(&owner_m, stored_at).unwrap();
        let host = IdentityBundle::from_mnemonic(&host_m, stored_at).unwrap();

        let make_committed = |pid: PlacementId| {
            let binding = ReceiptBinding {
                placement_id: pid,
                owner_account_id: owner.account().account_id(),
                storage_recipient_public_key: owner.account().storage_recipient_public(),
                source_size: 4096,
                sealed_size: 4168,
                sealed_root: [10u8; 32],
                sealed_audit_root: [11u8; 32],
                store_fingerprint: [9u8; 32],
            };
            let receipt = StorageReceipt::sign(
                binding,
                stored_at,
                host.certificate(),
                host.device_keypair(),
            )
            .unwrap();
            let prep = db.prepare_hosted_placement(receipt).unwrap();
            db.commit_hosted_placement(&prep).unwrap()
        };

        let evict_pid = PlacementId::random();
        make_committed(evict_pid);
        let evict_now = stored_at + 10_000;
        let pending_evict = db
            .begin_hosted_eviction(evict_pid, owner.account().account_id(), evict_now)
            .unwrap()
            .unwrap();
        assert_eq!(pending_evict.state, HostedPlacementState::DeletePending);
        assert_eq!(pending_evict.evicted_at, evict_now);

        let del_pid = PlacementId::random();
        make_committed(del_pid);
        let pending_del = db
            .begin_hosted_delete(del_pid, owner.account().account_id())
            .unwrap()
            .unwrap();
        assert_eq!(pending_del.state, HostedPlacementState::DeletePending);
        assert_eq!(pending_del.evicted_at, 0);

        // An owner delete after eviction transitions cleanly back to Deleted intent (`evicted_at == 0`).
        let finalized_evict = db
            .finish_hosted_eviction(&pending_evict, evict_now)
            .unwrap();
        assert_eq!(finalized_evict.state, HostedPlacementState::Evicted);
        let owner_ack = db
            .begin_hosted_delete(evict_pid, owner.account().account_id())
            .unwrap()
            .unwrap();
        assert_eq!(owner_ack.state, HostedPlacementState::DeletePending);
        assert_eq!(owner_ack.evicted_at, 0);
    }
}
