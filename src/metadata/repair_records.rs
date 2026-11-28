//! Receipt-bound observations and durable, physically coalesced repair work.
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::repair_policy::{RepairCondition, RepairKey, StripeRepairState};
use super::{MetadataError, PlacementRecord, PlacementState};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum ProbeOutcome {
    VerifiedAudit,
    VerifiedGet,
    Unavailable,
    InvalidData,
    Unknown,
}

/// The complete original row binds a result to its receipt and source. Route
/// changes during a sweep conservatively require another assessment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PlacementObservation {
    pub placement: PlacementRecord,
    pub outcome: ProbeOutcome,
    pub observed_at: u64,
}
impl PlacementObservation {
    pub(crate) fn validate(&self) -> Result<(), MetadataError> {
        self.placement.validate()?;
        if self.placement.state != PlacementState::Committed
            || self.placement.shard_index >= 14
            || self.placement.chunk_index > u32::MAX as u64
            || self.placement.file_id.is_nil()
            || self.placement.file_version_id.is_nil()
            || self.observed_at < self.placement.updated_at
        {
            return Err(invalid("invalid repair observation binding"));
        }
        Ok(())
    }
}

/// One queue row per physical stripe, shared by automatic and manual requests.
/// Replacement plans will be attached transactionally before any remote Store.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PersistedRepairJob {
    pub key: RepairKey,
    pub revision: u64,
    pub created_at: u64,
    pub updated_at: u64,
    pub manual_requested: bool,
    pub condition: RepairCondition,
    pub due_at: u64,
}

/// Fencing is independent of harmless queue revisions. Expiry is a retry time,
/// never proof that the old producer has released its physical-file admission.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RepairClaim {
    pub key: RepairKey,
    pub run: Uuid,
    pub admission: Uuid,
    pub token: Uuid,
    pub revision: u64,
    pub claimed_at: u64,
    pub updated_at: u64,
    pub lease_until: u64,
}
impl RepairClaim {
    pub(crate) fn validate(&self) -> Result<(), MetadataError> {
        parse_key(&key_bytes(self.key))?;
        if self.run.is_nil()
            || self.admission.is_nil()
            || self.token.is_nil()
            || self.updated_at < self.claimed_at
            || self.lease_until < self.updated_at
        {
            return Err(invalid("invalid repair claim"));
        }
        Ok(())
    }
}
impl PersistedRepairJob {
    pub(crate) fn validate(&self) -> Result<(), MetadataError> {
        if self.key.file.is_nil() || self.key.version.is_nil() || self.updated_at < self.created_at
        {
            return Err(invalid("invalid repair job"));
        }
        Ok(())
    }
    pub(crate) fn advance(&mut self, now: u64) -> Result<(), MetadataError> {
        if now < self.updated_at {
            return Err(invalid("repair queue clock regressed"));
        }
        self.revision = self
            .revision
            .checked_add(1)
            .ok_or_else(|| invalid("repair job revision exhausted"))?;
        self.updated_at = now;
        Ok(())
    }
}

pub(crate) fn state_error(error: super::repair_policy::PolicyError) -> MetadataError {
    invalid(&format!("repair policy rejected state: {error:?}"))
}
pub(crate) fn invalid(message: &str) -> MetadataError {
    MetadataError::InvalidRecord(message.into())
}
pub(crate) fn key_bytes(key: RepairKey) -> [u8; 36] {
    let mut bytes = [0; 36];
    bytes[..16].copy_from_slice(key.file.as_bytes());
    bytes[16..32].copy_from_slice(key.version.as_bytes());
    bytes[32..].copy_from_slice(&key.stripe.to_be_bytes());
    bytes
}
pub(crate) fn parse_key(bytes: &[u8]) -> Result<RepairKey, MetadataError> {
    if bytes.len() != 36 {
        return Err(invalid("invalid repair key length"));
    }
    let stripe = crate::common::bytes::read_u32_be(bytes, 32)
        .ok_or_else(|| invalid("invalid repair stripe bytes"))?;
    let key = RepairKey {
        file: Uuid::from_slice(&bytes[..16]).map_err(|_| invalid("invalid repair file"))?,
        version: Uuid::from_slice(&bytes[16..32]).map_err(|_| invalid("invalid repair version"))?,
        stripe,
    };
    if key.file.is_nil() || key.version.is_nil() {
        return Err(invalid("invalid repair identity"));
    }
    Ok(key)
}
pub(crate) fn due_key(job: &PersistedRepairJob) -> [u8; 45] {
    let mut bytes = [0; 45];
    bytes[0] = job.condition.priority();
    bytes[1..9].copy_from_slice(&job.due_at.to_be_bytes());
    bytes[9..].copy_from_slice(&key_bytes(job.key));
    bytes
}

impl super::envelope::Record for PlacementObservation {
    const KIND: u16 = 31;
    fn validate(&self) -> Result<(), MetadataError> {
        self.validate()
    }
}
impl super::envelope::Record for StripeRepairState {
    const KIND: u16 = 32;
    fn validate(&self) -> Result<(), MetadataError> {
        self.validate().map_err(state_error)
    }
}
impl super::envelope::Record for PersistedRepairJob {
    const KIND: u16 = 33;
    fn validate(&self) -> Result<(), MetadataError> {
        self.validate()
    }
}
impl super::envelope::Record for RepairClaim {
    const KIND: u16 = 34;
    fn validate(&self) -> Result<(), MetadataError> {
        self.validate()
    }
}
