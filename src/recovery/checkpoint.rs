//! Offline signed-root Recovery Capsule checkpoints for anti-rollback clean-machine restore.
//!
//! Format: `bkdt-ckpt-v1:<account_id_16_hex>:<sequence>:<capsule_hash_64_hex>`
//!
//! - `account_id_16_hex`: First 8 bytes (64 bits / 16 lowercase hex chars) of `AccountId`.
//! - `sequence`: Strict monotonic `RecoveryRootBody.sequence` (`> 0`).
//! - `capsule_hash_64_hex`: Domain-separated SHA-256 of the canonical `postcard`-encoded
//!   `RecoveryRootBody` (`backdit/recovery-checkpoint/v1\0 || postcard(root_body)`), which is
//!   identically computable from both the publishing node's `LocalRecoveryState.published_root`
//!   and the restoring node's unsealed `RecoveryRootBody` with zero `metadata.redb` schema change.

use sha2::{Digest, Sha256};

use crate::account::AccountId;
use crate::recovery::RecoveryError;
use crate::recovery::segment::RecoveryRootBody;

pub const CHECKPOINT_VERSION_PREFIX: &str = "bkdt-ckpt-v1";
const CHECKPOINT_HASH_DOMAIN: &[u8] = b"backdit/recovery-checkpoint/v1\0";

/// Compact, human-copyable offline recovery checkpoint pinning a minimum capsule sequence
/// and canonical root-body digest for clean-machine anti-rollback verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoveryCheckpoint {
    pub account_id_prefix: [u8; 8],
    pub sequence: u64,
    pub capsule_hash: [u8; 32],
}

/// Computes the canonical domain-separated SHA-256 digest of a `RecoveryRootBody`.
pub fn compute_root_body_checkpoint_hash(
    root: &RecoveryRootBody,
) -> Result<[u8; 32], RecoveryError> {
    let encoded = postcard::to_allocvec(root)
        .map_err(|e| RecoveryError::SerializationError(format!("checkpoint encode: {e}")))?;
    let mut hasher = Sha256::new();
    hasher.update(CHECKPOINT_HASH_DOMAIN);
    hasher.update(&encoded);
    Ok(hasher.finalize().into())
}

impl RecoveryCheckpoint {
    /// Derives an offline checkpoint from an account ID and its published `RecoveryRootBody`.
    pub fn from_root_body(
        account_id: AccountId,
        root: &RecoveryRootBody,
    ) -> Result<Self, RecoveryError> {
        if root.sequence == 0 {
            return Err(RecoveryError::InvalidBackup(
                "No Recovery Capsule has been published yet (sequence is 0)".into(),
            ));
        }
        let mut account_id_prefix = [0u8; 8];
        account_id_prefix.copy_from_slice(&account_id.as_bytes()[..8]);
        let capsule_hash = compute_root_body_checkpoint_hash(root)?;
        Ok(Self {
            account_id_prefix,
            sequence: root.sequence,
            capsule_hash,
        })
    }

    /// Encodes the checkpoint into the canonical string form:
    /// `bkdt-ckpt-v1:<16-hex-account-prefix>:<sequence>:<64-hex-sha256>`.
    pub fn encode(&self) -> String {
        format!(
            "{}:{}:{}:{}",
            CHECKPOINT_VERSION_PREFIX,
            hex::encode(self.account_id_prefix),
            self.sequence,
            hex::encode(self.capsule_hash),
        )
    }

    /// Parses and strictly validates a checkpoint string.
    pub fn parse(input: &str) -> Result<Self, RecoveryError> {
        let trimmed = input.trim();
        let parts: Vec<&str> = trimmed.split(':').collect();
        if parts.len() != 4 || parts[0] != CHECKPOINT_VERSION_PREFIX {
            return Err(RecoveryError::InvalidBackup(format!(
                "Invalid recovery checkpoint format (expected `{CHECKPOINT_VERSION_PREFIX}:<account_prefix>:<sequence>:<capsule_hash>`)"
            )));
        }

        if parts[1].len() != 16 {
            return Err(RecoveryError::InvalidBackup(
                "Invalid recovery checkpoint account prefix: expected 16 hex characters".into(),
            ));
        }
        let prefix_bytes = hex::decode(parts[1]).map_err(|_| {
            RecoveryError::InvalidBackup(
                "Invalid recovery checkpoint account prefix: invalid hex".into(),
            )
        })?;
        let mut account_id_prefix = [0u8; 8];
        account_id_prefix.copy_from_slice(&prefix_bytes);

        let sequence = parts[2].parse::<u64>().map_err(|_| {
            RecoveryError::InvalidBackup(
                "Invalid recovery checkpoint sequence: expected positive integer".into(),
            )
        })?;
        if sequence == 0 {
            return Err(RecoveryError::InvalidBackup(
                "Invalid recovery checkpoint sequence: must be > 0".into(),
            ));
        }

        if parts[3].len() != 64 {
            return Err(RecoveryError::InvalidBackup(
                "Invalid recovery checkpoint capsule hash: expected 64 hex characters".into(),
            ));
        }
        let hash_bytes = hex::decode(parts[3]).map_err(|_| {
            RecoveryError::InvalidBackup(
                "Invalid recovery checkpoint capsule hash: invalid hex".into(),
            )
        })?;
        let mut capsule_hash = [0u8; 32];
        capsule_hash.copy_from_slice(&hash_bytes);

        Ok(Self {
            account_id_prefix,
            sequence,
            capsule_hash,
        })
    }

    /// Fails fast if the checkpoint's account prefix does not match `account_id`.
    pub fn verify_account(&self, account_id: AccountId) -> Result<(), RecoveryError> {
        if account_id.as_bytes()[..8] != self.account_id_prefix {
            return Err(RecoveryError::InvalidBackup(format!(
                "Recovery checkpoint account mismatch: checkpoint is for account {}, but mnemonic derives account {}",
                hex::encode(self.account_id_prefix),
                hex::encode(&account_id.as_bytes()[..8]),
            )));
        }
        Ok(())
    }

    /// Verifies that an unsealed `RecoveryRootBody` satisfies the checkpoint floor and,
    /// when `root.sequence == self.sequence`, matches the exact committed `capsule_hash`.
    pub fn verify_restored_root(&self, root: &RecoveryRootBody) -> Result<(), RecoveryError> {
        if root.sequence < self.sequence {
            return Err(RecoveryError::StaleSequence(format!(
                "Discovered capsule sequence {} is older than offline checkpoint sequence {}",
                root.sequence, self.sequence
            )));
        }
        if root.sequence == self.sequence {
            let actual_hash = compute_root_body_checkpoint_hash(root)?;
            if actual_hash != self.capsule_hash {
                return Err(RecoveryError::InvalidBackup(format!(
                    "Conflicting capsule equivocation at checkpoint sequence {}: expected hash {}, got {}",
                    self.sequence,
                    hex::encode(self.capsule_hash),
                    hex::encode(actual_hash),
                )));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recovery::segment::RecoveryRootBody;

    fn test_account(seed: u8) -> AccountId {
        let pk = ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
            .verifying_key()
            .to_bytes();
        AccountId::from_public_key(pk).unwrap()
    }

    fn sample_root(account_id: AccountId, sequence: u64, timestamp: u64) -> RecoveryRootBody {
        RecoveryRootBody {
            format_version: 1,
            account_id,
            sequence,
            timestamp,
            segments: Vec::new(),
            host_directory: Vec::new(),
        }
    }

    #[test]
    fn checkpoint_roundtrip_and_verification_rules() {
        let acct = test_account(0xAB);
        let other_acct = test_account(0xCD);

        // sequence == 0 is rejected cleanly.
        assert!(RecoveryCheckpoint::from_root_body(acct, &sample_root(acct, 0, 100)).is_err());

        let root_v10 = sample_root(acct, 10, 1_750_000_000);
        let ckpt = RecoveryCheckpoint::from_root_body(acct, &root_v10).unwrap();
        let encoded = ckpt.encode();
        let expected_prefix = format!("bkdt-ckpt-v1:{}:10:", hex::encode(&acct.as_bytes()[..8]));
        assert!(encoded.starts_with(&expected_prefix));

        let parsed = RecoveryCheckpoint::parse(&encoded).unwrap();
        assert_eq!(parsed, ckpt);

        // Account validation fails fast on mismatch.
        assert!(parsed.verify_account(acct).is_ok());
        assert!(parsed.verify_account(other_acct).is_err());

        // Equal sequence + matching hash passes.
        assert!(parsed.verify_restored_root(&root_v10).is_ok());

        // Strictly newer sequence passes.
        let root_v11 = sample_root(acct, 11, 1_750_000_100);
        assert!(parsed.verify_restored_root(&root_v11).is_ok());

        // Rollback (older sequence) is rejected.
        let root_v9 = sample_root(acct, 9, 1_749_999_900);
        assert!(matches!(
            parsed.verify_restored_root(&root_v9),
            Err(RecoveryError::StaleSequence(_))
        ));

        // Same-sequence equivocation (different body/timestamp -> different hash) is rejected.
        let conflicting_v10 = sample_root(acct, 10, 1_750_000_999);
        assert!(matches!(
            parsed.verify_restored_root(&conflicting_v10),
            Err(RecoveryError::InvalidBackup(_))
        ));
    }

    #[test]
    fn checkpoint_parse_rejects_malformed_inputs() {
        assert!(RecoveryCheckpoint::parse("bad").is_err());
        assert!(RecoveryCheckpoint::parse("bkdt-ckpt-v2:abababababababab:10:00").is_err());
        assert!(
            RecoveryCheckpoint::parse(&format!("bkdt-ckpt-v1:abab:10:{}", "00".repeat(32)))
                .is_err()
        );
        assert!(
            RecoveryCheckpoint::parse(&format!(
                "bkdt-ckpt-v1:abababababababab:0:{}",
                "00".repeat(32)
            ))
            .is_err()
        );
        assert!(RecoveryCheckpoint::parse("bkdt-ckpt-v1:abababababababab:10:deadbeef").is_err());
    }
}
