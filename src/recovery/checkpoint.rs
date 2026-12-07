//! Offline signed-header Recovery Capsule checkpoints for anti-rollback & fork-detecting
//! clean-machine restore.
//!
//! Format: `bkdt-ckpt-v1:<account_id_16_hex>:<sequence>:<capsule_hash_64_hex>`
//!
//! - `account_id_16_hex`: First 8 bytes (64 bits / 16 lowercase hex chars) of `AccountId`.
//! - `sequence`: Strict monotonic `RecoveryCapsuleHeader.sequence` (`> 0`).
//! - `capsule_hash_64_hex`: Unified canonical 32-byte digest (`RecoveryCapsuleHeader::canonical_hash`,
//!   i.e., `SHA-256("backdit/recovery-capsule-hash/v1\0" || header.encode())`) shared identically by
//!   `prev_capsule_hash` chaining and offline `backdit recovery checkpoint`.

use crate::account::AccountId;
use crate::recovery::RecoveryError;
use crate::recovery::capsule::RecoveryCapsuleHeader;

pub const CHECKPOINT_VERSION_PREFIX: &str = "bkdt-ckpt-v1";

/// Compact, human-copyable offline recovery checkpoint pinning a minimum capsule sequence
/// and canonical header digest for clean-machine anti-rollback and single-step fork detection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoveryCheckpoint {
    pub account_id_prefix: [u8; 8],
    pub sequence: u64,
    pub capsule_hash: [u8; 32],
}

impl RecoveryCheckpoint {
    /// Derives an offline checkpoint directly from a signed `RecoveryCapsuleHeader`.
    pub fn from_header(header: &RecoveryCapsuleHeader) -> Result<Self, RecoveryError> {
        Self::from_parts(
            header.owner_account_id,
            header.sequence,
            header.canonical_hash(),
        )
    }

    /// Builds an offline checkpoint from persisted `(account_id, sequence, canonical_hash)`.
    pub fn from_parts(
        account_id: AccountId,
        sequence: u64,
        capsule_hash: [u8; 32],
    ) -> Result<Self, RecoveryError> {
        if sequence == 0 {
            return Err(RecoveryError::InvalidBackup(
                "No Recovery Capsule has been published yet (sequence is 0)".into(),
            ));
        }
        if capsule_hash == [0u8; 32] {
            return Err(RecoveryError::InvalidBackup(
                "Recovery checkpoint capsule hash cannot be all-zero".into(),
            ));
        }
        let mut account_id_prefix = [0u8; 8];
        account_id_prefix.copy_from_slice(&account_id.as_bytes()[..8]);
        Ok(Self {
            account_id_prefix,
            sequence,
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
        if capsule_hash == [0u8; 32] {
            return Err(RecoveryError::InvalidBackup(
                "Invalid recovery checkpoint capsule hash: cannot be all-zero".into(),
            ));
        }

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

    /// Verifies that a discovered signed `RecoveryCapsuleHeader` satisfies the checkpoint floor,
    /// matches `capsule_hash` at `sequence == self.sequence`, rejects genesis resets when
    /// `sequence > self.sequence`, and verifies exact single-step chaining when
    /// `prev_sequence == self.sequence`.
    pub fn verify_restored_header(
        &self,
        header: &RecoveryCapsuleHeader,
    ) -> Result<(), RecoveryError> {
        self.verify_account(header.owner_account_id)?;
        if header.sequence < self.sequence {
            return Err(RecoveryError::StaleSequence(format!(
                "Discovered capsule sequence {} is older than offline checkpoint sequence {}",
                header.sequence, self.sequence
            )));
        }
        if header.sequence == self.sequence {
            let actual_hash = header.canonical_hash();
            if actual_hash != self.capsule_hash {
                return Err(RecoveryError::InvalidBackup(format!(
                    "Conflicting capsule equivocation at checkpoint sequence {}: expected hash {}, got {}",
                    self.sequence,
                    hex::encode(self.capsule_hash),
                    hex::encode(actual_hash),
                )));
            }
            return Ok(());
        }

        // header.sequence > self.sequence
        if header.prev_sequence == 0 {
            return Err(RecoveryError::InvalidBackup(format!(
                "Refusing genesis capsule reset (prev_sequence == 0) at sequence {} after existing checkpoint sequence {}",
                header.sequence, self.sequence
            )));
        }
        if header.prev_sequence == self.sequence && header.prev_capsule_hash != self.capsule_hash {
            return Err(RecoveryError::InvalidBackup(format!(
                "Single-step fork detected at sequence {} (prev_sequence == {}): expected prev_capsule_hash {}, got {}",
                header.sequence,
                self.sequence,
                hex::encode(self.capsule_hash),
                hex::encode(header.prev_capsule_hash),
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::AccountKeys;
    use crate::recovery::capsule::{
        CAPSULE_MAGIC, CAPSULE_SUBTYPE_ROOT, CAPSULE_VERSION, compute_capsule_locator,
    };

    fn test_keys(seed: u8) -> AccountKeys {
        let mnemonic = bip39::Mnemonic::from_entropy(&[seed; 32]).unwrap();
        AccountKeys::from_mnemonic(&mnemonic).unwrap()
    }

    fn signed_header(
        account: &AccountKeys,
        sequence: u64,
        created_at: u64,
        prev_sequence: u64,
        prev_capsule_hash: [u8; 32],
        ct_hash_byte: u8,
    ) -> RecoveryCapsuleHeader {
        let mut h = RecoveryCapsuleHeader {
            magic: CAPSULE_MAGIC,
            version: CAPSULE_VERSION,
            subtype: CAPSULE_SUBTYPE_ROOT,
            owner_account_id: account.account_id(),
            locator: compute_capsule_locator(account),
            sequence,
            created_at,
            prev_sequence,
            prev_capsule_hash,
            nonce: [7u8; 24],
            ciphertext_len: 128,
            ciphertext_hash: [ct_hash_byte; 32],
            signature: [0u8; 64],
        };
        let sig = account.sign(&h.signing_message()).unwrap();
        h.signature.copy_from_slice(&sig);
        h
    }

    #[test]
    fn checkpoint_roundtrip_and_chain_verification_rules() {
        let acct = test_keys(0x11);
        let other = test_keys(0x22);

        // sequence == 0 is rejected cleanly.
        assert!(RecoveryCheckpoint::from_parts(acct.account_id(), 0, [1u8; 32]).is_err());

        let h1 = signed_header(&acct, 1_750_000_000_000, 1_750_000_000, 0, [0u8; 32], 1);
        let ckpt = RecoveryCheckpoint::from_header(&h1).unwrap();
        let encoded = ckpt.encode();
        let expected_prefix = format!(
            "bkdt-ckpt-v1:{}:1750000000000:",
            hex::encode(&acct.account_id().as_bytes()[..8])
        );
        assert!(encoded.starts_with(&expected_prefix));

        let parsed = RecoveryCheckpoint::parse(&encoded).unwrap();
        assert_eq!(parsed, ckpt);

        // Account validation fails fast on mismatch.
        assert!(parsed.verify_account(acct.account_id()).is_ok());
        assert!(parsed.verify_account(other.account_id()).is_err());

        // 1. Exact match at seq == checkpoint.sequence passes.
        assert!(parsed.verify_restored_header(&h1).is_ok());

        // 2. Conflicting same-sequence equivocation is rejected.
        let h1_fork = signed_header(&acct, 1_750_000_000_000, 1_750_000_000, 0, [0u8; 32], 2);
        assert!(matches!(
            parsed.verify_restored_header(&h1_fork),
            Err(RecoveryError::InvalidBackup(_))
        ));

        // 3. Rollback (older sequence) is rejected.
        let h0 = signed_header(&acct, 1_749_999_999_000, 1_749_999_999, 0, [0u8; 32], 3);
        assert!(matches!(
            parsed.verify_restored_header(&h0),
            Err(RecoveryError::StaleSequence(_))
        ));

        // 4. Valid single-step chain successor (prev_sequence == checkpoint.sequence, matching hash) passes.
        let h2_valid = signed_header(
            &acct,
            1_750_000_005_000,
            1_750_000_005,
            h1.sequence,
            h1.canonical_hash(),
            4,
        );
        assert!(parsed.verify_restored_header(&h2_valid).is_ok());

        // 5. Single-step fork (prev_sequence == checkpoint.sequence, mismatched prev_capsule_hash) is rejected.
        let h2_fork = signed_header(
            &acct,
            1_750_000_005_000,
            1_750_000_005,
            h1.sequence,
            [0xEE; 32],
            5,
        );
        assert!(matches!(
            parsed.verify_restored_header(&h2_fork),
            Err(RecoveryError::InvalidBackup(_))
        ));

        // 6. Genesis reset (seq > checkpoint.sequence && prev_sequence == 0) is rejected.
        let h2_genesis_reset =
            signed_header(&acct, 1_750_000_005_000, 1_750_000_005, 0, [0u8; 32], 6);
        assert!(matches!(
            parsed.verify_restored_header(&h2_genesis_reset),
            Err(RecoveryError::InvalidBackup(_))
        ));
    }

    #[test]
    fn checkpoint_parse_rejects_malformed_inputs() {
        assert!(RecoveryCheckpoint::parse("bad").is_err());
        assert!(RecoveryCheckpoint::parse("bkdt-ckpt-v2:abababababababab:10:00").is_err());
        assert!(
            RecoveryCheckpoint::parse(&format!("bkdt-ckpt-v1:abab:10:{}", "11".repeat(32)))
                .is_err()
        );
        assert!(
            RecoveryCheckpoint::parse(&format!(
                "bkdt-ckpt-v1:abababababababab:0:{}",
                "11".repeat(32)
            ))
            .is_err()
        );
        assert!(
            RecoveryCheckpoint::parse(&format!(
                "bkdt-ckpt-v1:abababababababab:10:{}",
                "00".repeat(32)
            ))
            .is_err()
        );
        assert!(RecoveryCheckpoint::parse("bkdt-ckpt-v1:abababababababab:10:deadbeef").is_err());
    }
}
