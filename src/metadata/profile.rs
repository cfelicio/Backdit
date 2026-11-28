//! Immutable transform choices: reception chunking is a separate API contract.
use super::MetadataError;
use serde::{Deserialize, Serialize};

pub const DEFAULT_STRIPE_MIB: u32 = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StripeProfile {
    pub version: u16,
    pub stripe_bytes: u32,
    pub data_shards: u8,
    pub parity_shards: u8,
}
impl Default for StripeProfile {
    fn default() -> Self {
        Self {
            version: 1,
            stripe_bytes: DEFAULT_STRIPE_MIB * 1024 * 1024,
            data_shards: 8,
            parity_shards: 6,
        }
    }
}
impl StripeProfile {
    pub fn new(stripe_mib: u32) -> Result<Self, MetadataError> {
        let profile = Self {
            version: 1,
            stripe_bytes: stripe_mib.checked_mul(1024 * 1024).ok_or_else(invalid)?,
            data_shards: 8,
            parity_shards: 6,
        };
        profile.validate()?;
        Ok(profile)
    }
    pub fn validate(self) -> Result<(), MetadataError> {
        if self.version != 1
            || ![16 * 1024 * 1024, 32 * 1024 * 1024, 64 * 1024 * 1024].contains(&self.stripe_bytes)
            || self.data_shards != crate::config::ERASURE_K as u8
            || self.parity_shards != crate::config::ERASURE_M as u8
        {
            return Err(invalid());
        }
        Ok(())
    }
    pub fn stripe_count(self, size: u64) -> Result<u32, MetadataError> {
        self.validate()?;
        let count = size.div_ceil(self.stripe_bytes as u64);
        // Existing hash indexes contain a u32 shard offset, not a stripe offset.
        if count > u32::MAX as u64 / crate::config::TOTAL_SHARDS as u64 {
            return Err(invalid());
        }
        Ok(count as u32)
    }
    pub fn stripe_length(self, size: u64, index: u32) -> Result<usize, MetadataError> {
        if index >= self.stripe_count(size)? {
            return Err(invalid());
        }
        Ok((size - index as u64 * self.stripe_bytes as u64).min(self.stripe_bytes as u64) as usize)
    }
}
fn invalid() -> MetadataError {
    MetadataError::InvalidRecord("unsupported stripe profile or stripe bounds".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn persisted_profile_checks_run_after_checksum_verification() {
        use super::super::envelope::{deserialize, serialize};
        use sha2::{Digest, Sha256};
        let mut manifest = super::super::FileManifest {
            storage: crate::metadata::FileStorage::Direct,
            profile: StripeProfile::default(),
            id: uuid::Uuid::new_v4(),
            name: "profile.bin".into(),
            size: 1,
            content_hash: [0; 32],
            nonce: [1; 24],
            merkle_root: [2; 32],
            created_at: 0,
            expires_at: None,
        };
        let encoded = serialize(&manifest).unwrap();
        assert_eq!(
            deserialize::<super::super::FileManifest>(&encoded)
                .unwrap()
                .profile,
            manifest.profile
        );
        manifest.profile.stripe_bytes = 0;
        assert!(serialize(&manifest).is_err());
        let mut malformed = encoded.clone();
        // Profile is the first fixed-width field in the new manifest record.
        malformed[54..58].copy_from_slice(&0u32.to_le_bytes());
        let checksum = Sha256::digest(&malformed[48..]);
        malformed[16..48].copy_from_slice(&checksum);
        assert!(deserialize::<super::super::FileManifest>(&malformed).is_err());
        let mut old_kind = encoded;
        old_kind[10..12].copy_from_slice(&1u16.to_be_bytes());
        assert!(deserialize::<super::super::FileManifest>(&old_kind).is_err());
    }
    #[test]
    fn profile_rejects_unsupported_layouts_and_bounds_partial_stripes() {
        for mib in [16, 32, 64] {
            let profile = StripeProfile::new(mib).unwrap();
            let size = profile.stripe_bytes as u64 + 37;
            assert_eq!(profile.stripe_count(size).unwrap(), 2);
            assert_eq!(profile.stripe_length(size, 1).unwrap(), 37);
            assert!(profile.stripe_length(size, 2).is_err());
            assert_eq!(profile.stripe_count(0).unwrap(), 0);
            assert!(profile.stripe_count(u64::MAX).is_err());
            let mut altered = profile;
            altered.parity_shards = 5;
            assert!(altered.validate().is_err());
            altered = profile;
            altered.version = 2;
            assert!(altered.validate().is_err());
            altered = profile;
            altered.stripe_bytes = 0;
            assert!(altered.stripe_count(size).is_err());
        }
        assert!(StripeProfile::new(1).is_err());
        assert!(StripeProfile::new(u32::MAX).is_err());
        assert_eq!(
            StripeProfile::default().stripe_count(1 << 40).unwrap() as u64 * 14,
            229_376
        );
    }
}
