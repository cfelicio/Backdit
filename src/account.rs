//! Stable account keys. Device/network identities are deliberately independent.

use bip39::Mnemonic;
use hkdf::Hkdf;
use libp2p::identity::{Keypair, ed25519};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::identity::IdentityError;

const KEY_COUNT: usize = 5;
const KEY_SIZE: usize = 32;
pub(crate) const MATERIAL_SIZE: usize = KEY_COUNT * KEY_SIZE;
const KDF_SALT: &[u8] = b"backdit/key-hierarchy";
const DOMAINS: [&[u8]; KEY_COUNT] = [
    b"backdit/account-signing",
    b"backdit/file-root",
    b"backdit/storage-recipient",
    b"backdit/recovery",
    b"backdit/locator",
];

/// An account is identified by its raw Ed25519 public key, never by a device PeerId.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct AccountId([u8; 32]);

impl AccountId {
    pub fn from_public_key(bytes: [u8; 32]) -> Result<Self, IdentityError> {
        if !crate::signatures::is_strong_public_key(&bytes) {
            return Err(IdentityError::InvalidAccountKey);
        }
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl<'de> Deserialize<'de> for AccountId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = <[u8; 32]>::deserialize(deserializer)?;
        Self::from_public_key(bytes).map_err(serde::de::Error::custom)
    }
}

impl std::fmt::Display for AccountId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

/// Five independently expanded keys; no secret-bearing Debug or general serialization.
#[derive(Clone)]
pub struct AccountKeys {
    material: Zeroizing<[u8; MATERIAL_SIZE]>,
}

impl AccountKeys {
    /// BIP39's empty-passphrase seed is the account root. HKDF-SHA256 contexts are
    /// frozen protocol inputs: changes require a new key hierarchy version.
    pub fn from_mnemonic(mnemonic: &Mnemonic) -> Result<Self, IdentityError> {
        let seed = Zeroizing::new(mnemonic.to_seed(""));
        let hkdf = Hkdf::<Sha256>::new(Some(KDF_SALT), seed.as_ref());
        let mut material = Zeroizing::new([0; MATERIAL_SIZE]);
        for (index, domain) in DOMAINS.iter().enumerate() {
            hkdf.expand(
                domain,
                &mut material[index * KEY_SIZE..(index + 1) * KEY_SIZE],
            )
            .map_err(|_| IdentityError::DerivationError)?;
        }
        Ok(Self { material })
    }

    pub(crate) fn from_material(bytes: &[u8]) -> Result<Self, IdentityError> {
        if bytes.len() != MATERIAL_SIZE {
            return Err(IdentityError::InvalidBundle);
        }
        let mut material = Zeroizing::new([0; MATERIAL_SIZE]);
        material.copy_from_slice(bytes);
        Ok(Self { material })
    }

    pub(crate) fn material(&self) -> &[u8] {
        self.material.as_ref()
    }

    fn key(&self, index: usize) -> Zeroizing<[u8; 32]> {
        let mut key = Zeroizing::new([0; 32]);
        key.copy_from_slice(&self.material[index * KEY_SIZE..(index + 1) * KEY_SIZE]);
        key
    }

    fn ed25519_keypair(&self) -> ed25519::Keypair {
        let mut secret = self.key(0);
        // INVARIANT: `self.key(0)` returns a fixed-size `[u8; 32]` (`KEY_SIZE == 32`);
        // `ed25519::SecretKey::try_from_bytes` only fails when slice length != 32.
        // Passing mutable bytes also lets libp2p erase its input after importing the seed.
        #[allow(clippy::expect_used)]
        let secret = ed25519::SecretKey::try_from_bytes(&mut *secret)
            .expect("fixed-length Ed25519 secret seed");
        ed25519::Keypair::from(secret)
    }

    pub fn signing_keypair(&self) -> Keypair {
        Keypair::from(self.ed25519_keypair())
    }

    pub fn account_public_key(&self) -> [u8; 32] {
        self.ed25519_keypair().public().to_bytes()
    }

    pub fn account_id(&self) -> AccountId {
        AccountId(self.account_public_key())
    }
    pub fn file_root(&self) -> Zeroizing<[u8; 32]> {
        self.key(1)
    }
    pub fn storage_recipient_secret(&self) -> Zeroizing<[u8; 32]> {
        self.key(2)
    }
    pub fn recovery_key(&self) -> Zeroizing<[u8; 32]> {
        self.key(3)
    }
    pub fn locator_key(&self) -> Zeroizing<[u8; 32]> {
        self.key(4)
    }

    pub fn storage_recipient_public(&self) -> [u8; 32] {
        let secret = x25519_dalek::StaticSecret::from(*self.storage_recipient_secret());
        x25519_dalek::PublicKey::from(&secret).to_bytes()
    }

    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, IdentityError> {
        self.signing_keypair()
            .sign(message)
            .map_err(|_| IdentityError::SigningError)
    }

    pub fn verify(account: AccountId, message: &[u8], signature: &[u8]) -> bool {
        crate::signatures::verify_ed25519(account.as_bytes(), message, signature)
    }
}

impl std::fmt::Debug for AccountKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountKeys")
            .field("account_id", &self.account_id().to_string())
            .field("material", &"[REDACTED]")
            .finish()
    }
}

/// Economy fields are intentionally absent until the GiB-time accounting phase.
/// Persisted history belongs to an account even when its devices are replaced.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountReputation {
    pub account_id: AccountId,
    pub banned: bool,
    pub protocol_violations: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::parse_mnemonic;

    fn fixture() -> Mnemonic {
        parse_mnemonic(&format!("{}art", "abandon ".repeat(23))).unwrap()
    }

    #[test]
    fn untrusted_identity_point_cannot_forge_account_signatures() {
        let mut identity_point = [0; 32];
        identity_point[0] = 1;
        let mut forged_signature = [0; 64];
        forged_signature[0] = 1;
        // R = identity, S = zero with A = identity has no signing secret.
        assert!(!AccountKeys::verify(
            AccountId(identity_point),
            b"arbitrary account authorization",
            &forged_signature,
        ));
        assert!(AccountId::from_public_key(identity_point).is_err());
        assert!(
            serde_json::from_str::<AccountId>(&serde_json::to_string(&identity_point).unwrap())
                .is_err()
        );
        let mut alternate_identity = [0xff; 32];
        alternate_identity[0] = 0xee;
        alternate_identity[31] = 0x7f;
        assert!(AccountId::from_public_key(alternate_identity).is_err());
    }

    #[test]
    fn key_hierarchy_matches_independent_rfc5869_fixture() {
        // Independently generated with Python hashlib PBKDF2-HMAC-SHA512 and
        // RFC5869 HMAC-SHA256 extract/expand from the public BIP39 fixture.
        let account = AccountKeys::from_mnemonic(&fixture()).unwrap();
        let expected = [
            "1ee23de1644ae892b0aefbf757c80dfb275390353d960df8dfdbe152400c0a85",
            "da0009c76321acf37b548d5a3401d76722f7c29d29992a27d44d1363643a3801",
            "60ab4e3425f6c076915d9d0db062ed4f638737d14692ab7fe904c6be2ba7b652",
            "6a6dd11f923313dc1de1c4672626295b23fb844e7150a1fa115db1bca86dba83",
            "20b2b3cd19dff078533770f1a23f5e53fa27215e4ad1ab3211b46b69e1dfa4be",
        ];
        for (index, expected) in expected.iter().enumerate() {
            assert_eq!(hex::encode(*account.key(index)), *expected);
        }
    }

    #[test]
    fn account_keys_restore_and_domains_are_distinct() {
        let a = AccountKeys::from_mnemonic(&fixture()).unwrap();
        let b = AccountKeys::from_mnemonic(&fixture()).unwrap();
        assert_eq!(a.material(), b.material());
        assert_eq!(a.account_id(), b.account_id());
        assert_eq!(a.storage_recipient_public(), b.storage_recipient_public());
        for left in 0..KEY_COUNT {
            for right in left + 1..KEY_COUNT {
                assert_ne!(*a.key(left), *a.key(right));
            }
        }
        let signature = a.sign(b"account fixture").unwrap();
        assert!(AccountKeys::verify(
            b.account_id(),
            b"account fixture",
            &signature
        ));
        assert!(!AccountKeys::verify(
            b.account_id(),
            b"altered fixture",
            &signature
        ));
    }

    #[test]
    fn test_account_keys_debug_redacts_secrets() {
        let account = AccountKeys::from_mnemonic(&fixture()).unwrap();
        let debug_str = format!("{:?}", account);
        assert!(
            debug_str.contains("[REDACTED]"),
            "Debug output must redact key material"
        );
        assert!(debug_str.contains(&account.account_id().to_string()));
        assert!(
            !debug_str.contains(&hex::encode(*account.key(0))),
            "Debug must not leak raw keys"
        );
    }
}
