//! Account-signed authorization for independent, random network devices.

use crate::{
    account::{AccountId, AccountKeys},
    identity::IdentityError,
};
use libp2p::{
    PeerId,
    identity::{Keypair, ed25519},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const CERTIFICATE_VERSION: u16 = 1;
pub const DEFAULT_CERTIFICATE_LIFETIME: u64 = 365 * 24 * 60 * 60;
const CERTIFICATE_DOMAIN: &[u8] = b"backdit/device-certificate";
const REVOCATION_DOMAIN: &[u8] = b"backdit/device-revocation";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceCertificate {
    pub version: u16,
    pub account_id: AccountId,
    pub device_public_key: [u8; 32],
    pub peer_id: String,
    pub storage_recipient_public_key: [u8; 32],
    pub serial: [u8; 16],
    pub issued_at: u64,
    pub expires_at: u64,
    pub signature: Vec<u8>,
}

impl DeviceCertificate {
    pub fn issue(account: &AccountKeys, device: &Keypair, now: u64) -> Result<Self, IdentityError> {
        let public = device
            .public()
            .try_into_ed25519()
            .map_err(|_| IdentityError::InvalidDeviceKey)?;
        let mut certificate = Self {
            version: CERTIFICATE_VERSION,
            account_id: account.account_id(),
            device_public_key: public.to_bytes(),
            peer_id: device.public().to_peer_id().to_string(),
            storage_recipient_public_key: account.storage_recipient_public(),
            serial: rand::random(),
            issued_at: now,
            expires_at: now
                .checked_add(DEFAULT_CERTIFICATE_LIFETIME)
                .ok_or(IdentityError::InvalidCertificate)?,
            signature: Vec::new(),
        };
        certificate.signature = account.sign(&certificate.signing_bytes()?)?;
        Ok(certificate)
    }

    pub fn peer_id(&self) -> Result<PeerId, IdentityError> {
        self.peer_id
            .parse()
            .map_err(|_| IdentityError::InvalidCertificate)
    }

    fn signing_bytes(&self) -> Result<Vec<u8>, IdentityError> {
        if self.version != CERTIFICATE_VERSION || self.expires_at <= self.issued_at {
            return Err(IdentityError::InvalidCertificate);
        }
        if !crate::signatures::is_strong_public_key(&self.device_public_key) {
            return Err(IdentityError::InvalidCertificate);
        }
        let device_public = ed25519::PublicKey::try_from_bytes(&self.device_public_key)
            .map_err(|_| IdentityError::InvalidCertificate)?;
        let expected = libp2p::identity::PublicKey::from(device_public).to_peer_id();
        if expected != self.peer_id()? {
            return Err(IdentityError::InvalidCertificate);
        }
        let peer_bytes = expected.to_bytes();
        let mut bytes = Vec::with_capacity(200);
        bytes.extend_from_slice(CERTIFICATE_DOMAIN);
        bytes.extend_from_slice(&self.version.to_be_bytes());
        bytes.extend_from_slice(self.account_id.as_bytes());
        bytes.extend_from_slice(&self.device_public_key);
        bytes.extend_from_slice(&(peer_bytes.len() as u16).to_be_bytes());
        bytes.extend_from_slice(&peer_bytes);
        bytes.extend_from_slice(&self.storage_recipient_public_key);
        bytes.extend_from_slice(&self.serial);
        bytes.extend_from_slice(&self.issued_at.to_be_bytes());
        bytes.extend_from_slice(&self.expires_at.to_be_bytes());
        Ok(bytes)
    }

    /// Computes a canonical binary SHA-256 hash over `signing_bytes() || signature`.
    pub fn canonical_hash(&self) -> Result<[u8; 32], IdentityError> {
        if self.signature.len() != 64 {
            return Err(IdentityError::InvalidCertificate);
        }
        let mut bytes = self.signing_bytes()?;
        bytes.extend_from_slice(&self.signature);
        Ok(Sha256::digest(&bytes).into())
    }

    /// Validate cryptographic binding against a separately trusted account and
    /// the authenticated transport peer. Certificate contents are not trust anchors.
    pub fn validate_binding(&self, account: AccountId, peer: PeerId) -> Result<(), IdentityError> {
        if self.account_id != account || self.peer_id()? != peer || self.signature.len() != 64 {
            return Err(IdentityError::InvalidCertificate);
        }
        if !AccountKeys::verify(account, &self.signing_bytes()?, &self.signature) {
            return Err(IdentityError::InvalidCertificate);
        }
        Ok(())
    }

    /// Authorization adds validity and permanent account-signed device revocation.
    pub fn authorize(
        &self,
        account: AccountId,
        peer: PeerId,
        now: u64,
        revocations: &[DeviceRevocation],
    ) -> Result<(), IdentityError> {
        self.validate_binding(account, peer)?;
        if now < self.issued_at || now >= self.expires_at {
            return Err(IdentityError::ExpiredCertificate);
        }
        for revocation in revocations {
            revocation.validate(account)?;
            if revocation.peer_id()? == peer && revocation.revoked_at <= now {
                return Err(IdentityError::RevokedDevice);
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceRevocation {
    pub version: u16,
    pub account_id: AccountId,
    pub peer_id: String,
    pub revoked_at: u64,
    pub signature: Vec<u8>,
}

impl DeviceRevocation {
    pub fn issue(account: &AccountKeys, peer: PeerId, now: u64) -> Result<Self, IdentityError> {
        let mut revocation = Self {
            version: CERTIFICATE_VERSION,
            account_id: account.account_id(),
            peer_id: peer.to_string(),
            revoked_at: now,
            signature: Vec::new(),
        };
        revocation.signature = account.sign(&revocation.signing_bytes()?)?;
        Ok(revocation)
    }

    fn peer_id(&self) -> Result<PeerId, IdentityError> {
        self.peer_id
            .parse()
            .map_err(|_| IdentityError::InvalidRevocation)
    }

    fn signing_bytes(&self) -> Result<Vec<u8>, IdentityError> {
        if self.version != CERTIFICATE_VERSION {
            return Err(IdentityError::InvalidRevocation);
        }
        let peer = self.peer_id()?.to_bytes();
        let mut bytes = Vec::new();
        bytes.extend_from_slice(REVOCATION_DOMAIN);
        bytes.extend_from_slice(&self.version.to_be_bytes());
        bytes.extend_from_slice(self.account_id.as_bytes());
        bytes.extend_from_slice(&(peer.len() as u16).to_be_bytes());
        bytes.extend_from_slice(&peer);
        bytes.extend_from_slice(&self.revoked_at.to_be_bytes());
        Ok(bytes)
    }

    pub fn validate(&self, account: AccountId) -> Result<(), IdentityError> {
        if self.account_id != account
            || self.signature.len() != 64
            || !AccountKeys::verify(account, &self.signing_bytes()?, &self.signature)
        {
            return Err(IdentityError::InvalidRevocation);
        }
        Ok(())
    }
}

/// Short-lived transport quality is attached to a device, separately from account debt/history.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceReputation {
    pub account_id: AccountId,
    pub peer_id: String,
    pub connection_failures: u64,
    pub latency_millis: Option<u64>,
    pub last_seen: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{IdentityBundle, generate_mnemonic};

    #[test]
    fn certificates_bind_account_device_time_and_recipient_key() {
        let account = AccountKeys::from_mnemonic(&generate_mnemonic().unwrap()).unwrap();
        let device = Keypair::generate_ed25519();
        let peer = device.public().to_peer_id();
        let certificate = DeviceCertificate::issue(&account, &device, 100).unwrap();
        certificate
            .authorize(account.account_id(), peer, 101, &[])
            .unwrap();
        assert!(
            certificate
                .authorize(account.account_id(), peer, 99, &[])
                .is_err()
        );
        assert!(
            certificate
                .authorize(account.account_id(), peer, certificate.expires_at, &[])
                .is_err()
        );
        let other = IdentityBundle::from_mnemonic(&generate_mnemonic().unwrap(), 100).unwrap();
        assert!(
            certificate
                .authorize(other.account().account_id(), peer, 101, &[])
                .is_err()
        );
        assert!(
            certificate
                .authorize(
                    account.account_id(),
                    other.device_keypair().public().to_peer_id(),
                    101,
                    &[]
                )
                .is_err()
        );
        let mut tampered = certificate.clone();
        tampered.storage_recipient_public_key[0] ^= 1;
        assert!(
            tampered
                .authorize(account.account_id(), peer, 101, &[])
                .is_err()
        );
        let mut tampered = certificate.clone();
        tampered.expires_at += 1;
        assert!(
            tampered
                .authorize(account.account_id(), peer, 101, &[])
                .is_err()
        );
    }

    #[test]
    fn account_signed_weak_device_certificate_is_not_authorization() {
        let account = AccountKeys::from_mnemonic(&generate_mnemonic().unwrap()).unwrap();
        let mut certificate =
            DeviceCertificate::issue(&account, &Keypair::generate_ed25519(), 100).unwrap();
        certificate.device_public_key = [0; 32];
        certificate.device_public_key[0] = 1;
        let public = ed25519::PublicKey::try_from_bytes(&certificate.device_public_key).unwrap();
        let peer = libp2p::identity::PublicKey::from(public).to_peer_id();
        certificate.peer_id = peer.to_string();
        // Construct the public certificate transcript independently: the account
        // really signs this weak device, but it cannot prove a device signing key.
        let peer_bytes = peer.to_bytes();
        let mut transcript = CERTIFICATE_DOMAIN.to_vec();
        transcript.extend_from_slice(&certificate.version.to_be_bytes());
        transcript.extend_from_slice(certificate.account_id.as_bytes());
        transcript.extend_from_slice(&certificate.device_public_key);
        transcript.extend_from_slice(&(peer_bytes.len() as u16).to_be_bytes());
        transcript.extend_from_slice(&peer_bytes);
        transcript.extend_from_slice(&certificate.storage_recipient_public_key);
        transcript.extend_from_slice(&certificate.serial);
        transcript.extend_from_slice(&certificate.issued_at.to_be_bytes());
        transcript.extend_from_slice(&certificate.expires_at.to_be_bytes());
        certificate.signature = account.sign(&transcript).unwrap();
        assert!(AccountKeys::verify(
            account.account_id(),
            &transcript,
            &certificate.signature
        ));
        assert!(
            certificate
                .authorize(account.account_id(), peer, 101, &[])
                .is_err()
        );
    }

    #[test]
    fn only_account_signed_revocations_disable_device() {
        let account = AccountKeys::from_mnemonic(&generate_mnemonic().unwrap()).unwrap();
        let device = Keypair::generate_ed25519();
        let peer = device.public().to_peer_id();
        let certificate = DeviceCertificate::issue(&account, &device, 100).unwrap();
        let revocation = DeviceRevocation::issue(&account, peer, 120).unwrap();
        certificate
            .authorize(
                account.account_id(),
                peer,
                119,
                std::slice::from_ref(&revocation),
            )
            .unwrap();
        assert!(matches!(
            certificate.authorize(
                account.account_id(),
                peer,
                120,
                std::slice::from_ref(&revocation)
            ),
            Err(IdentityError::RevokedDevice)
        ));
        let mut tampered = revocation;
        tampered.revoked_at = 110;
        assert!(matches!(
            certificate.authorize(account.account_id(), peer, 120, &[tampered]),
            Err(IdentityError::InvalidRevocation)
        ));
    }
}
