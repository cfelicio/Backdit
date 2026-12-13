//! Bounded metadata plus a separately streamed body. Never JSON/postcard raw Store bytes.
use crate::network::protocol::admission::{Admission, RequestPermit};
use crate::{
    account::AccountId,
    device::{DeviceCertificate, DeviceRevocation},
    identity::IdentityBundle,
    metadata::{PlacementId, StorageReceipt},
    storage::sealing::{
        MAX_REMOTE_BYTES, ProofChallenge, ProofResponse, SEALED_OVERHEAD, StorageConnection,
        UnsealedPayload,
    },
    workers::PlacementCpu,
};
use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use libp2p::PeerId;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{io, sync::Arc};

/// Length-delimited exchanges on a reusable stream.
pub const STREAM_PROTOCOL: libp2p::StreamProtocol =
    libp2p::StreamProtocol::new("/backdit/placement-stream/1.3.0");
pub const WIRE_VERSION: u16 = 1;
pub const MAX_CONTROL_BYTES: usize = 16 * 1024;
const MAX_SEALED_BYTES: usize = 64 * 1024 * 1024;
const MAGIC: &[u8; 8] = b"BKDTNET1";
const HEADER_BYTES: usize = 24;
const AUTH_VERSION: u16 = 1;
pub(super) const REQUEST_TTL: u64 = 120;
const MAX_FUTURE_SKEW: u64 = 120;

mod codec;
mod messages;

pub use codec::PlacementCodec;
pub use messages::{Request, RequestControl, Response, ResponseControl, WireProgressCallback};

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PacketAuth {
    pub version: u16,
    pub certificate: DeviceCertificate,
    pub target: Option<AccountId>,
    pub session: [u8; 32],
    pub nonce: [u8; 32],
    pub issued_at: u64,
    pub expires_at: u64,
    pub signature: Vec<u8>,
}
impl PacketAuth {
    pub(super) fn signed<B: Serialize>(
        identity: &IdentityBundle,
        target: Option<AccountId>,
        session: [u8; 32],
        nonce: [u8; 32],
        body: &B,
        response: bool,
        now: u64,
    ) -> io::Result<Self> {
        let mut auth = Self {
            version: AUTH_VERSION,
            certificate: identity.certificate().clone(),
            target,
            session,
            nonce,
            issued_at: now,
            expires_at: now.checked_add(REQUEST_TTL).ok_or_else(invalid)?,
            signature: Vec::new(),
        };
        auth.signature = identity
            .device_keypair()
            .sign(&auth.transcript(body, response)?)
            .map_err(|_| denied())?;
        auth.verify(body, response, now)?;
        Ok(auth)
    }
    fn transcript<B: Serialize>(&self, body: &B, response: bool) -> io::Result<Vec<u8>> {
        // Public fixed-type structs have no unordered maps. Unknown/duplicate fields
        // are rejected on input; signatures cover canonical typed serialization.
        let body = serde_json::to_vec(body).map_err(|_| invalid())?;
        let cert_hash = self.certificate.canonical_hash().map_err(|_| invalid())?;
        if body.len() > MAX_CONTROL_BYTES {
            return Err(invalid());
        }
        let mut bytes = b"backdit/placement-packet/signature".to_vec();
        bytes.extend_from_slice(&WIRE_VERSION.to_be_bytes());
        bytes.extend_from_slice(&self.version.to_be_bytes());
        bytes.push(u8::from(response));
        bytes.extend_from_slice(&cert_hash);
        bytes.push(u8::from(self.target.is_some()));
        bytes.extend_from_slice(
            self.target
                .as_ref()
                .map(AccountId::as_bytes)
                .unwrap_or(&[0; 32]),
        );
        bytes.extend_from_slice(&self.session);
        bytes.extend_from_slice(&self.nonce);
        bytes.extend_from_slice(&self.issued_at.to_be_bytes());
        bytes.extend_from_slice(&self.expires_at.to_be_bytes());
        bytes.extend_from_slice(&Sha256::digest(body));
        Ok(bytes)
    }
    pub(super) fn verify<B: Serialize>(
        &self,
        body: &B,
        response: bool,
        now: u64,
    ) -> io::Result<()> {
        if self.version != AUTH_VERSION
            || self.nonce == [0; 32]
            || self.signature.len() != 64
            || self.certificate.signature.len() != 64
            || self.certificate.peer_id.len() > 128
            || self.expires_at <= self.issued_at
            || self.expires_at - self.issued_at > REQUEST_TTL
            || self.issued_at > now.saturating_add(MAX_FUTURE_SKEW)
            || now >= self.expires_at
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "PacketAuth::verify header/time check failed (response={response}, version={}, issued_at={}, expires_at={}, now={now})",
                    self.version, self.issued_at, self.expires_at
                ),
            ));
        }
        let peer = self.certificate.peer_id().map_err(|e| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("PacketAuth::verify peer_id parse failed: {e}"),
            )
        })?;
        self.certificate
            .authorize(self.certificate.account_id, peer, now, &[])
            .map_err(|e| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "PacketAuth::verify cert authorize failed (response={response}, cert_issued_at={}, cert_expires_at={}, now={now}): {e}",
                        self.certificate.issued_at, self.certificate.expires_at
                    ),
                )
            })?;
        if !crate::signatures::verify_ed25519(
            &self.certificate.device_public_key,
            &self.transcript(body, response)?,
            &self.signature,
        ) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("PacketAuth::verify ed25519 signature mismatch (response={response})"),
            ));
        }
        Ok(())
    }
    pub fn verify_transport(
        &self,
        expected_account: AccountId,
        actual_peer: PeerId,
        revocations: &[DeviceRevocation],
        now: u64,
    ) -> io::Result<()> {
        self.certificate
            .authorize(expected_account, actual_peer, now, revocations)
            .map_err(|_| denied())
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "operation", deny_unknown_fields)]
pub enum RequestOperation {
    Hello,
    Prove {
        proof: WireProofResponse,
    },
    Store {
        placement: PlacementId,
        length: u64,
        digest: [u8; 32],
        sealed_length: u64,
        sealed_root: [u8; 32],
    },
    Get {
        placement: PlacementId,
    },
    Audit {
        placement: PlacementId,
        block_index: u32,
        challenge: [u8; 32],
    },
    Delete {
        placement: PlacementId,
    },
    Revoke {
        revocation: DeviceRevocation,
    },
    StoreCapsule {
        locator: [u8; 32],
        length: u64,
    },
    GetCapsuleHeader {
        locator: [u8; 32],
    },
    GetCapsule {
        locator: [u8; 32],
    },
}
impl RequestOperation {
    fn payload_length(&self) -> io::Result<usize> {
        match self {
            Self::Store {
                length,
                sealed_length,
                ..
            } => {
                if *length == 0
                    || *length > MAX_REMOTE_BYTES as u64
                    || *sealed_length != *length + SEALED_OVERHEAD as u64
                {
                    return Err(invalid());
                }
                Ok(*sealed_length as usize)
            }
            Self::StoreCapsule { length, .. } => {
                if *length == 0
                    || *length
                        > (crate::recovery::capsule::HEADER_SIZE
                            + crate::recovery::capsule::MAX_CAPSULE_CIPHERTEXT_BYTES)
                            as u64
                {
                    return Err(invalid());
                }
                Ok(*length as usize)
            }
            _ => Ok(0),
        }
    }
    pub fn store_fingerprint(&self, owner: AccountId, recipient: [u8; 32]) -> io::Result<[u8; 32]> {
        let Self::Store {
            placement,
            length,
            digest,
            ..
        } = self
        else {
            return Err(invalid());
        };
        Ok(crate::metadata::placement_store_fingerprint(
            *placement, owner, recipient, *length, *digest,
        ))
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireProofResponse {
    pub challenge_id: [u8; 32],
    pub response: [u8; 32],
    pub device_signature: Vec<u8>,
}
impl From<ProofResponse> for WireProofResponse {
    fn from(p: ProofResponse) -> Self {
        Self {
            challenge_id: p.id,
            response: p.response,
            device_signature: p.device_signature,
        }
    }
}
impl WireProofResponse {
    pub(super) fn into_proof(self) -> ProofResponse {
        ProofResponse {
            id: self.challenge_id,
            response: self.response,
            device_signature: self.device_signature,
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireChallenge {
    pub id: [u8; 32],
    pub host: AccountId,
    pub owner: AccountId,
    pub peer: String,
    pub session: [u8; 32],
    pub device_public_key: [u8; 32],
    pub certificate_serial: [u8; 16],
    pub recipient: [u8; 32],
    pub issued_at: u64,
    pub expires_at: u64,
    pub encapsulation: [u8; 32],
    pub ciphertext: Vec<u8>,
}
impl From<ProofChallenge> for WireChallenge {
    fn from(c: ProofChallenge) -> Self {
        Self {
            id: c.id,
            host: c.host,
            owner: c.connection.account,
            peer: c.connection.peer.to_string(),
            session: c.connection.session,
            device_public_key: c.device_public_key,
            certificate_serial: c.certificate_serial,
            recipient: c.recipient,
            issued_at: c.issued_at,
            expires_at: c.expires_at,
            encapsulation: c.encapsulation,
            ciphertext: c.ciphertext,
        }
    }
}
impl WireChallenge {
    pub fn into_challenge(self) -> io::Result<ProofChallenge> {
        if self.peer.len() > 128
            || self.ciphertext.len() != 48
            || self.id == [0; 32]
            || self.session == [0; 32]
            || self.expires_at <= self.issued_at
            || self.expires_at - self.issued_at > REQUEST_TTL
        {
            return Err(invalid());
        }
        Ok(ProofChallenge {
            id: self.id,
            host: self.host,
            connection: StorageConnection {
                account: self.owner,
                peer: self.peer.parse().map_err(|_| invalid())?,
                session: self.session,
            },
            device_public_key: self.device_public_key,
            certificate_serial: self.certificate_serial,
            recipient: self.recipient,
            issued_at: self.issued_at,
            expires_at: self.expires_at,
            encapsulation: self.encapsulation,
            ciphertext: self.ciphertext,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteError {
    Unauthorized,
    Replay,
    Expired,
    InvalidRequest,
    UnsupportedVersion,
    NotFound,
    Conflict,
    ResourceUnavailable,
    QuotaExceeded,
    BootstrapOnly,
    DiskFull,
    Internal,
    StaleSequence,
    InsufficientCredit,
    /// Placement was reclaimed/evicted by the host under idle-debt or disk-pressure GC.
    Evicted,
}
impl std::fmt::Display for RemoteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "result", deny_unknown_fields)]
pub enum ResponseOperation {
    Challenge {
        challenge: WireChallenge,
    },
    Ready {
        expires_at: u64,
        #[serde(default)]
        pool_open: Option<bool>,
    },
    Stored {
        receipt: StorageReceipt,
    },
    Found {
        receipt: StorageReceipt,
    },
    Audit {
        placement: PlacementId,
        block_index: u32,
        challenge: [u8; 32],
        sealed_root: [u8; 32],
        sealed_audit_root: [u8; 32],
        sealed_size: u64,
        proof: Vec<[u8; 32]>,
        /// Optional Unix timestamp deadline if the host marked this surplus shard `Draining`.
        draining_deadline: Option<u64>,
    },
    Deleted {
        placement: PlacementId,
    },
    Revoked,
    CapsuleStored {
        locator: [u8; 32],
    },
    CapsuleHeaderFound {
        header: Box<crate::recovery::capsule::RecoveryCapsuleHeader>,
    },
    CapsuleFound {
        header: Box<crate::recovery::capsule::RecoveryCapsuleHeader>,
    },
    Error {
        code: RemoteError,
    },
}
impl ResponseOperation {
    fn payload_length(&self) -> io::Result<usize> {
        if let Self::Found { receipt } = self {
            receipt.validate().map_err(|_| invalid())?;
            if receipt.sealed_size > MAX_SEALED_BYTES as u64 {
                return Err(invalid());
            }
            Ok(receipt.sealed_size as usize)
        } else if let Self::CapsuleFound { header } = self {
            if header.ciphertext_len > crate::recovery::capsule::MAX_CAPSULE_CIPHERTEXT_BYTES as u64
            {
                return Err(invalid());
            }
            Ok(header.ciphertext_len as usize)
        } else if let Self::Audit {
            block_index,
            challenge,
            sealed_root,
            sealed_audit_root,
            sealed_size,
            proof,
            ..
        } = self
        {
            if *challenge == [0; 32]
                || *sealed_root == [0; 32]
                || *sealed_audit_root == [0; 32]
                || proof.len()
                    != crate::storage::audit::proof_length(*sealed_size).map_err(|_| invalid())?
            {
                return Err(invalid());
            }
            crate::storage::audit::block_length(*sealed_size, *block_index).map_err(|_| invalid())
        } else {
            Ok(0)
        }
    }
}
pub(crate) fn current_time() -> io::Result<u64> {
    crate::common::time::unix_timestamp().map_err(|_| invalid())
}
pub(in crate::network::protocol) fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "Invalid placement frame")
}
pub(in crate::network::protocol) fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "Placement authorization failed",
    )
}
pub(super) fn memory_error(error: crate::storage::sealing::SealingError) -> io::Error {
    if let crate::storage::sealing::SealingError::Memory(error) = error {
        error
    } else {
        invalid()
    }
}
