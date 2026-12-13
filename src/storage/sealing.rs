//! Receiver-enforced owner encryption and one-use storage-key possession proof.
//! Only this child module may construct a new production SealedHostedObject.
use super::{MAX_SEALED_BYTES, SealedHostedObject};
use crate::{
    account::{AccountId, AccountKeys},
    device::{DeviceCertificate, DeviceRevocation},
    metadata::PlacementId,
    storage::memory::LockedBuffer,
};
use hpke::{
    Deserializable, Kem, OpModeR, OpModeS, Serializable,
    aead::{AeadTag, ChaCha20Poly1305},
    kdf::HkdfSha256,
    kem::X25519HkdfSha256,
};
use libp2p::{PeerId, identity::Keypair};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroizing;

type SuiteKem = X25519HkdfSha256;
const MAGIC: &[u8; 8] = b"BKDTSEAL";
const FORMAT: u16 = 1;
const PROTOCOL: u16 = 2;
const KEM_ID: u16 = 0x20;
const KDF_ID: u16 = 1;
const AEAD_ID: u16 = 3;
const HEADER: usize = 8 + 2 + 2 + 2 + 2 + 8 + 32;
const TAG: usize = 16;
pub const SEALED_OVERHEAD: usize = HEADER + TAG;
pub const MAX_REMOTE_BYTES: usize = MAX_SEALED_BYTES - SEALED_OVERHEAD;
pub const MAX_SEALED_WIRE_BYTES: usize = MAX_SEALED_BYTES;
const OBJECT_INFO: &[u8] = b"backdit/hosted-object/hpke";
const PROOF_INFO: &[u8] = b"backdit/storage-key-proof/hpke";
const CHALLENGE_TTL: u64 = 120;
const CHALLENGE_MAX_FUTURE_SKEW: u64 = 120;
const SESSION_TTL: u64 = 900;
const MAX_PENDING: usize = 128;

#[derive(Debug, Error)]
pub enum SealingError {
    #[error("Protected memory unavailable")]
    Memory(#[source] std::io::Error),
    #[error("Storage authorization failed")]
    Unauthorized,
    #[error("Storage proof is expired, unknown or already consumed")]
    InvalidProof,
    #[error("Storage proof capacity exceeded")]
    Busy,
    #[error("Invalid sealed object framing or binding")]
    InvalidObject,
    #[error("Unsupported sealed object format or algorithm")]
    UnsupportedVersion,
    #[error("Owner sealing or authentication failed")]
    Crypto,
    #[error("Secure randomness unavailable")]
    Randomness,
}

/// Bounded wire payload received directly into anonymous locked memory. No Clone/Debug.
pub struct UnsealedPayload(LockedBuffer);
impl UnsealedPayload {
    pub fn allocate(len: usize) -> Result<Self, SealingError> {
        if len == 0 || len > MAX_SEALED_WIRE_BYTES {
            return Err(SealingError::InvalidObject);
        }
        Ok(Self(LockedBuffer::new(len).map_err(SealingError::Memory)?))
    }
    pub fn allocate_inbound(len: usize) -> Result<Self, SealingError> {
        if len == 0 || len > MAX_SEALED_WIRE_BYTES {
            return Err(SealingError::InvalidObject);
        }
        Ok(Self(
            LockedBuffer::new_inbound(len).map_err(SealingError::Memory)?,
        ))
    }
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        self.0.as_mut_slice()
    }
    pub fn as_slice(&self) -> &[u8] {
        self.0.as_slice()
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// The session nonce must be assigned by the authenticated transport, not the request.
#[derive(Clone, PartialEq, Eq)]
pub struct StorageConnection {
    pub account: AccountId,
    pub peer: PeerId,
    pub session: [u8; 32],
}
pub struct StorageAuthorization<'a> {
    pub connection: &'a StorageConnection,
    pub now: u64,
    pub revocations: &'a [DeviceRevocation],
}
#[derive(Clone)]
pub struct ProofChallenge {
    pub id: [u8; 32],
    pub host: AccountId,
    pub connection: StorageConnection,
    pub device_public_key: [u8; 32],
    pub certificate_serial: [u8; 16],
    pub recipient: [u8; 32],
    pub issued_at: u64,
    pub expires_at: u64,
    pub encapsulation: [u8; 32],
    pub ciphertext: Vec<u8>,
}
pub struct ProofResponse {
    pub id: [u8; 32],
    pub response: [u8; 32],
    pub device_signature: Vec<u8>,
}
struct PendingProof {
    challenge: ProofChallenge,
    certificate: DeviceCertificate,
    expected: LockedBuffer,
    deadline: Instant,
}
/// Server-issued capability: no deserializer or public constructor.
pub struct StorageSession {
    issuer: [u8; 32],
    connection: StorageConnection,
    certificate: DeviceCertificate,
    issued_at: u64,
    expires_at: u64,
    deadline: Instant,
}
impl StorageSession {
    pub fn owner(&self) -> AccountId {
        self.connection.account
    }
    pub fn recipient(&self) -> [u8; 32] {
        self.certificate.storage_recipient_public_key
    }
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
}

pub struct HostSealer {
    host: AccountId,
    issuer: [u8; 32],
    pending: Mutex<HashMap<[u8; 32], PendingProof>>,
}
impl HostSealer {
    pub fn new(host: AccountId) -> Result<Self, SealingError> {
        let mut issuer = [0; 32];
        getrandom::fill(&mut issuer).map_err(|_| SealingError::Randomness)?;
        Ok(Self {
            host,
            issuer,
            pending: Mutex::new(HashMap::new()),
        })
    }
    pub fn challenge(
        &self,
        auth: StorageAuthorization<'_>,
        certificate: &DeviceCertificate,
    ) -> Result<ProofChallenge, SealingError> {
        authorize(certificate, &auth)?;
        if auth.connection.session == [0; 32] {
            return Err(SealingError::Unauthorized);
        }
        let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        pending.retain(|_, proof| {
            auth.now < proof.challenge.expires_at && Instant::now() < proof.deadline
        });
        if pending.len() >= MAX_PENDING
            || pending
                .values()
                .any(|p| p.challenge.connection == *auth.connection)
        {
            return Err(SealingError::Busy);
        }
        let mut id = [0; 32];
        getrandom::fill(&mut id).map_err(|_| SealingError::Randomness)?;
        if pending.contains_key(&id) {
            return Err(SealingError::Busy);
        }
        let expires_at = auth
            .now
            .checked_add(CHALLENGE_TTL)
            .ok_or(SealingError::InvalidProof)?
            .min(certificate.expires_at);
        let mut challenge = ProofChallenge {
            id,
            host: self.host,
            connection: auth.connection.clone(),
            device_public_key: certificate.device_public_key,
            certificate_serial: certificate.serial,
            recipient: certificate.storage_recipient_public_key,
            issued_at: auth.now,
            expires_at,
            encapsulation: [0; 32],
            ciphertext: Vec::new(),
        };
        let aad = proof_aad(&challenge);
        let mut nonce = LockedBuffer::new(32).map_err(SealingError::Memory)?;
        getrandom::fill(nonce.as_mut_slice()).map_err(|_| SealingError::Randomness)?;
        let expected_bytes = proof_digest(nonce.as_slice(), &aad);
        let expected =
            LockedBuffer::from_slice(expected_bytes.as_ref()).map_err(SealingError::Memory)?;
        let (enc, tag) = encrypt_in_place(challenge.recipient, PROOF_INFO, &aad, &mut nonce)?;
        challenge.encapsulation = enc;
        challenge.ciphertext.extend_from_slice(nonce.as_slice());
        challenge.ciphertext.extend_from_slice(&tag);
        pending.insert(
            id,
            PendingProof {
                challenge: challenge.clone(),
                certificate: certificate.clone(),
                expected,
                deadline: Instant::now() + Duration::from_secs(CHALLENGE_TTL),
            },
        );
        Ok(challenge)
    }
    pub fn complete(
        &self,
        auth: StorageAuthorization<'_>,
        response: ProofResponse,
    ) -> Result<StorageSession, SealingError> {
        // Only a matching transport session can consume this challenge. Within
        // that scope, failed attempts are one-use too; other connections cannot
        // invalidate a legitimate client's pending proof.
        let pending = {
            let mut proofs = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            if !proofs
                .get(&response.id)
                .is_some_and(|p| p.challenge.connection == *auth.connection)
            {
                return Err(SealingError::InvalidProof);
            }
            proofs
                .remove(&response.id)
                .ok_or(SealingError::InvalidProof)?
        };
        let c = &pending.challenge;
        if c.connection != *auth.connection
            || c.host != self.host
            || auth.now < c.issued_at
            || auth.now >= c.expires_at
            || Instant::now() >= pending.deadline
        {
            return Err(SealingError::InvalidProof);
        }
        authorize(&pending.certificate, &auth)?;
        if !bool::from(pending.expected.as_slice().ct_eq(&response.response)) {
            return Err(SealingError::InvalidProof);
        }
        if response.device_signature.len() != 64
            || !crate::signatures::verify_ed25519(
                &c.device_public_key,
                &proof_signature_message(c, &response.response),
                &response.device_signature,
            )
        {
            return Err(SealingError::Unauthorized);
        }
        let expires_at = auth
            .now
            .checked_add(SESSION_TTL)
            .ok_or(SealingError::InvalidProof)?
            .min(pending.certificate.expires_at);
        Ok(StorageSession {
            issuer: self.issuer,
            connection: auth.connection.clone(),
            certificate: pending.certificate,
            issued_at: auth.now,
            expires_at,
            deadline: Instant::now() + Duration::from_secs(SESSION_TTL),
        })
    }
    pub(crate) fn forget_connection(&self, connection: &StorageConnection) {
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|_, pending| pending.challenge.connection != *connection);
    }
    /// Shared authorization for all session operations, not just Store.
    pub fn authorize_session(
        &self,
        session: &StorageSession,
        auth: StorageAuthorization<'_>,
    ) -> Result<(), SealingError> {
        if session.issuer != self.issuer
            || session.connection != *auth.connection
            || auth.now < session.issued_at
            || auth.now >= session.expires_at
            || Instant::now() >= session.deadline
        {
            return Err(SealingError::Unauthorized);
        }
        authorize(&session.certificate, &auth)
    }
    /// Validates and admits an owner-sealed `BKDTSEAL` object into hosted storage.
    ///
    /// The owner seals each placement with a fresh ephemeral HPKE keypair before upload and
    /// commits to `expected_sealed_root` in the signed `Store` request. The host verifies the
    /// container framing, inner source length, and `sealed_root` digest before signing the
    /// `StorageReceipt` and computing the Merkle audit tree.
    pub fn admit_sealed(
        &self,
        session: &StorageSession,
        auth: StorageAuthorization<'_>,
        placement: PlacementId,
        expected_source_size: u64,
        expected_sealed_root: [u8; 32],
        payload: UnsealedPayload,
    ) -> Result<SealedHostedObject, SealingError> {
        self.authorize_session(session, auth)?;
        let (source_len, _enc, _ct, _tag) = parse_container(payload.as_slice())?;
        if source_len as u64 != expected_source_size {
            return Err(SealingError::InvalidObject);
        }
        let ciphertext = payload.as_slice().to_vec();
        let sealed_root: [u8; 32] = Sha256::digest(&ciphertext).into();
        if sealed_root != expected_sealed_root {
            return Err(SealingError::InvalidObject);
        }
        Ok(SealedHostedObject {
            placement_id: placement,
            owner: session.owner(),
            recipient: session.recipient(),
            sealed_root,
            sealed_audit_tree: crate::storage::audit::SealedAuditTree::new(&ciphertext)
                .map_err(|_| SealingError::InvalidObject)?,
            ciphertext,
        })
    }
}

/// Owner-sealed per-placement `BKDTSEAL` payload plus pre-computed roots for receipt/audit checks.
pub struct OwnerSealedPayload {
    pub ciphertext: std::sync::Arc<[u8]>,
    pub source_size: u64,
    pub sealed_size: u64,
    pub sealed_root: [u8; 32],
    pub sealed_audit_root: [u8; 32],
}

/// Seals a shard on the owner side into a per-placement `BKDTSEAL` HPKE container so the owner
/// knows the exact `sealed_root` and `sealed_audit_root` prior to upload.
///
/// The ephemeral HPKE key is derived deterministically from `(storage_recipient_secret, placement,
/// Sha256(source))`, so distinct placements never share ciphertext (preventing host deduplication
/// or outsourcing), while idempotent `Store` retries of the same placement produce identical roots.
pub fn seal_for_owner(
    placement: PlacementId,
    account: &AccountKeys,
    source: &[u8],
) -> Result<OwnerSealedPayload, SealingError> {
    if source.is_empty() || source.len() > MAX_REMOTE_BYTES {
        return Err(SealingError::InvalidObject);
    }
    let owner = account.account_id();
    let recipient = account.storage_recipient_public();
    let len = source.len();
    let mut header = header(len as u64, &[0; 32]);
    let public =
        <SuiteKem as Kem>::PublicKey::from_bytes(&recipient).map_err(|_| SealingError::Crypto)?;
    let source_hash: [u8; 32] = Sha256::digest(source).into();
    let mut seed_hasher = blake3::Hasher::new_keyed(&account.storage_recipient_secret());
    seed_hasher.update(b"backdit/owner-seal/ephemeral/v1");
    seed_hasher.update(placement.as_bytes());
    seed_hasher.update(&source_hash);
    let seed: [u8; 32] = *seed_hasher.finalize().as_bytes();
    let mut rng = <rand::rngs::StdRng as rand::SeedableRng>::from_seed(seed);
    let (enc, mut ctx) = hpke::setup_sender_with_rng::<ChaCha20Poly1305, HkdfSha256, SuiteKem>(
        &OpModeS::Base,
        &public,
        OBJECT_INFO,
        &mut rng,
    )
    .map_err(|_| SealingError::Crypto)?;
    let encapsulation: [u8; 32] = enc
        .to_bytes()
        .as_slice()
        .try_into()
        .map_err(|_| SealingError::Crypto)?;
    header[24..56].copy_from_slice(&encapsulation);
    let aad = object_aad(placement, owner, recipient, &header);
    let mut body = source.to_vec();
    let tag = ctx
        .seal_inout_detached(body.as_mut_slice().into(), &aad)
        .map_err(|_| SealingError::Crypto)?;
    drop(ctx);
    let mut ciphertext = Vec::with_capacity(HEADER + len + TAG);
    ciphertext.extend_from_slice(&header);
    ciphertext.extend_from_slice(&body);
    ciphertext.extend_from_slice(tag.to_bytes().as_slice());
    let sealed_size = ciphertext.len() as u64;
    let sealed_root: [u8; 32] = Sha256::digest(&ciphertext).into();
    let sealed_audit_root = crate::storage::audit::SealedAuditTree::new(&ciphertext)
        .map_err(|_| SealingError::InvalidObject)?
        .root();
    Ok(OwnerSealedPayload {
        ciphertext: std::sync::Arc::from(ciphertext),
        source_size: len as u64,
        sealed_size,
        sealed_root,
        sealed_audit_root,
    })
}

/// Owner path, deliberately separate from HostedObjectStore retrieval.
pub fn unseal(
    account: &AccountKeys,
    object: &SealedHostedObject,
) -> Result<LockedBuffer, SealingError> {
    if object.owner != account.account_id()
        || object.recipient != account.storage_recipient_public()
    {
        return Err(SealingError::Unauthorized);
    }
    unseal_received(
        account,
        object.placement_id,
        object.recipient,
        &object.ciphertext,
    )
}

/// Owner-only decode of received ciphertext. This never mints a hosted-store
/// capability: the host must still use receiver sealing for new persistence.
pub fn unseal_received(
    account: &AccountKeys,
    placement: PlacementId,
    recipient: [u8; 32],
    ciphertext: &[u8],
) -> Result<LockedBuffer, SealingError> {
    if recipient != account.storage_recipient_public() {
        return Err(SealingError::Unauthorized);
    }
    let (len, enc, ct, tag) = parse_container(ciphertext)?;
    let aad = object_aad(
        placement,
        account.account_id(),
        recipient,
        &ciphertext[..HEADER],
    );
    let mut buffer = LockedBuffer::new(len).map_err(SealingError::Memory)?;
    buffer.as_mut_slice().copy_from_slice(ct);
    decrypt_in_place(
        &account.storage_recipient_secret(),
        &enc,
        OBJECT_INFO,
        &aad,
        &mut buffer,
        &tag,
    )?;
    Ok(buffer)
}

/// Expected context comes from the authenticated host transport, not the challenge.
pub struct ProofRecipientContext<'a> {
    pub host: AccountId,
    pub connection: &'a StorageConnection,
    pub now: u64,
}

pub fn answer_challenge(
    account: &AccountKeys,
    device: &Keypair,
    challenge: &ProofChallenge,
    expected: ProofRecipientContext<'_>,
) -> Result<ProofResponse, SealingError> {
    if challenge.host != expected.host
        || challenge.connection != *expected.connection
        || account.account_id() != challenge.connection.account
        || account.storage_recipient_public() != challenge.recipient
        || device.public().to_peer_id() != challenge.connection.peer
        || challenge.expires_at <= challenge.issued_at
        || challenge.issued_at > expected.now.saturating_add(CHALLENGE_MAX_FUTURE_SKEW)
        || expected.now >= challenge.expires_at
        || challenge.ciphertext.len() != 32 + TAG
    {
        return Err(SealingError::Unauthorized);
    }
    let aad = proof_aad(challenge);
    let mut nonce =
        LockedBuffer::from_slice(&challenge.ciphertext[..32]).map_err(SealingError::Memory)?;
    let tag: [u8; 16] = challenge.ciphertext[32..]
        .try_into()
        .map_err(|_| SealingError::InvalidObject)?;
    decrypt_in_place(
        &account.storage_recipient_secret(),
        &challenge.encapsulation,
        PROOF_INFO,
        &aad,
        &mut nonce,
        &tag,
    )?;
    let digest = proof_digest(nonce.as_slice(), &aad);
    let response = *digest;
    let device_signature = device
        .sign(&proof_signature_message(challenge, &response))
        .map_err(|_| SealingError::Unauthorized)?;
    Ok(ProofResponse {
        id: challenge.id,
        response,
        device_signature,
    })
}
fn authorize(
    cert: &DeviceCertificate,
    auth: &StorageAuthorization<'_>,
) -> Result<(), SealingError> {
    cert.authorize(
        auth.connection.account,
        auth.connection.peer,
        auth.now,
        auth.revocations,
    )
    .map_err(|_| SealingError::Unauthorized)
}
fn proof_aad(c: &ProofChallenge) -> Vec<u8> {
    let mut aad = Vec::new();
    aad.extend_from_slice(b"backdit/storage-key-proof");
    aad.extend_from_slice(&PROTOCOL.to_be_bytes());
    aad.extend_from_slice(c.host.as_bytes());
    aad.extend_from_slice(c.connection.account.as_bytes());
    let peer = c.connection.peer.to_bytes();
    aad.extend_from_slice(&(peer.len() as u16).to_be_bytes());
    aad.extend_from_slice(&peer);
    aad.extend_from_slice(&c.connection.session);
    aad.extend_from_slice(&c.device_public_key);
    aad.extend_from_slice(&c.certificate_serial);
    aad.extend_from_slice(&c.recipient);
    aad.extend_from_slice(&c.id);
    aad.extend_from_slice(&c.issued_at.to_be_bytes());
    aad.extend_from_slice(&c.expires_at.to_be_bytes());
    aad
}
fn proof_digest(nonce: &[u8], aad: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut h = Sha256::new();
    h.update(b"backdit/storage-key-response");
    h.update(nonce);
    h.update(aad);
    Zeroizing::new(h.finalize().into())
}
fn proof_signature_message(c: &ProofChallenge, response: &[u8; 32]) -> Vec<u8> {
    let mut bytes = proof_aad(c);
    bytes.extend_from_slice(b"device-proof-signature");
    bytes.extend_from_slice(response);
    bytes
}
fn header(len: u64, enc: &[u8; 32]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(HEADER);
    bytes.extend_from_slice(MAGIC);
    for value in [FORMAT, KEM_ID, KDF_ID, AEAD_ID] {
        bytes.extend_from_slice(&value.to_be_bytes());
    }
    bytes.extend_from_slice(&len.to_be_bytes());
    bytes.extend_from_slice(enc);
    bytes
}
fn object_aad(id: PlacementId, owner: AccountId, recipient: [u8; 32], header: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"backdit/hosted-object/aad");
    bytes.extend_from_slice(&PROTOCOL.to_be_bytes());
    bytes.extend_from_slice(id.as_bytes());
    bytes.extend_from_slice(owner.as_bytes());
    bytes.extend_from_slice(&recipient);
    bytes.extend_from_slice(header);
    bytes
}
fn parse_container(bytes: &[u8]) -> Result<(usize, [u8; 32], &[u8], [u8; 16]), SealingError> {
    if bytes.len() < HEADER + TAG || &bytes[..8] != MAGIC {
        return Err(SealingError::InvalidObject);
    }
    if bytes[8..16] != [0, 1, 0, 32, 0, 1, 0, 3] {
        return Err(SealingError::UnsupportedVersion);
    }
    let len = crate::common::bytes::read_u64_be(bytes, 16).ok_or(SealingError::InvalidObject)?;
    if len == 0
        || len > MAX_REMOTE_BYTES as u64
        || bytes.len() as u64 != HEADER as u64 + len + TAG as u64
    {
        return Err(SealingError::InvalidObject);
    }
    let len = len as usize;
    let sender =
        crate::common::bytes::read_array::<32>(bytes, 24).ok_or(SealingError::InvalidObject)?;
    let tag = crate::common::bytes::read_array::<16>(bytes, HEADER + len)
        .ok_or(SealingError::InvalidObject)?;
    Ok((len, sender, &bytes[HEADER..HEADER + len], tag))
}
fn encrypt_in_place(
    recipient: [u8; 32],
    info: &[u8],
    aad: &[u8],
    buffer: &mut LockedBuffer,
) -> Result<([u8; 32], [u8; 16]), SealingError> {
    let public =
        <SuiteKem as Kem>::PublicKey::from_bytes(&recipient).map_err(|_| SealingError::Crypto)?;
    let (enc, mut ctx) = std::panic::catch_unwind(|| {
        hpke::setup_sender::<ChaCha20Poly1305, HkdfSha256, SuiteKem>(&OpModeS::Base, &public, info)
    })
    .map_err(|_| SealingError::Randomness)?
    .map_err(|_| SealingError::Crypto)?;
    let tag = ctx
        .seal_inout_detached(buffer.as_mut_slice().into(), aad)
        .map_err(|_| SealingError::Crypto)?;
    Ok((
        enc.to_bytes()
            .as_slice()
            .try_into()
            .map_err(|_| SealingError::Crypto)?,
        tag.to_bytes()
            .as_slice()
            .try_into()
            .map_err(|_| SealingError::Crypto)?,
    ))
}
fn decrypt_in_place(
    secret: &[u8; 32],
    enc: &[u8; 32],
    info: &[u8],
    aad: &[u8],
    buffer: &mut LockedBuffer,
    tag: &[u8; 16],
) -> Result<(), SealingError> {
    let private =
        <SuiteKem as Kem>::PrivateKey::from_bytes(secret).map_err(|_| SealingError::Crypto)?;
    let enc = <SuiteKem as Kem>::EncappedKey::from_bytes(enc).map_err(|_| SealingError::Crypto)?;
    let tag = AeadTag::<ChaCha20Poly1305>::from_bytes(tag).map_err(|_| SealingError::Crypto)?;
    let mut ctx = hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, SuiteKem>(
        &OpModeR::Base,
        &private,
        &enc,
        info,
    )
    .map_err(|_| SealingError::Crypto)?;
    ctx.open_inout_detached(buffer.as_mut_slice().into(), aad, &tag)
        .map_err(|_| SealingError::Crypto)
}

#[cfg(test)]
#[path = "sealing_tests.rs"]
mod tests;
