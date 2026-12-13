//! Comprehensive protocol fuzzing, wire framing, anti-eviction replay cache,
//! and clock-skew resilience test suite for Backdit.

use backdit::{
    common::time::unix_timestamp,
    identity::IdentityBundle,
    metadata::PlacementId,
    network::protocol::{Admission, MAX_CONTROL_BYTES, PlacementCodec, Request, RequestOperation},
    storage::sealing::{ProofRecipientContext, UnsealedPayload, answer_challenge},
};
use futures::io::Cursor;
use libp2p::PeerId;
use sha2::{Digest, Sha256};
use std::sync::Arc;

const MAX_SEALED_BYTES: usize = 64 * 1024 * 1024;

struct FuzzFixture {
    owner: IdentityBundle,
    host: IdentityBundle,
    admission: Arc<Admission>,
}

impl FuzzFixture {
    fn new() -> Self {
        let now = unix_timestamp().unwrap();
        // Give identity certificates a generous validity window starting in the past
        let owner = IdentityBundle::from_mnemonic(
            &bip39::Mnemonic::from_entropy(&[71u8; 32]).unwrap(),
            now.saturating_sub(1000),
        )
        .unwrap();
        let host = IdentityBundle::from_mnemonic(
            &bip39::Mnemonic::from_entropy(&[82u8; 32]).unwrap(),
            now.saturating_sub(1000),
        )
        .unwrap();
        let admission = Arc::new(Admission::new(host.account().account_id(), vec![]).unwrap());
        Self {
            owner,
            host,
            admission,
        }
    }

    fn peer(&self) -> PeerId {
        self.owner.device_keypair().public().to_peer_id()
    }

    fn establish_session(&self) -> [u8; 32] {
        let now = unix_timestamp().unwrap();
        let hello = Request::signed(
            &self.owner,
            Some(self.host.account().account_id()),
            [0; 32],
            RequestOperation::Hello,
            None,
            now,
        )
        .unwrap();

        let wire_challenge = self
            .admission
            .hello(&hello.control, self.peer(), now)
            .unwrap();

        let challenge = wire_challenge.clone().into_challenge().unwrap();
        let proof = answer_challenge(
            self.owner.account(),
            self.owner.device_keypair(),
            &challenge,
            ProofRecipientContext {
                host: self.host.account().account_id(),
                connection: &challenge.connection,
                now,
            },
        )
        .unwrap();

        let prove_req = Request::signed(
            &self.owner,
            Some(self.host.account().account_id()),
            challenge.connection.session,
            RequestOperation::Prove {
                proof: proof.into(),
            },
            None,
            now,
        )
        .unwrap();

        self.admission
            .prove(&prove_req.control, self.peer(), now)
            .unwrap();

        wire_challenge.session
    }

    fn create_store_request(
        &self,
        session: [u8; 32],
        payload_data: &[u8],
        now: u64,
    ) -> (Request, PlacementId) {
        let placement = PlacementId::random();
        let digest: [u8; 32] = Sha256::digest(payload_data).into();
        let sealed = backdit::storage::sealing::seal_for_owner(
            placement,
            self.owner.account(),
            payload_data,
        )
        .unwrap();
        let mut payload = UnsealedPayload::allocate(sealed.ciphertext.len()).unwrap();
        payload.as_mut_slice().copy_from_slice(&sealed.ciphertext);
        let req = Request::signed(
            &self.owner,
            Some(self.host.account().account_id()),
            session,
            RequestOperation::Store {
                placement,
                length: sealed.source_size,
                digest,
                sealed_length: sealed.sealed_size,
                sealed_root: sealed.sealed_root,
            },
            Some(payload),
            now,
        )
        .unwrap();
        (req, placement)
    }

    fn create_get_request(&self, session: [u8; 32], placement: PlacementId, now: u64) -> Request {
        Request::signed(
            &self.owner,
            Some(self.host.account().account_id()),
            session,
            RequestOperation::Get { placement },
            None,
            now,
        )
        .unwrap()
    }
}

async fn encode_request(req: Request) -> Vec<u8> {
    let mut codec = PlacementCodec::default();
    let mut buf = Vec::new();
    codec
        .write_request(&mut buf, req)
        .await
        .expect("write_request encoding failed");
    buf
}

#[tokio::test]
async fn test_frame_header_length_bounds_and_overflow_fuzzing() {
    let f = FuzzFixture::new();
    let session = f.establish_session();
    let payload = b"FuzzPayloadBytesForFrameBoundsTesting";
    let now = unix_timestamp().unwrap();
    let (req, _) = f.create_store_request(session, payload, now);
    let valid_frame = encode_request(req).await;

    // 1. Corrupt magic bytes across all 8 positions
    for i in 0..8 {
        let mut corrupted = valid_frame.clone();
        corrupted[i] ^= 0x55;
        let mut codec = PlacementCodec::with_admission(f.admission.clone());
        let res = codec.read_request(&mut Cursor::new(corrupted)).await;
        assert!(res.is_err(), "Corrupt magic byte at {i} must be rejected");
    }

    // 2. Corrupt wire version (offset 8..10)
    for bad_ver in [0u16, 2, 3, 4, 100, u16::MAX] {
        let mut corrupted = valid_frame.clone();
        corrupted[8..10].copy_from_slice(&bad_ver.to_be_bytes());
        let mut codec = PlacementCodec::with_admission(f.admission.clone());
        let res = codec.read_request(&mut Cursor::new(corrupted)).await;
        assert!(
            res.is_err(),
            "Invalid wire version {bad_ver} must be rejected"
        );
    }

    // 3. Direction byte fuzzing (offset 10): 1 is request, 2 is response
    for bad_dir in [0u8, 2, 3, 4, 255] {
        let mut corrupted = valid_frame.clone();
        corrupted[10] = bad_dir;
        let mut codec = PlacementCodec::with_admission(f.admission.clone());
        let res = codec.read_request(&mut Cursor::new(corrupted)).await;
        assert!(
            res.is_err(),
            "Wrong direction byte {bad_dir} for request must be rejected"
        );
    }

    // 4. Control length bounds fuzzing (offset 12..16)
    for bad_control_len in [
        0u32,
        (MAX_CONTROL_BYTES + 1) as u32,
        65536,
        1_000_000,
        u32::MAX,
    ] {
        let mut corrupted = valid_frame.clone();
        corrupted[12..16].copy_from_slice(&bad_control_len.to_be_bytes());
        let mut codec = PlacementCodec::with_admission(f.admission.clone());
        let res = codec.read_request(&mut Cursor::new(corrupted)).await;
        assert!(
            res.is_err(),
            "Control length {bad_control_len} out of bounds must be rejected"
        );
    }

    // 5. Payload length bounds fuzzing (offset 16..24)
    for bad_payload_len in [
        (MAX_SEALED_BYTES + 1) as u64,
        (MAX_SEALED_BYTES * 2) as u64,
        u64::MAX,
    ] {
        let mut corrupted = valid_frame.clone();
        corrupted[16..24].copy_from_slice(&bad_payload_len.to_be_bytes());
        let mut codec = PlacementCodec::with_admission(f.admission.clone());
        let res = codec.read_request(&mut Cursor::new(corrupted)).await;
        assert!(
            res.is_err(),
            "Payload length {bad_payload_len} out of bounds must be rejected"
        );
    }

    // 6. Truncated frames at various byte positions (header, control, payload)
    for cut in [1, 5, 8, 12, 23, 24, 30, valid_frame.len() - 1] {
        let truncated = valid_frame[..cut].to_vec();
        let mut codec = PlacementCodec::with_admission(f.admission.clone());
        let res = codec.read_request(&mut Cursor::new(truncated)).await;
        assert!(
            res.is_err(),
            "Truncated frame of length {cut} must be rejected"
        );
    }

    // 7. Trailing garbage bytes past EOF
    let mut trailing = valid_frame.clone();
    trailing.extend_from_slice(b"EXTRA_TRAILING_BYTES_VIOLATING_EOF");
    let mut codec = PlacementCodec::with_admission(f.admission.clone());
    let res = codec.read_request(&mut Cursor::new(trailing)).await;
    assert!(res.is_err(), "Trailing bytes past EOF must be rejected");
}

#[tokio::test]
async fn test_control_body_fuzzing_and_tampered_payload_digest() {
    let f = FuzzFixture::new();
    let session = f.establish_session();
    let payload = b"OriginalPayloadDataForTamperTesting";
    let now = unix_timestamp().unwrap();
    let (req, _) = f.create_store_request(session, payload, now);
    let valid_frame = encode_request(req).await;

    let control_len = u32::from_be_bytes(valid_frame[12..16].try_into().unwrap()) as usize;
    let control_start = 24;
    let control_end = control_start + control_len;

    // 1. Corrupt JSON in control body with random noise
    {
        let mut corrupted = valid_frame.clone();
        for b in &mut corrupted[control_start..control_start + 16] {
            *b = 0xFF;
        }
        let mut codec = PlacementCodec::with_admission(f.admission.clone());
        let res = codec.read_request(&mut Cursor::new(corrupted)).await;
        assert!(
            res.is_err(),
            "Syntactically invalid control JSON must be rejected"
        );
    }

    // 2. Structurally invalid JSON (injecting unexpected fields)
    {
        let mut control_json: serde_json::Value =
            serde_json::from_slice(&valid_frame[control_start..control_end]).unwrap();
        control_json["exploit_field"] = serde_json::json!("arbitrary_injection");
        let modified_control = serde_json::to_vec(&control_json).unwrap();

        let mut frame = valid_frame[..24].to_vec();
        frame[12..16].copy_from_slice(&(modified_control.len() as u32).to_be_bytes());
        frame.extend_from_slice(&modified_control);
        frame.extend_from_slice(&valid_frame[control_end..]);

        let mut codec = PlacementCodec::with_admission(f.admission.clone());
        let res = codec.read_request(&mut Cursor::new(frame)).await;
        assert!(
            res.is_err(),
            "Unknown JSON fields must be rejected by deny_unknown_fields"
        );
    }

    // 3. Mismatched payload length claimed in body vs frame header
    {
        let mut control_json: serde_json::Value =
            serde_json::from_slice(&valid_frame[control_start..control_end]).unwrap();
        control_json["body"]["length"] = serde_json::json!(payload.len() + 100);
        let modified_control = serde_json::to_vec(&control_json).unwrap();

        let mut frame = valid_frame[..24].to_vec();
        frame[12..16].copy_from_slice(&(modified_control.len() as u32).to_be_bytes());
        frame.extend_from_slice(&modified_control);
        frame.extend_from_slice(&valid_frame[control_end..]);

        let mut codec = PlacementCodec::with_admission(f.admission.clone());
        let res = codec.read_request(&mut Cursor::new(frame)).await;
        assert!(
            res.is_err(),
            "Mismatched payload length claimed in body must be rejected"
        );
    }

    // 4. Tampered payload bytes (digest mismatch in RequestOperation::Store)
    {
        let mut frame = valid_frame.clone();
        *frame.last_mut().unwrap() ^= 0x01;
        let mut codec = PlacementCodec::with_admission(f.admission.clone());
        let res = codec.read_request(&mut Cursor::new(frame)).await;
        assert!(
            res.is_err(),
            "Tampered payload bytes failing SHA-256 digest check must be rejected"
        );
    }
}

#[tokio::test]
async fn test_timestamp_window_and_clock_skew_fuzzing() {
    let f = FuzzFixture::new();
    let session = f.establish_session();
    let now = unix_timestamp().unwrap();

    // 1. Expired request (issued at now, validated at now + 130 > TTL of 120s)
    {
        let valid_req = f.create_get_request(session, PlacementId::random(), now);
        let check_time = now + 130;
        assert!(
            valid_req.validate(check_time).is_err(),
            "Request older than TTL must fail validation at arrival time"
        );
    }

    // 2. Future skew request (within 120s allowed, > 120s rejected)
    {
        let within_skew_req = f.create_get_request(session, PlacementId::random(), now + 120);
        assert!(
            within_skew_req.validate(now).is_ok(),
            "Request within 120s future skew tolerance must pass validation"
        );
        let future_time = now + 121;
        let future_req = f.create_get_request(session, PlacementId::random(), future_time);
        assert!(
            future_req.validate(now).is_err(),
            "Request with future skew > 120s must fail validation at arrival time"
        );
    }

    // 3. Inverted timestamp (expires_at <= issued_at)
    {
        let mut inverted_req = f.create_get_request(session, PlacementId::random(), now);
        inverted_req.control.auth.expires_at = inverted_req.control.auth.issued_at;
        assert!(
            inverted_req.validate(now).is_err(),
            "Inverted timestamp (expires_at <= issued_at) must fail validation"
        );
    }

    // 4. Clock rollback detection in Admission controller
    {
        let req = f.create_get_request(session, PlacementId::random(), now);
        let admit_res = f.admission.admit(&req.control, now);
        assert!(
            admit_res.is_ok(),
            "Initial admit at current time should succeed"
        );

        // Simulate client presenting a request with clock stepped back 40s
        let rollback_req =
            f.create_get_request(session, PlacementId::random(), now.saturating_sub(40));
        let rollback_res = f
            .admission
            .admit(&rollback_req.control, now.saturating_sub(40));
        assert!(
            rollback_res.is_err(),
            "Clock rollback relative to Admission monotonic tracker must be rejected"
        );
    }
}

#[tokio::test]
async fn test_replay_rejection_and_guardrail_2_anti_eviction() {
    let f = FuzzFixture::new();
    let session = f.establish_session();
    let placement = PlacementId::random();
    let now = unix_timestamp().unwrap();

    // 1. Send legitimate Request 1 with nonce N1
    let req1 = f.create_get_request(session, placement, now);
    let nonce1 = req1.control.auth.nonce;

    // First admission of req1 must succeed
    let permit1 = f.admission.admit(&req1.control, now);
    assert!(permit1.is_ok(), "First admission of req1 must succeed");

    // 2. Immediate replay of req1 must fail with replay rejection
    let replay_res = f.admission.admit(&req1.control, now);
    assert!(
        replay_res.is_err(),
        "Replay of req1 with same nonce must be rejected"
    );

    // 3. GUARDRAIL 2 ANTI-EVICTION VALIDATION:
    // Flood 1,000 invalid requests with corrupt Ed25519 signatures and mutated nonces.
    // Invariant: Because verification executes signature validation BEFORE checking or
    // updating the replay cache, invalid requests must NEVER evict or pollute valid nonces.
    let base_control = req1.control.clone();
    for i in 0..1000 {
        let mut invalid_control = base_control.clone();
        // Corrupt signature
        invalid_control.auth.signature[0] ^= 0xFF;
        invalid_control.auth.signature[63] ^= 0xAA;
        // Mutate nonce to attempt cache pollution
        invalid_control.auth.nonce[0] = (i & 0xFF) as u8;
        invalid_control.auth.nonce[1] = ((i >> 8) & 0xFF) as u8;

        let admit_res = f.admission.admit(&invalid_control, now);
        assert!(
            admit_res.is_err(),
            "Invalid request with corrupted signature must fail admission"
        );
    }

    // 4. Verify original req1 is STILL remembered as replayed (NOT evicted by the 1,000 bad requests)
    let replay_check = f.admission.admit(&req1.control, now);
    assert!(
        replay_check.is_err(),
        "Nonce N1 must NOT have been evicted by 1,000 invalid requests (Anti-Eviction invariant violated!)"
    );

    // 5. Verify that fresh valid request with new nonce N2 succeeds normally
    // (proving the cache did not enter an unrecoverable or exhausted state)
    let req2 = f.create_get_request(session, placement, now);
    assert_ne!(req2.control.auth.nonce, nonce1);
    let permit2 = f.admission.admit(&req2.control, now);
    assert!(
        permit2.is_ok(),
        "Fresh valid request req2 must succeed after flood"
    );
}

#[tokio::test]
async fn test_signature_mutation_and_cryptographic_tampering() {
    let f = FuzzFixture::new();
    let session = f.establish_session();
    let placement = PlacementId::random();
    let now = unix_timestamp().unwrap();

    // 1. Single bit flips in Ed25519 signature
    for bit in [0, 7, 15, 31, 63] {
        let mut tampered = f.create_get_request(session, placement, now);
        tampered.control.auth.signature[bit] ^= 0x01;
        assert!(
            tampered.validate(now).is_err(),
            "Signature with flipped bit at {bit} must fail validation"
        );
    }

    // 2. Tampered device public key
    {
        let mut tampered = f.create_get_request(session, placement, now);
        tampered.control.auth.certificate.device_public_key[0] ^= 0xFF;
        assert!(
            tampered.validate(now).is_err(),
            "Tampered device public key must fail validation"
        );
    }

    // 3. Account ID spoofing (tampered account ID in certificate)
    {
        let other_bundle = IdentityBundle::from_mnemonic(
            &bip39::Mnemonic::from_entropy(&[99u8; 32]).unwrap(),
            now.saturating_sub(100),
        )
        .unwrap();
        let mut tampered = f.create_get_request(session, placement, now);
        tampered.control.auth.certificate.account_id = other_bundle.account().account_id();
        assert!(
            tampered.validate(now).is_err(),
            "Spoofed account ID in certificate must fail validation"
        );
    }

    // 4. Mismatched target host
    {
        let other_host = IdentityBundle::from_mnemonic(
            &bip39::Mnemonic::from_entropy(&[123u8; 32]).unwrap(),
            now.saturating_sub(100),
        )
        .unwrap();
        let mut tampered = f.create_get_request(session, placement, now);
        tampered.control.auth.target = Some(other_host.account().account_id());
        let res = f.admission.admit(&tampered.control, now);
        assert!(res.is_err(), "Target host mismatch must fail admission");
    }
}
