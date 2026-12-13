use crate::network::protocol::*;
use crate::{
    config::BackditConfig,
    identity::IdentityBundle,
    metadata::{PlacementId, ReceiptBinding, StorageReceipt},
    runtime_config::RuntimeConfig,
    storage::{
        HostedObjectStore,
        sealing::{ProofRecipientContext, UnsealedPayload, answer_challenge, unseal},
    },
    workers::WorkerSet,
};
use futures::io::Cursor;
use libp2p::PeerId;
use sha2::{Digest, Sha256};
use std::{io, sync::Arc};

pub(super) struct Fixture {
    owner: IdentityBundle,
    host: IdentityBundle,
    admission: Arc<Admission>,
    now: u64,
}

#[path = "../audit_tests.rs"]
mod audit_tests;

#[test]
fn fresh_authenticated_hello_replaces_lost_challenge_but_replay_cannot_replace_it() {
    let f = Fixture::new();
    let hello = || {
        Request::signed(
            &f.owner,
            Some(f.host.account().account_id()),
            [0; 32],
            RequestOperation::Hello,
            None,
            f.now,
        )
        .unwrap()
    };
    let first = hello();
    let old = f.admission.hello(&first.control, f.peer(), f.now).unwrap();
    let old_challenge = old.clone().into_challenge().unwrap();
    let old_proof = answer_challenge(
        f.owner.account(),
        f.owner.device_keypair(),
        &old_challenge,
        ProofRecipientContext {
            host: f.host.account().account_id(),
            connection: &old_challenge.connection,
            now: f.now,
        },
    )
    .unwrap();
    let second = hello();
    let replacement = f.admission.hello(&second.control, f.peer(), f.now).unwrap();
    assert_ne!(replacement.session, old.session);
    assert!(f.admission.hello(&first.control, f.peer(), f.now).is_err());
    let stale = Request::signed(
        &f.owner,
        Some(f.host.account().account_id()),
        old.session,
        RequestOperation::Prove {
            proof: old_proof.into(),
        },
        None,
        f.now,
    )
    .unwrap();
    assert!(f.admission.prove(&stale.control, f.peer(), f.now).is_err());
    let challenge = replacement.into_challenge().unwrap();
    let proof = answer_challenge(
        f.owner.account(),
        f.owner.device_keypair(),
        &challenge,
        ProofRecipientContext {
            host: f.host.account().account_id(),
            connection: &challenge.connection,
            now: f.now,
        },
    )
    .unwrap();
    let current = Request::signed(
        &f.owner,
        Some(f.host.account().account_id()),
        challenge.connection.session,
        RequestOperation::Prove {
            proof: proof.into(),
        },
        None,
        f.now,
    )
    .unwrap();
    f.admission
        .prove(&current.control, f.peer(), f.now)
        .unwrap();
}
impl Fixture {
    fn new() -> Self {
        let now = super::wire::current_time().unwrap();
        let owner = IdentityBundle::from_mnemonic(
            &bip39::Mnemonic::from_entropy(&[23; 32]).unwrap(),
            now - 1,
        )
        .unwrap();
        let host = IdentityBundle::from_mnemonic(
            &bip39::Mnemonic::from_entropy(&[44; 32]).unwrap(),
            now - 1,
        )
        .unwrap();
        let admission = Arc::new(Admission::new(host.account().account_id(), vec![]).unwrap());
        Self {
            owner,
            host,
            admission,
            now,
        }
    }
    fn peer(&self) -> PeerId {
        self.owner.device_keypair().public().to_peer_id()
    }
    fn session(&self) -> [u8; 32] {
        let hello = Request::signed(
            &self.owner,
            Some(self.host.account().account_id()),
            [0; 32],
            RequestOperation::Hello,
            None,
            self.now,
        )
        .unwrap();
        let wire = self
            .admission
            .hello(&hello.control, self.peer(), self.now)
            .unwrap();
        let token = wire.session;
        let reply = Response::signed(
            &self.host,
            &hello.control,
            token,
            ResponseOperation::Challenge {
                challenge: wire.clone(),
            },
            vec![],
            self.now,
        )
        .unwrap();
        reply
            .verify_for(
                &hello.control,
                self.host.device_keypair().public().to_peer_id(),
                Some(self.host.account().account_id()),
                &[],
                self.now,
            )
            .unwrap();
        let challenge = wire.into_challenge().unwrap();
        let proof = answer_challenge(
            self.owner.account(),
            self.owner.device_keypair(),
            &challenge,
            ProofRecipientContext {
                host: self.host.account().account_id(),
                connection: &challenge.connection,
                now: self.now,
            },
        )
        .unwrap();
        let prove = Request::signed(
            &self.owner,
            Some(self.host.account().account_id()),
            token,
            RequestOperation::Prove {
                proof: proof.into(),
            },
            None,
            self.now,
        )
        .unwrap();
        let expires = self
            .admission
            .prove(&prove.control, self.peer(), self.now)
            .unwrap();
        assert!(
            self.admission
                .prove(&prove.control, self.peer(), self.now)
                .is_err()
        );
        let ready = Response::signed(
            &self.host,
            &prove.control,
            token,
            ResponseOperation::Ready {
                expires_at: expires,
                pool_open: Some(true),
            },
            vec![],
            self.now,
        )
        .unwrap();
        ready
            .verify_for(
                &prove.control,
                self.host.device_keypair().public().to_peer_id(),
                None,
                &[],
                self.now,
            )
            .unwrap();
        assert!(
            self.admission
                .hello(&hello.control, self.peer(), self.now)
                .is_err()
        );
        token
    }
    fn store(&self, token: [u8; 32], bytes: &[u8]) -> Request {
        let placement = PlacementId::random();
        let sealed =
            crate::storage::sealing::seal_for_owner(placement, self.owner.account(), bytes)
                .unwrap();
        let mut payload = UnsealedPayload::allocate(sealed.ciphertext.len()).unwrap();
        payload.as_mut_slice().copy_from_slice(&sealed.ciphertext);
        Request::signed(
            &self.owner,
            Some(self.host.account().account_id()),
            token,
            RequestOperation::Store {
                placement,
                length: sealed.source_size,
                digest: Sha256::digest(bytes).into(),
                sealed_length: sealed.sealed_size,
                sealed_root: sealed.sealed_root,
            },
            Some(payload),
            self.now,
        )
        .unwrap()
    }
}
pub(super) async fn encoded(request: Request) -> Vec<u8> {
    let mut output = Cursor::new(Vec::new());
    PlacementCodec::default()
        .write_request(&mut output, request)
        .await
        .unwrap();
    output.into_inner()
}
fn payload_start(frame: &[u8]) -> usize {
    24 + u32::from_be_bytes(frame[12..16].try_into().unwrap()) as usize
}

#[tokio::test]
async fn reusable_frames_preserve_boundaries_and_reject_wrong_peer_and_replay_before_body() {
    let f = Fixture::new();
    let token = f.session();
    let first = encoded(f.store(token, b"first protected body")).await;
    let second = encoded(f.store(token, b"second protected body")).await;
    let mut codec = PlacementCodec::with_admission(f.admission.clone());
    let mut wrong_peer = Cursor::new(first.clone());
    assert!(
        codec
            .read_stream_request(&mut wrong_peer, PeerId::random())
            .await
            .is_err()
    );
    assert_eq!(wrong_peer.position() as usize, payload_start(&first));
    // Rejecting the transport mismatch did not consume the legitimate nonce.
    let mut frames = first.clone();
    frames.extend_from_slice(&second);
    let mut input = Cursor::new(frames);
    let request = codec
        .read_stream_request(&mut input, f.peer())
        .await
        .unwrap();
    let RequestOperation::Store { placement, .. } = request.control.body else {
        panic!()
    };
    assert_eq!(
        crate::storage::sealing::unseal_received(
            f.owner.account(),
            placement,
            f.owner.account().storage_recipient_public(),
            request.payload.unwrap().as_slice(),
        )
        .unwrap()
        .as_slice(),
        b"first protected body"
    );
    assert_eq!(input.position() as usize, first.len());
    let request = codec
        .read_stream_request(&mut input, f.peer())
        .await
        .unwrap();
    let RequestOperation::Store { placement, .. } = request.control.body else {
        panic!()
    };
    assert_eq!(
        crate::storage::sealing::unseal_received(
            f.owner.account(),
            placement,
            f.owner.account().storage_recipient_public(),
            request.payload.unwrap().as_slice(),
        )
        .unwrap()
        .as_slice(),
        b"second protected body"
    );
    assert_eq!(input.position() as usize, first.len() + second.len());
    let mut replay = Cursor::new(first.clone());
    assert!(
        codec
            .read_stream_request(&mut replay, f.peer())
            .await
            .is_err()
    );
    assert_eq!(replay.position() as usize, payload_start(&first));

    let truncated = encoded(f.store(token, b"partially received body")).await;
    assert!(
        codec
            .read_stream_request(
                &mut Cursor::new(&truncated[..truncated.len() - 1]),
                f.peer()
            )
            .await
            .is_err()
    );
    let mut retry = Cursor::new(truncated.clone());
    assert!(
        codec
            .read_stream_request(&mut retry, f.peer())
            .await
            .is_err()
    );
    assert_eq!(retry.position() as usize, payload_start(&truncated));

    let disconnected = encoded(f.store(token, b"revoked capability")).await;
    f.admission.disconnect(f.peer());
    let mut input = Cursor::new(disconnected.clone());
    assert!(
        codec
            .read_stream_request(&mut input, f.peer())
            .await
            .is_err()
    );
    assert_eq!(input.position() as usize, payload_start(&disconnected));
}

#[tokio::test]
async fn proven_store_streams_into_protected_memory_and_receiver_only_ciphertext_reaches_disk() {
    let f = Fixture::new();
    let session = f.session();
    let marker = b"V2_DECODER_RAW_ONLY_RAM_f728c5ab";
    let bytes = marker.repeat(8);
    let frame = encoded(f.store(session, &bytes)).await;
    let mut codec = PlacementCodec::with_admission(f.admission.clone());
    let mut request = codec.read_request(&mut Cursor::new(frame)).await.unwrap();
    request.authorize(&f.admission, f.peer(), f.now).unwrap();
    assert!(
        request
            .authorize(
                &f.admission,
                f.host.device_keypair().public().to_peer_id(),
                f.now
            )
            .is_err()
    );
    assert!(!format!("{request:?}").contains(std::str::from_utf8(marker).unwrap()));
    let RequestOperation::Store {
        placement,
        length,
        sealed_root,
        ..
    } = request.control.body
    else {
        panic!()
    };
    let permit = request.permit.take().unwrap();
    let sealed = f
        .admission
        .admit_sealed(
            &permit,
            f.peer(),
            placement,
            length,
            sealed_root,
            request.payload.take().unwrap(),
            f.now,
        )
        .unwrap();
    let temp = tempfile::tempdir().unwrap();
    let workers = WorkerSet::new(tokio_util::sync::CancellationToken::new());
    let config = Arc::new(
        RuntimeConfig::new(BackditConfig::default(), &temp.path().join("config.toml")).unwrap(),
    );
    let store = HostedObjectStore::open(temp.path().join("hosted"), config, workers.clone())
        .await
        .unwrap();
    store.put(sealed).await.unwrap();
    let returned = store.get_sealed(placement).await.unwrap().unwrap();
    assert_eq!(
        unseal(f.owner.account(), &returned).unwrap().as_slice(),
        bytes
    );
    assert!(unseal(f.host.account(), &returned).is_err());
    workers
        .drain(std::time::Duration::from_secs(10))
        .await
        .unwrap();
    drop(store);
    fn scan(root: &std::path::Path, marker: &[u8]) {
        for entry in std::fs::read_dir(root).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_dir() {
                scan(&entry.path(), marker);
            } else {
                assert!(
                    !std::fs::read(entry.path())
                        .unwrap()
                        .windows(marker.len())
                        .any(|w| w == marker)
                );
            }
        }
    }
    scan(temp.path(), marker);
}

#[tokio::test]
async fn missing_proof_wrong_session_and_replayed_nonce_fail_before_payload_read() {
    let f = Fixture::new();
    let token = f.session();
    let unknown = encoded(f.store([7; 32], b"unproved")).await;
    let start = payload_start(&unknown);
    let mut input = Cursor::new(unknown);
    let mut codec = PlacementCodec::with_admission(f.admission.clone());
    assert!(codec.read_request(&mut input).await.is_err());
    assert_eq!(input.position() as usize, start);
    let frame = encoded(f.store(token, b"valid raw input")).await;
    codec
        .read_request(&mut Cursor::new(frame.clone()))
        .await
        .unwrap();
    let mut input = Cursor::new(frame.clone());
    assert!(codec.read_request(&mut input).await.is_err());
    assert_eq!(input.position() as usize, payload_start(&frame));
    let mut no_admission = PlacementCodec::default();
    let mut input = Cursor::new(frame);
    assert!(no_admission.read_request(&mut input).await.is_err());
}

#[tokio::test]
async fn framing_versions_limits_exact_bytes_and_tampered_control_fail_closed() {
    let f = Fixture::new();
    let token = f.session();
    let frame = encoded(f.store(token, b"raw input must be authenticated")).await;
    for offset in [0, 9, 10, 11] {
        let mut changed = frame.clone();
        changed[offset] ^= 1;
        assert!(
            PlacementCodec::with_admission(f.admission.clone())
                .read_request(&mut Cursor::new(changed))
                .await
                .is_err()
        );
    }
    for control_length in [0u32, MAX_CONTROL_BYTES as u32 + 1, u32::MAX] {
        let mut changed = frame[..24].to_vec();
        changed[12..16].copy_from_slice(&control_length.to_be_bytes());
        let mut input = Cursor::new(changed);
        assert!(
            PlacementCodec::default()
                .read_request(&mut input)
                .await
                .is_err()
        );
        assert_eq!(input.position(), 24);
    }
    let mut huge = frame[..24].to_vec();
    huge[16..24].copy_from_slice(&u64::MAX.to_be_bytes());
    assert!(
        PlacementCodec::default()
            .read_request(&mut Cursor::new(huge))
            .await
            .is_err()
    );
    let start = payload_start(&frame);
    let mut value: serde_json::Value = serde_json::from_slice(&frame[24..start]).unwrap();
    value["body"]["length"] = serde_json::json!(999);
    let changed_control = serde_json::to_vec(&value).unwrap();
    let mut changed = frame[..24].to_vec();
    changed[12..16].copy_from_slice(&(changed_control.len() as u32).to_be_bytes());
    changed.extend_from_slice(&changed_control);
    changed.extend_from_slice(&frame[start..]);
    let mut input = Cursor::new(changed);
    assert!(
        PlacementCodec::with_admission(f.admission.clone())
            .read_request(&mut input)
            .await
            .is_err()
    );
    assert_eq!(input.position() as usize, 24 + changed_control.len());
    let mut tampered = frame;
    *tampered.last_mut().unwrap() ^= 1;
    assert!(
        PlacementCodec::with_admission(f.admission.clone())
            .read_request(&mut Cursor::new(tampered))
            .await
            .is_err()
    );
}

mod framing;
