use super::*;
use crate::{
    network::{NetworkCommand, NetworkError, NetworkHandle},
    storage::audit::{BLOCK_BYTES, MAX_CIPHERTEXT_BYTES, SealedAuditTree},
};

fn audit_request(f: &Fixture) -> Request {
    Request::signed(
        &f.owner,
        Some(f.host.account().account_id()),
        [7; 32],
        RequestOperation::Audit {
            placement: PlacementId::random(),
            block_index: 2,
            challenge: [9; 32],
        },
        None,
        f.now,
    )
    .unwrap()
}

fn audit_body(request: &Request, ciphertext: &[u8]) -> (ResponseOperation, Vec<u8>) {
    let RequestOperation::Audit {
        placement,
        block_index,
        challenge,
    } = request.control.body
    else {
        panic!("expected audit request")
    };
    let tree = SealedAuditTree::new(ciphertext).unwrap();
    let start = block_index as usize * BLOCK_BYTES;
    let end = (start + BLOCK_BYTES).min(ciphertext.len());
    (
        ResponseOperation::Audit {
            placement,
            block_index,
            challenge,
            sealed_root: Sha256::digest(ciphertext).into(),
            sealed_audit_root: tree.root(),
            sealed_size: ciphertext.len() as u64,
            proof: tree.proof(block_index).unwrap(),
            draining_deadline: None,
        },
        ciphertext[start..end].to_vec(),
    )
}

fn reply(f: &Fixture, request: &Request, ciphertext: &[u8]) -> Response {
    let (body, payload) = audit_body(request, ciphertext);
    Response::signed(
        &f.host,
        &request.control,
        request.control.auth.session,
        body,
        payload,
        f.now,
    )
    .unwrap()
}

async fn response_frame(response: Response) -> Vec<u8> {
    let mut output = Cursor::new(Vec::new());
    PlacementCodec::default()
        .write_response(&mut output, response)
        .await
        .unwrap();
    output.into_inner()
}

#[tokio::test]
async fn signed_short_tail_roundtrips_actual_bytes_and_detects_body_mutation() {
    let f = Fixture::new();
    let request = audit_request(&f);
    let ciphertext = vec![31; BLOCK_BYTES * 2 + 17];
    let frame = response_frame(reply(&f, &request, &ciphertext)).await;
    let start = payload_start(&frame);
    assert_eq!(frame.len() - start, 17);
    let response = PlacementCodec::default()
        .read_response(&mut Cursor::new(frame.clone()))
        .await
        .unwrap();
    response
        .verify_for(
            &request.control,
            f.host.device_keypair().public().to_peer_id(),
            Some(f.host.account().account_id()),
            &[],
            f.now,
        )
        .unwrap();
    assert_eq!(response.payload, ciphertext[BLOCK_BYTES * 2..]);

    let mut corrupted = frame;
    corrupted[start] ^= 1;
    assert!(
        PlacementCodec::default()
            .read_response(&mut Cursor::new(corrupted))
            .await
            .is_err()
    );
}

#[test]
fn valid_host_signatures_and_proofs_do_not_replace_audit_request_correlation() {
    let f = Fixture::new();
    let request = audit_request(&f);
    let ciphertext = vec![31; BLOCK_BYTES * 2 + 17];
    for mismatch in 0..3 {
        let mut other = request.control.body.clone();
        let RequestOperation::Audit {
            placement,
            block_index,
            challenge,
        } = &mut other
        else {
            unreachable!()
        };
        match mismatch {
            0 => *block_index = 0,
            1 => challenge[0] ^= 1,
            _ => *placement = PlacementId::random(),
        }
        let other = Request::signed(
            &f.owner,
            Some(f.host.account().account_id()),
            request.control.auth.session,
            other,
            None,
            f.now,
        )
        .unwrap();
        let (body, payload) = audit_body(&other, &ciphertext);
        // Keep the actual request's nonce/session: only operation correlation is wrong.
        let response = Response::signed(
            &f.host,
            &request.control,
            request.control.auth.session,
            body,
            payload,
            f.now,
        )
        .unwrap();
        response.validate(f.now).unwrap();
        assert_eq!(response.control.auth.nonce, request.control.auth.nonce);
        assert!(
            response
                .verify_for(
                    &request.control,
                    f.host.device_keypair().public().to_peer_id(),
                    Some(f.host.account().account_id()),
                    &[],
                    f.now,
                )
                .is_err()
        );
    }
}

// An authenticated malicious host can sign malformed controls even though the
// normal response constructor rejects their payload shape.
fn sign_malformed_control(f: &Fixture, response: &mut Response) {
    let auth = &response.control.auth;
    response.control.auth = PacketAuth::signed(
        &f.host,
        auth.target,
        auth.session,
        auth.nonce,
        &response.control.body,
        true,
        f.now,
    )
    .unwrap();
    response
        .control
        .auth
        .verify(&response.control.body, true, f.now)
        .unwrap();
}

fn raw_response_frame(response: &Response) -> Vec<u8> {
    let control = serde_json::to_vec(&response.control).unwrap();
    let mut frame = b"BKDTNET1".to_vec();
    frame.extend_from_slice(&WIRE_VERSION.to_be_bytes());
    frame.extend_from_slice(&[2, 0]);
    frame.extend_from_slice(&(control.len() as u32).to_be_bytes());
    frame.extend_from_slice(&(response.payload.len() as u64).to_be_bytes());
    frame.extend_from_slice(&control);
    frame.extend_from_slice(&response.payload);
    frame
}

#[tokio::test]
async fn authenticated_malformed_audit_shapes_fail_before_reading_the_block() {
    let f = Fixture::new();
    let request = audit_request(&f);
    let ciphertext = vec![31; BLOCK_BYTES * 2 + 17];
    for malformed in 0..6 {
        let mut response = reply(&f, &request, &ciphertext);
        let ResponseOperation::Audit {
            block_index,
            sealed_size,
            proof,
            ..
        } = &mut response.control.body
        else {
            unreachable!()
        };
        match malformed {
            0 => *block_index = 3,
            1 => *sealed_size = 0,
            2 => *sealed_size = MAX_CIPHERTEXT_BYTES as u64 + 1,
            3 => *sealed_size = u64::MAX,
            4 => {
                proof.pop();
            }
            _ => proof.push([42; 32]),
        }
        sign_malformed_control(&f, &mut response);
        let frame = raw_response_frame(&response);
        let start = payload_start(&frame);
        let mut input = Cursor::new(frame);
        assert!(
            PlacementCodec::default()
                .read_response(&mut input)
                .await
                .is_err()
        );
        assert_eq!(input.position() as usize, start);
    }

    // The signed control is unchanged, but the frame advertises the wrong body size.
    let mut frame = response_frame(reply(&f, &request, &ciphertext)).await;
    frame[16..24].copy_from_slice(&(BLOCK_BYTES as u64).to_be_bytes());
    let start = payload_start(&frame);
    let mut input = Cursor::new(frame);
    assert!(
        PlacementCodec::default()
            .read_response(&mut input)
            .await
            .is_err()
    );
    assert_eq!(input.position() as usize, start);
}

#[tokio::test]
async fn receipt_only_client_rejects_a_valid_host_proof_for_replacement_ciphertext() {
    let f = Fixture::new();
    let original = vec![31; BLOCK_BYTES * 2 + 17];
    let replacement = vec![32; original.len()];
    let receipt = StorageReceipt::sign(
        ReceiptBinding {
            placement_id: PlacementId::random(),
            owner_account_id: f.owner.account().account_id(),
            storage_recipient_public_key: f.owner.account().storage_recipient_public(),
            source_size: original.len() as u64 - 72,
            sealed_size: original.len() as u64,
            sealed_root: Sha256::digest(&original).into(),
            sealed_audit_root: SealedAuditTree::new(&original).unwrap().root(),
            store_fingerprint: [43; 32],
        },
        f.now,
        f.host.certificate(),
        f.host.device_keypair(),
    )
    .unwrap();
    let host_peer = f.host.device_keypair().public().to_peer_id();
    let endpoint = HostEndpoint {
        account: f.host.account().account_id(),
        peer: host_peer,
    };
    let (cmd_tx, mut commands) = tokio::sync::mpsc::channel(4);
    let workers = WorkerSet::new(tokio_util::sync::CancellationToken::new());
    let owner_peer = f.peer();
    let client = PlacementClient::new(
        Arc::new(f.owner),
        NetworkHandle { cmd_tx },
        endpoint,
        vec![],
        workers.clone(),
    )
    .unwrap();
    let expected_placement = receipt.placement_id;
    let historical_root = receipt.sealed_root;
    let mock = tokio::spawn(async move {
        let mut audits = 0;
        while audits < 2 {
            let command = commands.recv().await.expect("client command");
            if matches!(command, NetworkCommand::RecordPeerPoolStatus { .. }) {
                continue;
            }
            let NetworkCommand::Placement {
                peer,
                request,
                response,
                ..
            } = command
            else {
                panic!("unexpected non-placement command")
            };
            assert_eq!(peer, host_peer);
            let now = crate::network::protocol::wire::current_time().unwrap();
            let (session, body, payload) = match &request.control.body {
                RequestOperation::Hello => {
                    let challenge = f
                        .admission
                        .hello(&request.control, owner_peer, now)
                        .unwrap();
                    (
                        challenge.session,
                        ResponseOperation::Challenge { challenge },
                        vec![],
                    )
                }
                RequestOperation::Prove { .. } => {
                    let expires_at = f
                        .admission
                        .prove(&request.control, owner_peer, now)
                        .unwrap();
                    (
                        request.control.auth.session,
                        ResponseOperation::Ready {
                            expires_at,
                            pool_open: Some(true),
                        },
                        vec![],
                    )
                }
                RequestOperation::Audit {
                    placement,
                    block_index,
                    ..
                } => {
                    assert_eq!(*placement, expected_placement);
                    assert_eq!(*block_index, 2);
                    let ciphertext = if audits == 0 { &original } else { &replacement };
                    let (mut body, payload) = audit_body(&request, ciphertext);
                    if audits == 1 {
                        let ResponseOperation::Audit { sealed_root, .. } = &mut body else {
                            unreachable!()
                        };
                        // Even retaining the correct whole-object digest cannot excuse a
                        // different, internally valid sealed-block commitment.
                        *sealed_root = historical_root;
                    }
                    audits += 1;
                    (request.control.auth.session, body, payload)
                }
                _ => panic!("receipt-only audit must not perform Get or Store"),
            };
            let reply =
                Response::signed(&f.host, &request.control, session, body, payload, now).unwrap();
            reply
                .verify_for(
                    &request.control,
                    host_peer,
                    Some(endpoint.account),
                    &[],
                    now,
                )
                .unwrap();
            assert!(response.send(Ok(reply)).is_ok());
        }
        audits
    });
    client.audit_block(&receipt, 2).await.unwrap();
    assert!(matches!(
        client.audit_block(&receipt, 2).await,
        Err(NetworkError::CorruptedPlacement)
    ));
    assert_eq!(mock.await.unwrap(), 2);
    workers
        .drain(std::time::Duration::from_secs(10))
        .await
        .unwrap();
}
