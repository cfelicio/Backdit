use super::*;

#[tokio::test]
async fn interrupted_or_extra_body_consumes_nonce_and_wipes_owned_input() {
    let f = Fixture::new();
    let token = f.session();
    let frame = encoded(f.store(token, b"cancelled input")).await;
    let mut codec = PlacementCodec::with_admission(f.admission.clone());
    assert!(
        codec
            .read_request(&mut Cursor::new(frame[..frame.len() - 1].to_vec()))
            .await
            .is_err()
    );
    let mut retry = Cursor::new(frame.clone());
    assert!(codec.read_request(&mut retry).await.is_err());
    assert_eq!(retry.position() as usize, payload_start(&frame));
    let frame = encoded(f.store(token, b"another input")).await;
    let mut trailing = frame.clone();
    trailing.push(99);
    assert!(
        codec
            .read_request(&mut Cursor::new(trailing))
            .await
            .is_err()
    );
    assert!(codec.read_request(&mut Cursor::new(frame)).await.is_err());
}

#[tokio::test]
async fn revoked_disconnected_or_renewed_sessions_cannot_reuse_decoded_permits() {
    let f = Fixture::new();
    let token = f.session();
    let mut codec = PlacementCodec::with_admission(f.admission.clone());
    let request = codec
        .read_request(&mut Cursor::new(
            encoded(f.store(token, b"before disconnect")).await,
        ))
        .await
        .unwrap();
    f.admission.disconnect(f.peer());
    assert!(request.authorize(&f.admission, f.peer(), f.now).is_err());
    let token = f.session();
    let request = codec
        .read_request(&mut Cursor::new(
            encoded(f.store(token, b"before renewal")).await,
        ))
        .await
        .unwrap();
    f.session();
    assert!(request.authorize(&f.admission, f.peer(), f.now).is_err());
    let revocation =
        crate::device::DeviceRevocation::issue(f.owner.account(), f.peer(), f.now).unwrap();
    f.admission.apply_revocation(revocation.clone()).unwrap();
    let hello = Request::signed(
        &f.owner,
        None,
        [0; 32],
        RequestOperation::Hello,
        None,
        f.now,
    )
    .unwrap();
    assert!(f.admission.hello(&hello.control, f.peer(), f.now).is_err());
    let restored = Admission::new(f.host.account().account_id(), vec![revocation]).unwrap();
    assert!(restored.hello(&hello.control, f.peer(), f.now).is_err());
}

#[test]
fn signed_replies_bind_transport_target_nonce_operation_receipt_owner_and_recipient() {
    let f = Fixture::new();
    let token = f.session();
    let request = f.store(token, b"stored source");
    let RequestOperation::Store {
        placement,
        length,
        sealed_length,
        sealed_root,
        ..
    } = request.control.body
    else {
        panic!()
    };
    let receipt = StorageReceipt::sign(
        ReceiptBinding {
            placement_id: placement,
            owner_account_id: f.owner.account().account_id(),
            storage_recipient_public_key: f.owner.account().storage_recipient_public(),
            source_size: length,
            sealed_size: sealed_length,
            sealed_root,
            sealed_audit_root: [43; 32],
            store_fingerprint: request
                .control
                .body
                .store_fingerprint(
                    f.owner.account().account_id(),
                    f.owner.account().storage_recipient_public(),
                )
                .unwrap(),
        },
        f.now,
        f.host.certificate(),
        f.host.device_keypair(),
    )
    .unwrap();
    let response = Response::signed(
        &f.host,
        &request.control,
        token,
        ResponseOperation::Stored {
            receipt: receipt.clone(),
        },
        vec![],
        f.now,
    )
    .unwrap();
    let host_peer = f.host.device_keypair().public().to_peer_id();
    response
        .verify_for(&request.control, host_peer, None, &[], f.now)
        .unwrap();
    assert!(
        response
            .verify_for(&request.control, f.peer(), None, &[], f.now)
            .is_err()
    );
    let other = f.store(token, b"stored source");
    assert!(
        response
            .verify_for(&other.control, host_peer, None, &[], f.now)
            .is_err()
    );
    let get = Request::signed(
        &f.owner,
        Some(f.host.account().account_id()),
        token,
        RequestOperation::Get { placement },
        None,
        f.now,
    )
    .unwrap();
    let mislabelled = Response::signed(
        &f.host,
        &get.control,
        token,
        ResponseOperation::Stored { receipt },
        vec![],
        f.now,
    )
    .unwrap();
    assert!(
        mislabelled
            .verify_for(&get.control, host_peer, None, &[], f.now)
            .is_err()
    );
}

#[test]
fn replay_cache_is_not_forgotten_during_live_session_and_clock_rollback_fails() {
    let f = Fixture::new();
    let token = f.session();
    let request = f.store(token, b"data");
    f.admission.admit(&request.control, f.now).unwrap();
    assert!(f.admission.admit(&request.control, f.now).is_err());
    // Simulate a clock that advanced and then rolled back substantially.
    let advanced = Request::signed(
        &f.owner,
        Some(f.host.account().account_id()),
        token,
        RequestOperation::Get {
            placement: PlacementId::random(),
        },
        None,
        f.now + 60,
    )
    .unwrap();
    f.admission.admit(&advanced.control, f.now + 60).unwrap();
    assert_eq!(
        f.admission
            .admit(&request.control, f.now)
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
}

#[test]
fn historical_receipt_survives_host_device_replacement_and_checks_revocation_at_storage_time() {
    let f = Fixture::new();
    let token = f.session();
    let request = f.store(token, b"durable receipt");
    let RequestOperation::Store {
        placement,
        length,
        sealed_length,
        sealed_root,
        ..
    } = request.control.body
    else {
        panic!()
    };
    let receipt = StorageReceipt::sign(
        ReceiptBinding {
            placement_id: placement,
            owner_account_id: f.owner.account().account_id(),
            storage_recipient_public_key: f.owner.account().storage_recipient_public(),
            source_size: length,
            sealed_size: sealed_length,
            sealed_root,
            sealed_audit_root: [43; 32],
            store_fingerprint: request
                .control
                .body
                .store_fingerprint(
                    f.owner.account().account_id(),
                    f.owner.account().storage_recipient_public(),
                )
                .unwrap(),
        },
        f.now,
        f.host.certificate(),
        f.host.device_keypair(),
    )
    .unwrap();
    let replacement = IdentityBundle::from_mnemonic(
        &bip39::Mnemonic::from_entropy(&[44; 32]).unwrap(),
        f.now + 1,
    )
    .unwrap();
    assert_eq!(
        replacement.account().account_id(),
        f.host.account().account_id()
    );
    assert_ne!(
        replacement.device_keypair().public().to_peer_id(),
        f.host.device_keypair().public().to_peer_id()
    );
    let later_revocation = crate::device::DeviceRevocation::issue(
        f.host.account(),
        f.host.device_keypair().public().to_peer_id(),
        f.now + 1,
    )
    .unwrap();
    // v0.1.6: ResponseOperation::Stored must reject a receipt signed by a different device PeerId
    // or with a stale stored_at (< now - REQUEST_TTL).
    let stored_response = Response::signed(
        &replacement,
        &request.control,
        token,
        ResponseOperation::Stored {
            receipt: receipt.clone(),
        },
        vec![],
        f.now + 2,
    )
    .unwrap();
    assert!(
        stored_response
            .verify_for(
                &request.control,
                replacement.device_keypair().public().to_peer_id(),
                Some(f.host.account().account_id()),
                std::slice::from_ref(&later_revocation),
                f.now + 2,
            )
            .is_err(),
        "Stored must reject receipt whose host_device_peer_id != actual_peer"
    );

    // Same-peer Stored with stale stored_at (< now - REQUEST_TTL) must also be rejected.
    let stale_now = f.now + 200;
    let stale_sealed = crate::storage::sealing::seal_for_owner(
        receipt.placement_id,
        f.owner.account(),
        b"durable receipt",
    )
    .unwrap();
    let mut stale_payload = UnsealedPayload::allocate(stale_sealed.ciphertext.len()).unwrap();
    stale_payload
        .as_mut_slice()
        .copy_from_slice(&stale_sealed.ciphertext);
    let stale_req = Request::signed(
        &f.owner,
        Some(f.host.account().account_id()),
        token,
        RequestOperation::Store {
            placement: receipt.placement_id,
            length: receipt.source_size,
            digest: Sha256::digest(b"durable receipt").into(),
            sealed_length: stale_sealed.sealed_size,
            sealed_root: stale_sealed.sealed_root,
        },
        Some(stale_payload),
        stale_now,
    )
    .unwrap();
    let stale_stored = Response::signed(
        &f.host,
        &stale_req.control,
        token,
        ResponseOperation::Stored {
            receipt: receipt.clone(),
        },
        vec![],
        stale_now,
    )
    .unwrap();
    assert!(
        stale_stored
            .verify_for(
                &stale_req.control,
                f.host.device_keypair().public().to_peer_id(),
                Some(f.host.account().account_id()),
                &[],
                stale_now,
            )
            .is_err(),
        "Stored must reject receipt with stale stored_at < now - REQUEST_TTL"
    );

    // Historical receipts still survive host device replacement on Get (ResponseOperation::Found)
    // as long as the original signer was not revoked at stored_at.
    let sealed_bytes = vec![0xABu8; receipt.sealed_size as usize];
    let sealed_root: [u8; 32] = Sha256::digest(&sealed_bytes).into();
    let sealed_audit_root = crate::storage::audit::SealedAuditTree::new(&sealed_bytes)
        .unwrap()
        .root();
    let get_receipt = StorageReceipt::sign(
        ReceiptBinding {
            placement_id: receipt.placement_id,
            owner_account_id: f.owner.account().account_id(),
            storage_recipient_public_key: f.owner.account().storage_recipient_public(),
            source_size: receipt.source_size,
            sealed_size: receipt.sealed_size,
            sealed_root,
            sealed_audit_root,
            store_fingerprint: receipt.store_fingerprint,
        },
        f.now,
        f.host.certificate(),
        f.host.device_keypair(),
    )
    .unwrap();
    let get_request = Request::signed(
        &f.owner,
        Some(f.host.account().account_id()),
        token,
        RequestOperation::Get {
            placement: get_receipt.placement_id,
        },
        None,
        f.now + 2,
    )
    .unwrap();
    let found_response = Response::signed(
        &replacement,
        &get_request.control,
        token,
        ResponseOperation::Found {
            receipt: get_receipt,
        },
        sealed_bytes,
        f.now + 2,
    )
    .unwrap();
    found_response
        .verify_for(
            &get_request.control,
            replacement.device_keypair().public().to_peer_id(),
            Some(f.host.account().account_id()),
            &[later_revocation],
            f.now + 2,
        )
        .unwrap();
    let earlier_revocation = crate::device::DeviceRevocation::issue(
        f.host.account(),
        f.host.device_keypair().public().to_peer_id(),
        f.now - 1,
    )
    .unwrap();
    assert!(
        receipt
            .verify_account(f.host.account().account_id(), &[earlier_revocation])
            .is_err()
    );
}

#[tokio::test]
async fn unknown_duplicate_fields_and_invalid_signatures_are_rejected_before_body_read() {
    let f = Fixture::new();
    let token = f.session();
    let frame = encoded(f.store(token, b"control integrity")).await;
    let start = payload_start(&frame);
    let original: serde_json::Value = serde_json::from_slice(&frame[24..start]).unwrap();
    let mut controls = Vec::new();
    let mut unknown = original.clone();
    unknown["body"]["unknown"] = serde_json::json!(true);
    controls.push(serde_json::to_vec(&unknown).unwrap());
    for parent in ["auth", "certificate"] {
        let mut invalid = original.clone();
        let signature = if parent == "auth" {
            &mut invalid["auth"]["signature"]
        } else {
            &mut invalid["auth"]["certificate"]["signature"]
        };
        signature[0] = serde_json::json!(signature[0].as_u64().unwrap() ^ 1);
        controls.push(serde_json::to_vec(&invalid).unwrap());
    }
    controls.push(
        format!(
            "{{\"auth\":{},\"auth\":{},\"body\":{}}}",
            original["auth"], original["auth"], original["body"]
        )
        .into_bytes(),
    );
    for control in controls {
        let mut altered = frame[..24].to_vec();
        altered[12..16].copy_from_slice(&(control.len() as u32).to_be_bytes());
        altered.extend_from_slice(&control);
        altered.extend_from_slice(&frame[start..]);
        let mut input = Cursor::new(altered);
        assert!(
            PlacementCodec::with_admission(f.admission.clone())
                .read_request(&mut input)
                .await
                .is_err()
        );
        assert_eq!(input.position() as usize, control.len() + 24);
    }
}

#[tokio::test]
async fn decoded_permit_cannot_authorize_mutated_input_or_a_different_signed_request() {
    let f = Fixture::new();
    let token = f.session();
    let bytes = b"authorized exact content";
    let mut request = PlacementCodec::with_admission(f.admission.clone())
        .read_request(&mut Cursor::new(encoded(f.store(token, bytes)).await))
        .await
        .unwrap();
    request.authorize(&f.admission, f.peer(), f.now).unwrap();
    let original = request.control.clone();
    if let RequestOperation::Store { placement, .. } = &mut request.control.body {
        *placement = PlacementId::random();
    }
    assert!(request.authorize(&f.admission, f.peer(), f.now).is_err());
    request.control = original.clone();
    request.payload.as_mut().unwrap().as_mut_slice()[0] ^= 1;
    assert!(request.authorize(&f.admission, f.peer(), f.now).is_err());
    request.payload.as_mut().unwrap().as_mut_slice()[0] ^= 1;
    request.control = f.store(token, bytes).control;
    assert!(request.authorize(&f.admission, f.peer(), f.now).is_err());
    request.control = original;
    request.authorize(&f.admission, f.peer(), f.now).unwrap();
}
