use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lost_network_waiter_does_not_cancel_store_and_shutdown_drains_owned_job() {
    let f = Fixture::new().await;
    let token = session(&f.service, &f.owner).await;
    let id = crate::metadata::PlacementId::random();
    let marker = b"LOST_WAITER_RAW_RAM_ONLY_273b4fda";
    let bytes = marker.repeat(7);
    let request = store_request(&f.service, &f.owner, token, id, &bytes);
    let mut frame = Cursor::new(Vec::new());
    PlacementCodec::default()
        .write_request(&mut frame, request)
        .await
        .unwrap();
    let decoded = PlacementCodec::with_admission(f.service.admission())
        .read_request(&mut Cursor::new(frame.into_inner()))
        .await
        .unwrap();
    let (started_tx, started) = tokio::sync::oneshot::channel();
    let (release, held) = std::sync::mpsc::channel();
    f.hook(Checkpoint::Prepared, move || {
        let _ = started_tx.send(());
        held.recv().unwrap();
        Ok(())
    });
    let service = f.service.clone();
    let peer = f.owner.device_keypair().public().to_peer_id();
    let waiter = tokio::spawn(async move { service.handle(decoded, peer).await });
    started.await.unwrap();
    waiter.abort();
    assert!(waiter.await.unwrap_err().is_cancelled());
    f.workers.cancellation_token().cancel();
    release.send(()).unwrap();
    f.workers.drain(Duration::from_secs(5)).await.unwrap();
    assert_eq!(
        f.service
            .metadata
            .get_hosted_placement(id)
            .unwrap()
            .unwrap()
            .state,
        HostedPlacementState::Committed
    );
    let object = f.service.objects.get_sealed(id).await.unwrap().unwrap();
    assert_eq!(
        unseal(f.owner.account(), &object).unwrap().as_slice(),
        bytes
    );
    let raw = Request::signed(
        &f.owner,
        Some(f.service.host_account()),
        [0; 32],
        RequestOperation::Hello,
        None,
        current_time().unwrap(),
    )
    .unwrap();
    assert_error(
        f.service.handle(raw, peer).await.unwrap(),
        RemoteError::ResourceUnavailable,
    );
    f.service.metadata.shutdown().unwrap();
    // Drop redb lock so all artifacts are readable on Windows; retain TempDir.
    drop(f.service);
    scan(f.temp.path(), marker);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn completed_get_and_audit_cannot_reply_after_owner_capability_is_invalidated() {
    for audit in [false, true] {
        for revoke in [false, true] {
            let f = Fixture::new().await;
            let token = session(&f.service, &f.owner).await;
            let id = crate::metadata::PlacementId::random();
            stored(
                store(
                    &f,
                    token,
                    id,
                    b"read authorization survives no revoked wait",
                )
                .await,
            );
            let body = if audit {
                RequestOperation::Audit {
                    placement: id,
                    block_index: 0,
                    challenge: [7; 32],
                }
            } else {
                RequestOperation::Get { placement: id }
            };
            let (started_tx, started) = tokio::sync::oneshot::channel();
            let (release, held) = std::sync::mpsc::channel();
            // The object read/proof has completed successfully. Invalidation must
            // happen during the final handoff, rather than before read admission.
            f.hook(Checkpoint::ReadComplete, move || {
                let _ = started_tx.send(());
                held.recv().unwrap();
                Ok(())
            });
            let service = f.service.clone();
            let owner = f.owner.clone();
            let task = tokio::spawn(async move { operation(&service, &owner, token, body).await });
            tokio::time::timeout(Duration::from_secs(5), started)
                .await
                .unwrap()
                .unwrap();
            let peer = f.owner.device_keypair().public().to_peer_id();
            if revoke {
                f.service
                    .admission()
                    .apply_revocation(
                        DeviceRevocation::issue(f.owner.account(), peer, current_time().unwrap())
                            .unwrap(),
                    )
                    .unwrap();
            } else {
                f.service.admission().disconnect(peer);
            }
            release.send(()).unwrap();
            let reply = tokio::time::timeout(Duration::from_secs(5), task)
                .await
                .unwrap()
                .unwrap();
            assert!(reply.payload.is_empty());
            assert_error(reply, RemoteError::Unauthorized);
            f.workers.drain(Duration::from_secs(5)).await.unwrap();
        }
    }
}

#[tokio::test]
async fn permanent_revocation_survives_restart_and_owner_recovery_uses_new_device() {
    let mut f = Fixture::new().await;
    let token = session(&f.service, &f.owner).await;
    let id = crate::metadata::PlacementId::random();
    let receipt = stored(store(&f, token, id, b"stable owner, replaceable device").await);
    let replacement = identity(51, current_time().unwrap());
    let replacement_token = session(&f.service, &replacement).await;
    let revoked_peer = f.owner.device_keypair().public().to_peer_id();
    let revocation =
        DeviceRevocation::issue(replacement.account(), revoked_peer, current_time().unwrap())
            .unwrap();
    assert!(matches!(
        operation(
            &f.service,
            &replacement,
            replacement_token,
            RequestOperation::Revoke {
                revocation: revocation.clone()
            }
        )
        .await
        .control
        .body,
        ResponseOperation::Revoked
    ));
    assert!(
        f.service
            .admission()
            .hello(
                &Request::signed(
                    &f.owner,
                    Some(f.service.host_account()),
                    [0; 32],
                    RequestOperation::Hello,
                    None,
                    current_time().unwrap()
                )
                .unwrap()
                .control,
                revoked_peer,
                current_time().unwrap()
            )
            .is_err()
    );
    f.restart().await;
    assert_eq!(
        f.service.metadata.device_revocations().unwrap(),
        vec![revocation]
    );
    assert!(
        f.service
            .admission()
            .hello(
                &Request::signed(
                    &f.owner,
                    Some(f.service.host_account()),
                    [0; 32],
                    RequestOperation::Hello,
                    None,
                    current_time().unwrap()
                )
                .unwrap()
                .control,
                revoked_peer,
                current_time().unwrap()
            )
            .is_err()
    );
    let token = session(&f.service, &replacement).await;
    let response = operation(
        &f.service,
        &replacement,
        token,
        RequestOperation::Get { placement: id },
    )
    .await;
    let ResponseOperation::Found { receipt: recovered } = response.control.body else {
        panic!("expected restored placement")
    };
    assert_eq!(recovered, receipt);
    assert!(matches!(
        operation(
            &f.service,
            &replacement,
            token,
            RequestOperation::Delete { placement: id }
        )
        .await
        .control
        .body,
        ResponseOperation::Deleted { .. }
    ));
}

#[tokio::test]
async fn bounded_host_jobs_reject_excess_and_queued_jobs_stop_at_shutdown() {
    let f = Fixture::new().await;
    let hold = f.service.lifecycle.lock().await;
    let mut waiters = Vec::new();
    let peer = f.owner.device_keypair().public().to_peer_id();
    for _ in 0..MAX_HOST_JOBS {
        let service = f.service.clone();
        let request = Request::signed(
            &f.owner,
            Some(service.host_account()),
            [0; 32],
            RequestOperation::Hello,
            None,
            current_time().unwrap(),
        )
        .unwrap();
        waiters.push(tokio::spawn(
            async move { service.handle(request, peer).await },
        ));
    }
    tokio::time::timeout(Duration::from_secs(2), async {
        while f.service.jobs.available_permits() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let request = Request::signed(
        &f.owner,
        Some(f.service.host_account()),
        [0; 32],
        RequestOperation::Hello,
        None,
        current_time().unwrap(),
    )
    .unwrap();
    assert_error(
        f.service.handle(request, peer).await.unwrap(),
        RemoteError::ResourceUnavailable,
    );
    f.workers.cancellation_token().cancel();
    drop(hold);
    for waiter in waiters {
        assert_error(
            waiter.await.unwrap().unwrap(),
            RemoteError::ResourceUnavailable,
        );
    }
    f.workers.drain(Duration::from_secs(5)).await.unwrap();
    assert_eq!(f.service.objects.usage().await.unwrap().object_count, 0);
}

#[tokio::test]
async fn revocation_cutoff_cannot_be_weakened_and_foreign_account_cannot_revoke_owner() {
    let mut f = Fixture::new().await;
    let peer = f.owner.device_keypair().public().to_peer_id();
    let now = current_time().unwrap();
    let earliest = DeviceRevocation::issue(f.owner.account(), peer, now - 1).unwrap();
    let later = DeviceRevocation::issue(f.owner.account(), peer, now).unwrap();
    let stranger = identity(103, now);
    let token = session(&f.service, &stranger).await;
    assert_error(
        operation(
            &f.service,
            &stranger,
            token,
            RequestOperation::Revoke {
                revocation: later.clone(),
            },
        )
        .await,
        RemoteError::Unauthorized,
    );
    assert!(f.service.metadata.device_revocations().unwrap().is_empty());
    f.service.metadata.persist_device_revocation(later).unwrap();
    f.service
        .metadata
        .persist_device_revocation(earliest.clone())
        .unwrap();
    let newer = DeviceRevocation::issue(f.owner.account(), peer, now + 1).unwrap();
    assert_eq!(
        f.service.metadata.persist_device_revocation(newer).unwrap(),
        earliest
    );
    let mut forged = earliest.clone();
    forged.signature[0] ^= 1;
    assert!(
        f.service
            .metadata
            .persist_device_revocation(forged)
            .is_err()
    );
    f.restart().await;
    assert_eq!(
        f.service.metadata.device_revocations().unwrap(),
        vec![earliest]
    );
    let request = Request::signed(
        &f.owner,
        Some(f.service.host_account()),
        [0; 32],
        RequestOperation::Hello,
        None,
        now,
    )
    .unwrap();
    assert!(
        f.service
            .admission()
            .hello(&request.control, peer, now)
            .is_err()
    );
}

#[tokio::test]
async fn committed_missing_or_corrupt_objects_never_acquire_replacement_receipts() {
    let f = Fixture::new().await;
    let token = session(&f.service, &f.owner).await;
    let missing = crate::metadata::PlacementId::random();
    let missing_receipt = stored(
        store(
            &f,
            token,
            missing,
            b"committed input must keep its sealed binding",
        )
        .await,
    );
    f.service
        .objects
        .delete_for_owner(missing, f.owner.account().account_id())
        .await
        .unwrap();
    assert_error(
        store(
            &f,
            token,
            missing,
            b"committed input must keep its sealed binding",
        )
        .await,
        RemoteError::Internal,
    );
    assert!(
        f.service
            .objects
            .get_sealed(missing)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        f.service
            .metadata
            .get_hosted_placement(missing)
            .unwrap()
            .unwrap()
            .receipt,
        missing_receipt
    );
    let corrupt = crate::metadata::PlacementId::random();
    let corrupt_receipt = stored(
        store(
            &f,
            token,
            corrupt,
            b"detect on-disk corruption before sending ciphertext",
        )
        .await,
    );
    let name = corrupt.to_string();
    let path = f
        .service
        .objects
        .root()
        .join(&name[..2])
        .join(format!("{name}.hosted"));
    let mut ciphertext = std::fs::read(&path).unwrap();
    *ciphertext.last_mut().unwrap() ^= 1;
    std::fs::write(path, ciphertext).unwrap();
    // On-disk bit-rot on a committed placement returns RemoteError::Internal on Get/Audit
    // so Sentinel takes the neutral AuditErrorClass::Unreadable replacement path without
    // penalizing an honest host, while malformed client requests (e.g. out-of-range block_index)
    // still return RemoteError::InvalidRequest and committed receipts are never replaced.
    assert_error(
        operation(
            &f.service,
            &f.owner,
            token,
            RequestOperation::Get { placement: corrupt },
        )
        .await,
        RemoteError::Internal,
    );
    assert_error(
        operation(
            &f.service,
            &f.owner,
            token,
            RequestOperation::Audit {
                placement: corrupt,
                block_index: 0,
                challenge: [9; 32],
            },
        )
        .await,
        RemoteError::Internal,
    );
    assert_error(
        operation(
            &f.service,
            &f.owner,
            token,
            RequestOperation::Audit {
                placement: corrupt,
                block_index: 1,
                challenge: [9; 32],
            },
        )
        .await,
        RemoteError::InvalidRequest,
    );
    assert_error(
        store(
            &f,
            token,
            corrupt,
            b"detect on-disk corruption before sending ciphertext",
        )
        .await,
        RemoteError::InvalidRequest,
    );
    assert_eq!(
        f.service
            .metadata
            .get_hosted_placement(corrupt)
            .unwrap()
            .unwrap()
            .receipt,
        corrupt_receipt
    );
}
