use super::*;

#[tokio::test]
async fn production_v2_tcp_store_get_delete_owner_restore_and_plaintext_artifact_scan() {
    tokio::time::timeout(Duration::from_secs(30), exercise(true))
        .await
        .unwrap();
}
#[tokio::test]
async fn production_v2_quic_store_get_delete_owner_restore_and_plaintext_artifact_scan() {
    tokio::time::timeout(Duration::from_secs(30), exercise(false))
        .await
        .unwrap();
}

#[tokio::test]
async fn production_v2_tcp_reusable_stream_rotates_without_changing_receipts() {
    reusable_rotation(false).await;
}

#[tokio::test]
async fn production_v2_reusable_streams_reconnect_multiple_disconnected_peers() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let owner = Disk::new(86).launch(false).await;
        let mut hosts = Vec::new();
        for entropy in 87..90 {
            let host = Disk::new(entropy).launch(false).await;
            owner.client(&host).await.authenticate().await.unwrap();
            hosts.push(host);
        }
        let before = owner
            .network
            .handle
            .placement_transport_stats()
            .await
            .unwrap();
        for host in &hosts {
            owner.network.handle.disconnect_peer(host.peer()).await;
        }
        tokio::time::timeout(Duration::from_secs(10), async {
            let mut ticks = 0u32;
            loop {
                let connected = owner.network.handle.get_connected_peers().await.unwrap();
                let remaining: Vec<_> = hosts
                    .iter()
                    .filter(|host| connected.contains(&host.peer()))
                    .map(|host| host.peer())
                    .collect();
                if remaining.is_empty() {
                    break;
                }
                // Re-issue disconnect periodically in case a sibling behaviour's
                // in-flight dial completed right after the initial disconnect.
                if ticks > 0 && ticks.is_multiple_of(25) {
                    for peer in remaining {
                        owner.network.handle.disconnect_peer(peer).await;
                    }
                }
                ticks += 1;
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let exchanges = hosts.iter().map(|host| {
            let request = Request::signed(
                &owner.disk.identity,
                Some(host.endpoint().account),
                [0; 32],
                RequestOperation::Hello,
                None,
                crate::network::protocol::wire::current_time().unwrap(),
            )
            .unwrap();
            owner
                .network
                .handle
                .placement_request(host.peer(), request, vec![])
        });
        let responses = futures::future::join_all(exchanges).await;
        for response in responses {
            assert!(matches!(
                response.unwrap().control.body,
                ResponseOperation::Challenge { .. }
            ));
        }
        let after = owner
            .network
            .handle
            .placement_transport_stats()
            .await
            .unwrap();
        assert_eq!(
            after.outbound_streams,
            before.outbound_streams + 3,
            "{after:?}"
        );
        // Identify/Kademlia can establish an additional connection during a
        // reconnect burst; these counters include every behaviour's connections.
        assert!(
            after.connections_opened >= before.connections_opened + 3,
            "{after:?}"
        );
        let connected = owner.network.handle.get_connected_peers().await.unwrap();
        assert!(hosts.iter().all(|host| connected.contains(&host.peer())));
        owner.stop().await;
        for host in hosts {
            host.stop().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn production_v2_quic_reusable_stream_rotates_without_changing_receipts() {
    reusable_rotation(true).await;
}

async fn reusable_rotation(quic: bool) {
    tokio::time::timeout(Duration::from_secs(300), async {
        let owner = Disk::new(83).launch(quic).await;
        let mut host_disk = Disk::new(82);
        {
            let mut cfg = host_disk.config.active();
            // Exempt the single test client from the 64-burst / 30/s Get rate limiter so
            // 232 rapid 104-byte Gets measure exact stream-rotation exchange count without retries.
            cfg.economy
                .trusted_accounts
                .push(crate::config::TrustedAccountQuota {
                    account_id: owner.disk.identity.account().account_id().to_string(),
                    label: "StreamRotationTest".to_string(),
                    max_hosted_gb: 1,
                    gc_exempt: true,
                });
            host_disk.config = Arc::new(
                RuntimeConfig::new(cfg, &host_disk.temp.path().join("config.toml")).unwrap(),
            );
        }
        let host = host_disk.launch(quic).await;
        let client = owner.client(&host).await;
        let began = std::time::Instant::now();
        let mut originals = Vec::new();
        for index in 0..32u8 {
            let bytes = vec![index; 32 + usize::from(index)];
            let hash = Sha256::digest(&bytes).into();
            let receipt = client
                .store(PlacementId::random(), &bytes, hash)
                .await
                .unwrap();
            assert_eq!(
                client
                    .get_verified(&receipt, hash)
                    .await
                    .unwrap()
                    .as_slice(),
                bytes
            );
            originals.push((receipt, bytes, hash));
        }
        eprintln!(
            "stream-reuse: quic={quic} stored32 elapsed_ms={}",
            began.elapsed().as_millis()
        );
        // Crossing the 256-exchange limit rotates the stream, retaining the
        // account proof session and original host receipt for every placement.
        let (receipt, bytes, hash) = &originals[0];
        for index in 0..200 {
            assert_eq!(
                client
                    .get_verified(receipt, *hash)
                    .await
                    .unwrap()
                    .as_slice(),
                bytes
            );
            if index % 50 == 49 {
                eprintln!(
                    "stream-reuse: quic={quic} get{} elapsed_ms={}",
                    index + 1,
                    began.elapsed().as_millis()
                );
            }
        }
        let stats = owner
            .network
            .handle
            .placement_transport_stats()
            .await
            .unwrap();
        assert_eq!(stats.outbound_exchanges, 266, "{stats:?}");
        assert_eq!(stats.outbound_streams, 2, "{stats:?}");
        assert_eq!(stats.active_outbound, 0);
        assert_eq!(stats.idle_outbound, 1);
        assert_eq!(host.objects.usage().await.unwrap().object_count, 32);
        eprintln!(
            "stream-reuse: quic={quic} elapsed_ms={} stats={stats:?}",
            began.elapsed().as_millis()
        );
        let host_stats = host
            .network
            .handle
            .placement_transport_stats()
            .await
            .unwrap();
        assert_eq!(host_stats.inbound_streams, 2, "{host_stats:?}");
        assert_eq!(host_stats.inbound_exchanges, 266, "{host_stats:?}");
        assert!(host_stats.active_inbound <= 1);
        owner.stop().await;
        host.stop().await;
    })
    .await
    .unwrap();
}
async fn exercise(tcp: bool) {
    let host = Disk::new(61).launch(!tcp).await;
    let owner = Disk::new(27).launch(!tcp).await;
    let client = owner.client(&host).await;
    let marker = b"NETWORK_V2_HOST_RAW_RAM_ONLY_29e6ff48";
    let mut bytes = marker.repeat(2048);
    bytes.truncate(65_537);
    let hash: [u8; 32] = Sha256::digest(&bytes).into();
    let id = PlacementId::random();
    let receipt = client.store(id, &bytes, hash).await.unwrap();
    assert_eq!(
        host.db.get_hosted_placement(id).unwrap().unwrap().state,
        HostedPlacementState::Committed
    );
    assert_eq!(client.store(id, &bytes, hash).await.unwrap(), receipt);
    assert_eq!(host.objects.usage().await.unwrap().object_count, 1);
    // Receipt-only audits precede every Get. The full block and 73-byte tail
    // travel as actual sealed bytes, each with its receipt-bound Merkle path.
    client.audit_block(&receipt, 0).await.unwrap();
    client.audit_block(&receipt, 1).await.unwrap();
    client.audit(&receipt).await.unwrap();
    assert_eq!(
        client
            .get_verified(&receipt, hash)
            .await
            .unwrap()
            .as_slice(),
        bytes
    );
    assert!(matches!(
        client.get_verified(&receipt, [0; 32]).await,
        Err(NetworkError::CorruptedPlacement)
    ));
    let sealed = client.get_sealed(&receipt).await.unwrap();
    assert_ne!(sealed, bytes);
    assert!(
        crate::storage::sealing::unseal_received(
            host.disk.identity.account(),
            id,
            receipt.storage_recipient_public_key,
            &sealed
        )
        .is_err()
    );
    client.delete(id).await.unwrap();
    client.delete(id).await.unwrap();
    assert!(matches!(
        client.store(id, &bytes, hash).await,
        Err(NetworkError::PlacementRejected(RemoteError::Conflict))
    ));
    assert!(matches!(
        client.get_verified(&receipt, hash).await,
        Err(NetworkError::PlacementRejected(RemoteError::NotFound))
    ));
    assert_eq!(host.objects.usage().await.unwrap().object_count, 0);
    let stats = owner
        .network
        .handle
        .placement_transport_stats()
        .await
        .unwrap();
    assert_eq!(stats.outbound_streams, 1, "{stats:?}");
    assert_eq!(stats.outbound_exchanges, 14, "{stats:?}");
    assert_eq!(stats.active_outbound, 0);
    assert_eq!(stats.idle_outbound, 1);
    let host_disk = host.stop().await;
    let owner_disk = owner.stop().await;
    scan(host_disk.temp.path(), marker);
    scan(host_disk.temp.path(), &hash);
    // Sender identity/cache contains no test plaintext file either.
    scan(owner_disk.temp.path(), marker);
}

#[tokio::test]
async fn production_v2_rejects_foreign_delete_and_wrong_host_account_then_reauthenticates_disconnect()
 {
    tokio::time::timeout(Duration::from_secs(30), async {
        let host = Disk::new(62).launch(false).await;
        let owner = Disk::new(28).launch(false).await;
        let foreign = Disk::new(79).launch(false).await;
        let client = owner.client(&host).await;
        let id = PlacementId::random();
        let bytes = b"owner-only real network placement";
        let hash = Sha256::digest(bytes).into();
        let receipt = client.store(id, bytes, hash).await.unwrap();
        let stranger = foreign.client(&host).await;
        assert!(matches!(
            stranger.delete(id).await,
            Err(NetworkError::PlacementRejected(RemoteError::Unauthorized))
        ));
        assert_eq!(host.objects.usage().await.unwrap().object_count, 1);
        let wrong = PlacementClient::new(
            owner.disk.identity.clone(),
            owner.network.handle.clone(),
            HostEndpoint {
                account: foreign.disk.identity.account().account_id(),
                peer: host.peer(),
            },
            vec![],
            owner.workers.clone(),
        )
        .unwrap();
        assert!(matches!(
            wrong.delete(id).await,
            Err(NetworkError::PlacementAuthenticationFailed)
        ));
        host.network.handle.disconnect_peer(owner.peer()).await;
        // Wait for the owner side to observe the disconnect so the next request tests
        // stream re-establishment instead of racing a half-closed channel.
        tokio::time::timeout(Duration::from_secs(5), async {
            while owner
                .network
                .handle
                .get_connected_peers()
                .await
                .unwrap()
                .contains(&host.peer())
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            client
                .get_verified(&receipt, hash)
                .await
                .unwrap()
                .as_slice(),
            bytes
        );
        host.network
            .handle
            .set_banned_peers([owner.peer()].into_iter().collect())
            .await
            .unwrap();
        assert!(client.get_sealed(&receipt).await.is_err());
        assert_eq!(host.objects.usage().await.unwrap().object_count, 1);
        host.network
            .handle
            .set_banned_peers(Default::default())
            .await
            .unwrap();
        assert_eq!(
            client
                .get_verified(&receipt, hash)
                .await
                .unwrap()
                .as_slice(),
            bytes
        );
        foreign.stop().await;
        owner.stop().await;
        host.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn production_v2_reopen_and_host_device_rotation_preserve_original_receipt() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let host = Disk::new(63).launch(true).await;
        let owner = Disk::new(29).launch(true).await;
        let client = owner.client(&host).await;
        let id = PlacementId::random();
        let bytes = b"original receipt survives account-stable host replacement";
        let hash = Sha256::digest(bytes).into();
        let receipt = client.store(id, bytes, hash).await.unwrap();
        let old_peer = host.peer();
        let mut disk = host.stop().await;
        let replacement = Disk::new(63);
        disk.identity = replacement.identity.clone();
        assert_ne!(
            disk.identity.device_keypair().public().to_peer_id(),
            old_peer
        );
        let host = disk.launch(true).await;
        let client = owner.client(&host).await;
        // v0.1.6: ResponseOperation::Stored enforces receipt.host_device_peer_id == actual_peer,
        // so re-storing against a rotated device that returns the old device's receipt is rejected,
        // while Get (ResponseOperation::Found) and Delete still accept the preserved historical receipt.
        assert!(client.store(id, bytes, hash).await.is_err());
        assert_eq!(
            client
                .get_verified(&receipt, hash)
                .await
                .unwrap()
                .as_slice(),
            bytes
        );
        assert_eq!(host.objects.usage().await.unwrap().object_count, 1);
        client.delete(id).await.unwrap();
        owner.stop().await;
        host.stop().await;
    })
    .await
    .unwrap();
}

async fn manual_session(owner: &Node, host: &Node) -> [u8; 32] {
    owner
        .network
        .handle
        .dial(host.address.clone().with(Protocol::P2p(host.peer())))
        .await
        .unwrap();
    let request = Request::signed(
        &owner.disk.identity,
        Some(host.endpoint().account),
        [0; 32],
        RequestOperation::Hello,
        None,
        crate::network::protocol::wire::current_time().unwrap(),
    )
    .unwrap();
    let reply = owner
        .network
        .handle
        .placement_request(host.peer(), request, vec![])
        .await
        .unwrap();
    let token = reply.control.auth.session;
    let ResponseOperation::Challenge { challenge } = reply.control.body else {
        panic!("proof challenge required")
    };
    let challenge = challenge.into_challenge().unwrap();
    let context = StorageConnection {
        account: owner.endpoint().account,
        peer: owner.peer(),
        session: token,
    };
    let proof = answer_challenge(
        owner.disk.identity.account(),
        owner.disk.identity.device_keypair(),
        &challenge,
        ProofRecipientContext {
            host: host.endpoint().account,
            connection: &context,
            now: crate::network::protocol::wire::current_time().unwrap(),
        },
    )
    .unwrap();
    let request = Request::signed(
        &owner.disk.identity,
        Some(host.endpoint().account),
        token,
        RequestOperation::Prove {
            proof: proof.into(),
        },
        None,
        crate::network::protocol::wire::current_time().unwrap(),
    )
    .unwrap();
    let response = owner
        .network
        .handle
        .placement_request(host.peer(), request, vec![])
        .await
        .unwrap();
    assert!(matches!(
        response.control.body,
        ResponseOperation::Ready { .. }
    ));
    token
}
fn raw_store(owner: &Node, host: &Node, token: [u8; 32], id: PlacementId, bytes: &[u8]) -> Request {
    let sealed =
        crate::storage::sealing::seal_for_owner(id, owner.disk.identity.account(), bytes).unwrap();
    let mut payload = UnsealedPayload::allocate(sealed.ciphertext.len()).unwrap();
    payload.as_mut_slice().copy_from_slice(&sealed.ciphertext);
    Request::signed(
        &owner.disk.identity,
        Some(host.endpoint().account),
        token,
        RequestOperation::Store {
            placement: id,
            length: sealed.source_size,
            digest: Sha256::digest(bytes).into(),
            sealed_length: sealed.sealed_size,
            sealed_root: sealed.sealed_root,
        },
        Some(payload),
        crate::network::protocol::wire::current_time().unwrap(),
    )
    .unwrap()
}

#[tokio::test]
async fn production_v2_replayed_nonce_and_unproven_store_cannot_publish_objects() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let host = Disk::new(64).launch(false).await;
        let owner = Disk::new(30).launch(false).await;
        let token = manual_session(&owner, &host).await;
        let id = PlacementId::random();
        let marker = b"REPLAY_AND_UNPROVEN_NETWORK_RAW_462aec92";
        let request = raw_store(&owner, &host, token, id, marker);
        let control = request.control.clone();
        let response = owner
            .network
            .handle
            .placement_request(host.peer(), request, vec![])
            .await
            .unwrap();
        assert!(matches!(
            response.control.body,
            ResponseOperation::Stored { .. }
        ));
        let mut replay = raw_store(&owner, &host, token, id, marker);
        replay.control = control;
        assert!(
            owner
                .network
                .handle
                .placement_request(host.peer(), replay, vec![])
                .await
                .is_err()
        );
        let unproven = PlacementId::random();
        let request = raw_store(&owner, &host, [211; 32], unproven, marker);
        assert!(
            owner
                .network
                .handle
                .placement_request(host.peer(), request, vec![])
                .await
                .is_err()
        );
        assert!(host.db.get_hosted_placement(unproven).unwrap().is_none());
        assert!(host.objects.get_sealed(unproven).await.unwrap().is_none());
        assert_eq!(host.objects.usage().await.unwrap().object_count, 1);
        let disk = host.stop().await;
        owner.stop().await;
        scan(disk.temp.path(), marker);
        scan(disk.temp.path(), &Sha256::digest(marker));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn production_v2_friends_only_requires_actual_transport_friend() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let owner = Disk::new(31).launch(false).await;
        let stranger = Disk::new(80).launch(false).await;
        let mut disk = Disk::new(65);
        let mut config = disk.config.active();
        config.network.mode = NetworkMode::FriendsOnly;
        config.network.friends = vec![owner.peer().to_string()];
        disk.config =
            Arc::new(RuntimeConfig::new(config, &disk.temp.path().join("config.toml")).unwrap());
        let host = disk.launch(false).await;
        let client = owner.client(&host).await;
        let id = PlacementId::random();
        let bytes = b"actual authenticated friend transport";
        let receipt = client
            .store(id, bytes, Sha256::digest(bytes).into())
            .await
            .unwrap();
        stranger
            .network
            .handle
            .dial(host.address.clone().with(Protocol::P2p(host.peer())))
            .await
            .unwrap();
        let request = Request::signed(
            &stranger.disk.identity,
            Some(host.endpoint().account),
            [0; 32],
            RequestOperation::Hello,
            None,
            crate::network::protocol::wire::current_time().unwrap(),
        )
        .unwrap();
        assert!(
            stranger
                .network
                .handle
                .placement_request(host.peer(), request, vec![])
                .await
                .is_err()
        );
        assert_eq!(
            client
                .get_verified(&receipt, Sha256::digest(bytes).into())
                .await
                .unwrap()
                .as_slice(),
            bytes
        );
        assert_eq!(host.objects.usage().await.unwrap().object_count, 1);
        stranger.stop().await;
        owner.stop().await;
        host.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_v2_lost_waiter_and_shutdown_drain_publication_before_restart_retry() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let host = Disk::new(66).launch(false).await;
        let owner = Disk::new(32).launch(false).await;
        let client = Arc::new(owner.client(&host).await);
        let id = PlacementId::random();
        let marker = b"REAL_NETWORK_CANCEL_RAW_RAM_ONLY_8a379d01";
        let bytes = marker.repeat(4);
        let hash = Sha256::digest(&bytes).into();
        let (started_tx, started) = tokio::sync::oneshot::channel();
        let (release, held) = std::sync::mpsc::channel();
        host.host.test_after_publication(move || {
            let _ = started_tx.send(());
            held.recv().unwrap();
            Ok(())
        });
        let call_client = client.clone();
        let input = bytes.clone();
        let call = tokio::spawn(async move { call_client.store(id, &input, hash).await });
        started.await.unwrap();
        let prepared = host.db.get_hosted_placement(id).unwrap().unwrap();
        assert_eq!(prepared.state, HostedPlacementState::Prepared);
        let usage = host.objects.usage().await.unwrap();
        call.abort();
        assert!(call.await.unwrap_err().is_cancelled());
        let mut shutdown = tokio::spawn(host.stop());
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut shutdown)
                .await
                .is_err()
        );
        release.send(()).unwrap();
        let disk = shutdown.await.unwrap();
        scan(disk.temp.path(), marker);
        scan(disk.temp.path(), &hash);
        let host = disk.launch(false).await;
        assert_eq!(
            host.db.get_hosted_placement(id).unwrap().unwrap().state,
            HostedPlacementState::Committed
        );
        let client = owner.client(&host).await;
        assert_eq!(
            client.store(id, &bytes, hash).await.unwrap(),
            prepared.receipt
        );
        assert_eq!(
            client
                .get_verified(&prepared.receipt, hash)
                .await
                .unwrap()
                .as_slice(),
            bytes
        );
        assert_eq!(
            host.objects.usage().await.unwrap().committed_bytes,
            usage.committed_bytes
        );
        owner.stop().await;
        host.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn production_v2_actual_receipt_commit_failure_returns_error_and_reopens_idempotently() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let host = Disk::new(67).launch(true).await;
        let owner = Disk::new(33).launch(true).await;
        let client = owner.client(&host).await;
        let id = PlacementId::random();
        let bytes = b"network publication succeeds but actual DB commit is unavailable";
        let hash = Sha256::digest(bytes).into();
        let db = host.db.clone();
        host.host.test_after_publication(move || {
            db.shutdown()
                .map_err(|_| std::io::Error::other("test metadata shutdown failed"))
        });
        assert!(matches!(
            client.store(id, bytes, hash).await,
            Err(NetworkError::PlacementRejected(RemoteError::Internal))
        ));
        let prepared = host.db.get_hosted_placement(id).unwrap().unwrap();
        assert_eq!(prepared.state, HostedPlacementState::Prepared);
        assert_eq!(host.objects.usage().await.unwrap().object_count, 1);
        let disk = host.stop().await;
        let host = disk.launch(true).await;
        let client = owner.client(&host).await;
        assert_eq!(
            client.store(id, bytes, hash).await.unwrap(),
            prepared.receipt
        );
        assert_eq!(
            client
                .get_verified(&prepared.receipt, hash)
                .await
                .unwrap()
                .as_slice(),
            bytes
        );
        assert_eq!(host.objects.usage().await.unwrap().object_count, 1);
        owner.stop().await;
        host.stop().await;
    })
    .await
    .unwrap();
}
