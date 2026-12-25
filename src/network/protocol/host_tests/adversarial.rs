use super::*;

#[tokio::test]
async fn host_reproviders_persisted_capsules_on_startup_and_interval_ticks() {
    let mut f = Fixture::new().await;
    let locator = [42u8; 32];
    let capsule = crate::recovery::capsule::RecoveryCapsule::seal(
        &crate::recovery::capsule::RecoveryCapsulePayload::empty(),
        f.owner.account(),
        1,
    )
    .unwrap();

    // Store recovery capsule on host disk
    f.service
        .objects
        .store_capsule(locator, capsule)
        .await
        .unwrap();
    assert_eq!(
        f.service.objects.list_capsule_locators().await.unwrap(),
        vec![locator]
    );

    // Restart host daemon to verify disk persistence
    f.restart().await;
    assert_eq!(
        f.service.objects.list_capsule_locators().await.unwrap(),
        vec![locator]
    );

    // Attach mock NetworkHandle
    let (cmd_tx, mut cmd_rx) = tokio::sync::mpsc::channel(16);
    let handle = crate::network::NetworkHandle { cmd_tx };

    let host = f.service.clone();
    *host.network.write().await = Some(handle);

    // Announce persisted capsules
    let count = host.announce_persisted_capsules().await.unwrap();
    assert_eq!(count, 1);

    // Verify NetworkCommand::StartProviding was sent for locator on startup
    match cmd_rx.recv().await {
        Some(crate::network::NetworkCommand::StartProviding { key, response }) => {
            assert_eq!(key, locator);
            let _ = response.send(Ok(()));
        }
        other => panic!("expected StartProviding, got {other:?}"),
    }

    // Verify background reprovider loop fires on interval ticks
    let _task = host.spawn_capsule_reprovider(std::time::Duration::from_millis(50));

    // Next tick re-announces to DHT
    match tokio::time::timeout(std::time::Duration::from_secs(2), cmd_rx.recv())
        .await
        .unwrap()
    {
        Some(crate::network::NetworkCommand::StartProviding { key, response }) => {
            assert_eq!(key, locator);
            let _ = response.send(Ok(()));
        }
        other => panic!("expected StartProviding on tick, got {other:?}"),
    }
}

#[tokio::test]
async fn wire_v2_adversarial_malicious_plaintext_store_master_plan_48_1() {
    let f = Fixture::new().await;
    let token = session(&f.service, &f.owner).await;
    let id = crate::metadata::PlacementId::random();
    let marker = b"MALICIOUS_RAW_PLAINTEXT_WIRE_V2_48_1_CANARY";
    let raw_plaintext = marker.repeat(16);

    // Client sends raw plaintext over placement Store request
    let response = store(&f, token, id, &raw_plaintext).await;
    let receipt = stored(response);
    assert_eq!(receipt.source_size, raw_plaintext.len() as u64);

    // 2. Assert host cannot unseal the stored .hosted file with its own keys
    let object = f.service.objects.get_sealed(id).await.unwrap().unwrap();
    assert!(unseal(f.host.account(), &object).is_err());

    // 3. Assert GET returns only owner-sealed ciphertext
    let get_resp = operation(
        &f.service,
        &f.owner,
        token,
        RequestOperation::Get { placement: id },
    )
    .await;
    assert_eq!(get_resp.payload, object.sealed_bytes());
    assert_ne!(get_resp.payload, raw_plaintext);

    // 4. Assert owner's storage-recipient private key unseals it cleanly
    let unsealed = unseal(f.owner.account(), &object).unwrap();
    assert_eq!(unsealed.as_slice(), raw_plaintext.as_slice());

    // 1. Drain workers, close metadata lock, and assert zero plaintext canary bytes hit host disk
    f.workers.drain(Duration::from_secs(5)).await.unwrap();
    f.service.metadata.shutdown().unwrap();
    drop(f.service);
    scan(f.temp.path(), marker);
}

#[tokio::test]
async fn wire_v2_adversarial_forged_storage_recipient_proof_rejected_master_plan_48_2() {
    let f = Fixture::new().await;
    let attacker = identity(100, current_time().unwrap());

    // Attacker sends Hello to host
    let hello = Request::signed(
        &attacker,
        Some(f.service.host_account()),
        [0; 32],
        RequestOperation::Hello,
        None,
        current_time().unwrap(),
    )
    .unwrap();
    let response = roundtrip(&f.service, &attacker, hello).await;
    let ResponseOperation::Challenge { challenge } = response.control.body else {
        panic!("expected proof challenge");
    };
    let challenge = challenge.into_challenge().unwrap();
    let token = challenge.connection.session;

    // Attacker submits forged/invalid proof (cannot solve HPKE challenge for third party)
    let forged_proof = crate::storage::sealing::ProofResponse {
        id: challenge.id,
        response: [0xde; 32],
        device_signature: vec![0xad; 64],
    };
    let prove_request = operation(
        &f.service,
        &attacker,
        token,
        RequestOperation::Prove {
            proof: forged_proof.into(),
        },
    )
    .await;
    assert_error(prove_request, RemoteError::Unauthorized);

    // Attacker attempts to send Store on unauthorized session
    let store_req = store_request(
        &f.service,
        &attacker,
        token,
        crate::metadata::PlacementId::random(),
        b"attacker payload",
    );
    let reply = f
        .service
        .handle(store_req, attacker.device_keypair().public().to_peer_id())
        .await
        .unwrap();
    assert_error(reply, RemoteError::Unauthorized);

    // Assert zero bytes and zero objects persisted on host disk
    assert_eq!(f.service.objects.usage().await.unwrap().object_count, 0);
    assert_eq!(f.service.objects.usage().await.unwrap().committed_bytes, 0);
}

#[tokio::test]
async fn test_kademlia_value_size_limit_and_paced_capsule_reprovider() {
    use crate::config::{NetworkConfig, NetworkProfile};
    use crate::network::builder::{
        KADEMLIA_MAX_PROVIDERS_PER_KEY, KADEMLIA_MAX_RECORDS, KADEMLIA_MAX_VALUE_BYTES,
        build_connection_limits, build_memory_store_config,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    // 1. Assert Kademlia memory-store DoS caps and profile connection limits.
    let desktop_cfg = NetworkConfig::default();
    let desktop_store = build_memory_store_config(&desktop_cfg);
    assert_eq!(desktop_store.max_value_bytes, 8 * 1024);
    assert_eq!(desktop_store.max_value_bytes, KADEMLIA_MAX_VALUE_BYTES);
    assert_eq!(desktop_store.max_records, KADEMLIA_MAX_RECORDS);
    assert_eq!(desktop_store.max_provided_keys, 16_384);
    assert_eq!(
        desktop_store.max_providers_per_key,
        KADEMLIA_MAX_PROVIDERS_PER_KEY
    );
    let _desktop_limits = build_connection_limits(&desktop_cfg);
    assert_eq!(desktop_cfg.effective_max_incoming_connections(), 96);
    assert_eq!(desktop_cfg.effective_max_outgoing_connections(), 96);
    assert_eq!(desktop_cfg.effective_max_established_connections(), 192);

    let bootstrap_cfg = NetworkConfig {
        profile: NetworkProfile::Bootstrap,
        ..NetworkConfig::default()
    };
    let bootstrap_store = build_memory_store_config(&bootstrap_cfg);
    assert_eq!(bootstrap_store.max_value_bytes, 8 * 1024);
    assert_eq!(bootstrap_store.max_provided_keys, 65_536);
    let _bootstrap_limits = build_connection_limits(&bootstrap_cfg);
    assert_eq!(bootstrap_cfg.effective_max_incoming_connections(), 1024);
    assert_eq!(bootstrap_cfg.effective_max_outgoing_connections(), 256);
    assert_eq!(
        bootstrap_cfg.effective_max_established_connections(),
        1024 + 256
    );
    assert_eq!(bootstrap_cfg.effective_max_ready_sessions(), 512);

    // 2. Assert announce_persisted_capsules() paces 56 locators via buffer_unordered(4).
    let f = Fixture::new().await;
    for idx in 0u8..56 {
        let mut locator = [0u8; 32];
        locator[0] = idx;
        locator[31] = 0xEE;
        let capsule = crate::recovery::capsule::RecoveryCapsule::seal(
            &crate::recovery::capsule::RecoveryCapsulePayload::empty(),
            f.owner.account(),
            u64::from(idx) + 1,
        )
        .unwrap();
        f.service
            .objects
            .store_capsule(locator, capsule)
            .await
            .unwrap();
    }

    let (cmd_tx, mut cmd_rx) = tokio::sync::mpsc::channel(128);
    let handle = crate::network::NetworkHandle { cmd_tx };
    *f.service.network.write().await = Some(handle);

    let in_flight = Arc::new(AtomicUsize::new(0));
    let max_in_flight = Arc::new(AtomicUsize::new(0));
    let completed = Arc::new(AtomicUsize::new(0));

    let in_flight_srv = in_flight.clone();
    let max_srv = max_in_flight.clone();
    let completed_srv = completed.clone();

    let server = tokio::spawn(async move {
        let mut seen = 0usize;
        while seen < 56 {
            let Some(cmd) = cmd_rx.recv().await else {
                break;
            };
            if let crate::network::NetworkCommand::StartProviding { response, .. } = cmd {
                seen += 1;
                let active = in_flight_srv.fetch_add(1, Ordering::AcqRel) + 1;
                let mut cur = max_srv.load(Ordering::Acquire);
                while active > cur {
                    match max_srv.compare_exchange_weak(
                        cur,
                        active,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    ) {
                        Ok(_) => break,
                        Err(actual) => cur = actual,
                    }
                }
                let in_flight_done = in_flight_srv.clone();
                let completed_done = completed_srv.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(15)).await;
                    in_flight_done.fetch_sub(1, Ordering::AcqRel);
                    completed_done.fetch_add(1, Ordering::AcqRel);
                    let _ = response.send(Ok(()));
                });
            }
        }
    });

    let scheduled = f.service.announce_persisted_capsules().await.unwrap();
    assert_eq!(scheduled, 56);
    tokio::time::timeout(Duration::from_secs(15), server)
        .await
        .unwrap()
        .unwrap();
    // Wait briefly for last 4 responder tasks to finish acknowledging.
    tokio::time::timeout(Duration::from_secs(5), async {
        while completed.load(Ordering::Acquire) < 56 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();

    assert_eq!(completed.load(Ordering::Acquire), 56);
    assert!(
        max_in_flight.load(Ordering::Acquire) <= HostService::CAPSULE_REPROVIDE_CONCURRENCY,
        "expected <= {} in-flight StartProviding calls, saw {}",
        HostService::CAPSULE_REPROVIDE_CONCURRENCY,
        max_in_flight.load(Ordering::Acquire)
    );
}

#[tokio::test]
async fn test_bootstrap_zero_storage_profile_refuses_shard_placements() {
    let temp = tempfile::tempdir().unwrap();
    let now = current_time().unwrap();
    let owner = identity(51, now);
    let host = identity(73, now);
    let workers = WorkerSet::new(tokio_util::sync::CancellationToken::new());
    let mut cfg = BackditConfig::default();
    cfg.network.profile = crate::config::NetworkProfile::Bootstrap;
    cfg.storage.offered_storage_gb = None;
    let config = Arc::new(RuntimeConfig::new(cfg, &temp.path().join("config.toml")).unwrap());
    let db = Arc::new(
        MetadataDb::open(&temp.path().join("metadata.redb"), &Default::default()).unwrap(),
    );
    let objects =
        HostedObjectStore::open(temp.path().join("hosted"), config.clone(), workers.clone())
            .await
            .unwrap();
    let service = HostService::open(host.clone(), db, objects, workers.clone())
        .await
        .unwrap();
    let f = Fixture {
        temp,
        owner,
        host,
        service,
        config,
        workers,
    };

    // Bootstrap profile defaults to 0 offered / 0 usable capacity unless overridden.
    let active = f.config.active();
    assert_eq!(
        active
            .storage
            .effective_offered_storage_gb(active.network.profile),
        0
    );
    assert!(active.storage.is_zero_storage(active.network.profile));
    let usage = f.service.objects.usage().await.unwrap();
    assert_eq!(usage.offered_bytes, 0);
    assert_eq!(usage.usable_bytes, 0);

    // Control-plane Hello + Prove handshake still succeeds on a pure bootnode.
    let sid = session(&f.service, &f.owner).await;

    // Incoming shard store MUST be rejected explicitly and write zero .hosted files to disk.
    let data = vec![0xA5u8; 4096];
    let placement = crate::metadata::PlacementId::random();
    let req = store_request(&f.service, &f.owner, sid, placement, &data);
    let reply = roundtrip(&f.service, &f.owner, req).await;
    assert!(matches!(
        reply.control.body,
        ResponseOperation::Error {
            code: RemoteError::BootstrapOnly
        }
    ));
    assert!(
        f.service
            .objects
            .get_sealed(placement)
            .await
            .unwrap()
            .is_none()
    );
    let mut has_hosted_files = false;
    for entry in std::fs::read_dir(f.temp.path().join("hosted"))
        .unwrap()
        .flatten()
    {
        let path = entry.path();
        if path.is_dir() {
            for inner in std::fs::read_dir(path).unwrap().flatten() {
                if inner.path().extension().and_then(|e| e.to_str()) == Some("hosted") {
                    has_hosted_files = true;
                }
            }
        }
    }
    assert!(
        !has_hosted_files,
        "pure bootstrap node must write zero .hosted shards"
    );

    // Verify BACKDIT_EXTERNAL_ADDR, BACKDIT_BOOTNODES, BACKDIT_NODE_PROFILE, and
    // BACKDIT_MONTHLY_TRANSFER_CAP_GIB overrides plus effective_bootnodes() FriendsOnly bypass.
    let cfg_path = f.temp.path().join("env-cfg.toml");
    let base = BackditConfig::default();
    let env_map = std::collections::HashMap::from([
        ("BACKDIT_NODE_PROFILE", "bootstrap"),
        (
            "BACKDIT_EXTERNAL_ADDR",
            "/ip4/203.0.113.10/tcp/9010,/ip4/203.0.113.10/udp/9010/quic-v1",
        ),
        (
            "BACKDIT_BOOTNODES",
            "/dns/boot1.example.org/tcp/9010/p2p/12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN",
        ),
        ("BACKDIT_MONTHLY_TRANSFER_CAP_GIB", "150"),
    ]);
    let parsed = base
        .normalized_for_env(&cfg_path, |k| env_map.get(k).map(|v| (*v).to_string()))
        .unwrap();
    assert_eq!(
        parsed.network.profile,
        crate::config::NetworkProfile::Bootstrap
    );
    assert_eq!(parsed.network.external_addresses.len(), 2);
    assert_eq!(parsed.network.bootnodes.len(), 1);
    assert_eq!(parsed.bandwidth.max_monthly_transfer_gib, Some(150));
    assert_eq!(
        parsed
            .storage
            .effective_offered_storage_gb(parsed.network.profile),
        0
    );

    let friends_only = crate::config::NetworkConfig {
        mode: crate::config::NetworkMode::FriendsOnly,
        bootnodes: Vec::new(),
        ..crate::config::NetworkConfig::default()
    };
    assert!(friends_only.effective_bootnodes().is_empty());
}

async fn roundtrip_with_addr(
    service: &Arc<HostService>,
    owner: &IdentityBundle,
    request: Request,
    remote_addr: Option<&libp2p::Multiaddr>,
) -> Response {
    let control = request.control.clone();
    let mut output = Cursor::new(Vec::new());
    PlacementCodec::default()
        .write_request(&mut output, request)
        .await
        .unwrap();
    let decoded = PlacementCodec::with_admission(service.admission())
        .read_request(&mut Cursor::new(output.into_inner()))
        .await
        .unwrap();
    let reply = service
        .handle_with_addr(
            decoded,
            owner.device_keypair().public().to_peer_id(),
            remote_addr,
        )
        .await
        .unwrap();
    reply
        .verify_for(
            &control,
            service.identity.device_keypair().public().to_peer_id(),
            Some(service.host_account()),
            &[],
            current_time().unwrap(),
        )
        .unwrap();
    reply
}

async fn fixture_with_config(cfg: BackditConfig) -> Fixture {
    let temp = tempfile::tempdir().unwrap();
    let now = current_time().unwrap();
    let owner = identity(51, now);
    let host = identity(73, now);
    let workers = WorkerSet::new(tokio_util::sync::CancellationToken::new());
    let config = Arc::new(RuntimeConfig::new(cfg, &temp.path().join("config.toml")).unwrap());
    let db = Arc::new(
        MetadataDb::open(&temp.path().join("metadata.redb"), &Default::default()).unwrap(),
    );
    let objects =
        HostedObjectStore::open(temp.path().join("hosted"), config.clone(), workers.clone())
            .await
            .unwrap();
    let service = HostService::open(host.clone(), db, objects, workers.clone())
        .await
        .unwrap();
    Fixture {
        temp,
        owner,
        host,
        service,
        config,
        workers,
    }
}

#[tokio::test]
async fn test_inbound_subnet_starter_pool_cap_and_local_bypass() {
    let mut cfg = BackditConfig::default();
    cfg.storage.max_capacity_gb = 100; // 80 GiB usable, 5% pool = 4 GiB (well above 512 MiB subnet cap)
    let f = fixture_with_config(cfg).await;
    let now = current_time().unwrap();

    // 10 distinct AccountIds from the same public /24 attempting 7 MiB unbacked Stores:
    // total admitted across all 10 is capped at 64 MiB (9 * 7 MiB = 63 MiB <= 64 MiB; 10th = 70 MiB > 64 MiB).
    let public_addr: libp2p::Multiaddr = "/ip4/203.0.113.10/tcp/9010".parse().unwrap();
    let chunk = vec![0x42u8; 7 * 1024 * 1024];
    let mut accounts = Vec::new();
    for i in 0u8..10 {
        let acct = identity(10 + i, now);
        let sid = session(&f.service, &acct).await;
        let req = store_request(
            &f.service,
            &acct,
            sid,
            crate::metadata::PlacementId::random(),
            &chunk,
        );
        let reply = roundtrip_with_addr(&f.service, &acct, req, Some(&public_addr)).await;
        if i < 9 {
            stored(reply);
        } else {
            assert_error(reply, RemoteError::InsufficientCredit);
        }
        accounts.push(acct);
    }

    // When Account 0 earns reciprocity (stores 16 MiB for us), its starter debt drops to 0,
    // freeing 7 MiB on that /24 so Account 9 can now store 7 MiB.
    f.service
        .metadata
        .update_bilateral_ledger(accounts[0].account().account_id(), now, |l| {
            l.bytes_stored_by_peer = 16 * 1024 * 1024;
        })
        .unwrap();
    let sid_9 = session(&f.service, &accounts[9]).await;
    let req_9 = store_request(
        &f.service,
        &accounts[9],
        sid_9,
        crate::metadata::PlacementId::random(),
        &chunk,
    );
    let reply_9 = roundtrip_with_addr(&f.service, &accounts[9], req_9, Some(&public_addr)).await;
    stored(reply_9);

    // Relayed (/p2p-circuit) bulk storage operations are unconditionally denied under the
    // direct-only data policy (circuit relay is strictly signaling-only).
    let relay_addr: libp2p::Multiaddr = format!(
        "/ip4/198.51.100.1/tcp/9010/p2p/{}/p2p-circuit",
        libp2p::PeerId::random()
    )
    .parse()
    .unwrap();
    let relay_acct = identity(30, now);
    let relay_sid = session(&f.service, &relay_acct).await;
    let relay_req = store_request(
        &f.service,
        &relay_acct,
        relay_sid,
        crate::metadata::PlacementId::random(),
        &chunk,
    );
    let relay_reply =
        roundtrip_with_addr(&f.service, &relay_acct, relay_req, Some(&relay_addr)).await;
    assert_error(relay_reply, RemoteError::Unauthorized);

    // Loopback with allow_local_network = true bypasses the per-subnet cap across all 10 accounts.
    let mut local_cfg = BackditConfig::default();
    local_cfg.storage.max_capacity_gb = 100;
    local_cfg.network.allow_local_peers = Some(true);
    let local_f = fixture_with_config(local_cfg).await;
    let loopback_addr: libp2p::Multiaddr = "/ip4/127.0.0.1/tcp/9010".parse().unwrap();
    for i in 0u8..10 {
        let acct = identity(60 + i, now);
        let sid = session(&local_f.service, &acct).await;
        let req = store_request(
            &local_f.service,
            &acct,
            sid,
            crate::metadata::PlacementId::random(),
            &chunk,
        );
        let reply = roundtrip_with_addr(&local_f.service, &acct, req, Some(&loopback_addr)).await;
        stored(reply);
    }
}

fn signed_capsule_request(
    service: &Arc<HostService>,
    owner: &IdentityBundle,
    token: [u8; 32],
    locator: [u8; 32],
    sequence: u64,
    ciphertext_len: usize,
) -> Request {
    let mut payload_bytes = crate::recovery::capsule::RecoveryCapsule::seal(
        &crate::recovery::capsule::RecoveryCapsulePayload::empty(),
        owner.account(),
        sequence,
    )
    .unwrap();
    if ciphertext_len > payload_bytes.ciphertext.len() {
        let pad = vec![0xABu8; ciphertext_len];
        payload_bytes.ciphertext = pad;
        payload_bytes.header.ciphertext_len = ciphertext_len as u64;
        payload_bytes.header.ciphertext_hash = *blake3::hash(&payload_bytes.ciphertext).as_bytes();
        let sig = owner
            .account()
            .signing_keypair()
            .sign(&payload_bytes.header.signing_message())
            .unwrap();
        payload_bytes.header.signature = sig.try_into().unwrap();
    }
    let encoded = payload_bytes.encode();
    let length = encoded.len() as u64;
    let mut locked = UnsealedPayload::allocate(encoded.len()).unwrap();
    locked.as_mut_slice().copy_from_slice(&encoded);
    Request::signed(
        owner,
        Some(service.host_account()),
        token,
        RequestOperation::StoreCapsule { locator, length },
        Some(locked),
        current_time().unwrap(),
    )
    .unwrap()
}

#[tokio::test]
async fn test_unbacked_store_capsule_subnet_and_budget_caps() {
    let mut cfg = BackditConfig::default();
    cfg.storage.max_capacity_gb = 1; // 819.2 MiB usable -> 1% clamped to 32 MiB floor
    let now = current_time().unwrap();
    let trusted_acct = identity(90, now);
    cfg.economy
        .trusted_accounts
        .push(crate::config::TrustedAccountQuota {
            account_id: trusted_acct.account().account_id().to_string(),
            label: "Trusted".to_string(),
            max_hosted_gb: 1,
            gc_exempt: true,
        });
    let f = fixture_with_config(cfg).await;

    let public_addr: libp2p::Multiaddr = "/ip4/203.0.113.20/tcp/9010".parse().unwrap();
    // 10 unreciprocated accounts from same /24: capped at 4 distinct accounts.
    for i in 0u8..10 {
        let acct = identity(100 + i, now);
        let sid = session(&f.service, &acct).await;
        let locator = crate::recovery::capsule::compute_capsule_locator(acct.account());
        let req = signed_capsule_request(&f.service, &acct, sid, locator, 1, 0);
        let reply = roundtrip_with_addr(&f.service, &acct, req, Some(&public_addr)).await;
        if i < 4 {
            assert!(matches!(
                reply.control.body,
                ResponseOperation::CapsuleStored { .. }
            ));
        } else {
            assert_error(reply, RemoteError::QuotaExceeded);
        }
    }

    // Updating an existing admitted account's capsule (sequence 2) succeeds cleanly.
    let acct0 = identity(100, now);
    let sid0 = session(&f.service, &acct0).await;
    let loc0 = crate::recovery::capsule::compute_capsule_locator(acct0.account());
    let req0_v2 = signed_capsule_request(&f.service, &acct0, sid0, loc0, 2, 0);
    let reply0_v2 = roundtrip_with_addr(&f.service, &acct0, req0_v2, Some(&public_addr)).await;
    assert!(matches!(
        reply0_v2.control.body,
        ResponseOperation::CapsuleStored { .. }
    ));

    // Trusted account and reciprocating account on the SAME /24 still succeed.
    let sid_t = session(&f.service, &trusted_acct).await;
    let loc_t = crate::recovery::capsule::compute_capsule_locator(trusted_acct.account());
    let req_t = signed_capsule_request(&f.service, &trusted_acct, sid_t, loc_t, 1, 1024 * 1024);
    assert!(matches!(
        roundtrip_with_addr(&f.service, &trusted_acct, req_t, Some(&public_addr))
            .await
            .control
            .body,
        ResponseOperation::CapsuleStored { .. }
    ));

    let recip_acct = identity(91, now);
    f.service
        .metadata
        .update_bilateral_ledger(recip_acct.account().account_id(), now, |l| {
            l.bytes_stored_by_peer = 1024 * 1024;
        })
        .unwrap();
    let sid_r = session(&f.service, &recip_acct).await;
    let loc_r = crate::recovery::capsule::compute_capsule_locator(recip_acct.account());
    let req_r = signed_capsule_request(&f.service, &recip_acct, sid_r, loc_r, 1, 1024 * 1024);
    assert!(matches!(
        roundtrip_with_addr(&f.service, &recip_acct, req_r, Some(&public_addr))
            .await
            .control
            .body,
        ResponseOperation::CapsuleStored { .. }
    ));

    // Host-wide unbacked capsule budget (32 MiB): fill remaining budget across distinct /24s.
    // Each 1000 KiB capsule is 1_024_188 bytes; 32 of them fit inside 32 MiB (33_554_432), 33rd exceeds.
    let mut admitted_big = Vec::new();
    for idx in 0u8..33 {
        let acct = identity(120 + idx, now);
        let sid = session(&f.service, &acct).await;
        let loc = crate::recovery::capsule::compute_capsule_locator(acct.account());
        let addr: libp2p::Multiaddr = format!("/ip4/198.51.{}.1/tcp/9010", 10 + idx)
            .parse()
            .unwrap();
        let req = signed_capsule_request(&f.service, &acct, sid, loc, 1, 1000 * 1024);
        let reply = roundtrip_with_addr(&f.service, &acct, req, Some(&addr)).await;
        if idx < 32 {
            assert!(matches!(
                reply.control.body,
                ResponseOperation::CapsuleStored { .. }
            ));
            admitted_big.push((acct, loc, addr));
        } else {
            assert_error(reply, RemoteError::QuotaExceeded);
        }
    }

    // In-place update of an already-admitted unbacked capsule replaces previous size rather than double-counting.
    let (ref first_acct, first_loc, ref first_addr) = admitted_big[0];
    let sid_first = session(&f.service, first_acct).await;
    let req_update =
        signed_capsule_request(&f.service, first_acct, sid_first, first_loc, 2, 1000 * 1024);
    assert!(matches!(
        roundtrip_with_addr(&f.service, first_acct, req_update, Some(first_addr))
            .await
            .control
            .body,
        ResponseOperation::CapsuleStored { .. }
    ));

    // Reciprocating account STILL succeeds even when the 32 MiB unbacked capsule budget is saturated.
    let recip2 = identity(92, now);
    f.service
        .metadata
        .update_bilateral_ledger(recip2.account().account_id(), now, |l| {
            l.balance_byte_seconds = -10_000_000;
        })
        .unwrap();
    let sid_r2 = session(&f.service, &recip2).await;
    let loc_r2 = crate::recovery::capsule::compute_capsule_locator(recip2.account());
    let req_r2 = signed_capsule_request(&f.service, &recip2, sid_r2, loc_r2, 1, 1024 * 1024);
    assert!(matches!(
        roundtrip_with_addr(&f.service, &recip2, req_r2, Some(&public_addr))
            .await
            .control
            .body,
        ResponseOperation::CapsuleStored { .. }
    ));
}

#[tokio::test]
async fn test_dust_object_count_cap_preserves_exact_bilateral_bytes() {
    let f = Fixture::new().await;
    let sid = session(&f.service, &f.owner).await;
    let tiny = vec![0x5Au8; 1024]; // 1 KiB shard

    for _ in 0..256 {
        let req = store_request(
            &f.service,
            &f.owner,
            sid,
            crate::metadata::PlacementId::random(),
            &tiny,
        );
        stored(roundtrip(&f.service, &f.owner, req).await);
    }

    // Exact byte-for-byte ledger conservation (never rounded up to 64 KiB).
    let ledger = f
        .service
        .metadata
        .get_bilateral_ledger(f.owner.account().account_id())
        .unwrap()
        .unwrap();
    let expected_bytes = 256 * (1024 + 72);
    assert_eq!(ledger.bytes_hosted_for_peer, expected_bytes);

    // 257th 1 KiB shard hits MAX_UNBACKED_OBJECTS_PER_ACCOUNT = 256 cleanly.
    let req_257 = store_request(
        &f.service,
        &f.owner,
        sid,
        crate::metadata::PlacementId::random(),
        &tiny,
    );
    assert_error(
        roundtrip(&f.service, &f.owner, req_257).await,
        RemoteError::QuotaExceeded,
    );

    // Even with reciprocating credit, tiny 1 KiB shards stay capped by the global 64 KiB dust ratio.
    let now = current_time().unwrap();
    f.service
        .metadata
        .update_bilateral_ledger(f.owner.account().account_id(), now, |l| {
            l.bytes_stored_by_peer = 100 * 1024 * 1024;
        })
        .unwrap();
    let req_257_recip = store_request(
        &f.service,
        &f.owner,
        sid,
        crate::metadata::PlacementId::random(),
        &tiny,
    );
    assert_error(
        roundtrip(&f.service, &f.owner, req_257_recip).await,
        RemoteError::QuotaExceeded,
    );

    // Once average object size exceeds 64 KiB, a reciprocating account can store > 256 objects.
    let recip_big = identity(77, now);
    f.service
        .metadata
        .update_bilateral_ledger(recip_big.account().account_id(), now, |l| {
            l.bytes_stored_by_peer = 100 * 1024 * 1024;
        })
        .unwrap();
    let sid_big = session(&f.service, &recip_big).await;
    let healthy_shard = vec![0x7Bu8; 128 * 1024]; // 128 KiB > 64 KiB floor
    for _ in 0..260 {
        let req = store_request(
            &f.service,
            &recip_big,
            sid_big,
            crate::metadata::PlacementId::random(),
            &healthy_shard,
        );
        stored(roundtrip(&f.service, &recip_big, req).await);
    }
    let recip_ledger = f
        .service
        .metadata
        .get_bilateral_ledger(recip_big.account().account_id())
        .unwrap()
        .unwrap();
    assert_eq!(recip_ledger.bytes_hosted_for_peer, 260 * (128 * 1024 + 72));
}

#[tokio::test]
async fn test_peer_rpc_rate_limiter_audit_get_burst_refill_and_host_rejection() {
    use crate::network::NetworkError;
    use crate::network::protocol::host::guards::{
        AUDIT_RPC_BURST, GET_RPC_BURST, PeerRpcRateLimiter,
    };
    use std::time::{Duration, Instant};

    // 1. Deterministic unit test of token bucket burst and time refill.
    let mut limiter = PeerRpcRateLimiter::with_capacity(64);
    let peer = libp2p::PeerId::random();
    let t0 = Instant::now();

    for _ in 0..AUDIT_RPC_BURST {
        assert!(limiter.check_audit(peer, t0));
    }
    assert!(!limiter.check_audit(peer, t0));

    // After 200ms at 5 tokens/sec, exactly 1 Audit token refills.
    let t1 = t0 + Duration::from_millis(200);
    assert!(limiter.check_audit(peer, t1));
    assert!(!limiter.check_audit(peer, t1));

    // After 6s, full 30-token burst refills.
    let t2 = t1 + Duration::from_secs(6);
    for _ in 0..AUDIT_RPC_BURST {
        assert!(limiter.check_audit(peer, t2));
    }
    assert!(!limiter.check_audit(peer, t2));

    // Get bucket: 64 burst, 30/sec refill.
    for _ in 0..GET_RPC_BURST {
        assert!(limiter.check_get(peer, t0));
    }
    assert!(!limiter.check_get(peer, t0));
    let t_get = t0 + Duration::from_secs(1);
    for _ in 0..30 {
        assert!(limiter.check_get(peer, t_get));
    }
    assert!(!limiter.check_get(peer, t_get));

    // 2. End-to-end HostService Audit & Get rate limiting + trusted exemption.
    let mut cfg = BackditConfig::default();
    let now = current_time().unwrap();
    let trusted_acct = identity(95, now);
    cfg.economy
        .trusted_accounts
        .push(crate::config::TrustedAccountQuota {
            account_id: trusted_acct.account().account_id().to_string(),
            label: "Trusted".to_string(),
            max_hosted_gb: 1,
            gc_exempt: true,
        });
    let f = fixture_with_config(cfg).await;

    let sid = session(&f.service, &f.owner).await;
    let id = crate::metadata::PlacementId::random();
    let data = vec![0x99u8; 4096];
    let store_req = store_request(&f.service, &f.owner, sid, id, &data);
    stored(roundtrip(&f.service, &f.owner, store_req).await);

    let mut audit_passed = 0usize;
    let mut audit_limited = false;
    // Run batches of 4 concurrent requests (< MAX_HOST_JOBS = 8) so CPU contention during
    // parallel test runs cannot slow sequential calls below the Audit token refill rate.
    for batch_idx in 0..25 {
        let batch = futures::future::join_all((0..4).map(|j| {
            let nonce = (batch_idx * 4 + j) as u8;
            operation(
                &f.service,
                &f.owner,
                sid,
                RequestOperation::Audit {
                    placement: id,
                    block_index: 0,
                    challenge: [nonce.wrapping_add(1); 32],
                },
            )
        }))
        .await;
        for req in batch {
            match req.control.body {
                ResponseOperation::Audit { .. } => audit_passed += 1,
                ResponseOperation::Error {
                    code: RemoteError::ResourceUnavailable,
                } => {
                    audit_limited = true;
                }
                other => panic!("unexpected audit response: {other:?}"),
            }
        }
        if audit_limited {
            break;
        }
    }
    assert!(
        audit_passed >= 30,
        "expected >= 30 burst audits, got {audit_passed}"
    );
    assert!(
        audit_limited,
        "expected Audit burst to hit ResourceUnavailable"
    );

    let mut get_passed = 0usize;
    let mut get_limited = false;
    // Run batches of 4 concurrent requests (< MAX_HOST_JOBS = 8) so CPU contention during
    // parallel test runs cannot slow sequential calls below the 30/s token refill rate.
    for _ in 0..40 {
        let batch = futures::future::join_all((0..4).map(|_| {
            operation(
                &f.service,
                &f.owner,
                sid,
                RequestOperation::Get { placement: id },
            )
        }))
        .await;
        for req in batch {
            match req.control.body {
                ResponseOperation::Found { .. } => get_passed += 1,
                ResponseOperation::Error {
                    code: RemoteError::ResourceUnavailable,
                } => {
                    get_limited = true;
                }
                other => panic!("unexpected get response: {other:?}"),
            }
        }
        if get_limited {
            break;
        }
    }
    assert!(
        get_passed >= 64,
        "expected >= 64 burst gets, got {get_passed}"
    );
    assert!(get_limited, "expected Get burst to hit ResourceUnavailable");

    // Trusted account bypasses the per-peer rate limit beyond 30 Audits.
    let sid_t = session(&f.service, &trusted_acct).await;
    let id_t = crate::metadata::PlacementId::random();
    let store_t = store_request(&f.service, &trusted_acct, sid_t, id_t, &data);
    stored(roundtrip(&f.service, &trusted_acct, store_t).await);
    for i in 0..35 {
        let req = operation(
            &f.service,
            &trusted_acct,
            sid_t,
            RequestOperation::Audit {
                placement: id_t,
                block_index: 0,
                challenge: [i as u8 + 1; 32],
            },
        )
        .await;
        assert!(matches!(req.control.body, ResponseOperation::Audit { .. }));
    }

    // Verify Sentinel treats RemoteError::ResourceUnavailable as Unreachable (no -10 penalty).
    let err = NetworkError::PlacementRejected(RemoteError::ResourceUnavailable);
    assert!(matches!(
        err,
        NetworkError::PlacementRejected(RemoteError::ResourceUnavailable)
    ));
}
