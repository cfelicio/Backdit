use super::*;
use crate::identity::IdentityBundle;
use crate::network::protocol::wire::Request;
use crate::storage::sealing::{ProofRecipientContext, StorageConnection, answer_challenge};

fn test_bundle(seed: u16, now: u64) -> IdentityBundle {
    let mut entropy = [0u8; 32];
    entropy[0..2].copy_from_slice(&seed.to_le_bytes());
    entropy[31] = 0x3C;
    IdentityBundle::from_mnemonic(&bip39::Mnemonic::from_entropy(&entropy).unwrap(), now - 10)
        .unwrap()
}

fn complete_handshake(
    admission: &Admission,
    host_account: AccountId,
    client: &IdentityBundle,
    now: u64,
) -> ([u8; 32], RequestPermit) {
    let peer = client.device_keypair().public().to_peer_id();
    let hello = Request::signed(client, None, [0; 32], RequestOperation::Hello, None, now).unwrap();
    let sealed_challenge = admission.hello(&hello.control, peer, now).unwrap();
    let challenge = sealed_challenge.into_challenge().unwrap();
    let token = challenge.connection.session;
    let conn = StorageConnection {
        account: client.account().account_id(),
        peer,
        session: token,
    };
    let proof = answer_challenge(
        client.account(),
        client.device_keypair(),
        &challenge,
        ProofRecipientContext {
            host: host_account,
            connection: &conn,
            now,
        },
    )
    .unwrap();
    let prove = Request::signed(
        client,
        Some(host_account),
        token,
        RequestOperation::Prove {
            proof: proof.into(),
        },
        None,
        now,
    )
    .unwrap();
    admission.prove(&prove.control, peer, now).unwrap();
    let get = Request::signed(
        client,
        Some(host_account),
        token,
        RequestOperation::Get {
            placement: PlacementId::random(),
        },
        None,
        now,
    )
    .unwrap();
    let permit = admission.admit(&get.control, now).unwrap();
    (token, permit)
}

#[test]
fn test_admission_idle_lru_eviction_and_hello_flood_isolation() {
    let now = 1_750_000_000u64;
    let host = test_bundle(1, now);
    let host_account = host.account().account_id();
    let admission = Admission::with_max_ready_sessions(host_account, vec![], 4).unwrap();

    // Fill all 4 Ready session slots.
    let ready_clients: Vec<_> = (10u16..14).map(|s| test_bundle(s, now)).collect();
    let mut ready_permits = Vec::new();
    for c in &ready_clients {
        let (token, permit) = complete_handshake(&admission, host_account, c, now);
        ready_permits.push((c.device_keypair().public().to_peer_id(), token, permit));
    }
    assert_eq!(admission.ready_session_count(), 4);

    // Unauthenticated Hello flood fills MAX_PENDING_SESSIONS (64); the 65th evicts
    // the oldest pending handshake (FIFO) and NEVER evicts any Ready session.
    let mut flood_peers = Vec::new();
    for idx in 100u16..(100 + MAX_PENDING_SESSIONS as u16) {
        let attacker = test_bundle(idx, now);
        let peer = attacker.device_keypair().public().to_peer_id();
        let hello =
            Request::signed(&attacker, None, [0; 32], RequestOperation::Hello, None, now).unwrap();
        assert!(
            admission.hello(&hello.control, peer, now).is_ok(),
            "pending slot {idx} should fit within MAX_PENDING_SESSIONS"
        );
        flood_peers.push(peer);
    }
    assert_eq!(admission.pending_session_count(), MAX_PENDING_SESSIONS);

    let extra_attacker = test_bundle(999, now);
    let extra_peer = extra_attacker.device_keypair().public().to_peer_id();
    let extra_hello = Request::signed(
        &extra_attacker,
        None,
        [0; 32],
        RequestOperation::Hello,
        None,
        now,
    )
    .unwrap();
    assert!(
        admission
            .hello(&extra_hello.control, extra_peer, now)
            .is_ok(),
        "65th Hello should evict oldest pending entry without wedging newcomers"
    );
    assert_eq!(admission.pending_session_count(), MAX_PENDING_SESSIONS);

    // Verify ALL 4 Ready sessions survived the unauthenticated Hello flood untouched.
    assert_eq!(admission.ready_session_count(), 4);
    for (peer, _, permit) in &ready_permits {
        assert!(
            admission.authorize_permit(permit, *peer, now).is_ok(),
            "Ready session {peer} must remain valid during Hello flood"
        );
    }

    // Disconnect an active pending flooder (`flood_peers[0]` was already evicted by `extra_hello`).
    admission.disconnect(flood_peers[1]);
    assert_eq!(admission.pending_session_count(), MAX_PENDING_SESSIONS - 1);

    // While all 4 Ready sessions are active (< 30s idle), promoting a 5th fails cleanly.
    let newcomer_busy = test_bundle(500, now);
    let nb_peer = newcomer_busy.device_keypair().public().to_peer_id();
    let nb_hello = Request::signed(
        &newcomer_busy,
        None,
        [0; 32],
        RequestOperation::Hello,
        None,
        now,
    )
    .unwrap();
    let nb_ch = admission
        .hello(&nb_hello.control, nb_peer, now)
        .unwrap()
        .into_challenge()
        .unwrap();
    let nb_conn = StorageConnection {
        account: newcomer_busy.account().account_id(),
        peer: nb_peer,
        session: nb_ch.connection.session,
    };
    let nb_proof = answer_challenge(
        newcomer_busy.account(),
        newcomer_busy.device_keypair(),
        &nb_ch,
        ProofRecipientContext {
            host: host_account,
            connection: &nb_conn,
            now,
        },
    )
    .unwrap();
    let nb_prove = Request::signed(
        &newcomer_busy,
        Some(host_account),
        nb_ch.connection.session,
        RequestOperation::Prove {
            proof: nb_proof.into(),
        },
        None,
        now,
    )
    .unwrap();
    assert_eq!(
        admission
            .prove(&nb_prove.control, nb_peer, now)
            .unwrap_err()
            .kind(),
        io::ErrorKind::WouldBlock
    );
    // Drop the transient rejected handshake from pending so another newcomer can enter.
    admission.disconnect(nb_peer);

    // Backdate ready[0] past READY_IDLE_EVICT_GRACE (35s >= 30s); promoting newcomer_lru
    // evicts ready[0] via LRU while keeping active ready[1..4] intact.
    admission.test_backdate_ready_last_used(
        ready_permits[0].0,
        READY_IDLE_EVICT_GRACE + Duration::from_secs(5),
    );
    let newcomer_lru = test_bundle(501, now);
    let (nl_token, nl_permit) = complete_handshake(&admission, host_account, &newcomer_lru, now);
    assert_ne!(nl_token, [0; 32]);
    assert_eq!(admission.ready_session_count(), 4);
    assert!(
        admission
            .authorize_permit(&ready_permits[0].2, ready_permits[0].0, now)
            .is_err(),
        "Idle ready[0] should be evicted by LRU on Prove promotion"
    );
    for (peer, _, permit) in &ready_permits[1..] {
        assert!(admission.authorize_permit(permit, *peer, now).is_ok());
    }
    assert!(
        admission
            .authorize_permit(
                &nl_permit,
                newcomer_lru.device_keypair().public().to_peer_id(),
                now
            )
            .is_ok()
    );
}

#[test]
fn test_admission_pending_flood_does_not_wedge_newcomers() {
    let now = 1_700_000_000;
    let host = test_bundle(1, now);
    let host_account = host.account().account_id();
    let admission = Admission::new(host_account, vec![]).unwrap();

    // Establish an existing active Ready session; floods must never disturb it.
    let existing_ready = test_bundle(2, now);
    let existing_peer = existing_ready.device_keypair().public().to_peer_id();
    let (_, existing_permit) = complete_handshake(&admission, host_account, &existing_ready, now);
    assert_eq!(admission.ready_session_count(), 1);

    // Flood 100 unauthenticated Hello frames from distinct PeerIds.
    let mut first_flood_bundle = None;
    let mut first_flood_hello = None;
    let mut first_flood_challenge = None;
    for idx in 0..100u16 {
        let bundle = test_bundle(10 + idx, now);
        let peer = bundle.device_keypair().public().to_peer_id();
        let hello =
            Request::signed(&bundle, None, [0; 32], RequestOperation::Hello, None, now).unwrap();
        let challenge = admission
            .hello(&hello.control, peer, now)
            .unwrap()
            .into_challenge()
            .unwrap();
        if idx == 0 {
            first_flood_bundle = Some(bundle);
            first_flood_hello = Some(hello);
            first_flood_challenge = Some(challenge);
        }
    }
    assert_eq!(admission.pending_session_count(), MAX_PENDING_SESSIONS);
    assert_eq!(admission.ready_session_count(), 1);

    // Sending another Hello for an already-pending PeerId refreshes its single slot in place.
    let repeat_bundle = test_bundle(10 + 99, now);
    let repeat_peer = repeat_bundle.device_keypair().public().to_peer_id();
    let repeat_hello = Request::signed(
        &repeat_bundle,
        None,
        [0; 32],
        RequestOperation::Hello,
        None,
        now,
    )
    .unwrap();
    assert!(
        admission
            .hello(&repeat_hello.control, repeat_peer, now)
            .is_ok()
    );
    assert_eq!(admission.pending_session_count(), MAX_PENDING_SESSIONS);

    // Replaying an evicted flood Hello nonce or Prove challenge must fail closed.
    let evicted_bundle = first_flood_bundle.unwrap();
    let evicted_peer = evicted_bundle.device_keypair().public().to_peer_id();
    let evicted_hello = first_flood_hello.unwrap();
    assert_eq!(
        admission
            .hello(&evicted_hello.control, evicted_peer, now)
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    let evicted_ch = first_flood_challenge.unwrap();
    let evicted_conn = StorageConnection {
        account: evicted_bundle.account().account_id(),
        peer: evicted_peer,
        session: evicted_ch.connection.session,
    };
    let evicted_proof = answer_challenge(
        evicted_bundle.account(),
        evicted_bundle.device_keypair(),
        &evicted_ch,
        ProofRecipientContext {
            host: host_account,
            connection: &evicted_conn,
            now,
        },
    )
    .unwrap();
    let evicted_prove = Request::signed(
        &evicted_bundle,
        Some(host_account),
        evicted_ch.connection.session,
        RequestOperation::Prove {
            proof: evicted_proof.into(),
        },
        None,
        now,
    )
    .unwrap();
    assert_eq!(
        admission
            .prove(&evicted_prove.control, evicted_peer, now)
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );

    // Client #101 can still complete Hello -> Prove cleanly into Ready.
    let newcomer_101 = test_bundle(500, now);
    let newcomer_peer = newcomer_101.device_keypair().public().to_peer_id();
    let (new_token, new_permit) = complete_handshake(&admission, host_account, &newcomer_101, now);
    assert_ne!(new_token, [0; 32]);
    assert_eq!(admission.ready_session_count(), 2);
    assert!(
        admission
            .authorize_permit(&new_permit, newcomer_peer, now)
            .is_ok()
    );
    assert!(
        admission
            .authorize_permit(&existing_permit, existing_peer, now)
            .is_ok()
    );
}

#[test]
fn test_admission_sustained_2500_hello_flood_does_not_exhaust_nonce_table() {
    let now = 1_700_000_000u64;
    let host = test_bundle(1, now);
    let host_account = host.account().account_id();
    let admission = Admission::new(host_account, vec![]).unwrap();

    // Proven client completes Hello -> Prove BEFORE the 2,500-Hello flood.
    let proven_client = test_bundle(2, now);
    let proven_peer = proven_client.device_keypair().public().to_peer_id();
    let proven_hello = Request::signed(
        &proven_client,
        Some(host_account),
        [0; 32],
        RequestOperation::Hello,
        None,
        now,
    )
    .unwrap();
    let proven_ch = admission
        .hello(&proven_hello.control, proven_peer, now)
        .unwrap()
        .into_challenge()
        .unwrap();
    let proven_conn = StorageConnection {
        account: proven_client.account().account_id(),
        peer: proven_peer,
        session: proven_ch.connection.session,
    };
    let proven_proof = answer_challenge(
        proven_client.account(),
        proven_client.device_keypair(),
        &proven_ch,
        ProofRecipientContext {
            host: host_account,
            connection: &proven_conn,
            now,
        },
    )
    .unwrap();
    let proven_prove = Request::signed(
        &proven_client,
        Some(host_account),
        proven_ch.connection.session,
        RequestOperation::Prove {
            proof: proven_proof.into(),
        },
        None,
        now,
    )
    .unwrap();
    assert!(
        admission
            .prove(&proven_prove.control, proven_peer, now)
            .is_ok()
    );

    // Flood 2,500 distinct unauthenticated Hello nonces across 256 rotating PeerIds
    // (> MAX_PENDING_SESSIONS = 64 and > MAX_HELLO_NONCES = 2048).
    let attackers: Vec<(IdentityBundle, PeerId)> = (1_000..1_256u16)
        .map(|seed| {
            let b = test_bundle(seed, now);
            let p = b.device_keypair().public().to_peer_id();
            (b, p)
        })
        .collect();
    let mut recent_flood = None;
    for idx in 0..2_500usize {
        let (ref attacker, flood_peer) = attackers[idx % attackers.len()];
        let hello = Request::signed(
            attacker,
            Some(host_account),
            [0; 32],
            RequestOperation::Hello,
            None,
            now,
        )
        .unwrap();
        assert!(
            admission.hello(&hello.control, flood_peer, now).is_ok(),
            "unauthenticated flood Hello #{idx} must never trigger busy()"
        );
        if idx == 2_400 {
            recent_flood = Some((hello, flood_peer));
        }
    }

    // Legitimate client #2501 still completes Hello -> Prove -> Ready without busy().
    let newcomer = test_bundle(251, now);
    let newcomer_peer = newcomer.device_keypair().public().to_peer_id();
    let (_token, permit) = complete_handshake(&admission, host_account, &newcomer, now);
    assert!(
        admission
            .authorize_permit(&permit, newcomer_peer, now)
            .is_ok()
    );

    // Replaying the proven Hello nonce STILL fails closed despite >2,048 unauthenticated floods.
    assert_eq!(
        admission
            .hello(&proven_hello.control, proven_peer, now)
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    // Replaying a recent unproved flood nonce STILL fails closed.
    let (recent_req, recent_peer) = recent_flood.unwrap();
    assert_eq!(
        admission
            .hello(&recent_req.control, recent_peer, now)
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
}
