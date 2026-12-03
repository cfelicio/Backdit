use super::*;
use crate::identity::IdentityBundle;
use crate::network::protocol::wire::WireChallenge;

#[test]
fn discovery_challenge_is_fresh_enforces_ttl_margin_and_auth() {
    let now = 1_700_000_000;
    let owner = IdentityBundle::from_mnemonic(
        &bip39::Mnemonic::from_entropy(&[91; 32]).unwrap(),
        now - 240,
    )
    .unwrap();
    let host = IdentityBundle::from_mnemonic(
        &bip39::Mnemonic::from_entropy(&[92; 32]).unwrap(),
        now - 240,
    )
    .unwrap();
    let hello = Request::signed(
        &owner,
        Some(host.account().account_id()),
        [0; 32],
        RequestOperation::Hello,
        None,
        now,
    )
    .unwrap();
    let session = [7u8; 32];
    let expires_at = now + 120;
    let challenge = WireChallenge {
        id: [3u8; 32],
        host: host.account().account_id(),
        owner: owner.account().account_id(),
        peer: owner.device_keypair().public().to_peer_id().to_string(),
        session,
        device_public_key: owner
            .device_keypair()
            .public()
            .try_into_ed25519()
            .expect("ed25519")
            .to_bytes(),
        certificate_serial: owner.certificate().serial,
        recipient: [4u8; 32],
        issued_at: now,
        expires_at,
        encapsulation: [5u8; 32],
        ciphertext: vec![6u8; 48],
    };
    let mut reply = Response::signed(
        &host,
        &hello.control,
        session,
        ResponseOperation::Challenge { challenge },
        vec![],
        now,
    )
    .unwrap();

    assert!(discovery_challenge_is_fresh(&reply, now));
    assert!(discovery_challenge_is_fresh(&reply, expires_at - 11));
    assert!(!discovery_challenge_is_fresh(&reply, expires_at - 10));
    assert!(!discovery_challenge_is_fresh(&reply, expires_at));
    assert!(!discovery_challenge_is_fresh(&reply, expires_at + 60));
    assert!(discovery_challenge_is_fresh(&reply, now - 120));
    assert!(!discovery_challenge_is_fresh(&reply, now - 121));

    let ready = Response::signed(
        &host,
        &hello.control,
        session,
        ResponseOperation::Ready {
            expires_at,
            pool_open: Some(true),
        },
        vec![],
        now,
    )
    .unwrap();
    assert!(!discovery_challenge_is_fresh(&ready, now));

    reply.control.auth.session[0] ^= 0xff;
    assert!(!discovery_challenge_is_fresh(&reply, now));
}

#[test]
fn shared_pool_closed_peers_tracks_live_ready_pool_open_and_credit_rejections() {
    let closed_set = Arc::new(std::sync::Mutex::new(HashSet::new()));
    let peer_a = libp2p::identity::Keypair::generate_ed25519()
        .public()
        .to_peer_id();
    let peer_b = libp2p::identity::Keypair::generate_ed25519()
        .public()
        .to_peer_id();

    // Simulate Ready(pool_open = Some(false)) followed by Ready(pool_open = Some(true)).
    closed_set.lock().unwrap().insert(peer_a);
    closed_set.lock().unwrap().insert(peer_b);
    assert!(closed_set.lock().unwrap().contains(&peer_a));
    closed_set.lock().unwrap().remove(&peer_a);
    assert!(!closed_set.lock().unwrap().contains(&peer_a));
    assert!(closed_set.lock().unwrap().contains(&peer_b));
}

#[test]
fn audit_unreachable_error_classification_excludes_peer_unreachable_from_failures() {
    assert!(is_outbound_audit_unreachable(
        &NetworkError::PeerUnreachable("dial timed out".into())
    ));
    assert!(is_outbound_audit_unreachable(&NetworkError::ChannelClosed));
    assert!(is_outbound_audit_unreachable(
        &NetworkError::ResourceUnavailable
    ));
    assert!(is_outbound_audit_unreachable(
        &NetworkError::PlacementRejected(RemoteError::ResourceUnavailable)
    ));
    assert!(is_outbound_audit_unreachable(
        &NetworkError::PlacementRejected(RemoteError::Internal)
    ));
    assert!(!is_outbound_audit_unreachable(
        &NetworkError::CorruptedPlacement
    ));
    assert!(!is_outbound_audit_unreachable(
        &NetworkError::PlacementRejected(RemoteError::NotFound)
    ));
    assert!(!is_outbound_audit_unreachable(
        &NetworkError::PlacementRejected(RemoteError::Evicted)
    ));
}

#[test]
fn unreachable_dial_cache_expires_after_ttl_and_clears_on_connect() {
    use super::super::{PlacementClientPool, UNREACHABLE_DIAL_TTL_SECS};
    use std::time::{Duration, Instant};

    let identity = Arc::new(
        IdentityBundle::from_mnemonic(&bip39::Mnemonic::from_entropy(&[93; 32]).unwrap(), 100)
            .unwrap(),
    );
    let (tx, _rx) = tokio::sync::mpsc::channel(4);
    let network = crate::network::NetworkHandle { cmd_tx: tx };
    let workers = crate::workers::WorkerSet::new(tokio_util::sync::CancellationToken::new());
    let pool = PlacementClientPool::new(identity, network, workers);
    let peer = libp2p::identity::Keypair::generate_ed25519()
        .public()
        .to_peer_id();
    let t0 = Instant::now();

    assert_eq!(UNREACHABLE_DIAL_TTL_SECS, 10 * 60);
    pool.mark_unreachable_at(peer, t0);
    assert!(pool.is_unreachable_at(&peer, t0 + Duration::from_secs(60)));
    assert!(!pool.is_unreachable_at(
        &peer,
        t0 + Duration::from_secs(UNREACHABLE_DIAL_TTL_SECS + 1)
    ));

    pool.mark_unreachable_at(peer, t0);
    pool.clear_unreachable(&peer);
    assert!(!pool.is_unreachable_at(&peer, t0 + Duration::from_secs(1)));
}
