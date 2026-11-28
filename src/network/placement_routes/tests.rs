use super::*;
use libp2p::core::{Endpoint, transport::PortUse};
use std::num::{NonZeroU32, NonZeroUsize};

fn swarm() -> Swarm<BackditBehaviour> {
    let mut config = crate::config::BackditConfig::default();
    config.network.pow_difficulty = 1;
    config.network.bootnodes.clear();
    crate::network::builder::build_swarm_with_upnp(
        libp2p::identity::Keypair::generate_ed25519(),
        &config.network,
        false,
    )
    .unwrap()
}

fn address(port: u16) -> Multiaddr {
    format!("/ip4/127.0.0.1/tcp/{port}").parse().unwrap()
}

fn dial_id(routes: &PlacementRoutes, peer: PeerId) -> ConnectionId {
    match routes.flights[&peer].stage {
        Stage::Dial { connection, .. } => connection,
        Stage::Discovery(_) => panic!("Expected a pending direct dial"),
    }
}

fn query_id(routes: &PlacementRoutes, peer: PeerId) -> kad::QueryId {
    match routes.flights[&peer].stage {
        Stage::Discovery(query) => query,
        Stage::Dial { .. } => panic!("Expected peer discovery"),
    }
}

fn failed_dial(peer: PeerId, connection_id: ConnectionId) -> SwarmEvent<BackditBehaviourEvent> {
    SwarmEvent::OutgoingConnectionError {
        peer_id: Some(peer),
        connection_id,
        error: DialError::Aborted,
    }
}

fn connected(
    peer: PeerId,
    connection_id: ConnectionId,
    address: Multiaddr,
) -> SwarmEvent<BackditBehaviourEvent> {
    SwarmEvent::ConnectionEstablished {
        peer_id: peer,
        connection_id,
        endpoint: ConnectedPoint::Dialer {
            address,
            role_override: Endpoint::Dialer,
            port_use: PortUse::New,
        },
        num_established: NonZeroU32::new(1).unwrap(),
        concurrent_dial_errors: None,
        established_in: Duration::ZERO,
    }
}

fn discovery_result(
    id: kad::QueryId,
    peer: PeerId,
    peers: Vec<kad::PeerInfo>,
) -> SwarmEvent<BackditBehaviourEvent> {
    SwarmEvent::Behaviour(BackditBehaviourEvent::Kademlia(
        kad::Event::OutboundQueryProgressed {
            id,
            result: kad::QueryResult::GetClosestPeers(Ok(kad::GetClosestPeersOk {
                key: peer.to_bytes(),
                peers,
            })),
            stats: kad::QueryStats::empty(),
            step: kad::ProgressStep {
                count: NonZeroUsize::new(1).unwrap(),
                last: true,
            },
        },
    ))
}

fn canceled_dials(
    routes: &mut PlacementRoutes,
    swarm: &mut Swarm<BackditBehaviour>,
) -> Vec<(PeerId, ConnectionId)> {
    (0..MAX_FLIGHTS)
        .map(|_| {
            let peer = PeerId::random();
            let (sender, receiver) = oneshot::channel();
            routes.connect(swarm, peer, vec![address(9010).to_string()], sender);
            let attempt = (peer, dial_id(routes, peer));
            drop(receiver);
            routes.tick(swarm);
            attempt
        })
        .collect()
}

#[tokio::test]
async fn fresh_owner_hint_survives_a_full_stale_cache_and_waits_for_connection() {
    let mut swarm = swarm();
    let mut routes = PlacementRoutes::default();
    let peer = PeerId::random();
    for port in 1..=MAX_ADDRESSES {
        routes.remember_route(peer, &address(port as u16));
    }
    let fresh = address(9010);
    let (sender, mut receiver) = oneshot::channel();
    routes.connect(&mut swarm, peer, vec![fresh.to_string()], sender);

    assert!(
        routes.flights[&peer]
            .attempted
            .contains(&sanitize(peer, &fresh).unwrap())
    );
    assert_eq!(routes.stats(0).discovery_queries, 0);
    assert!(matches!(
        receiver.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    let connection = dial_id(&routes, peer);
    routes.event(&mut swarm, &connected(peer, connection, fresh), |_| true);
    assert!(receiver.await.unwrap().is_ok());
    assert_eq!(routes.stats(0).active_resolutions, 0);
    assert_eq!(routes.stats(0).pending_dials, 0);
    assert_eq!(routes.addresses(peer).len(), MAX_ADDRESSES);
}

#[tokio::test]
async fn concurrent_fresh_hint_retries_failed_dial_and_completes_both_waiters() {
    let mut swarm = swarm();
    let mut routes = PlacementRoutes::default();
    let peer = PeerId::random();
    let (first_sender, first) = oneshot::channel();
    routes.connect(
        &mut swarm,
        peer,
        vec![address(9001).to_string()],
        first_sender,
    );
    let initial = dial_id(&routes, peer);
    let fresh = address(9002);
    let (second_sender, second) = oneshot::channel();
    routes.connect(&mut swarm, peer, vec![fresh.to_string()], second_sender);
    assert_eq!(routes.stats(0).dial_attempts, 1);
    assert_eq!(routes.stats(0).active_resolutions, 1);

    routes.event(&mut swarm, &failed_dial(peer, initial), |_| true);
    let retry = dial_id(&routes, peer);
    assert_ne!(retry, initial);
    assert!(
        routes.flights[&peer]
            .attempted
            .contains(&sanitize(peer, &fresh).unwrap())
    );
    assert_eq!(routes.stats(0).discovery_queries, 0);
    // A separate simultaneous connection to the same pinned peer can serve
    // both callers; the original outstanding attempt retains admission.
    let simultaneous = ConnectionId::new_unchecked(usize::MAX);
    routes.event(&mut swarm, &connected(peer, simultaneous, fresh), |_| true);
    assert!(first.await.unwrap().is_ok());
    assert!(second.await.unwrap().is_ok());
    assert_eq!(routes.stats(0).active_resolutions, 0);
    assert_eq!(routes.stats(0).pending_dials, 1);
    routes.event(&mut swarm, &failed_dial(peer, retry), |_| true);
    assert_eq!(routes.stats(0).pending_dials, 0);
}

#[tokio::test]
async fn fresh_hint_interrupts_discovery_without_restarting_it_after_dial_failure() {
    let mut swarm = swarm();
    let mut routes = PlacementRoutes::default();
    let peer = PeerId::random();
    let (first_sender, first) = oneshot::channel();
    routes.connect(&mut swarm, peer, vec![], first_sender);
    let query = query_id(&routes, peer);
    let (second_sender, second) = oneshot::channel();
    routes.connect(
        &mut swarm,
        peer,
        vec![address(9010).to_string()],
        second_sender,
    );
    let connection = dial_id(&routes, peer);
    assert_eq!(routes.stats(0).discovery_queries, 1);
    assert_eq!(routes.stats(0).dial_attempts, 1);
    // The finished query can still emit its terminal event. It must not
    // override the fresh route or prematurely complete these callers.
    routes.event(&mut swarm, &discovery_result(query, peer, vec![]), |_| true);
    assert_eq!(dial_id(&routes, peer), connection);
    routes.event(&mut swarm, &failed_dial(peer, connection), |_| true);
    assert!(matches!(
        first.await.unwrap(),
        Err(NetworkError::PeerUnreachable(_))
    ));
    assert!(matches!(
        second.await.unwrap(),
        Err(NetworkError::PeerUnreachable(_))
    ));
    assert_eq!(routes.stats(0).discovery_queries, 1);
    assert_eq!(routes.stats(0).active_resolutions, 0);
}

#[tokio::test]
async fn canceled_dials_hold_admission_until_their_own_connection_event() {
    let mut swarm = swarm();
    let mut routes = PlacementRoutes::default();
    let attempts = canceled_dials(&mut routes, &mut swarm);
    assert_eq!(routes.stats(0).active_resolutions, 0);
    assert_eq!(routes.stats(0).pending_dials, MAX_FLIGHTS);
    let next_peer = PeerId::random();
    let (sender, rejected) = oneshot::channel();
    routes.connect(
        &mut swarm,
        next_peer,
        vec![address(9010).to_string()],
        sender,
    );
    assert!(matches!(
        rejected.await.unwrap(),
        Err(NetworkError::ResourceUnavailable)
    ));
    assert_eq!(routes.stats(0).discovery_queries, 0);
    let (peer, connection) = attempts[0];
    routes.event(
        &mut swarm,
        &failed_dial(peer, ConnectionId::new_unchecked(usize::MAX)),
        |_| true,
    );
    assert_eq!(routes.stats(0).pending_dials, MAX_FLIGHTS);
    routes.event(&mut swarm, &failed_dial(peer, connection), |_| true);
    assert_eq!(routes.stats(0).pending_dials, MAX_FLIGHTS - 1);
    let (sender, accepted) = oneshot::channel();
    routes.connect(
        &mut swarm,
        next_peer,
        vec![address(9010).to_string()],
        sender,
    );
    assert_eq!(routes.stats(0).pending_dials, MAX_FLIGHTS);
    drop(accepted);
    routes.tick(&mut swarm);
    let (peer, connection) = attempts[1];
    routes.event(
        &mut swarm,
        &connected(peer, connection, address(9010)),
        |_| true,
    );
    assert_eq!(routes.stats(0).pending_dials, MAX_FLIGHTS - 1);
}

#[tokio::test]
async fn failed_route_suppresses_identical_hints_but_accepts_a_fresh_hint() {
    let mut swarm = swarm();
    let mut routes = PlacementRoutes::default();
    let peer = PeerId::random();
    let stale = address(9001).to_string();
    let (sender, failed) = oneshot::channel();
    routes.connect(&mut swarm, peer, vec![stale.clone()], sender);
    let connection = dial_id(&routes, peer);
    routes.event(&mut swarm, &failed_dial(peer, connection), |_| true);
    let query = query_id(&routes, peer);
    routes.event(&mut swarm, &discovery_result(query, peer, vec![]), |_| true);
    assert!(matches!(
        failed.await.unwrap(),
        Err(NetworkError::PeerUnreachable(_))
    ));
    for _ in 0..3 {
        let (sender, rejected) = oneshot::channel();
        routes.connect(&mut swarm, peer, vec![stale.clone()], sender);
        assert!(matches!(
            rejected.await.unwrap(),
            Err(NetworkError::PeerUnreachable(_))
        ));
    }
    assert_eq!(routes.stats(0).dial_attempts, 1);
    assert_eq!(routes.stats(0).discovery_queries, 1);
    let fresh = address(9002);
    let (sender, accepted) = oneshot::channel();
    routes.connect(&mut swarm, peer, vec![fresh.to_string()], sender);
    assert_eq!(routes.stats(0).dial_attempts, 2);
    assert_eq!(routes.stats(0).discovery_queries, 1);
    let connection = dial_id(&routes, peer);
    routes.event(&mut swarm, &connected(peer, connection, fresh), |_| true);
    assert!(accepted.await.unwrap().is_ok());
}

#[tokio::test]
async fn live_discovery_expiry_suppresses_requeries_from_either_event_or_tick() {
    for from_event in [false, true] {
        let mut swarm = swarm();
        let mut routes = PlacementRoutes::default();
        let peer = PeerId::random();
        let (sender, failed) = oneshot::channel();
        routes.connect(&mut swarm, peer, vec![], sender);
        let query = query_id(&routes, peer);
        routes.flights.get_mut(&peer).unwrap().deadline = Instant::now() - Duration::from_secs(1);
        if from_event {
            routes.event(&mut swarm, &discovery_result(query, peer, vec![]), |_| true);
        } else {
            routes.tick(&mut swarm);
        }
        assert!(matches!(
            failed.await.unwrap(),
            Err(NetworkError::PeerUnreachable(_))
        ));
        let (sender, rejected) = oneshot::channel();
        routes.connect(&mut swarm, peer, vec![], sender);
        assert!(matches!(
            rejected.await.unwrap(),
            Err(NetworkError::PeerUnreachable(_))
        ));
        assert_eq!(routes.stats(0).discovery_queries, 1);
    }
}

#[tokio::test]
async fn local_dial_congestion_does_not_poison_a_discovered_peer_route() {
    let mut swarm = swarm();
    let mut routes = PlacementRoutes::default();
    let target = PeerId::random();
    let (sender, congested) = oneshot::channel();
    routes.connect(&mut swarm, target, vec![], sender);
    let query = query_id(&routes, target);
    let attempts = canceled_dials(&mut routes, &mut swarm);
    let fresh = address(9020);
    routes.event(
        &mut swarm,
        &discovery_result(
            query,
            target,
            vec![kad::PeerInfo {
                peer_id: target,
                addrs: vec![fresh.clone()],
            }],
        ),
        |_| true,
    );
    assert!(matches!(
        congested.await.unwrap(),
        Err(NetworkError::ResourceUnavailable)
    ));
    let (peer, connection) = attempts[0];
    routes.event(&mut swarm, &failed_dial(peer, connection), |_| true);
    let (sender, retry) = oneshot::channel();
    routes.connect(&mut swarm, target, vec![fresh.to_string()], sender);
    let connection = dial_id(&routes, target);
    assert_eq!(routes.stats(0).discovery_queries, 1);
    routes.event(&mut swarm, &connected(target, connection, fresh), |_| true);
    assert!(retry.await.unwrap().is_ok());
}

#[test]
fn hints_pin_target_preserve_lan_and_relay_and_reject_nondialable_addresses() {
    let peer = PeerId::random();
    let relay = PeerId::random();
    let lan: Multiaddr = "/ip4/192.168.1.4/tcp/9010".parse().unwrap();
    assert_eq!(
        sanitize(peer, &lan).unwrap().iter().last(),
        Some(Protocol::P2p(peer))
    );
    let relayed: Multiaddr = format!("/ip4/127.0.0.1/tcp/9010/p2p/{relay}/p2p-circuit/p2p/{peer}")
        .parse()
        .unwrap();
    assert_eq!(sanitize(peer, &relayed), Some(relayed));
    for invalid in [
        "/ip4/0.0.0.0/tcp/9010".to_string(),
        "/ip6/::/tcp/9010".to_string(),
        "/ip4/127.0.0.1/tcp/0".to_string(),
        format!("/ip4/127.0.0.1/tcp/9010/p2p/{relay}"),
        format!("/p2p/{peer}"),
    ] {
        assert!(
            sanitize(peer, &invalid.parse().unwrap()).is_none(),
            "{invalid}"
        );
    }
}

#[test]
fn closest_neighbors_never_replace_the_target_host() {
    let target = PeerId::random();
    let neighbor = PeerId::random();
    let address: Multiaddr = "/ip4/127.0.0.1/tcp/9010".parse().unwrap();
    let neighbors = [kad::PeerInfo {
        peer_id: neighbor,
        addrs: vec![address.clone()],
    }];
    assert!(exact_peer_addresses(target, &neighbors).is_empty());
    let peers = [
        neighbors[0].clone(),
        kad::PeerInfo {
            peer_id: target,
            addrs: vec![address.clone(), address],
        },
    ];
    let addresses = exact_peer_addresses(target, &peers);
    assert_eq!(addresses.len(), 1);
    assert_eq!(addresses[0].iter().last(), Some(Protocol::P2p(target)));
}

#[test]
fn address_cache_is_bounded_and_observed_routes_precede_stale_hints() {
    let mut routes = PlacementRoutes::default();
    let peer = PeerId::random();
    for port in 1..=32 {
        routes.cache_address(
            peer,
            &format!("/ip4/127.0.0.1/tcp/{port}").parse().unwrap(),
            false,
        );
    }
    assert_eq!(routes.addresses(peer).len(), MAX_ADDRESSES);
    let current: Multiaddr = "/ip4/127.0.0.1/tcp/9010".parse().unwrap();
    routes.remember_route(peer, &current);
    assert_eq!(
        routes.route_addresses(peer)[0],
        sanitize(peer, &current).unwrap()
    );
    assert_eq!(routes.addresses(peer).len(), MAX_ADDRESSES);
    for _ in 0..MAX_CACHED_PEERS {
        routes.remember_route(PeerId::random(), &current);
    }
    assert_eq!(routes.routes.len(), MAX_CACHED_PEERS);
}
