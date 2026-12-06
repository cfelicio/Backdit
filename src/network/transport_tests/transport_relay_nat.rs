use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_relay_server_enforces_signaling_only_circuit_byte_and_duration_caps() {
    use crate::config::{
        NetworkConfig, NetworkProfile, RELAY_MAX_CIRCUIT_BYTES, RELAY_MAX_CIRCUIT_DURATION_SECS,
    };
    use crate::network::headroom::{ConnectionHeadroom, IDLE_PRUNE_GRACE, Watermarks};

    // 1. Verify relay server caps: strictly signaling-only (Identify + DCUtR hole-punch
    //    coordination), never bulk shard forwarding.
    let relay_cfg = build_relay_server_config();
    assert_eq!(relay_cfg.max_circuit_bytes, RELAY_MAX_CIRCUIT_BYTES);
    assert!(
        relay_cfg.max_circuit_bytes >= 64 * 1024 && relay_cfg.max_circuit_bytes <= 256 * 1024,
        "relay max_circuit_bytes must be strictly signaling-only (64-256 KiB): {}",
        relay_cfg.max_circuit_bytes
    );
    assert_eq!(
        relay_cfg.max_circuit_duration,
        Duration::from_secs(RELAY_MAX_CIRCUIT_DURATION_SECS)
    );
    assert!(
        relay_cfg.max_circuit_duration >= Duration::from_secs(30)
            && relay_cfg.max_circuit_duration <= Duration::from_secs(120),
        "relay max_circuit_duration must be strictly signaling-only (30-120s): {:?}",
        relay_cfg.max_circuit_duration
    );
    assert_eq!(relay_cfg.reservation_duration, Duration::from_secs(60 * 60));
    assert!((128..=256).contains(&relay_cfg.max_reservations));
    assert_eq!(relay_cfg.max_reservations_per_peer, 2);
    assert_eq!(relay_cfg.max_circuits, 64);
    assert_eq!(relay_cfg.max_circuits_per_peer, 4);
    // 2. Verify profile defaults + swarm relay_server toggle.
    let desktop_cfg = NetworkConfig::default();
    assert!(desktop_cfg.enable_ipv6);
    assert!(desktop_cfg.effective_enable_upnp());
    assert!(!desktop_cfg.effective_enable_relay_server());
    let desktop_swarm = build_swarm_with_upnp(
        libp2p::identity::Keypair::generate_ed25519(),
        &desktop_cfg,
        false,
    )
    .unwrap();
    assert!(!desktop_swarm.behaviour().relay_server.is_enabled());

    let bootstrap_cfg = NetworkConfig {
        profile: NetworkProfile::Bootstrap,
        enable_ipv6: false,
        pow_difficulty: 8,
        ..NetworkConfig::default()
    };
    assert!(!bootstrap_cfg.effective_enable_upnp());
    assert!(bootstrap_cfg.effective_enable_relay_server());
    let mut relay_swarm = build_swarm_with_upnp(
        libp2p::identity::Keypair::generate_ed25519(),
        &bootstrap_cfg,
        bootstrap_cfg.effective_enable_upnp(),
    )
    .unwrap();
    assert!(relay_swarm.behaviour().relay_server.is_enabled());
    assert!(!relay_swarm.behaviour().upnp.is_enabled());

    // 3. Verify ConnectionHeadroom protects active relay reservations while nat_status == Private.
    let mut headroom = ConnectionHeadroom::default();
    let t0 = Instant::now();
    let t_now = t0 + Duration::from_secs(45);
    let relay_peer = PeerId::random();
    let idle_peer = PeerId::random();
    headroom.on_established(
        relay_peer,
        libp2p::swarm::ConnectionId::new_unchecked(1),
        false,
        t0,
    );
    headroom.on_established(
        idle_peer,
        libp2p::swarm::ConnectionId::new_unchecked(2),
        false,
        t0 + Duration::from_secs(1),
    );
    headroom.on_established(
        PeerId::random(),
        libp2p::swarm::ConnectionId::new_unchecked(3),
        false,
        t_now,
    );
    headroom.add_relay_reservation(relay_peer);
    headroom.set_nat_private(true);

    let watermarks = Watermarks {
        incoming: 2,
        outgoing: 2,
        total: 2,
        discovery_cap: 2,
        grace: IDLE_PRUNE_GRACE,
    };
    let evicted = headroom.select_eviction_candidates(
        t_now,
        &watermarks,
        &HashSet::new(),
        &HashSet::new(),
        |_| false,
    );
    assert_eq!(
        evicted,
        vec![idle_peer],
        "relay peer must be protected while nat_status is Private"
    );

    // Once NAT becomes Public or reservation drops, protection ends cleanly.
    headroom.set_nat_private(false);
    let evicted_after = headroom.select_eviction_candidates(
        t_now,
        &watermarks,
        &HashSet::new(),
        &HashSet::new(),
        |_| false,
    );
    assert!(evicted_after.contains(&relay_peer));

    // 4. Verify wire-level Circuit Relay v2 reservation against a Bootstrap relay enforces caps.
    tokio::time::timeout(Duration::from_secs(15), async {
        let listen_id = relay_swarm
            .listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap())
            .unwrap();
        let relay_addr = loop {
            if let SwarmEvent::NewListenAddr {
                listener_id,
                address,
            } = relay_swarm.select_next_some().await
                && listener_id == listen_id
            {
                break address;
            }
        };
        let relay_peer_id = *relay_swarm.local_peer_id();
        // Give relay_swarm an explicit global external address so Circuit Relay v2 accepts reservations.
        let ext_addr: Multiaddr = format!(
            "/ip4/203.0.113.10/tcp/{}",
            relay_addr
                .iter()
                .find_map(|p| match p {
                    Protocol::Tcp(p) => Some(p),
                    _ => None,
                })
                .unwrap()
        )
        .parse()
        .unwrap();
        relay_swarm.add_external_address(ext_addr);

        let mut nat_client = build_swarm_with_upnp(
            libp2p::identity::Keypair::generate_ed25519(),
            &NetworkConfig {
                pow_difficulty: 8,
                enable_ipv6: false,
                ..NetworkConfig::default()
            },
            false,
        )
        .unwrap();
        let dial_relay = relay_addr.clone().with(Protocol::P2p(relay_peer_id));
        nat_client.dial(dial_relay.clone()).unwrap();

        let mut reserved = false;
        let circuit_listen: Multiaddr = format!("/ip4/127.0.0.1/tcp/{}/p2p/{relay_peer_id}/p2p-circuit",
            relay_addr.iter().find_map(|p| match p { Protocol::Tcp(p) => Some(p), _ => None }).unwrap())
            .parse()
            .unwrap();
        let mut requested = false;
        while !reserved {
            tokio::select! {
                ev = relay_swarm.select_next_some() => {
                    if let SwarmEvent::ConnectionEstablished { .. } = ev && !requested {
                        requested = true;
                        nat_client.listen_on(circuit_listen.clone()).unwrap();
                    }
                }
                ev = nat_client.select_next_some() => {
                    match ev {
                        SwarmEvent::ConnectionEstablished { .. } if !requested => {
                            requested = true;
                            nat_client.listen_on(circuit_listen.clone()).unwrap();
                        }
                        SwarmEvent::Behaviour(BackditBehaviourEvent::RelayClient(
                            relay::client::Event::ReservationReqAccepted { relay_peer_id: rp, limit, .. }
                        )) => {
                            assert_eq!(rp, relay_peer_id);
                            let limit = limit.expect("relay must advertise circuit limits");
                            assert_eq!(limit.data_in_bytes(), Some(RELAY_MAX_CIRCUIT_BYTES));
                            assert_eq!(limit.duration(), Some(Duration::from_secs(RELAY_MAX_CIRCUIT_DURATION_SECS)));
                            reserved = true;
                        }
                        _ => {}
                    }
                }
            }
        }
    })
    .await
    .unwrap();
}

/// A NAT'd (private) peer must build a *full* relay transport address from Identify data,
/// acquire a Circuit Relay v2 reservation, and advertise the resulting `/p2p-circuit` address.
/// The pre-fix code passed a bare `/p2p/<relay>/p2p-circuit`, which the relay client transport
/// rejects locally (`MissingRelayAddr`) before any packet leaves the node.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_private_peer_acquires_and_advertises_circuit_reservation() {
    use super::setup::{RelayPolicy, try_reserve_relay};
    use crate::config::{NetworkConfig, NetworkProfile};
    use crate::network::headroom::ConnectionHeadroom;
    use crate::network::relay_addr::RelayDirectory;

    tokio::time::timeout(Duration::from_secs(30), async {
        let mut relay_swarm = build_swarm_with_upnp(
            libp2p::identity::Keypair::generate_ed25519(),
            &NetworkConfig {
                profile: NetworkProfile::Bootstrap,
                enable_ipv6: false,
                pow_difficulty: 8,
                ..NetworkConfig::default()
            },
            false,
        )
        .unwrap();
        let mut client = build_swarm_with_upnp(
            libp2p::identity::Keypair::generate_ed25519(),
            &NetworkConfig {
                enable_ipv6: false,
                pow_difficulty: 8,
                ..NetworkConfig::default()
            },
            false,
        )
        .unwrap();
        let relay_peer = *relay_swarm.local_peer_id();
        let client_peer = *client.local_peer_id();

        let listen_id = relay_swarm
            .listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap())
            .unwrap();
        let relay_addr = loop {
            if let SwarmEvent::NewListenAddr {
                listener_id,
                address,
            } = relay_swarm.select_next_some().await
                && listener_id == listen_id
            {
                break address;
            }
        };
        let relay_port = relay_addr
            .iter()
            .find_map(|p| match p {
                Protocol::Tcp(p) => Some(p),
                _ => None,
            })
            .unwrap();
        // Circuit Relay v2 servers only accept reservations once they have a global address.
        relay_swarm.add_external_address(format!("/ip4/203.0.113.10/tcp/{relay_port}").parse().unwrap());
        client
            .dial(relay_addr.clone().with(Protocol::P2p(relay_peer)))
            .unwrap();

        let mut directory = RelayDirectory::default();
        let mut headroom = ConnectionHeadroom::default();
        let mut relay_listeners = std::collections::HashMap::new();
        let mut failed_relay_peers = std::collections::HashMap::new();
        let bootnodes = HashSet::from([relay_peer]);
        let banned = HashSet::new();

        let mut reserved = false;
        let mut client_circuit_addr: Option<Multiaddr> = None;
        let mut relay_learned_circuit_addr = false;
        while !(reserved && client_circuit_addr.is_some() && relay_learned_circuit_addr) {
            tokio::select! {
                ev = relay_swarm.select_next_some() => {
                    if let SwarmEvent::Behaviour(BackditBehaviourEvent::Identify(
                        identify::Event::Received { peer_id, info, .. },
                    )) = ev
                        && peer_id == client_peer
                        && info.listen_addrs.iter().any(|a| {
                            a.iter().any(|p| p == Protocol::P2pCircuit)
                                && a.to_string().contains(&relay_peer.to_string())
                        })
                    {
                        relay_learned_circuit_addr = true;
                    }
                }
                ev = client.select_next_some() => match ev {
                    SwarmEvent::ConnectionEstablished { peer_id, endpoint, .. } => {
                        directory.note_connection(peer_id, endpoint.get_remote_address(), endpoint.is_dialer());
                    }
                    SwarmEvent::Behaviour(BackditBehaviourEvent::Identify(
                        identify::Event::Received { peer_id, info, .. },
                    )) if peer_id == relay_peer => {
                        directory.note_identify(peer_id, &info);
                        try_reserve_relay(
                            &mut client,
                            &mut headroom,
                            &mut relay_listeners,
                            &mut failed_relay_peers,
                            RelayPolicy {
                                bootnode_peers: &bootnodes,
                                banned_peers: &banned,
                                relays: &directory,
                                allow_local_addrs: true,
                            },
                        );
                        assert!(
                            !relay_listeners.is_empty(),
                            "reservation request must be accepted locally (failed peers: {failed_relay_peers:?})"
                        );
                    }
                    SwarmEvent::Behaviour(BackditBehaviourEvent::RelayClient(
                        relay::client::Event::ReservationReqAccepted { relay_peer_id, .. },
                    )) => {
                        assert_eq!(relay_peer_id, relay_peer);
                        reserved = true;
                    }
                    SwarmEvent::NewListenAddr { address, .. }
                        if address.iter().any(|p| p == Protocol::P2pCircuit) =>
                    {
                        client_circuit_addr = Some(address);
                    }
                    _ => {}
                },
            }
        }
        let circuit = client_circuit_addr.unwrap();
        assert!(
            circuit
                .to_string()
                .ends_with(&format!("/p2p/{relay_peer}/p2p-circuit/p2p/{client_peer}")),
            "advertised circuit address must name the relay and client: {circuit}"
        );
        assert!(client.listeners().any(|a| a == &circuit));
    })
    .await
    .unwrap();
}
#[tokio::test]
async fn test_standalone_bootstrap_with_empty_bootnodes_discovers_local_mesh() {
    tokio::time::timeout(Duration::from_secs(30), async {
        // Standalone bootstrap node with NO configured bootnodes, NO external_addresses,
        // and allow_local_peers = None MUST still accept same-host loopback peers into its
        // Kademlia routing table so a client connecting with only that bootnode discovers the swarm.
        let mut b_disk = Disk::new(240);
        {
            let mut cfg = b_disk.config.active();
            cfg.network.profile = crate::config::NetworkProfile::Bootstrap;
            cfg.network.enable_ipv6 = false;
            cfg.network.bootnodes.clear();
            cfg.network.external_addresses.clear();
            cfg.network.allow_local_peers = None;
            b_disk.config = Arc::new(
                RuntimeConfig::new(cfg, &b_disk.temp.path().join("config.toml")).unwrap(),
            );
        }
        let bootstrap = b_disk.launch(false).await;
        let bootstrap_addr = format!("{}/p2p/{}", bootstrap.address, bootstrap.peer());

        let mut peers = Vec::new();
        for idx in 1u8..=6 {
            let mut p_disk = Disk::new(240 + idx);
            {
                let mut cfg = p_disk.config.active();
                cfg.network.enable_ipv6 = false;
                cfg.network.bootnodes = vec![bootstrap_addr.clone()];
                p_disk.config = Arc::new(
                    RuntimeConfig::new(cfg, &p_disk.temp.path().join("config.toml")).unwrap(),
                );
            }
            peers.push(p_disk.launch(false).await);
        }

        // Wait for all 6 nodes to connect & identify to the bootstrap node first.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let b_connected = bootstrap
                .network
                .handle
                .get_connected_peers()
                .await
                .unwrap_or_default();
            if b_connected.len() >= 6 || tokio::time::Instant::now() >= deadline {
                assert!(
                    b_connected.len() >= 6,
                    "expected 6 peers connected to bootstrap, got {}",
                    b_connected.len()
                );
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        // Fresh desktop client configured ONLY with the single bootstrap node.
        let mut client_disk = Disk::new(249);
        {
            let mut cfg = client_disk.config.active();
            cfg.network.enable_ipv6 = false;
            cfg.network.bootnodes = vec![bootstrap_addr.clone()];
            client_disk.config = Arc::new(
                RuntimeConfig::new(cfg, &client_disk.temp.path().join("config.toml")).unwrap(),
            );
        }
        let client = client_disk.launch(false).await;

        let discover_deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        let mut max_connected = 0usize;
        while tokio::time::Instant::now() < discover_deadline {
            let connected = client
                .network
                .handle
                .get_connected_peers()
                .await
                .unwrap_or_default();
            max_connected = max_connected.max(connected.len());
            if max_connected >= 4 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        assert!(
            max_connected >= 4,
            "client stuck near bootstrap only ({max_connected} connected peers) instead of discovering mesh"
        );

        client.stop().await;
        for peer in peers {
            peer.stop().await;
        }
        bootstrap.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_bootnode_to_community_relay_migration_end_to_end() {
    use crate::config::{NetworkConfig, NetworkProfile};
    use crate::network::builder::setup::{
        RelayPolicy, drop_bootnode_relays_after_migration, try_migrate_bootnode_relay,
        try_reserve_relay,
    };
    use crate::network::headroom::ConnectionHeadroom;
    use crate::network::relay_addr::RelayDirectory;
    use futures::StreamExt;
    use libp2p::core::transport::ListenerId;
    use libp2p::swarm::SwarmEvent;

    // 1. Bootnode relay server (Bootstrap profile -> relay_server enabled at startup).
    let boot_kp = libp2p::identity::Keypair::generate_ed25519();
    let boot_peer = boot_kp.public().to_peer_id();
    let boot_cfg = NetworkConfig {
        profile: NetworkProfile::Bootstrap,
        enable_ipv6: false,
        pow_difficulty: 8,
        allow_local_peers: Some(true),
        ..NetworkConfig::default()
    };
    let mut boot_swarm = build_swarm_with_upnp(boot_kp, &boot_cfg, false).unwrap();
    assert!(boot_swarm.behaviour().relay_server.is_enabled());
    boot_swarm
        .listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap())
        .unwrap();

    // 2. Non-bootnode Desktop node: relay_server starts disabled, then dynamically enables
    //    signaling-only Circuit Relay v2 once confirmed PUBLIC.
    let community_kp = libp2p::identity::Keypair::generate_ed25519();
    let community_peer = community_kp.public().to_peer_id();
    let community_cfg = NetworkConfig {
        profile: NetworkProfile::Desktop,
        enable_ipv6: false,
        pow_difficulty: 8,
        allow_local_peers: Some(true),
        ..NetworkConfig::default()
    };
    let mut community_swarm = build_swarm_with_upnp(community_kp, &community_cfg, false).unwrap();
    assert!(
        !community_swarm.behaviour().relay_server.is_enabled(),
        "Desktop node must NOT serve relay hops before PUBLIC confirmation"
    );
    assert!(
        community_swarm
            .behaviour_mut()
            .relay_server
            .set_public_enabled(true),
        "Desktop node must dynamically enable community relay server upon PUBLIC promotion"
    );
    assert!(community_swarm.behaviour().relay_server.is_enabled());
    community_swarm
        .listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap())
        .unwrap();

    // 3. Private NAT'd client node.
    let private_kp = libp2p::identity::Keypair::generate_ed25519();
    let private_cfg = NetworkConfig {
        profile: NetworkProfile::Desktop,
        enable_ipv6: false,
        pow_difficulty: 8,
        allow_local_peers: Some(true),
        ..NetworkConfig::default()
    };
    let mut private_swarm = build_swarm_with_upnp(private_kp, &private_cfg, false).unwrap();
    assert!(!private_swarm.behaviour().relay_server.is_enabled());

    // Wait for both relays to bind listen addresses.
    let boot_addr = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let SwarmEvent::NewListenAddr { address, .. } = boot_swarm.select_next_some().await {
                boot_swarm.add_external_address(address.clone());
                return address;
            }
        }
    })
    .await
    .unwrap();
    let community_addr = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let SwarmEvent::NewListenAddr { address, .. } =
                community_swarm.select_next_some().await
            {
                community_swarm.add_external_address(address.clone());
                return address;
            }
        }
    })
    .await
    .unwrap();

    let mut headroom = ConnectionHeadroom::default();
    headroom.set_nat_private(true);
    let mut relay_listeners: std::collections::HashMap<ListenerId, PeerId> = Default::default();
    let mut failed_relay_peers: std::collections::HashMap<PeerId, Instant> = Default::default();
    let mut relay_dir = RelayDirectory::default();
    let bootnode_peers: HashSet<PeerId> = HashSet::from([boot_peer]);
    let banned_peers: HashSet<PeerId> = HashSet::new();

    // Phase A: Private peer connects to bootnode first and acquires a bootnode relay reservation.
    private_swarm.dial(boot_addr.clone()).unwrap();
    let mut boot_reserved = false;
    let mut migrated_to_community = false;
    let mut dialed_community = false;

    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            tokio::select! {
                _ = boot_swarm.select_next_some() => {}
                _ = community_swarm.select_next_some() => {}
                ev = private_swarm.select_next_some() => {
                    match ev {
                        SwarmEvent::ConnectionEstablished { peer_id, endpoint, .. } => {
                            relay_dir.note_connection(
                                peer_id,
                                endpoint.get_remote_address(),
                                endpoint.is_dialer(),
                            );
                        }
                        SwarmEvent::Behaviour(BackditBehaviourEvent::Identify(
                            libp2p::identify::Event::Received { peer_id, info, .. }
                        )) => {
                            relay_dir.note_identify(peer_id, &info);
                            let policy = RelayPolicy {
                                bootnode_peers: &bootnode_peers,
                                banned_peers: &banned_peers,
                                relays: &relay_dir,
                                allow_local_addrs: true,
                            };
                            try_reserve_relay(
                                &mut private_swarm,
                                &mut headroom,
                                &mut relay_listeners,
                                &mut failed_relay_peers,
                                policy,
                            );
                            let policy = RelayPolicy {
                                bootnode_peers: &bootnode_peers,
                                banned_peers: &banned_peers,
                                relays: &relay_dir,
                                allow_local_addrs: true,
                            };
                            try_migrate_bootnode_relay(
                                &mut private_swarm,
                                &mut headroom,
                                &mut relay_listeners,
                                &mut failed_relay_peers,
                                policy,
                            );
                        }
                        SwarmEvent::Behaviour(BackditBehaviourEvent::RelayClient(
                            libp2p::relay::client::Event::ReservationReqAccepted { relay_peer_id, .. }
                        )) => {
                            headroom.add_relay_reservation(relay_peer_id);
                            if relay_peer_id == boot_peer {
                                boot_reserved = true;
                                if !dialed_community {
                                    dialed_community = true;
                                    // Phase B: Discover and connect to the PUBLIC community relay.
                                    private_swarm.dial(community_addr.clone()).unwrap();
                                }
                            } else if relay_peer_id == community_peer {
                                drop_bootnode_relays_after_migration(
                                    &mut private_swarm,
                                    &mut headroom,
                                    &mut relay_listeners,
                                    &bootnode_peers,
                                    relay_peer_id,
                                );
                                migrated_to_community = true;
                                break;
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    })
    .await
    .expect("end-to-end bootnode-to-community relay migration timed out");

    assert!(boot_reserved, "must reserve on bootnode initially");
    assert!(
        migrated_to_community,
        "must migrate reservation to non-bootnode public community relay"
    );
    assert_eq!(
        relay_listeners.values().copied().collect::<Vec<_>>(),
        vec![community_peer],
        "bootnode relay listener must be dropped once community reservation is confirmed"
    );
    assert!(
        private_swarm
            .behaviour()
            .keep_alive
            .is_pinned(&community_peer),
        "active community relay must be pinned in PinnedKeepAlive"
    );
}

/// Proves that a peer connected to a Desktop node BEFORE `set_public_enabled(true)` receives the
/// Identify push advertising `/libp2p/circuit/relay/0.2.0/hop` and successfully establishes a
/// Circuit Relay v2 reservation over that **existing** connection without reconnecting.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_gated_relay_server_serves_hop_on_preexisting_connection_after_public_promotion() {
    use crate::config::{NetworkConfig, NetworkProfile};
    use crate::network::builder::setup::{RelayPolicy, try_reserve_relay};
    use crate::network::headroom::ConnectionHeadroom;
    use crate::network::relay_addr::RelayDirectory;
    use futures::StreamExt;
    use libp2p::core::transport::ListenerId;
    use libp2p::swarm::SwarmEvent;

    let desktop_kp = libp2p::identity::Keypair::generate_ed25519();
    let desktop_peer = desktop_kp.public().to_peer_id();
    let desktop_cfg = NetworkConfig {
        profile: NetworkProfile::Desktop,
        enable_ipv6: false,
        pow_difficulty: 8,
        allow_local_peers: Some(true),
        ..NetworkConfig::default()
    };
    let mut desktop_swarm = build_swarm_with_upnp(desktop_kp, &desktop_cfg, false).unwrap();
    assert!(!desktop_swarm.behaviour().relay_server.is_enabled());
    desktop_swarm
        .listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap())
        .unwrap();

    let client_kp = libp2p::identity::Keypair::generate_ed25519();
    let client_cfg = NetworkConfig {
        profile: NetworkProfile::Desktop,
        enable_ipv6: false,
        pow_difficulty: 8,
        allow_local_peers: Some(true),
        ..NetworkConfig::default()
    };
    let mut client_swarm = build_swarm_with_upnp(client_kp, &client_cfg, false).unwrap();

    let desktop_addr = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let SwarmEvent::NewListenAddr { address, .. } =
                desktop_swarm.select_next_some().await
            {
                return address;
            }
        }
    })
    .await
    .unwrap();

    // Connect client to desktop BEFORE desktop is promoted PUBLIC.
    client_swarm
        .dial(desktop_addr.clone().with(Protocol::P2p(desktop_peer)))
        .unwrap();

    let mut relay_dir = RelayDirectory::default();
    let mut headroom = ConnectionHeadroom::default();
    headroom.set_nat_private(true);
    let mut relay_listeners: std::collections::HashMap<ListenerId, PeerId> = Default::default();
    let mut failed_relay_peers: std::collections::HashMap<PeerId, Instant> = Default::default();
    let bootnodes: HashSet<PeerId> = HashSet::new();
    let banned: HashSet<PeerId> = HashSet::new();

    let mut initial_conn_id = None;
    let mut promoted = false;
    let mut reserved_on_existing = false;
    let mut closed_events = 0usize;

    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            tokio::select! {
                _ = desktop_swarm.select_next_some() => {}
                ev = client_swarm.select_next_some() => {
                    match ev {
                        SwarmEvent::ConnectionEstablished { peer_id, connection_id, endpoint, .. }
                            if peer_id == desktop_peer =>
                        {
                            if initial_conn_id.is_none() {
                                initial_conn_id = Some(connection_id);
                            }
                            relay_dir.note_connection(
                                peer_id,
                                endpoint.get_remote_address(),
                                endpoint.is_dialer(),
                            );
                        }
                        SwarmEvent::ConnectionClosed { peer_id, .. } if peer_id == desktop_peer => {
                            closed_events += 1;
                        }
                        SwarmEvent::Behaviour(BackditBehaviourEvent::Identify(
                            libp2p::identify::Event::Received { peer_id, info, .. }
                        )) if peer_id == desktop_peer => {
                            relay_dir.note_identify(peer_id, &info);
                            if !promoted {
                                assert!(
                                    !relay_dir.is_hop_capable(&desktop_peer),
                                    "Desktop node must NOT advertise /hop before PUBLIC promotion"
                                );
                                // Promote desktop to PUBLIC on the existing connection without reconnecting.
                                desktop_swarm.add_external_address(desktop_addr.clone());
                                assert!(desktop_swarm.behaviour_mut().relay_server.set_public_enabled(true));
                                let peers: Vec<PeerId> =
                                    desktop_swarm.connected_peers().copied().collect();
                                desktop_swarm.behaviour_mut().identify.push(peers);
                                promoted = true;
                            } else if relay_dir.is_hop_capable(&desktop_peer) {
                                try_reserve_relay(
                                    &mut client_swarm,
                                    &mut headroom,
                                    &mut relay_listeners,
                                    &mut failed_relay_peers,
                                    RelayPolicy {
                                        bootnode_peers: &bootnodes,
                                        banned_peers: &banned,
                                        relays: &relay_dir,
                                        allow_local_addrs: true,
                                    },
                                );
                            }
                        }
                        SwarmEvent::Behaviour(BackditBehaviourEvent::RelayClient(
                            libp2p::relay::client::Event::ReservationReqAccepted { relay_peer_id, .. }
                        )) if relay_peer_id == desktop_peer => {
                            reserved_on_existing = true;
                            break;
                        }
                        _ => {}
                    }
                }
            }
        }
    })
    .await
    .expect("reservation on pre-existing connection after PUBLIC promotion timed out");

    assert!(promoted);
    assert!(reserved_on_existing);
    assert_eq!(
        closed_events, 0,
        "client must reserve over the pre-existing connection without reconnecting"
    );
}

/// Proves end-to-end failover when a PUBLIC community Desktop relay demotes `PUBLIC -> PRIVATE`:
/// active reservation is torn down immediately and the private peer promptly reserves on a healthy
/// fallback relay.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_community_relay_demotion_triggers_immediate_client_failover() {
    use crate::config::{NetworkConfig, NetworkProfile};
    use crate::network::builder::setup::{
        RelayPolicy, drop_stale_relay_and_failover, try_reserve_relay,
    };
    use crate::network::headroom::ConnectionHeadroom;
    use crate::network::relay_addr::RelayDirectory;
    use futures::StreamExt;
    use libp2p::core::transport::ListenerId;
    use libp2p::swarm::SwarmEvent;

    // 1. Healthy fallback relay (Bootstrap).
    let fallback_kp = libp2p::identity::Keypair::generate_ed25519();
    let fallback_peer = fallback_kp.public().to_peer_id();
    let fallback_cfg = NetworkConfig {
        profile: NetworkProfile::Bootstrap,
        enable_ipv6: false,
        pow_difficulty: 8,
        allow_local_peers: Some(true),
        ..NetworkConfig::default()
    };
    let mut fallback_swarm = build_swarm_with_upnp(fallback_kp, &fallback_cfg, false).unwrap();
    fallback_swarm
        .listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap())
        .unwrap();

    // 2. Community Desktop relay (starts PUBLIC, then demotes to PRIVATE).
    let community_kp = libp2p::identity::Keypair::generate_ed25519();
    let community_peer = community_kp.public().to_peer_id();
    let community_cfg = NetworkConfig {
        profile: NetworkProfile::Desktop,
        enable_ipv6: false,
        pow_difficulty: 8,
        allow_local_peers: Some(true),
        ..NetworkConfig::default()
    };
    let mut community_swarm = build_swarm_with_upnp(community_kp, &community_cfg, false).unwrap();
    assert!(
        community_swarm
            .behaviour_mut()
            .relay_server
            .set_public_enabled(true)
    );
    community_swarm
        .listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap())
        .unwrap();

    // 3. Private NAT'd peer.
    let private_kp = libp2p::identity::Keypair::generate_ed25519();
    let private_cfg = NetworkConfig {
        profile: NetworkProfile::Desktop,
        enable_ipv6: false,
        pow_difficulty: 8,
        allow_local_peers: Some(true),
        ..NetworkConfig::default()
    };
    let mut private_swarm = build_swarm_with_upnp(private_kp, &private_cfg, false).unwrap();

    let fallback_addr = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let SwarmEvent::NewListenAddr { address, .. } =
                fallback_swarm.select_next_some().await
            {
                fallback_swarm.add_external_address(address.clone());
                return address;
            }
        }
    })
    .await
    .unwrap();
    let community_addr = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let SwarmEvent::NewListenAddr { address, .. } =
                community_swarm.select_next_some().await
            {
                community_swarm.add_external_address(address.clone());
                return address;
            }
        }
    })
    .await
    .unwrap();

    let mut headroom = ConnectionHeadroom::default();
    headroom.set_nat_private(true);
    let mut relay_listeners: std::collections::HashMap<ListenerId, PeerId> = Default::default();
    let mut failed_relay_peers: std::collections::HashMap<PeerId, Instant> = Default::default();
    let mut relay_dir = RelayDirectory::default();
    let bootnode_peers: HashSet<PeerId> = HashSet::from([fallback_peer]);
    let banned_peers: HashSet<PeerId> = HashSet::new();

    // Connect private peer to both community relay and fallback bootnode.
    private_swarm
        .dial(community_addr.clone().with(Protocol::P2p(community_peer)))
        .unwrap();
    private_swarm
        .dial(fallback_addr.clone().with(Protocol::P2p(fallback_peer)))
        .unwrap();

    let mut community_reserved = false;
    let mut demoted = false;
    let mut failed_over_to_fallback = false;

    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            tokio::select! {
                _ = fallback_swarm.select_next_some() => {}
                _ = community_swarm.select_next_some() => {}
                ev = private_swarm.select_next_some() => {
                    match ev {
                        SwarmEvent::ConnectionEstablished { peer_id, endpoint, .. } => {
                            relay_dir.note_connection(
                                peer_id,
                                endpoint.get_remote_address(),
                                endpoint.is_dialer(),
                            );
                        }
                        SwarmEvent::Behaviour(BackditBehaviourEvent::Identify(
                            libp2p::identify::Event::Received { peer_id, info, .. }
                        )) => {
                            relay_dir.note_identify(peer_id, &info);
                            if relay_listeners.values().any(|p| *p == peer_id)
                                && !relay_dir.is_hop_capable(&peer_id)
                            {
                                drop_stale_relay_and_failover(
                                    &mut private_swarm,
                                    &mut headroom,
                                    &mut relay_listeners,
                                    &mut failed_relay_peers,
                                    RelayPolicy {
                                        bootnode_peers: &bootnode_peers,
                                        banned_peers: &banned_peers,
                                        relays: &relay_dir,
                                        allow_local_addrs: true,
                                    },
                                    peer_id,
                                    true,
                                );
                            } else if !demoted
                                && relay_dir.is_hop_capable(&community_peer)
                                && relay_dir.is_hop_capable(&fallback_peer)
                            {
                                try_reserve_relay(
                                    &mut private_swarm,
                                    &mut headroom,
                                    &mut relay_listeners,
                                    &mut failed_relay_peers,
                                    RelayPolicy {
                                        bootnode_peers: &bootnode_peers,
                                        banned_peers: &banned_peers,
                                        relays: &relay_dir,
                                        allow_local_addrs: true,
                                    },
                                );
                            }
                        }
                        SwarmEvent::ListenerClosed { listener_id, .. } => {
                            if let Some(dead_relay) = relay_listeners.remove(&listener_id) {
                                drop_stale_relay_and_failover(
                                    &mut private_swarm,
                                    &mut headroom,
                                    &mut relay_listeners,
                                    &mut failed_relay_peers,
                                    RelayPolicy {
                                        bootnode_peers: &bootnode_peers,
                                        banned_peers: &banned_peers,
                                        relays: &relay_dir,
                                        allow_local_addrs: true,
                                    },
                                    dead_relay,
                                    true,
                                );
                            }
                        }
                        SwarmEvent::Behaviour(BackditBehaviourEvent::RelayClient(
                            libp2p::relay::client::Event::ReservationReqAccepted { relay_peer_id, .. }
                        )) => {
                            headroom.add_relay_reservation(relay_peer_id);
                            if relay_peer_id == community_peer && !demoted {
                                community_reserved = true;
                                demoted = true;
                                // Demote community relay PUBLIC -> PRIVATE: must actively tear down
                                // the client's reservation and push updated Identify.
                                assert!(community_swarm
                                    .behaviour_mut()
                                    .relay_server
                                    .set_public_enabled(false));
                                let peers: Vec<PeerId> =
                                    community_swarm.connected_peers().copied().collect();
                                community_swarm.behaviour_mut().identify.push(peers);
                            } else if relay_peer_id == fallback_peer && demoted {
                                failed_over_to_fallback = true;
                                break;
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    })
    .await
    .expect("community relay demotion failover timed out");

    assert!(
        community_reserved,
        "must hold initial reservation on community relay"
    );
    assert!(
        failed_over_to_fallback,
        "must promptly fail over to healthy fallback relay"
    );
    assert_eq!(
        relay_listeners.values().copied().collect::<Vec<_>>(),
        vec![fallback_peer],
        "dead community relay listener must be replaced by fallback relay"
    );
}
