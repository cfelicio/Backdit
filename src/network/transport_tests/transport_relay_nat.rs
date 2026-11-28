use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_relay_server_enforces_signaling_only_circuit_byte_and_duration_caps() {
    use crate::config::{
        NetworkConfig, NetworkProfile, RELAY_MAX_CIRCUIT_BYTES, RELAY_MAX_CIRCUIT_DURATION_SECS,
    };
    use crate::network::headroom::{ConnectionHeadroom, IDLE_PRUNE_GRACE, Watermarks};

    // 1. Verify strict signaling-only relay server caps.
    let relay_cfg = build_relay_server_config();
    assert!(
        relay_cfg.max_circuit_bytes <= 256 * 1024
            && relay_cfg.max_circuit_bytes == RELAY_MAX_CIRCUIT_BYTES,
        "relay max_circuit_bytes exceeded 256 KiB signaling ceiling: {}",
        relay_cfg.max_circuit_bytes
    );
    assert!(
        relay_cfg.max_circuit_duration <= Duration::from_secs(120)
            && relay_cfg.max_circuit_duration
                == Duration::from_secs(RELAY_MAX_CIRCUIT_DURATION_SECS),
        "relay max_circuit_duration exceeded 120s signaling ceiling: {:?}",
        relay_cfg.max_circuit_duration
    );
    assert!((128..=256).contains(&relay_cfg.max_reservations));
    assert_eq!(relay_cfg.max_reservations_per_peer, 2);
    assert_eq!(relay_cfg.max_circuits, 64);
    assert_eq!(relay_cfg.max_circuits_per_peer, 2);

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
                            let limit = limit.expect("relay must advertise strict signaling limits");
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
