use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_dual_stack_ipv6_loopback_handshake_and_shard_transfer() {
    let Ok(tcp_probe) = std::net::TcpListener::bind("[::1]:0") else {
        tracing::warn!("Skipping IPv6 loopback test: OS lacks IPv6 TCP ::1");
        return;
    };
    let probe_port = tcp_probe.local_addr().unwrap().port();
    if std::net::UdpSocket::bind((std::net::Ipv6Addr::LOCALHOST, probe_port)).is_err() {
        tracing::warn!("Skipping IPv6 loopback test: OS lacks IPv6 UDP ::1");
        return;
    }
    drop(tcp_probe);

    async fn launch_v6_node(entropy: u8, quic: bool) -> Node {
        let mut disk = Disk::new(entropy);
        // Reserve a separate IPv6 loopback port for deterministic direct IPv6 dialing while
        // letting `run_network_loop_with_options` also bind its production dual-stack ports.
        let v6_tcp = std::net::TcpListener::bind("[::1]:0").unwrap();
        let v6_port = v6_tcp.local_addr().unwrap().port();
        drop(v6_tcp);

        let cancel = CancellationToken::new();
        let guard = cancel.clone().drop_guard();
        let workers = WorkerSet::new(cancel.clone());
        let db = Arc::new(
            MetadataDb::open(&disk.temp.path().join("metadata.redb"), &Default::default()).unwrap(),
        );
        let objects = HostedObjectStore::open(
            disk.temp.path().join("hosted"),
            disk.config.clone(),
            workers.clone(),
        )
        .await
        .unwrap();
        let host = HostService::open(
            disk.identity.clone(),
            db.clone(),
            objects.clone(),
            workers.clone(),
        )
        .await
        .unwrap();
        let mut swarm = build_swarm_with_upnp(
            disk.identity.device_keypair().clone(),
            &disk.config.active().network,
            false,
        )
        .unwrap();
        let listen: Multiaddr = if quic {
            format!("/ip6/::1/udp/{v6_port}/quic-v1")
        } else {
            format!("/ip6/::1/tcp/{v6_port}")
        }
        .parse()
        .unwrap();
        let listener = swarm.listen_on(listen).unwrap();
        let address = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let SwarmEvent::NewListenAddr {
                    listener_id,
                    address,
                } = swarm.select_next_some().await
                    && listener_id == listener
                {
                    break address;
                }
            }
        })
        .await
        .unwrap();
        drop(disk.reserved_ports.take());
        let (cmd_tx, cmd_rx) = mpsc::channel(256);
        let task = tokio::spawn(run_network_loop_with_host(
            swarm,
            cmd_rx,
            disk.config.clone(),
            Some(db.clone()),
            cancel.clone(),
            Some(host.clone()),
        ));
        Node {
            disk,
            db,
            objects,
            host: host.clone(),
            workers,
            cancel,
            _guard: guard,
            network: NetworkRuntime {
                handle: NetworkHandle { cmd_tx },
                host: Some(host),
                task,
            },
            address,
        }
    }

    tokio::time::timeout(Duration::from_secs(30), async {
        for (quic, payload_byte, e_host, e_client) in
            [(false, 0xA5u8, 231u8, 232u8), (true, 0x5Au8, 233u8, 234u8)]
        {
            let host = launch_v6_node(e_host, quic).await;
            let client = launch_v6_node(e_client, quic).await;
            assert!(
                matches!(host.address.iter().next(), Some(Protocol::Ip6(ip)) if ip.is_loopback()),
                "expected IPv6 loopback listener, got {}",
                host.address
            );

            // Production dual-stack listeners in run_network_loop_with_options must report both IPv4 & IPv6 active.
            let reach = host.network.handle.get_reachability().await.unwrap();
            assert!(reach.ipv4_listening, "expected ipv4 listener active");
            assert!(reach.ipv6_listening, "expected ipv6 listener active");

            let dial_addr = host.address.clone().with(Protocol::P2p(host.peer()));
            client.network.handle.dial(dial_addr).await.unwrap();
            let placement = PlacementClient::new(
                client.disk.identity.clone(),
                client.network.handle.clone(),
                host.endpoint(),
                vec![],
                client.workers.clone(),
            )
            .unwrap();

            let data = vec![payload_byte; 64 * 1024];
            let digest: [u8; 32] = Sha256::digest(&data).into();
            let id = PlacementId::random();
            let receipt = placement.store(id, &data, digest).await.unwrap();
            let recovered = placement.get_verified(&receipt, digest).await.unwrap();
            assert_eq!(recovered.as_slice(), data.as_slice());

            if !quic {
                // Verify libp2p-dns multiaddr dialing (/dns/... and /dns4/...) works through build_swarm.
                let v4_port = host.disk.config.active().network.port;
                let dns4_addr: Multiaddr =
                    format!("/dns4/localhost/tcp/{v4_port}/p2p/{}", host.peer())
                        .parse()
                        .unwrap();
                let verifier = launch_v6_node(235, false).await;
                verifier.network.handle.dial(dns4_addr).await.unwrap();
                let dns_v6_port = host
                    .address
                    .iter()
                    .find_map(|p| match p {
                        Protocol::Tcp(port) => Some(port),
                        _ => None,
                    })
                    .unwrap();
                let dns_any: Multiaddr =
                    format!("/dns/localhost/tcp/{v4_port}/p2p/{}", host.peer())
                        .parse()
                        .unwrap();
                assert!(verifier.network.handle.dial(dns_any).await.is_ok());
                let dns6_addr: Multiaddr =
                    format!("/dns6/localhost/tcp/{dns_v6_port}/p2p/{}", host.peer())
                        .parse()
                        .unwrap();
                let _ = verifier.network.handle.dial(dns6_addr).await;
                verifier.stop().await;
            }

            drop(placement);
            client.stop().await;
            host.stop().await;
        }
    })
    .await
    .unwrap();
}
