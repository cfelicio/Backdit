//! Restore from persisted placement IDs after every original host address moves.
use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_placement_routing_tcp_restores_stale_hints_without_object_providers() {
    stale_hint_restore(false, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_placement_routing_quic_restores_stale_hints_without_object_providers() {
    stale_hint_restore(true, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_placement_routing_missing_hints_discovers_exact_host_once() {
    stale_hint_restore(true, true).await;
}

async fn wait_observed_route(observer: &Node, target: &Node) {
    let target_addr = target.address.clone().with(Protocol::P2p(target.peer()));
    tokio::time::timeout(Duration::from_secs(30), async {
        let mut last_dial = tokio::time::Instant::now();
        loop {
            let routes = observer
                .network
                .handle
                .placement_addresses(target.peer())
                .await
                .unwrap();
            // Wait for Identify + PoW + Kademlia routing insertion to complete, not just
            // ConnectionEstablished, so Kademlia get_closest_peers sees the route reliably on CI.
            let identified = observer.network.handle.is_pow_verified(target.peer()).await;
            if identified
                && routes
                    .iter()
                    .any(|address| address.starts_with(&target.address.to_string()))
            {
                break;
            }
            if last_dial.elapsed() >= Duration::from_secs(2) {
                let _ = observer.network.handle.dial(target_addr.clone()).await;
                last_dial = tokio::time::Instant::now();
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();
}

fn move_listeners(mut disk: Disk, old_loopback: &Multiaddr) -> Disk {
    let mut config = disk.config.active();
    let old_loopback_port = old_loopback
        .iter()
        .find_map(|protocol| match protocol {
            Protocol::Tcp(port) | Protocol::Udp(port) => Some(port),
            _ => None,
        })
        .unwrap();
    let previous = [config.network.port, old_loopback_port];
    let reserve = |excluded: &[u16]| loop {
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = tcp.local_addr().unwrap().port();
        if !excluded.contains(&port)
            && let Ok(udp) = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, port))
        {
            break (tcp, udp);
        }
    };
    let configured = reserve(&previous);
    config.network.port = configured.0.local_addr().unwrap().port();
    let loopback = reserve(&[previous[0], previous[1], config.network.port]);
    disk.reserved_ports = Some(configured);
    disk.reserved_loopback = Some(loopback);
    disk.config =
        Arc::new(RuntimeConfig::new(config, &disk.temp.path().join("config.toml")).unwrap());
    disk
}

async fn stale_hint_restore(quic: bool, without_hints: bool) {
    tokio::time::timeout(Duration::from_secs(120), async {
        let host = Disk::new(201).launch(quic).await;
        let bootstrap = Disk::new(202).launch(quic).await;
        let mut disk = private_owner_disk(203, &host);
        let mut config = disk.config.active();
        config.network.friends.push(bootstrap.peer().to_string());
        disk.config =
            Arc::new(RuntimeConfig::new(config, &disk.temp.path().join("config.toml")).unwrap());
        let owner = disk.launch(quic).await;
        owner_pool(&owner, &host)
            .await
            .discover(host.peer())
            .await
            .unwrap();
        let controller = file_controller(&owner).await;
        let bytes = b"placement routing preserves the exact account, IDs and receipts".repeat(17);
        let input = owner.disk.temp.path().join("routing.bin");
        tokio::fs::write(&input, &bytes).await.unwrap();
        let file = controller.upload_file(input).await.unwrap();
        let backup = owner.db.get_backup_intent(file).unwrap().unwrap();
        let before = owner
            .db
            .placements_for_chunk(file, backup.file_version_id, 0)
            .unwrap();
        assert_eq!(before.len(), 14);
        assert!(before.iter().all(|(_, row)| row.receipt.is_some()
            && row.host.as_ref().unwrap().account_id == host.endpoint().account));
        let stats = owner.network.handle.placement_route_stats().await.unwrap();
        assert_eq!(
            stats.discovery_queries, 0,
            "connected routes need no DHT query: {stats:?}"
        );
        assert_eq!(stats.provider_records, 0);
        drop(controller);
        let owner_disk = owner.stop().await;
        let old_address = host.address.clone();
        let host = move_listeners(host.stop().await, &old_address)
            .launch(quic)
            .await;
        assert_ne!(old_address, host.address);
        assert!(before.iter().all(|(_, row)| {
            row.host
                .as_ref()
                .unwrap()
                .addresses
                .iter()
                .all(|address| !address.starts_with(&host.address.to_string()))
        }));

        // Only the bootstrap learns the moved host. The new owner has the old
        // persisted placement routes, and no direct live observation of it.
        bootstrap
            .network
            .handle
            .dial(host.address.clone().with(Protocol::P2p(host.peer())))
            .await
            .unwrap();
        wait_observed_route(&bootstrap, &host).await;
        let owner = owner_disk.launch(quic).await;
        // Before connecting to the bootstrap, the restarted owner has no live route to the moved host.
        assert!(
            owner
                .network
                .handle
                .placement_addresses(host.peer())
                .await
                .unwrap()
                .is_empty()
        );
        owner
            .network
            .handle
            .dial(
                bootstrap
                    .address
                    .clone()
                    .with(Protocol::P2p(bootstrap.peer())),
            )
            .await
            .unwrap();
        wait_observed_route(&owner, &bootstrap).await;
        if without_hints {
            owner
                .network
                .handle
                .connect_placement_peer(host.peer(), vec![])
                .await
                .unwrap();
            assert!(
                owner
                    .network
                    .handle
                    .placement_route_stats()
                    .await
                    .unwrap()
                    .discovery_queries
                    <= 1
            );
        }
        let controller = file_controller(&owner).await;
        assert!(controller.shard_store.list_all().await.unwrap().is_empty());
        let output = owner.disk.temp.path().join("routing-restored.bin");
        controller
            .download_file(file, output.clone())
            .await
            .unwrap();
        assert_eq!(tokio::fs::read(output).await.unwrap(), bytes);
        let stats = owner.network.handle.placement_route_stats().await.unwrap();
        // Kademlia's coarse background bootstrap can establish the route before
        // the stale direct dial times out. Neither path may query per piece.
        assert!(
            stats.discovery_queries <= 1,
            "all pieces share one resolution: {stats:?}"
        );
        let discovery_queries = stats.discovery_queries;
        assert_eq!(stats.active_resolutions, 0, "{stats:?}");
        assert_eq!(stats.provider_records, 0);
        assert_eq!(
            owner
                .db
                .placements_for_chunk(file, backup.file_version_id, 0)
                .unwrap(),
            before
        );
        let health = controller
            .observe_file_durability(file, bytes.len() as u64)
            .await
            .unwrap();
        assert_eq!(health.min_reachable_shards, Some(14));
        controller.delete_file_from_network(file).await.unwrap();
        let stats = owner.network.handle.placement_route_stats().await.unwrap();
        assert_eq!(
            stats.discovery_queries, discovery_queries,
            "warm retrieval/deletion do not query per piece: {stats:?}"
        );
        assert_eq!(stats.provider_records, 0);
        assert_eq!(host.objects.usage().await.unwrap().object_count, 0);
        assert_eq!(
            host.network
                .handle
                .placement_route_stats()
                .await
                .unwrap()
                .provider_records,
            0
        );
        assert_eq!(
            bootstrap
                .network
                .handle
                .placement_route_stats()
                .await
                .unwrap()
                .provider_records,
            0
        );
        drop(controller);
        owner.stop().await;
        bootstrap.stop().await;
        host.stop().await;
    })
    .await
    .unwrap();
}
