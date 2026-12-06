use super::*;

#[cfg(test)]
pub(in crate::network) fn build_swarm_with_upnp(
    keypair: Keypair,
    config: &NetworkConfig,
    enable_upnp: bool,
) -> Result<Swarm<BackditBehaviour>, NetworkError> {
    let zero_storage = config.profile == crate::config::NetworkProfile::Bootstrap;
    build_swarm_with_options(
        keypair,
        config,
        enable_upnp,
        zero_storage,
        !zero_storage,
        None,
    )
}

pub(in crate::network) fn build_swarm_with_options(
    keypair: Keypair,
    config: &NetworkConfig,
    enable_upnp: bool,
    zero_storage: bool,
    pool_open: bool,
    capacity_tier: Option<crate::network::pow::CapacityTier>,
) -> Result<Swarm<BackditBehaviour>, NetworkError> {
    let peer_id = keypair.public().to_peer_id();

    // Build swarm with QUIC and TCP transports
    // Configure yamux with higher concurrent stream limit for large file uploads
    let mut yamux_config = yamux::Config::default();
    yamux_config.set_max_num_streams(2048); // Default is 256, too low for many shards

    let swarm = SwarmBuilder::with_existing_identity(keypair.clone())
        .with_tokio()
        .with_tcp(tcp::Config::default(), noise::Config::new, || {
            yamux_config.clone()
        })
        .map_err(|e| NetworkError::Transport(format!("TCP: {:?}", e)))?
        .with_quic_config(|mut quic_config| {
            // Keep NAT/UDP mappings and bootnode connections warm: probe every 20s (below the
            // ~30s GCP / home-router UDP timeout) and tolerate a few missed probes before closing.
            quic_config.keep_alive_interval =
                Duration::from_secs(crate::config::QUIC_KEEP_ALIVE_INTERVAL_SECS);
            quic_config.max_idle_timeout = crate::config::QUIC_MAX_IDLE_TIMEOUT_MILLIS;
            quic_config
        })
        .with_dns()
        .map_err(|e| NetworkError::Transport(format!("DNS: {e}")))?
        .with_relay_client(noise::Config::new, || yamux_config.clone())
        .map_err(|e| NetworkError::Transport(format!("Relay: {:?}", e)))?
        .with_behaviour(|id_keys, relay_client| {
            // Kademlia configuration
            let kad_protocol = libp2p::StreamProtocol::new(PROTOCOL_ID);
            let mut kad_config = kad::Config::new(kad_protocol);
            kad_config.set_query_timeout(Duration::from_secs(60));
            // Passive random walks are explicitly gated by soft discovery headroom instead of
            // libp2p-kad's unconditional 5-minute periodic bootstrap timer.
            kad_config.set_periodic_bootstrap_interval(None);

            // Extend record retention beyond the libp2p-kad defaults (~48h).
            // Cloud Headers are written as value records.
            kad_config.set_record_ttl(Some(DHT_RECORD_TTL));
            // Coarse recovery/discovery records never scale with placement count.
            kad_config.set_provider_record_ttl(Some(DHT_RECORD_TTL));

            let store_config = build_memory_store_config(config);
            let store = MemoryStore::with_config(peer_id, store_config);
            let mut kademlia = kad::Behaviour::with_config(peer_id, store, kad_config);

            // Set mode based on NAT status (will be updated by AutoNAT)
            kademlia.set_mode(Some(KadMode::Server));

            // Identify protocol - solve POW puzzle and embed nonce in agent_version
            let pow_nonce = solve_puzzle(&peer_id, config.pow_difficulty);
            info!("Solved POW puzzle for PeerId with nonce {}", pow_nonce);
            let agent_version =
                crate::network::pow::format_agent_version_with_storage_pool_and_tier(
                    pow_nonce,
                    current_build_hash(),
                    current_provenance_hex(),
                    current_provenance_sha256(),
                    zero_storage,
                    pool_open,
                    capacity_tier,
                );
            // 4-minute Identify refresh (< 5-minute idle connection timeout on both v0.1.7+ and
            // local nodes) keeps the single primary connection per peer alive without
            // KeepAliveTimeout reconnect churn, while ConnectionHeadroom prunes redundant extras.
            let identify_config = identify::Config::new(PROTOCOL_ID.to_string(), id_keys.public())
                .with_agent_version(agent_version)
                .with_interval(Duration::from_secs(240))
                .with_push_listen_addr_updates(true);
            let identify = crate::network::support_behaviours::FilteredIdentify::new(
                identify::Behaviour::new(identify_config),
            );

            // AutoNAT v1 for NAT detection: fast 5s boot delay, 2-peer confidence (matches dual
            // bootnodes), 30s server throttle, and a 30s retry interval (default 90s) so a
            // PRIVATE node whose firewall was just opened converges to PUBLIC in ~1 minute
            // instead of 4.5+ minutes. Global listen addresses (IPv4 and IPv6) are always part of
            // every probe request by libp2p-autonat.
            let autonat_config = autonat::Config {
                boot_delay: std::time::Duration::from_secs(5),
                retry_interval: std::time::Duration::from_secs(30),
                confidence_max: 2,
                throttle_server_period: std::time::Duration::from_secs(30),
                ..autonat::Config::default()
            };
            let autonat = crate::network::support_behaviours::FilteredAutoNatV1::new(
                autonat::Behaviour::new(peer_id, autonat_config),
                config.port,
            );

            // AutoNAT v2 probes every direct candidate address independently, so a dual-stack host
            // confirms IPv4 and IPv6 separately (v1 stops at the first address that dials back).
            let autonat_v2_client =
                crate::network::support_behaviours::FilteredAutoNatV2Client::new(
                    autonat::v2::client::Behaviour::new(
                        rand::make_rng::<rand::rngs::StdRng>(),
                        autonat::v2::client::Config::default()
                            .with_probe_interval(Duration::from_secs(15)),
                    ),
                    config.port,
                );
            let enable_autonat_v2_server = config.profile != crate::config::NetworkProfile::Desktop
                || config.effective_enable_relay_server()
                || !config.external_addresses.is_empty();
            let autonat_v2_server =
                crate::network::support_behaviours::FilteredAutoNatV2Server::new(
                    enable_autonat_v2_server.then(|| {
                        autonat::v2::server::Behaviour::new(rand::make_rng::<rand::rngs::StdRng>())
                    }),
                );

            // DCUtR for hole punching
            let dcutr = libp2p::dcutr::Behaviour::new(peer_id);

            // UPnP port mapping (best-effort) for faster public reachability.
            // Enabled by default on Desktop and disabled by default on Bootstrap/Seed cloud profiles.
            let upnp = libp2p::swarm::behaviour::toggle::Toggle::from(
                enable_upnp.then(libp2p::upnp::tokio::Behaviour::default),
            );

            // Signaling-only Circuit Relay v2 server (enabled on Bootstrap/Seed by default).
            let relay_server = libp2p::swarm::behaviour::toggle::Toggle::from(
                config
                    .effective_enable_relay_server()
                    .then(|| relay::Behaviour::new(peer_id, build_relay_server_config())),
            );

            let limits = build_connection_limits(config);
            let connection_limits = libp2p::connection_limits::Behaviour::new(limits);

            Ok(BackditBehaviour {
                kademlia,
                placement_streams: libp2p_stream::Behaviour::new_direct_only(),
                identify,
                autonat,
                autonat_v2_client,
                autonat_v2_server,
                candidate_injector: Default::default(),
                keep_alive: Default::default(),
                dcutr,
                relay_client,
                relay_server,
                upnp,
                connection_limits,
            })
        })
        .map_err(|e| NetworkError::Transport(format!("Behaviour: {:?}", e)))?
        .with_swarm_config(|cfg| {
            cfg.with_idle_connection_timeout(Duration::from_secs(
                crate::config::DEFAULT_IDLE_CONNECTION_TIMEOUT_SECS,
            ))
        })
        .build();

    Ok(swarm)
}
