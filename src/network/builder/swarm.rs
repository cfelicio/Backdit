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

    // Build swarm with layered IP-family + dial-policy enforcement:
    //   DialPolicyGuardTransport(
    //       OrTransport(
    //           RelayClientTransport,
    //           DnsTransport(IpFamilyGuardTransport(OrTransport(QuicTransport, TcpTransport)))
    //       )
    //   )
    // Placing `IpFamilyGuardTransport` *underneath* `libp2p-dns` ensures dual-stack `/dns/`
    // resolution rejects unroutable A/AAAA records in 0ms before touching OS sockets, so
    // `libp2p-dns` immediately dials the routable family without `NetworkUnreachable` errors.
    // Placing `DialPolicyGuardTransport` on the outside blocks unroutable hops and backed-off /
    // cross-family `/p2p-circuit/p2p/<target>` dials from *every* behaviour (including Kademlia).
    let dial_policy = crate::network::relay_addr::DialPolicy::with_local_peer(peer_id);
    let mut yamux_config = yamux::Config::default();
    yamux_config.set_max_num_streams(2048); // Default is 256, too low for many shards

    let (relay_transport, relay_client) = relay::client::new(peer_id);
    let tcp_transport = {
        use libp2p::core::Transport as _;
        let noise_cfg = noise::Config::new(&keypair)
            .map_err(|e| NetworkError::Transport(format!("Noise: {e}")))?;
        tcp::tokio::Transport::new(tcp::Config::default())
            .upgrade(libp2p::core::upgrade::Version::V1Lazy)
            .authenticate(noise_cfg)
            .multiplex(yamux_config.clone())
    };
    let quic_transport = {
        let mut quic_config = libp2p::quic::Config::new(&keypair);
        // Keep NAT/UDP mappings and bootnode connections warm: probe every 20s (below the
        // ~30s GCP / home-router UDP timeout) and tolerate a few missed probes before closing.
        quic_config.keep_alive_interval =
            Duration::from_secs(crate::config::QUIC_KEEP_ALIVE_INTERVAL_SECS);
        quic_config.max_idle_timeout = crate::config::QUIC_MAX_IDLE_TIMEOUT_MILLIS;
        libp2p::quic::tokio::Transport::new(quic_config)
    };
    let relay_upgraded = {
        use libp2p::core::Transport as _;
        let noise_cfg = noise::Config::new(&keypair)
            .map_err(|e| NetworkError::Transport(format!("Relay Noise: {e}")))?;
        relay_transport
            .upgrade(libp2p::core::upgrade::Version::V1Lazy)
            .authenticate(noise_cfg)
            .multiplex(yamux_config)
    };
    let transport = {
        use libp2p::core::{Transport as _, muxing::StreamMuxerBox, transport::OrTransport};
        let tcp_quic =
            OrTransport::new(quic_transport, tcp_transport).map(|either, _| match either {
                futures::future::Either::Left((peer, muxer)) => (peer, StreamMuxerBox::new(muxer)),
                futures::future::Either::Right((peer, muxer)) => (peer, StreamMuxerBox::new(muxer)),
            });
        let ip_guarded_direct = crate::network::ip_family::IpFamilyGuardTransport::new(tcp_quic);
        let dns_transport = libp2p::dns::tokio::Transport::system(ip_guarded_direct)
            .map_err(|e| NetworkError::Transport(format!("DNS: {e}")))?;
        let combined =
            OrTransport::new(relay_upgraded, dns_transport).map(|either, _| match either {
                futures::future::Either::Left((peer, muxer)) => (peer, StreamMuxerBox::new(muxer)),
                futures::future::Either::Right(out) => out,
            });
        crate::network::ip_family::DialPolicyGuardTransport::new(combined, dial_policy.clone())
            .boxed()
    };

    let id_keys = keypair;
    let behaviour = {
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
        let agent_version = crate::network::pow::format_agent_version_with_storage_pool_and_tier(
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
            config.port,
        );

        // AutoNAT v1 for NAT detection: fast 5s boot delay, 2-peer confidence (matches dual
        // bootnodes), 120s server throttle, 30s retry interval, and a 5-minute refresh interval
        // (reducing dial-back HandshakeTimedOut chatter on public servers for confirmed PRIVATE
        // peers while `PUBLIC_REPROBE_INTERVAL = 150s` independently drives PUBLIC -> PRIVATE).
        // `use_connected: false` prevents AutoNAT v1 from sending dial-back probes to arbitrary
        // PRIVATE NAT'd peers; servers are registered explicitly from bootnodes and confirmed
        // PUBLIC peers advertising hop+autonat support.
        let autonat_config = autonat::Config {
            boot_delay: std::time::Duration::from_secs(5),
            retry_interval: std::time::Duration::from_secs(30),
            refresh_interval: std::time::Duration::from_secs(300),
            confidence_max: 2,
            throttle_server_period: std::time::Duration::from_secs(120),
            use_connected: false,
            ..autonat::Config::default()
        };
        let autonat = crate::network::support_behaviours::FilteredAutoNatV1::new(
            autonat::Behaviour::new(peer_id, autonat_config),
            config.port,
        );

        // AutoNAT v2 probes every direct candidate address independently, so a dual-stack host
        // confirms IPv4 and IPv6 separately (v1 stops at the first address that dials back).
        let autonat_v2_client = crate::network::support_behaviours::FilteredAutoNatV2Client::new(
            autonat::v2::client::Behaviour::new(
                rand::make_rng::<rand::rngs::StdRng>(),
                autonat::v2::client::Config::default().with_probe_interval(Duration::from_secs(15)),
            ),
            config.port,
        );
        let enable_autonat_v2_server = config.profile != crate::config::NetworkProfile::Desktop
            || config.effective_enable_relay_server()
            || !config.external_addresses.is_empty();
        let autonat_v2_server =
            libp2p::swarm::behaviour::toggle::Toggle::from(enable_autonat_v2_server.then(|| {
                autonat::v2::server::Behaviour::new(rand::make_rng::<rand::rngs::StdRng>())
            }));

        // DCUtR for hole punching
        let dcutr = libp2p::dcutr::Behaviour::new(peer_id);

        // UPnP port mapping (best-effort) for faster public reachability.
        // Enabled by default on Desktop and disabled by default on Bootstrap/Seed cloud profiles.
        let upnp = libp2p::swarm::behaviour::toggle::Toggle::from(
            enable_upnp.then(libp2p::upnp::tokio::Behaviour::default),
        );

        // Signaling-only Circuit Relay v2 server (`60s / 128 KiB`):
        // - Always enabled on Bootstrap/Seed or when `enable_relay_server = Some(true)`.
        // - Permanently disabled when `enable_relay_server = Some(false)`.
        // - On Desktop with `enable_relay_server = None`, dynamically enabled once PUBLIC so
        //   NAT'd peers can migrate off bootnodes onto community relays.
        let relay_server = match config.enable_relay_server {
            Some(false) => {
                crate::network::support_behaviours::GatedRelayServer::new(None, false, false)
            }
            Some(true) => crate::network::support_behaviours::GatedRelayServer::new(
                Some(relay::Behaviour::new(peer_id, build_relay_server_config())),
                true,
                false,
            ),
            None => {
                let initially_enabled = config.effective_enable_relay_server();
                let allow_dynamic = !initially_enabled;
                crate::network::support_behaviours::GatedRelayServer::new(
                    Some(relay::Behaviour::new(peer_id, build_relay_server_config())),
                    initially_enabled,
                    allow_dynamic,
                )
            }
        };

        let limits = build_connection_limits(config);
        let connection_limits = libp2p::connection_limits::Behaviour::new(limits);

        BackditBehaviour {
            kademlia,
            placement_streams: libp2p_stream::Behaviour::new_direct_only(),
            identify,
            autonat,
            autonat_v2_client,
            autonat_v2_server,
            candidate_injector: Default::default(),
            keep_alive: crate::network::support_behaviours::PinnedKeepAlive::with_dial_policy(
                dial_policy,
            ),
            dcutr,
            relay_client,
            relay_server,
            upnp,
            connection_limits,
        }
    };
    let swarm_config = libp2p::swarm::Config::with_tokio_executor().with_idle_connection_timeout(
        Duration::from_secs(crate::config::DEFAULT_IDLE_CONNECTION_TIMEOUT_SECS),
    );
    let swarm = Swarm::new(transport, behaviour, peer_id, swarm_config);

    Ok(swarm)
}
