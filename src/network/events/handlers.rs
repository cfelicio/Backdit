use super::*;
use tracing::trace;

pub(super) fn try_add_kad_address(
    swarm: &mut Swarm<BackditBehaviour>,
    ctx: &mut EventHandlerContext<'_>,
    peer_id: PeerId,
    addr: Multiaddr,
    allow_peer_loopback: bool,
) {
    if crate::network::address_hygiene::is_ephemeral_nat_udp_addr(&addr)
        || crate::network::relay_addr::is_self_relay_circuit(&addr, swarm.local_peer_id())
    {
        return;
    }
    if !(crate::network::address_hygiene::is_dialable_addr_with_policy(
        &addr,
        ctx.allow_local_addrs,
    ) || (allow_peer_loopback
        && crate::network::address_hygiene::is_loopback_multiaddr(&addr)))
    {
        return;
    }
    if !ctx.kad_subnet_guard.allow_insert(
        peer_id,
        &addr,
        ctx.trusted_peers,
        ctx.bootnode_peers,
        ctx.allow_local_addrs,
        ctx.allow_auto_loopback,
    ) {
        debug!(
            peer_id = %peer_id,
            addr = %addr,
            "Skipping Kademlia add_address exceeding per-subnet diversity cap"
        );
        return;
    }
    if !crate::network::ip_family::global().allows_addr(&addr, std::time::Instant::now()) {
        // Unroutable (or temporarily failing) IP family: never put it in the routing table, so
        // Kademlia does not dial it and burn a full handshake timeout per query.
        return;
    }
    if addr
        .iter()
        .any(|p| p == libp2p::multiaddr::Protocol::P2pCircuit)
        && ctx
            .nat_hysteresis
            .dial_policy()
            .is_circuit_blocked(&peer_id, std::time::Instant::now())
    {
        debug!(
            peer_id = %peer_id,
            addr = %addr,
            "Skipping Kademlia add_address for /p2p-circuit (peer in DCUtR backoff or cross-family incompatible)"
        );
        return;
    }
    swarm.behaviour_mut().kademlia.add_address(&peer_id, addr);
}

/// Log every confirmed external address (IPv4 and IPv6) after they were added to the swarm.
pub(super) fn log_external_addresses(swarm: &Swarm<BackditBehaviour>, reason: &str) {
    let addrs: Vec<String> = swarm.external_addresses().map(|a| a.to_string()).collect();
    let ipv4 = addrs
        .iter()
        .filter(|a| a.starts_with("/ip4/") || a.starts_with("/dns4/"))
        .count();
    let ipv6 = addrs
        .iter()
        .filter(|a| a.starts_with("/ip6/") || a.starts_with("/dns6/"))
        .count();
    info!(
        reason = reason,
        count = addrs.len(),
        ipv4 = ipv4,
        ipv6 = ipv6,
        "All external addresses:"
    );
    for addr in &addrs {
        info!("     - {}", addr);
    }
    if addrs.is_empty() {
        info!("     (none confirmed yet)");
    }
}

pub(super) fn handle_kademlia_event(event: kad::Event, pending: &mut PendingRequests) {
    match event {
        kad::Event::OutboundQueryProgressed { id, result, .. } => match result {
            kad::QueryResult::GetRecord(Ok(kad::GetRecordOk::FoundRecord(peer_record))) => {
                debug!("Found record for query {}", id);
                if let Some(sender) = pending.records.remove(&id) {
                    let _ = sender.send(Ok(Some(peer_record.record.value)));
                }
            }
            kad::QueryResult::GetRecord(Ok(kad::GetRecordOk::FinishedWithNoAdditionalRecord {
                ..
            })) => {
                debug!("GetRecord query {} finished with no record", id);
                if let Some(sender) = pending.records.remove(&id) {
                    let _ = sender.send(Ok(None));
                }
            }
            kad::QueryResult::GetRecord(Err(e)) => {
                warn!("GetRecord query {} failed: {:?}", id, e);
                if let Some(sender) = pending.records.remove(&id) {
                    let _ = sender.send(Err(NetworkError::RequestFailed(format!("{:?}", e))));
                }
            }
            kad::QueryResult::StartProviding(Ok(kad::AddProviderOk { .. })) => {
                debug!("StartProviding query {} succeeded", id);
                if let Some(sender) = pending.start_providing.remove(&id) {
                    let _ = sender.send(Ok(()));
                }
            }
            kad::QueryResult::StartProviding(Err(e)) => {
                warn!("StartProviding query {} failed: {:?}", id, e);
                if let Some(sender) = pending.start_providing.remove(&id) {
                    let _ = sender.send(Err(NetworkError::RequestFailed(format!("{:?}", e))));
                }
            }
            kad::QueryResult::GetProviders(Ok(kad::GetProvidersOk::FoundProviders {
                providers,
                ..
            })) => {
                debug!("Found {} providers for query {}", providers.len(), id);
                if let Some((accumulated, _)) = pending.providers.get_mut(&id) {
                    accumulated.extend(providers);
                }
            }
            kad::QueryResult::GetProviders(Ok(
                kad::GetProvidersOk::FinishedWithNoAdditionalRecord { .. },
            )) => {
                debug!("GetProviders query {} finished", id);
                if let Some((accumulated, sender)) = pending.providers.remove(&id) {
                    let _ = sender.send(Ok(accumulated));
                }
            }
            kad::QueryResult::GetProviders(Err(e)) => {
                warn!("GetProviders query {} failed: {:?}", id, e);
                if let Some((accumulated, sender)) = pending.providers.remove(&id) {
                    if !accumulated.is_empty() {
                        let _ = sender.send(Ok(accumulated));
                    } else {
                        let _ = sender.send(Err(NetworkError::RequestFailed(format!("{:?}", e))));
                    }
                }
            }
            kad::QueryResult::GetClosestPeers(Ok(kad::GetClosestPeersOk { peers, .. })) => {
                if let Some(sender) = pending.closest_peers.remove(&id) {
                    let ids = peers.into_iter().map(|info| info.peer_id).collect();
                    let _ = sender.send(ids);
                }
            }
            kad::QueryResult::GetClosestPeers(Err(kad::GetClosestPeersError::Timeout {
                peers,
                ..
            })) => {
                if let Some(sender) = pending.closest_peers.remove(&id) {
                    let ids = peers.into_iter().map(|info| info.peer_id).collect();
                    let _ = sender.send(ids);
                }
            }
            _ => {
                debug!("Kademlia query progress: {:?}", result);
            }
        },
        kad::Event::RoutingUpdated { peer, .. } => {
            debug!("Kademlia routing updated: {}", peer);
        }
        _ => {}
    }
}

pub(super) fn handle_identify_event(
    swarm: &mut Swarm<BackditBehaviour>,
    event: identify::Event,
    ctx: &mut EventHandlerContext<'_>,
) {
    let workers = ctx.workers.clone();
    if let identify::Event::Received { peer_id, info, .. } = event {
        // Issue #1: Update last_seen when we receive identify info
        if let Some(db) = ctx.metadata_db
            && let Ok(now) = crate::common::time::unix_timestamp()
        {
            let db = Arc::clone(db);
            let peer_bytes = peer_id.to_bytes();
            drop(workers.spawn_blocking(move || {
                let _ = db.update_last_seen(&peer_bytes, now);
            }));
        }
        trace!(
            "Identify received from peer {}: agent={}",
            peer_id, info.agent_version
        );

        // Verify POW puzzle from agent_version
        let puzzle_valid = if let Some(nonce) = parse_pow_nonce(&info.agent_version) {
            trace!(
                "Parsed POW nonce {} from peer {}, verifying with difficulty {}",
                nonce, peer_id, ctx.pow_difficulty
            );
            let (valid, leading_zeros) =
                verify_puzzle_detailed(&peer_id, nonce, ctx.pow_difficulty);
            if valid {
                trace!(
                    peer_id = %peer_id,
                    nonce = nonce,
                    leading_zeros = leading_zeros,
                    required_difficulty = ctx.pow_difficulty,
                    "✅ POW verified"
                );
            } else {
                warn!(
                    peer_id = %peer_id,
                    nonce = nonce,
                    leading_zeros = leading_zeros,
                    required_difficulty = ctx.pow_difficulty,
                    agent_version = %info.agent_version,
                    "❌ POW verification FAILED"
                );
            }
            valid
        } else {
            // No POW nonce in agent_version - could be non-Backdit peer or old version
            warn!(
                "No POW nonce in agent_version from peer {}: {}",
                peer_id, info.agent_version
            );
            false
        };

        // Record bootnode version across wire-protocol boundaries BEFORE rejecting incompatible
        // wire/PoW prefixes so older clients still receive the "new version available" banner
        // when bootnodes upgrade to a newer protocol version.
        if ctx.bootnode_peers.contains(&peer_id)
            && let Some(any_prov_hex) = parse_any_backdit_provenance_hex(&info.agent_version)
            && let Some(json) = decode_provenance_hex(&any_prov_hex)
            && let Ok(value) = serde_json::from_str::<serde_json::Value>(&json)
            && let Some(crate_version) = value.get("crate_version").and_then(|v| v.as_str())
        {
            ctx.build_hash_state.record_bootnode_version(crate_version);
            if !puzzle_valid {
                info!(
                    peer_id = %peer_id,
                    bootnode_version = crate_version,
                    agent_version = %info.agent_version,
                    "Bootnode advertises a different Backdit wire/release version"
                );
            }
        }

        if !puzzle_valid {
            warn!(
                peer_id = %peer_id,
                event = "pow_failed",
                agent_version = %info.agent_version,
                required_difficulty = ctx.pow_difficulty,
                "Peer failed POW verification - disconnecting"
            );
            // Disconnect the peer
            let _ = swarm.disconnect_peer_id(peer_id);
            return;
        }

        let zero_storage = crate::network::pow::parse_is_zero_storage(&info.agent_version);
        ctx.build_hash_state
            .record_peer_storage_role(peer_id, zero_storage);
        let pool_open = crate::network::pow::parse_is_pool_open(&info.agent_version);
        ctx.build_hash_state
            .record_peer_pool_status(peer_id, pool_open);
        let capacity_tier = crate::network::pow::parse_capacity_tier(&info.agent_version);
        ctx.build_hash_state
            .record_peer_capacity_tier(peer_id, capacity_tier);

        let build_hash =
            parse_build_hash(&info.agent_version).map(|hash| hash.to_ascii_lowercase());

        let provenance_hex = parse_provenance_hex(&info.agent_version);
        let provenance_sha = parse_provenance_sha256(&info.agent_version);
        if let Some(prov_hex) = provenance_hex {
            let log_info = ctx
                .build_hash_state
                .should_log_provenance(peer_id, prov_hex.clone());
            match decode_provenance_hex(&prov_hex) {
                Some(json) => match serde_json::from_str::<serde_json::Value>(&json) {
                    Ok(value) => {
                        let git_commit = value
                            .get("git_commit")
                            .and_then(|v| v.as_str())
                            .unwrap_or("unknown");
                        let rustc_version = value
                            .get("rustc_version")
                            .and_then(|v| v.as_str())
                            .unwrap_or("unknown");
                        let profile = value
                            .get("profile")
                            .and_then(|v| v.as_str())
                            .unwrap_or("unknown");
                        let target = value
                            .get("target")
                            .and_then(|v| v.as_str())
                            .unwrap_or("unknown");
                        let crate_version = value
                            .get("crate_version")
                            .and_then(|v| v.as_str())
                            .unwrap_or("unknown");

                        if ctx.bootnode_peers.contains(&peer_id) {
                            ctx.build_hash_state.record_bootnode_version(crate_version);
                        }

                        if log_info {
                            info!(
                                peer_id = %peer_id,
                                git_commit = git_commit,
                                rustc_version = rustc_version,
                                profile = profile,
                                target = target,
                                crate_version = crate_version,
                                "Peer build provenance"
                            );
                        } else {
                            trace!(
                                peer_id = %peer_id,
                                git_commit = git_commit,
                                rustc_version = rustc_version,
                                profile = profile,
                                target = target,
                                crate_version = crate_version,
                                "Peer build provenance"
                            );
                        }
                        trace!(
                            peer_id = %peer_id,
                            provenance_json = %json,
                            "Peer build provenance (raw)"
                        );
                    }
                    Err(err) => {
                        debug!(
                            peer_id = %peer_id,
                            error = ?err,
                            "Peer build provenance JSON parse failed"
                        );
                    }
                },
                None => {
                    debug!(
                        peer_id = %peer_id,
                        "Peer build provenance hex decode failed"
                    );
                }
            }
        } else if let Some(prov_sha) = provenance_sha {
            if ctx
                .build_hash_state
                .should_log_provenance(peer_id, prov_sha.clone())
            {
                info!(
                    peer_id = %peer_id,
                    provenance_sha256 = %prov_sha,
                    "Peer build provenance hash"
                );
            } else {
                trace!(
                    peer_id = %peer_id,
                    provenance_sha256 = %prov_sha,
                    "Peer build provenance hash"
                );
            }
        }

        if ctx.build_hash_policy != BuildHashPolicy::Off {
            let Some(build_hash) = build_hash else {
                warn!(
                    peer_id = %peer_id,
                    agent_version = %info.agent_version,
                    "Peer missing build hash - disconnecting"
                );
                let _ = swarm.disconnect_peer_id(peer_id);
                return;
            };

            match ctx.build_hash_policy {
                BuildHashPolicy::Off => {}
                BuildHashPolicy::Allowlist => {
                    if !ctx.trusted_build_hashes.contains(&build_hash) {
                        warn!(
                            peer_id = %peer_id,
                            build_hash = %build_hash,
                            "Peer build hash not in allowlist - disconnecting"
                        );
                        let _ = swarm.disconnect_peer_id(peer_id);
                        return;
                    }
                }
                BuildHashPolicy::FriendsMajority => {
                    if ctx.trusted_peers.contains(&peer_id) {
                        ctx.build_hash_state
                            .record_trusted_hash(peer_id, build_hash);
                    } else {
                        let majority = ctx.build_hash_state.majority_hash();
                        match majority {
                            Some(expected) if expected == build_hash => {}
                            Some(expected) => {
                                warn!(
                                    peer_id = %peer_id,
                                    build_hash = %build_hash,
                                    expected = %expected,
                                    "Peer build hash does not match trusted majority - disconnecting"
                                );
                                let _ = swarm.disconnect_peer_id(peer_id);
                                return;
                            }
                            None => {
                                warn!(
                                    peer_id = %peer_id,
                                    build_hash = %build_hash,
                                    "No trusted build hash majority available - disconnecting"
                                );
                                let _ = swarm.disconnect_peer_id(peer_id);
                                return;
                            }
                        }
                    }
                }
            }
        }

        // Puzzle & policy valid - mark peer verified for inbound placement streams and
        // persist verified routable peers in reliable bootstrap cache.
        const MAX_POW_VERIFIED_PEERS: usize = 4_096;
        if ctx.pow_verified_peers.len() >= MAX_POW_VERIFIED_PEERS
            && !ctx.pow_verified_peers.contains(&peer_id)
        {
            ctx.pow_verified_peers.clear();
        }
        ctx.pow_verified_peers.insert(peer_id);
        // Strip ephemeral NAT-mapped UDP ports (e.g. `:1024`, `:52914`) and self-relay circuit
        // addresses (`/p2p/<local_peer_id>/p2p-circuit/...`) from remote Identify listen addresses
        // so they never enter DialPolicy, reliable-peer caches, or Kademlia.
        let local_peer = *swarm.local_peer_id();
        let clean_listen_addrs: Vec<Multiaddr> = info
            .listen_addrs
            .iter()
            .filter(|a| {
                !crate::network::address_hygiene::is_ephemeral_nat_udp_addr(a)
                    && !crate::network::relay_addr::is_self_relay_circuit(a, &local_peer)
            })
            .cloned()
            .collect();

        // Prune previously advertised global direct or `/p2p-circuit` addresses that were dropped
        // in this Identify update (e.g. PUBLIC -> PRIVATE demotion or relay migration) from Kademlia.
        if !clean_listen_addrs.is_empty() {
            let tracked_set: HashSet<Multiaddr> = clean_listen_addrs
                .iter()
                .filter(|a| {
                    a.iter()
                        .any(|p| p == libp2p::multiaddr::Protocol::P2pCircuit)
                        || crate::network::address_hygiene::is_direct_routable_external_addr(a)
                })
                .cloned()
                .collect();
            let dropped = ctx
                .build_hash_state
                .replace_peer_identify_addrs(peer_id, tracked_set);
            for old_addr in dropped {
                swarm
                    .behaviour_mut()
                    .kademlia
                    .remove_address(&peer_id, &old_addr);
                debug!(
                    peer_id = %peer_id,
                    dropped_addr = %old_addr,
                    "Pruned dropped address from Kademlia after Identify update"
                );
            }
        }

        // Dynamically manage the AutoNAT v1 server pool: only register peers that are confirmed
        // PUBLIC (advertising `/libp2p/circuit/relay/0.2.0/hop` + `/libp2p/autonat/1.0.0`) with
        // a direct global routable listen address, so AutoNAT v1 never queries PRIVATE NAT'd VMs.
        let advertises_hop = info
            .protocols
            .iter()
            .any(|p| p.as_ref() == relay::HOP_PROTOCOL_NAME.as_ref());
        let advertises_autonat_v1 = info
            .protocols
            .iter()
            .any(|p| p.as_ref() == autonat::DEFAULT_PROTOCOL_NAME.as_ref());
        if advertises_hop && advertises_autonat_v1 {
            if let Some(direct_addr) = clean_listen_addrs
                .iter()
                .find(|a| crate::network::address_hygiene::is_direct_routable_external_addr(a))
            {
                swarm
                    .behaviour_mut()
                    .autonat
                    .add_server(peer_id, Some(direct_addr.clone()));
            }
        } else if !ctx.bootnode_peers.contains(&peer_id) {
            swarm.behaviour_mut().autonat.remove_server(&peer_id);
        }

        // Update shared DialPolicy with this peer's advertised addresses before feeding
        // anything into Kademlia so cross-family incompatible /p2p-circuit addresses are skipped.
        ctx.nat_hysteresis
            .dial_policy()
            .note_peer_addrs(peer_id, &clean_listen_addrs);

        // Synthesize `<observed_ip>:<listen_port>` TCP + QUIC candidates for AutoNAT dial-back so
        // port-forwarded nodes behind source-port-randomizing routers (e.g., OPNsense/pfSense)
        // confirm PUBLIC reachability without requiring Static Port or manual external_addresses.
        let is_trusted_or_bootnode =
            ctx.bootnode_peers.contains(&peer_id) || ctx.trusted_peers.contains(&peer_id);
        for candidate in ctx.nat_hysteresis.candidates_for_observed_addr(
            peer_id,
            &info.observed_addr,
            is_trusted_or_bootnode,
        ) {
            if !swarm.external_addresses().any(|a| a == &candidate) {
                debug!(
                    peer_id = %peer_id,
                    observed_addr = %info.observed_addr,
                    candidate = %candidate,
                    "Submitting port-mapped external address candidate for AutoNAT dial-back"
                );
                // Feed both AutoNAT v1 (probe_address) and AutoNAT v2 (NewExternalAddrCandidate)
                // so dual-stack hosts confirm IPv4 and IPv6 independently.
                swarm
                    .behaviour_mut()
                    .candidate_injector
                    .push(candidate.clone());
                swarm.behaviour_mut().autonat.probe_address(candidate);
            }
        }

        // `libp2p-identify` rewrites the observed port of QUIC addresses to our listen port
        // (`_address_translation`, e.g. `:1024` -> `:9010`) before reporting them, and
        // `libp2p-dcutr` only learns hole-punch candidates from `NewExternalAddrCandidate`.
        // Cone-NAT hole punching needs the unmodified NAT-mapped UDP/QUIC source port (`port_use:
        // Reuse`), so republish ONLY raw UDP/QUIC observed addresses here. Ephemeral outbound TCP
        // source ports and `/p2p-circuit` addresses are strictly excluded.
        let is_udp_quic = info
            .observed_addr
            .iter()
            .any(|p| matches!(p, libp2p::multiaddr::Protocol::Udp(_)))
            && !info
                .observed_addr
                .iter()
                .any(|p| matches!(p, libp2p::multiaddr::Protocol::Tcp(_)));
        if !ctx.nat_hysteresis.is_bootstrap()
            && ctx.nat_hysteresis.effective_status() != super::EffectiveNatStatus::Public
            && is_udp_quic
            && crate::network::address_hygiene::is_direct_routable_external_addr(
                &info.observed_addr,
            )
        {
            trace!(
                peer_id = %peer_id,
                observed_addr = %info.observed_addr,
                "Publishing bounded NAT-mapped UDP/QUIC observed address as DCUtR hole-punch candidate"
            );
            swarm
                .behaviour_mut()
                .candidate_injector
                .push_ephemeral(info.observed_addr.clone());
        }

        let friend_allowed =
            ctx.network_mode != NetworkMode::FriendsOnly || ctx.trusted_peers.contains(&peer_id);
        if friend_allowed && !ctx.banned_peers.contains(&peer_id) {
            let allow_local = ctx.allow_local_addrs;
            let ip_gate = crate::network::ip_family::global();
            let now_inst = std::time::Instant::now();
            let raw_cache_addrs: Vec<Multiaddr> = clean_listen_addrs
                .iter()
                .filter(|addr| {
                    let dialable = if allow_local {
                        crate::network::address_hygiene::is_dialable_addr_with_policy(addr, true)
                    } else {
                        crate::network::address_hygiene::is_routable_external_addr(addr)
                    };
                    dialable && ip_gate.allows_addr(addr, now_inst)
                })
                .cloned()
                .collect();
            let bounded_cache_addrs =
                crate::network::address_hygiene::prioritize_and_bound_multiaddrs(
                    raw_cache_addrs,
                    crate::network::address_hygiene::MAX_PEER_ADDRESS_HINTS,
                    false,
                );
            if let (Some(db), Ok(now)) = (ctx.metadata_db, crate::common::time::unix_timestamp())
                && ctx.build_hash_state.should_persist_reliable_peer(
                    peer_id,
                    now,
                    &bounded_cache_addrs,
                )
            {
                let db = Arc::clone(db);
                drop(workers.spawn_blocking(move || {
                    let _ = db.record_reliable_peer_with_policy(
                        &peer_id,
                        &bounded_cache_addrs,
                        now,
                        allow_local,
                    );
                }));
            }
        }

        // Add verified routable peer addresses to Kademlia (deduplicating /p2p-circuit per relay).
        let allow_peer_loopback = ctx.allow_auto_loopback && ctx.loopback_peers.contains(&peer_id);
        let deduped_listen_addrs = crate::network::relay_addr::deduplicate_circuit_addrs(
            clean_listen_addrs,
            crate::network::ip_family::global(),
            std::time::Instant::now(),
        );
        for addr in deduped_listen_addrs {
            try_add_kad_address(swarm, ctx, peer_id, addr, allow_peer_loopback);
        }
    }
}

fn evict_direct_external_addresses(
    swarm: &mut Swarm<BackditBehaviour>,
    nat_hysteresis: &mut super::NatHysteresis,
) {
    let stale: Vec<Multiaddr> = swarm
        .external_addresses()
        .filter(|addr| {
            !addr
                .iter()
                .any(|p| p == libp2p::multiaddr::Protocol::P2pCircuit)
        })
        .cloned()
        .collect();
    for addr in &stale {
        swarm.remove_external_address(addr);
    }
    nat_hysteresis.clear_confirmed();
    if !stale.is_empty() {
        info!(
            evicted = stale.len(),
            "Evicted unreachable direct external addresses after PUBLIC -> PRIVATE demotion"
        );
        log_external_addresses(swarm, "autonat_demoted_private");
    }
}

pub(super) fn handle_autonat_probe_error(
    swarm: &mut Swarm<BackditBehaviour>,
    ctx: &mut EventHandlerContext<'_>,
    peer: Option<PeerId>,
    error: &autonat::OutboundProbeError,
) {
    // Only an explicit dial-back failure (`Response(DialError)`) from a remote AutoNAT
    // server proves our external address is unreachable. Transport/protocol errors such
    // as `OutboundRequest(Io(UnexpectedEof))`, `UnsupportedProtocols`, `ConnectionClosed`,
    // or `NoServer` MUST NEVER count toward PUBLIC -> PRIVATE demotion.
    let is_dial_back_failure = matches!(
        error,
        autonat::OutboundProbeError::Response(autonat::ResponseError::DialError)
    );
    if !is_dial_back_failure {
        trace!(
            peer = ?peer,
            error = ?error,
            "Ignoring non-dial-back AutoNAT outbound probe error"
        );
        return;
    }
    if ctx.nat_hysteresis.effective_status() == super::EffectiveNatStatus::Public {
        warn!(
            peer = ?peer,
            error = ?error,
            "AutoNAT outbound dial-back probe failed while PUBLIC"
        );
    } else {
        debug!(
            peer = ?peer,
            error = ?error,
            "AutoNAT outbound dial-back probe failed"
        );
    }
    if let Some(peer) = peer
        && ctx.nat_hysteresis.on_probe_failure(peer)
    {
        info!("🔒 AutoNAT direct probes persistently failed; demoting PUBLIC -> PRIVATE");
        evict_direct_external_addresses(swarm, ctx.nat_hysteresis);
        swarm
            .behaviour_mut()
            .kademlia
            .set_mode(Some(KadMode::Client));
    }
}

pub(super) fn handle_autonat_event(
    swarm: &mut Swarm<BackditBehaviour>,
    event: autonat::Event,
    ctx: &mut EventHandlerContext<'_>,
) {
    match event {
        autonat::Event::InboundProbe(autonat::InboundProbeEvent::Request {
            peer,
            addresses,
            ..
        }) => {
            let now = std::time::Instant::now();
            ctx.nat_hysteresis.note_inbound_autonat_probe(peer, now);
            ctx.nat_hysteresis
                .dial_policy()
                .allow_autonat_probe(peer, &addresses, now);
            trace!(
                peer = %peer,
                addrs = addresses.len(),
                "Granted short AutoNAT dial-back probe bypass without resetting DirectDialBackoff"
            );
        }
        autonat::Event::InboundProbe(autonat::InboundProbeEvent::Error { peer, error, .. }) => {
            ctx.nat_hysteresis
                .note_inbound_autonat_probe(peer, std::time::Instant::now());
            ctx.nat_hysteresis
                .dial_policy()
                .clear_autonat_probe_bypass(&peer, &[]);
            trace!(
                peer = %peer,
                error = ?error,
                "AutoNAT server inbound dial-back probe failed (exempt from DirectDialBackoff)"
            );
        }
        autonat::Event::OutboundProbe(autonat::OutboundProbeEvent::Response {
            peer,
            address,
            ..
        }) => {
            let canonical = crate::network::address_hygiene::strip_trailing_p2p(&address);
            if ctx.nat_hysteresis.is_confirmable_public_addr(&canonical) {
                let is_bootnode = ctx.bootnode_peers.contains(&peer);
                let promoted = ctx.nat_hysteresis.on_direct_probe_success(&canonical);
                if !swarm.external_addresses().any(|a| a == &canonical) {
                    swarm.add_external_address(canonical.clone());
                }
                // Probe the sibling transport (TCP <-> QUIC) rather than blindly advertising it,
                // so an unforwarded transport cannot pollute `external_addresses` and trigger
                // false `Public -> Private` AutoNAT demotions.
                if let Some(sibling) =
                    crate::network::address_hygiene::sibling_transport_addr(&canonical)
                    && !swarm.external_addresses().any(|a| a == &sibling)
                {
                    swarm
                        .behaviour_mut()
                        .candidate_injector
                        .push(sibling.clone());
                    swarm.behaviour_mut().autonat.probe_address(sibling);
                }
                swarm
                    .behaviour_mut()
                    .kademlia
                    .set_mode(Some(KadMode::Server));
                if promoted {
                    info!(
                        peer = %peer,
                        is_bootnode = is_bootnode,
                        external_addr = %canonical,
                        "🌐 AutoNAT dial-back probe succeeded; confirming PUBLIC reachability"
                    );
                    log_external_addresses(swarm, "autonat_v1_probe_response");
                }
            }
        }
        autonat::Event::OutboundProbe(autonat::OutboundProbeEvent::Error {
            peer, error, ..
        }) => {
            handle_autonat_probe_error(swarm, ctx, peer, &error);
        }
        autonat::Event::StatusChanged { new, .. } => {
            if ctx.nat_hysteresis.is_bootstrap() {
                if let autonat::NatStatus::Public(addr) = &new {
                    let canonical = crate::network::address_hygiene::strip_trailing_p2p(addr);
                    if crate::network::address_hygiene::is_direct_routable_external_addr(&canonical)
                    {
                        swarm.add_external_address(canonical);
                        ctx.nat_hysteresis.on_status_changed(&new, true);
                    } else {
                        ctx.nat_hysteresis.on_status_changed(&new, false);
                    }
                } else {
                    ctx.nat_hysteresis.on_status_changed(&new, false);
                }
                // Permanently lock Bootstrap nodes to KadMode::Server.
                swarm
                    .behaviour_mut()
                    .kademlia
                    .set_mode(Some(KadMode::Server));
                return;
            }

            let routable_public = matches!(
                &new,
                autonat::NatStatus::Public(addr)
                    if ctx.nat_hysteresis.is_confirmable_public_addr(addr)
            );
            let prev = ctx.nat_hysteresis.effective_status();
            let effective = ctx.nat_hysteresis.on_status_changed(&new, routable_public);

            match new {
                autonat::NatStatus::Public(addr) => {
                    if !routable_public {
                        debug!(external_addr = %addr, "Ignoring non-global AutoNAT public address candidate");
                        return;
                    }
                    let canonical = crate::network::address_hygiene::strip_trailing_p2p(&addr);
                    info!("🌐 NAT Status: PUBLIC - Node is directly dialable");
                    info!("   Dialable address: {}", canonical);
                    // Add first, then list: the log must reflect the post-add address set.
                    if !swarm.external_addresses().any(|a| a == &canonical) {
                        swarm.add_external_address(canonical.clone());
                    }
                    ctx.nat_hysteresis.note_confirmed(&canonical);
                    log_external_addresses(swarm, "autonat_v1_status_public");
                    swarm
                        .behaviour_mut()
                        .kademlia
                        .set_mode(Some(KadMode::Server));
                }
                autonat::NatStatus::Private => {
                    if effective == super::EffectiveNatStatus::Private {
                        info!("🔒 NAT Status: PRIVATE - Node is behind NAT/firewall");
                        info!(
                            "   For optimal performance, consider port-forwarding UDP+TCP port to this node."
                        );
                        info!("   Attempting relay fallback for inbound connections...");
                        evict_direct_external_addresses(swarm, ctx.nat_hysteresis);
                        swarm
                            .behaviour_mut()
                            .kademlia
                            .set_mode(Some(KadMode::Client));
                    } else {
                        debug!(
                            prev = ?prev,
                            effective = ?effective,
                            "AutoNAT reported Private, holding Public/Server due to small-swarm hysteresis"
                        );
                    }
                }
                autonat::NatStatus::Unknown => {
                    debug!("NAT Status: UNKNOWN - Still probing...");
                }
            }
        }
        _ => {}
    }
}

/// AutoNAT v2: every candidate address is dialed back independently, so a dual-stack host
/// confirms IPv4 and IPv6 separately (v1 stops at the first family that succeeds).
pub(super) fn handle_autonat_v2_event(
    swarm: &mut Swarm<BackditBehaviour>,
    event: autonat::v2::client::Event,
    ctx: &mut EventHandlerContext<'_>,
) {
    let autonat::v2::client::Event {
        tested_addr,
        server,
        result,
        ..
    } = event;
    match result {
        Ok(()) => {
            if !ctx.nat_hysteresis.is_confirmable_public_addr(&tested_addr) {
                debug!(
                    server = %server,
                    external_addr = %tested_addr,
                    "Ignoring non-direct or ephemeral-port AutoNAT v2 confirmation"
                );
                return;
            }
            // The v2 client already emitted `ExternalAddrConfirmed`; keep our state in sync.
            let promoted = ctx.nat_hysteresis.on_direct_probe_success(&tested_addr);
            let families = ctx.nat_hysteresis.confirmed_families();
            if families.is_empty() {
                return;
            }
            swarm
                .behaviour_mut()
                .kademlia
                .set_mode(Some(KadMode::Server));
            info!(
                server = %server,
                external_addr = %tested_addr,
                promoted = promoted,
                families = ?families,
                "AutoNAT v2 confirmed address as publicly reachable"
            );
        }
        Err(error) => {
            // Distinguish transient client/server transport errors from actual dial-back refusals.
            let err_dbg = format!("{error:?}");
            let is_transport_error = err_dbg.contains("Io(")
                || err_dbg.contains("UnsupportedProtocols")
                || err_dbg.contains("ConnectionClosed")
                || err_dbg.contains("OutboundUpgradeError")
                || err_dbg.contains("NoServer");
            if is_transport_error {
                trace!(
                    server = %server,
                    tested_addr = %tested_addr,
                    error = ?error,
                    "Ignoring non-dial-back AutoNAT v2 transport error"
                );
                return;
            }
            // Drop `tested_addr` if it was confirmed, and only count toward PUBLIC -> PRIVATE
            // demotion when no other confirmed direct addresses remain.
            if ctx.nat_hysteresis.on_v2_probe_failure(server, &tested_addr) {
                info!(
                    server = %server,
                    tested_addr = %tested_addr,
                    "🔒 AutoNAT v2 direct probes persistently failed; demoting PUBLIC -> PRIVATE"
                );
                evict_direct_external_addresses(swarm, ctx.nat_hysteresis);
                swarm
                    .behaviour_mut()
                    .kademlia
                    .set_mode(Some(KadMode::Client));
            }
            // A single failed address says nothing about the other families/transports.
            debug!(
                server = %server,
                tested_addr = %tested_addr,
                error = ?error,
                "AutoNAT v2 dial-back failed for address"
            );
        }
    }
}

pub(super) fn handle_upnp_event(
    swarm: &mut Swarm<BackditBehaviour>,
    event: upnp::Event,
    ctx: &mut EventHandlerContext<'_>,
) {
    match event {
        upnp::Event::NewExternalAddr {
            external_addr: addr,
            ..
        } => {
            if !crate::network::address_hygiene::is_routable_external_addr(&addr) {
                debug!(external_addr = %addr, "Ignoring non-global UPnP external address (CGNAT/ULA/link-local)");
                return;
            }
            info!(external_addr = %addr, "🧭 UPnP mapped external address");
            swarm.add_external_address(addr.clone());
            ctx.nat_hysteresis.on_upnp_external(&addr);

            // If UPnP succeeded, we have a working inbound mapping and can participate
            // as a full DHT node immediately.
            swarm
                .behaviour_mut()
                .kademlia
                .set_mode(Some(KadMode::Server));
        }
        upnp::Event::ExpiredExternalAddr {
            external_addr: addr,
            ..
        } => {
            info!(external_addr = %addr, "🧭 UPnP external address expired");
            swarm.remove_external_address(&addr);
            let has_other_direct = swarm
                .external_addresses()
                .any(crate::network::address_hygiene::is_direct_routable_external_addr);
            if ctx.nat_hysteresis.on_upnp_expired(&addr, has_other_direct) {
                info!(
                    external_addr = %addr,
                    "🔒 UPnP external address expired with no remaining direct external addresses; demoting PUBLIC -> PRIVATE"
                );
                swarm
                    .behaviour_mut()
                    .kademlia
                    .set_mode(Some(KadMode::Client));
            }
        }
        upnp::Event::GatewayNotFound | upnp::Event::NonRoutableGateway => {
            if !*ctx.upnp_unavailable_logged {
                *ctx.upnp_unavailable_logged = true;
                debug!(
                    "🧭 UPnP gateway unavailable or non-routable; relying on direct ports or relay/DCUtR"
                );
            }
        }
    }
}
