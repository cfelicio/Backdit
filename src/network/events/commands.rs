use super::handlers::{
    handle_autonat_event, handle_autonat_v2_event, handle_identify_event, handle_kademlia_event,
    handle_upnp_event, log_external_addresses,
};
use super::*;

/// Returns `true` when an `OutgoingConnectionError` represents a genuine network dial failure
/// that should increment the user-visible `dial_fail` counter.
///
/// Pure local policy rejections (`TransportError::MultiaddrNotSupported` from
/// `DialPolicyGuardTransport` / `IpFamilyGuardTransport`) and benign races
/// (`DialError::DialPeerConditionFalse`) are excluded so intentional 0ms skips never inflate
/// `dial_fail`.
pub(crate) fn should_count_dial_failure(error: &libp2p::swarm::DialError) -> bool {
    match error {
        libp2p::swarm::DialError::DialPeerConditionFalse(_) => false,
        libp2p::swarm::DialError::Transport(failures) => {
            !failures.is_empty()
                && !failures
                    .iter()
                    .all(|(_, err)| matches!(err, libp2p::TransportError::MultiaddrNotSupported(_)))
        }
        _ => true,
    }
}

/// Handle a network command.
pub fn handle_command(
    swarm: &mut Swarm<BackditBehaviour>,
    cmd: NetworkCommand,
    pending: &mut PendingRequests,
) {
    match cmd {
        NetworkCommand::PlacementTransportStats { response } => {
            let _ = response.send(crate::network::PlacementTransportStats::default());
        }
        NetworkCommand::Placement { response, .. } => {
            let _ = response.send(Err(NetworkError::Protocol(
                "Placement command requires runtime dispatch".into(),
            )));
        }
        NetworkCommand::Dial { addr, response } => {
            let is_circuit = addr
                .iter()
                .any(|p| matches!(p, libp2p::multiaddr::Protocol::P2pCircuit));
            let target_peer = match addr.iter().last() {
                Some(libp2p::multiaddr::Protocol::P2p(peer)) => Some(peer),
                _ => None,
            };
            let result = if is_circuit && let Some(target_peer) = target_peer {
                let opts = libp2p::swarm::dial_opts::DialOpts::peer_id(target_peer)
                    .condition(libp2p::swarm::dial_opts::PeerCondition::DisconnectedAndNotDialing)
                    .addresses(vec![addr])
                    .build();
                swarm
                    .dial(opts)
                    .map_err(|e| NetworkError::Dial(e.to_string()))
            } else {
                swarm
                    .dial(addr)
                    .map_err(|e| NetworkError::Dial(e.to_string()))
            };
            let _ = response.send(result);
        }
        NetworkCommand::LocalPeerId { response } => {
            let _ = response.send(*swarm.local_peer_id());
        }
        NetworkCommand::ListeningAddresses { response } => {
            let addrs: Vec<Multiaddr> = swarm.listeners().cloned().collect();
            let _ = response.send(addrs);
        }
        NetworkCommand::PutDhtRecord {
            key,
            value,
            response,
        } => {
            debug!("PutDhtRecord with key {:?}", hex::encode(key));
            let record = kad::Record {
                key: kad::RecordKey::new(&key),
                value,
                publisher: Some(*swarm.local_peer_id()),
                // Expiration is controlled by the Kademlia record TTL (see network builder).
                // We keep this as None to let the behaviour apply the configured TTL.
                expires: None,
            };
            let result = swarm
                .behaviour_mut()
                .kademlia
                .put_record(record, kad::Quorum::One)
                .map(|_| ())
                .map_err(|e| NetworkError::Protocol(format!("{:?}", e)));
            let _ = response.send(result);
        }
        NetworkCommand::GetDhtRecord { key, response } => {
            debug!("GetDhtRecord with key {:?}", hex::encode(key));
            let record_key = kad::RecordKey::new(&key);
            let query_id = swarm.behaviour_mut().kademlia.get_record(record_key);
            debug!(
                "Started GetRecord query {} for {:?}",
                query_id,
                hex::encode(key)
            );
            // Track the pending query - will be resolved when record is found
            pending.records.insert(query_id, response);
        }
        NetworkCommand::StartProviding { key, response } => {
            debug!("StartProviding with key {:?}", hex::encode(key));
            let record_key = kad::RecordKey::new(&key);
            match swarm.behaviour_mut().kademlia.start_providing(record_key) {
                Ok(query_id) => {
                    pending.start_providing.insert(query_id, response);
                }
                Err(e) => {
                    let _ = response.send(Err(NetworkError::Protocol(format!("{:?}", e))));
                }
            }
        }
        NetworkCommand::GetProviders { key, response } => {
            debug!("GetProviders with key {:?}", hex::encode(key));
            let record_key = kad::RecordKey::new(&key);
            let query_id = swarm.behaviour_mut().kademlia.get_providers(record_key);
            pending
                .providers
                .insert(query_id, (HashSet::new(), response));
        }
        NetworkCommand::GetConnectedPeerCount { response } => {
            let count = swarm.connected_peers().count();
            let _ = response.send(count);
        }
        NetworkCommand::GetConnectedPeers { response } => {
            let peers: Vec<PeerId> = swarm.connected_peers().cloned().collect();
            let _ = response.send(peers);
        }
        NetworkCommand::GetZeroStoragePeers { response } => {
            let _ = response.send(HashSet::new());
        }
        #[cfg(test)]
        NetworkCommand::IsPowVerified { response, .. } => {
            let _ = response.send(false);
        }
        NetworkCommand::GetPoolClosedPeers { response } => {
            let _ = response.send(HashSet::new());
        }
        NetworkCommand::GetRelayedOnlyPeers { response } => {
            let _ = response.send(HashSet::new());
        }
        NetworkCommand::PlacementAddresses { response, .. } => {
            let _ = response.send(vec![]);
        }
        NetworkCommand::ConnectPlacementPeer { response, .. } => {
            let _ = response.send(Err(NetworkError::Protocol(
                "Placement routing requires its runtime".into(),
            )));
        }
        NetworkCommand::PlacementRouteStats { response } => {
            let _ = response.send(crate::network::PlacementRouteStats::default());
        }
        NetworkCommand::GetNatStatus { response } => {
            // UI1: Query AutoNAT behavior for current NAT status
            let status = match swarm.behaviour().autonat.nat_status() {
                autonat::NatStatus::Public(_) => "public".to_string(),
                autonat::NatStatus::Private => "private".to_string(),
                autonat::NatStatus::Unknown => "unknown".to_string(),
            };
            let _ = response.send(status);
        }
        NetworkCommand::GetReachability { response } => {
            let nat_status = match swarm.behaviour().autonat.nat_status() {
                autonat::NatStatus::Public(_) => "public".to_string(),
                autonat::NatStatus::Private => "private".to_string(),
                autonat::NatStatus::Unknown => "unknown".to_string(),
            };
            let ipv4_listening = swarm.listeners().any(|a| {
                !a.iter()
                    .any(|p| p == libp2p::multiaddr::Protocol::P2pCircuit)
                    && a.iter()
                        .any(|p| matches!(p, libp2p::multiaddr::Protocol::Ip4(_)))
            });
            let ipv6_listening = swarm.listeners().any(|a| {
                !a.iter()
                    .any(|p| p == libp2p::multiaddr::Protocol::P2pCircuit)
                    && a.iter()
                        .any(|p| matches!(p, libp2p::multiaddr::Protocol::Ip6(_)))
            });
            let external_addresses =
                crate::network::address_hygiene::prioritize_and_bound_multiaddrs(
                    swarm.external_addresses().cloned().collect(),
                    crate::network::address_hygiene::MAX_PEER_ADDRESS_HINTS,
                    false,
                )
                .into_iter()
                .map(|a| a.to_string())
                .collect();
            let _ = response.send(crate::network::NetworkReachability {
                nat_status,
                ipv4_listening,
                ipv6_listening,
                external_addresses,
                relay_reservations: 0,
                ..Default::default()
            });
        }
        NetworkCommand::GetDhtMode { response } => {
            // Issue #43: Derive DHT mode from AutoNAT, with external address fallback
            // The Kademlia mode is set based on NAT detection:
            //   - Public NAT → Server mode = "full" DHT participation
            //   - Private NAT → Client mode = "partial" (relay-based)
            //   - Unknown → Check external addresses (proxy for reachability)
            let mode = match swarm.behaviour().autonat.nat_status() {
                autonat::NatStatus::Public(_) => "full".to_string(),
                autonat::NatStatus::Private => "partial".to_string(),
                autonat::NatStatus::Unknown => {
                    // Heuristic: If we have external addresses, we're likely reachable
                    // This provides faster feedback while AutoNAT continues probing
                    if swarm.external_addresses().next().is_some() {
                        "full".to_string()
                    } else if swarm.connected_peers().next().is_some() {
                        // Connected to peers, so network is functional even if mode unclear
                        "partial".to_string()
                    } else {
                        "unknown".to_string()
                    }
                }
            };
            let _ = response.send(mode);
        }
        NetworkCommand::DisconnectPeer { peer } => {
            let _ = swarm.disconnect_peer_id(peer);
        }
        NetworkCommand::DiscoverClosestPeers { target, response } => {
            let query_id = swarm.behaviour_mut().kademlia.get_closest_peers(target);
            pending.closest_peers.insert(query_id, response);
        }
        NetworkCommand::SetBannedPeers { response, .. } => {
            // This command is normally handled in the network loop (builder) because it
            // updates state that lives there. We still ACK here to keep the match exhaustive.
            let _ = response.send(());
        }
        NetworkCommand::PlacementAddressesBatch { response, .. }
        | NetworkCommand::ObservedPeerEndpointsBatch { response, .. } => {
            let _ = response.send(std::collections::HashMap::new());
        }
        NetworkCommand::UpdateActivePartners { response, .. } => {
            let _ = response.send(());
        }
        NetworkCommand::RecordPeerPoolStatus { .. } => {}
        NetworkCommand::GetPeerCapacityTiers { response } => {
            let _ = response.send(std::collections::HashMap::new());
        }
    }
}

/// Handle swarm events.
pub fn handle_swarm_event(
    swarm: &mut Swarm<BackditBehaviour>,
    event: SwarmEvent<BackditBehaviourEvent>,
    ctx: &mut EventHandlerContext<'_>,
) {
    let workers = ctx.workers.clone();
    match event {
        SwarmEvent::NewListenAddr { address, .. } => {
            if address
                .iter()
                .any(|p| p == libp2p::multiaddr::Protocol::P2pCircuit)
            {
                if ctx.nat_hysteresis.should_log_relay_circuit(&address) {
                    info!(circuit_addr = %address, "Advertising relay circuit address (reachable via relay)");
                } else {
                    debug!(circuit_addr = %address, "Suppressing duplicate/renewal relay circuit listen address log");
                }
            } else {
                info!("Listening on {}", address);
                // Publish global unicast listen addresses (e.g., global IPv6 on dual-stack VMs)
                // as candidates so AutoNAT v2 probes them independently of IPv4.
                if crate::network::address_hygiene::is_routable_external_addr(&address) {
                    swarm.behaviour_mut().candidate_injector.push(address);
                }
            }
        }
        SwarmEvent::ExpiredListenAddr { address, .. } => {
            if address
                .iter()
                .any(|p| p == libp2p::multiaddr::Protocol::P2pCircuit)
            {
                ctx.nat_hysteresis.clear_relay_circuit(&address);
            }
        }
        SwarmEvent::ExternalAddrConfirmed { address } => {
            if ctx
                .nat_hysteresis
                .should_log_external_addr_confirmed(&address)
            {
                info!(external_addr = %address, "External address confirmed");
                log_external_addresses(swarm, "external_addr_confirmed");
            } else {
                debug!(external_addr = %address, "External address re-confirmed (unchanged)");
            }
        }
        SwarmEvent::ExternalAddrExpired { address } => {
            // `ExternalAddrExpired` clears the swarm-side confirmation; drop our cached per-family
            // state too so a stale confirmation cannot keep a dead family marked reachable.
            ctx.nat_hysteresis.note_expired(&address);
            info!(external_addr = %address, "External address expired");
            log_external_addresses(swarm, "external_addr_expired");
        }
        SwarmEvent::Dialing {
            peer_id,
            connection_id,
        } => {
            // This is useful to diagnose repeated dial loops and simultaneous dial behaviour.
            // Note: peer_id may be None when dialing an address without /p2p/<peer>.
            tracing::trace!(peer_id = ?peer_id, connection_id = ?connection_id, event = "dialing", "Dialing");
        }
        SwarmEvent::ConnectionEstablished {
            peer_id,
            endpoint,
            connection_id,
            num_established,
            ..
        } => {
            // Always drop connections from banned peers.
            if ctx.banned_peers.contains(&peer_id) {
                debug!(
                    peer_id = %peer_id,
                    event = "banned_peer_disconnect",
                    "Disconnecting banned peer"
                );
                let _ = swarm.disconnect_peer_id(peer_id);
                return;
            }

            // Friends-only mode: immediately drop connections from non-friends, except explicitly
            // configured bootnodes (used strictly for Circuit Relay v2 signaling and hole punching).
            if ctx.network_mode == NetworkMode::FriendsOnly
                && !ctx.trusted_peers.contains(&peer_id)
                && !ctx.bootnode_peers.contains(&peer_id)
            {
                debug!(
                    peer_id = %peer_id,
                    event = "friends_only_disconnect",
                    "Friends-only mode: disconnecting non-friend peer"
                );
                let _ = swarm.disconnect_peer_id(peer_id);
                return;
            }

            if endpoint.is_dialer() {
                metrics::inc_dial_success();
            }

            debug!(
                peer_id = %peer_id,
                event = "peer_connected",
                endpoint = ?endpoint,
                connection_id = ?connection_id,
                num_established = num_established,
                "New peer connected"
            );
            // Defer Kademlia routing insertion until Identify completes and passes PoW +
            // build_hash_policy so unverified peers cannot occupy Kademlia / subnet slots.

            // Issue #1: Update last_seen timestamp on connection
            if let Some(db) = ctx.metadata_db {
                if let Ok(now) = crate::common::time::unix_timestamp() {
                    let db = Arc::clone(db);
                    let peer_bytes = peer_id.to_bytes();
                    // Offload DB I/O so we never block the swarm loop.
                    drop(workers.spawn_blocking(move || {
                        let _ = db.update_last_seen(&peer_bytes, now);

                        // Issue #11: Record online hour for retention credit tracking
                        if let Ok(Some(mut stats)) = db.get_peer(&peer_bytes) {
                            stats.record_online_hour(now);
                            let _ = db.put_peer(&peer_bytes, &stats);
                        }
                    }));
                } else {
                    warn!(peer_id = %peer_id, "Skipping last_seen update due to system clock error");
                }
            }
        }
        SwarmEvent::ConnectionClosed {
            peer_id,
            cause,
            connection_id,
            num_established,
            ..
        } => {
            if num_established == 0 {
                info!(
                    peer_id = %peer_id,
                    event = "peer_disconnected",
                    cause = ?cause,
                    connection_id = ?connection_id,
                    num_established = num_established,
                    "Peer disconnected"
                );
            } else {
                tracing::trace!(
                    peer_id = %peer_id,
                    event = "peer_auxiliary_connection_closed",
                    cause = ?cause,
                    connection_id = ?connection_id,
                    num_established = num_established,
                    "Peer auxiliary connection closed"
                );
            }

            if num_established == 0 {
                ctx.build_hash_state.remove_peer(&peer_id);
            }
        }
        SwarmEvent::IncomingConnectionError { error, .. } => {
            debug!(event = "incoming_connection_error", error = ?error, "Incoming connection error");
        }
        SwarmEvent::OutgoingConnectionError { peer_id, error, .. } => {
            if should_count_dial_failure(&error) {
                metrics::inc_dial_failure();
                debug!(event = "outgoing_connection_error", peer_id = ?peer_id, error = ?error, "Outgoing connection error");
            } else {
                tracing::trace!(event = "outgoing_connection_skipped", peer_id = ?peer_id, error = ?error, "Skipped local policy / benign condition dial error");
            }
        }
        SwarmEvent::Behaviour(BackditBehaviourEvent::Kademlia(event)) => {
            handle_kademlia_event(event, ctx.pending);
        }
        SwarmEvent::Behaviour(BackditBehaviourEvent::Identify(event)) => {
            handle_identify_event(swarm, event, ctx);
        }
        SwarmEvent::Behaviour(BackditBehaviourEvent::Autonat(event)) => {
            handle_autonat_event(swarm, event, ctx);
        }
        SwarmEvent::Behaviour(BackditBehaviourEvent::AutonatV2Client(event)) => {
            handle_autonat_v2_event(swarm, event, ctx);
        }
        SwarmEvent::Behaviour(BackditBehaviourEvent::Upnp(event)) => {
            handle_upnp_event(swarm, event, ctx);
        }
        SwarmEvent::Behaviour(BackditBehaviourEvent::Dcutr(event)) => match event.result {
            Ok(conn_id) => {
                info!(
                    peer_id = %event.remote_peer_id,
                    connection_id = ?conn_id,
                    "Direct connection upgrade through relay (DCUtR) succeeded"
                );
            }
            Err(error) => {
                warn!(
                    peer_id = %event.remote_peer_id,
                    error = ?error,
                    "Direct connection upgrade through relay (DCUtR) failed"
                );
            }
        },
        SwarmEvent::Behaviour(BackditBehaviourEvent::RelayClient(event)) => match event {
            relay::client::Event::ReservationReqAccepted {
                relay_peer_id,
                renewal,
                limit,
            } => {
                metrics::inc_relay_connection();
                info!(
                    relay_peer = %relay_peer_id,
                    renewal = renewal,
                    limit = ?limit,
                    "Circuit Relay v2 client reservation active"
                );
            }
            relay::client::Event::OutboundCircuitEstablished {
                relay_peer_id,
                limit,
            } => {
                metrics::inc_relay_connection();
                info!(relay_peer = %relay_peer_id, limit = ?limit, "Outbound Circuit Relay v2 circuit established");
            }
            relay::client::Event::InboundCircuitEstablished { src_peer_id, limit } => {
                metrics::inc_relay_connection();
                info!(src_peer = %src_peer_id, limit = ?limit, "Inbound Circuit Relay v2 circuit established");
            }
        },
        SwarmEvent::Behaviour(BackditBehaviourEvent::RelayServer(event)) => match event {
            relay::Event::ReservationReqAccepted {
                src_peer_id,
                renewed,
            } => {
                debug!(peer_id = %src_peer_id, renewed = renewed, "Accepted signaling relay reservation");
            }
            relay::Event::ReservationClosed { src_peer_id }
            | relay::Event::ReservationTimedOut { src_peer_id } => {
                tracing::trace!(peer_id = %src_peer_id, "Signaling relay reservation closed or timed out");
            }
            relay::Event::CircuitReqAccepted {
                src_peer_id,
                dst_peer_id,
            } => {
                debug!(src = %src_peer_id, dst = %dst_peer_id, "Accepted signaling circuit request");
            }
            relay::Event::CircuitClosed {
                src_peer_id,
                dst_peer_id,
                error,
            } => {
                debug!(src = %src_peer_id, dst = %dst_peer_id, error = ?error, "Signaling circuit closed");
            }
            _ => {}
        },
        _ => {}
    }
}
