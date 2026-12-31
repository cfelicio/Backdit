//! Proactive connection headroom management and idle non-partner pruning.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use libp2p::{PeerId, swarm::ConnectionId};

use crate::config::NetworkConfig;

/// Minimum idle duration before a non-partner connection may be pruned under headroom pressure.
pub const IDLE_PRUNE_GRACE: Duration = Duration::from_secs(30);
/// Minimum coexistence duration before a redundant extra connection to the same peer (such as an
/// AutoNAT dial-back socket or a superseded relayed circuit) is closed.
pub const REDUNDANT_CONN_GRACE: Duration = Duration::from_secs(30);
/// Maximum concurrent inbound connections allowed from any single public IPv4 `/24` or IPv6 `/48`.
pub const MAX_INBOUND_CONNECTIONS_PER_PUBLIC_SUBNET: usize = 4;
/// Maximum concurrent inbound connections allowed over `/p2p-circuit` relays combined.
pub const MAX_INBOUND_RELAY_CONNECTIONS: usize = 24;

/// Soft connection watermarks and passive discovery ceilings derived from `NetworkConfig`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Watermarks {
    pub incoming: usize,
    pub outgoing: usize,
    pub total: usize,
    pub discovery_cap: usize,
    pub grace: Duration,
}

impl Watermarks {
    pub fn from_network_config(config: &NetworkConfig) -> Self {
        Self {
            incoming: config.effective_soft_incoming_watermark(),
            outgoing: config.effective_soft_outgoing_watermark(),
            total: config.effective_soft_total_watermark(),
            discovery_cap: config.effective_soft_discovery_cap(),
            grace: IDLE_PRUNE_GRACE,
        }
    }
}

/// Returns true if passive Kademlia random-walk dialing is permitted below the soft discovery cap.
pub fn should_run_passive_discovery(connected_peers: usize, config: &NetworkConfig) -> bool {
    connected_peers < config.effective_soft_discovery_cap()
}

/// Live cohort affinity and soft-watermark headroom counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HeadroomTelemetry {
    pub connections_in: usize,
    pub connections_out: usize,
    pub connections_total: usize,
    pub sticky_partners_connected: usize,
    pub sticky_partners_total: usize,
    pub soft_watermark_in: usize,
    pub soft_watermark_out: usize,
    pub soft_watermark_total: usize,
}

#[derive(Clone, Copy, Debug)]
struct ConnMeta {
    peer: PeerId,
    is_inbound: bool,
    is_relayed: bool,
    established_at: Instant,
}

/// Tracks active peer connections, idle activity timestamps, and protected bilateral partners.
#[derive(Default)]
pub(crate) struct ConnectionHeadroom {
    connections: HashMap<ConnectionId, ConnMeta>,
    closing_conns: HashSet<ConnectionId>,
    peer_conns: HashMap<PeerId, HashSet<ConnectionId>>,
    peer_last_active: HashMap<PeerId, Instant>,
    incoming_count: usize,
    outgoing_count: usize,
    active_partners: HashSet<PeerId>,
    relay_peers: HashSet<PeerId>,
    is_private_nat: bool,
}

impl ConnectionHeadroom {
    #[cfg(test)]
    pub fn on_established(
        &mut self,
        peer: PeerId,
        conn_id: ConnectionId,
        is_inbound: bool,
        now: Instant,
    ) {
        self.on_established_with_relay(peer, conn_id, is_inbound, false, now);
    }

    pub fn on_established_with_relay(
        &mut self,
        peer: PeerId,
        conn_id: ConnectionId,
        is_inbound: bool,
        is_relayed: bool,
        now: Instant,
    ) {
        if self.connections.contains_key(&conn_id) {
            return;
        }
        self.connections.insert(
            conn_id,
            ConnMeta {
                peer,
                is_inbound,
                is_relayed,
                established_at: now,
            },
        );
        self.peer_conns.entry(peer).or_default().insert(conn_id);
        self.peer_last_active.entry(peer).or_insert(now);
        if is_inbound {
            self.incoming_count = self.incoming_count.saturating_add(1);
        } else {
            self.outgoing_count = self.outgoing_count.saturating_add(1);
        }
    }

    pub fn on_closed(&mut self, conn_id: ConnectionId) {
        self.closing_conns.remove(&conn_id);
        let Some(meta) = self.connections.remove(&conn_id) else {
            return;
        };
        if meta.is_inbound {
            self.incoming_count = self.incoming_count.saturating_sub(1);
        } else {
            self.outgoing_count = self.outgoing_count.saturating_sub(1);
        }
        if let Some(set) = self.peer_conns.get_mut(&meta.peer) {
            set.remove(&conn_id);
            if set.is_empty() {
                self.peer_conns.remove(&meta.peer);
                self.peer_last_active.remove(&meta.peer);
            }
        }
    }

    /// Marks a redundant connection as already closing so periodic headroom sweeps do not
    /// repeatedly call `Swarm::close_connection` for the same `ConnectionId` every 5 seconds.
    pub fn mark_closing(&mut self, conn_id: ConnectionId) {
        if self.connections.contains_key(&conn_id) {
            self.closing_conns.insert(conn_id);
        }
    }

    pub fn touch(&mut self, peer: PeerId, now: Instant) {
        if self.peer_conns.contains_key(&peer) {
            self.peer_last_active.insert(peer, now);
        }
    }

    pub fn set_active_partners(&mut self, partners: HashSet<PeerId>) {
        self.active_partners = partners;
    }

    pub fn set_nat_private(&mut self, is_private: bool) {
        self.is_private_nat = is_private;
    }

    pub fn add_relay_reservation(&mut self, peer: PeerId) {
        self.relay_peers.insert(peer);
    }

    pub fn remove_relay_reservation(&mut self, peer: &PeerId) {
        self.relay_peers.remove(peer);
    }

    pub fn relay_reservation_count(&self) -> usize {
        self.relay_peers.len()
    }

    pub fn total_count(&self) -> usize {
        self.connections.len()
    }

    pub fn telemetry(&self, watermarks: &Watermarks) -> HeadroomTelemetry {
        HeadroomTelemetry {
            connections_in: self.incoming_count,
            connections_out: self.outgoing_count,
            connections_total: self.total_count(),
            sticky_partners_connected: self
                .active_partners
                .iter()
                .filter(|peer| self.peer_conns.contains_key(*peer))
                .count(),
            sticky_partners_total: self.active_partners.len(),
            soft_watermark_in: watermarks.incoming,
            soft_watermark_out: watermarks.outgoing,
            soft_watermark_total: watermarks.total,
        }
    }

    pub fn is_protected(
        &self,
        peer: &PeerId,
        trusted: &HashSet<PeerId>,
        bootnodes: &HashSet<PeerId>,
    ) -> bool {
        self.active_partners.contains(peer)
            || trusted.contains(peer)
            || bootnodes.contains(peer)
            || (self.is_private_nat && self.relay_peers.contains(peer))
    }

    pub fn exceeds_watermarks(&self, watermarks: &Watermarks) -> bool {
        self.incoming_count > watermarks.incoming
            || self.outgoing_count > watermarks.outgoing
            || self.total_count() > watermarks.total
    }

    /// Selects the stalest idle non-protected peers to disconnect so incoming, outgoing, and total
    /// established connection counts fall back to `<= watermarks`.
    pub fn select_eviction_candidates(
        &self,
        now: Instant,
        watermarks: &Watermarks,
        trusted: &HashSet<PeerId>,
        bootnodes: &HashSet<PeerId>,
        is_peer_busy: impl Fn(PeerId) -> bool,
    ) -> Vec<PeerId> {
        if !self.exceeds_watermarks(watermarks) {
            return Vec::new();
        }

        let mut cur_in = self.incoming_count;
        let mut cur_out = self.outgoing_count;
        let mut cur_total = self.total_count();

        let mut candidates: Vec<(PeerId, Instant, usize, usize)> = Vec::new();
        for (peer, conn_ids) in &self.peer_conns {
            if self.is_protected(peer, trusted, bootnodes) || is_peer_busy(*peer) {
                continue;
            }
            let Some(&last_active) = self.peer_last_active.get(peer) else {
                continue;
            };
            if now.saturating_duration_since(last_active) < watermarks.grace {
                continue;
            }
            let mut peer_in = 0usize;
            let mut peer_out = 0usize;
            for cid in conn_ids {
                if let Some(meta) = self.connections.get(cid) {
                    if meta.is_inbound {
                        peer_in += 1;
                    } else {
                        peer_out += 1;
                    }
                }
            }
            candidates.push((*peer, last_active, peer_in, peer_out));
        }

        // Evict stalest idle non-partners first.
        candidates.sort_by(|a, b| {
            a.1.cmp(&b.1)
                .then_with(|| a.0.to_bytes().cmp(&b.0.to_bytes()))
        });

        let mut evict = Vec::new();
        let mut chosen = HashSet::new();
        while cur_in > watermarks.incoming
            || cur_out > watermarks.outgoing
            || cur_total > watermarks.total
        {
            let next = candidates.iter().find(|(peer, _, p_in, p_out)| {
                if chosen.contains(peer) {
                    return false;
                }
                (cur_in > watermarks.incoming && *p_in > 0)
                    || (cur_out > watermarks.outgoing && *p_out > 0)
                    || (cur_total > watermarks.total && (*p_in + *p_out) > 0)
            });
            let Some((peer, _, p_in, p_out)) = next.copied() else {
                break;
            };
            chosen.insert(peer);
            evict.push(peer);
            cur_in = cur_in.saturating_sub(p_in);
            cur_out = cur_out.saturating_sub(p_out);
            cur_total = cur_total.saturating_sub(p_in + p_out);
        }

        evict
    }

    /// Selects redundant extra connections to peers that already have a primary connection,
    /// keeping the oldest direct connection (preferring direct over relayed) and closing extras
    /// once both connections have coexisted for at least `grace` and the peer has no active
    /// placement flight.
    ///
    /// This prevents AutoNAT dial-back sockets, simultaneous-dial duplicates, and superseded
    /// Circuit Relay connections from accumulating toward `max_established_per_peer` while
    /// keeping the primary connection alive without `KeepAliveTimeout` churn.
    pub fn select_redundant_connections(
        &self,
        now: Instant,
        grace: Duration,
        is_peer_busy: impl Fn(PeerId) -> bool,
    ) -> Vec<(PeerId, ConnectionId)> {
        let mut redundant = Vec::new();
        for (peer, conn_ids) in &self.peer_conns {
            if conn_ids.len() <= 1 || is_peer_busy(*peer) {
                continue;
            }
            let mut conns: Vec<(ConnectionId, ConnMeta)> = conn_ids
                .iter()
                .filter(|cid| !self.closing_conns.contains(cid))
                .filter_map(|cid| self.connections.get(cid).map(|meta| (*cid, *meta)))
                .collect();
            if conns.len() <= 1 {
                continue;
            }
            // Prefer keeping the oldest direct connection as primary; relayed connections sort
            // after direct ones so DCUtR upgrades cleanly drop the superseded relay circuit.
            conns.sort_by(|(cid_a, a), (cid_b, b)| {
                a.is_relayed
                    .cmp(&b.is_relayed)
                    .then_with(|| a.established_at.cmp(&b.established_at))
                    .then_with(|| cid_a.cmp(cid_b))
            });
            let is_active_relay = self.relay_peers.contains(peer);
            let primary_established = conns[0].1.established_at;
            for (cid, meta) in conns.into_iter().skip(1) {
                // Never prune a direct connection to a peer currently holding our Circuit Relay v2
                // reservation; the reservation may live on any direct connection to that relay.
                if is_active_relay && !meta.is_relayed {
                    continue;
                }
                let settled_since = primary_established.max(meta.established_at);
                if now.saturating_duration_since(settled_since) >= grace {
                    redundant.push((*peer, cid));
                }
            }
        }
        redundant
    }
}

/// Enforces per-subnet and relay-wide concurrent inbound connection ceilings.
#[derive(Default)]
pub(crate) struct InboundConnectionSubnetGuard {
    connections: HashMap<ConnectionId, crate::network::address_hygiene::SubnetPrefix>,
    counts: HashMap<crate::network::address_hygiene::SubnetPrefix, usize>,
}

impl InboundConnectionSubnetGuard {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn admit_or_reject(
        &mut self,
        peer: PeerId,
        conn_id: ConnectionId,
        endpoint: &libp2p::core::ConnectedPoint,
        trusted_peers: &HashSet<PeerId>,
        bootnode_peers: &HashSet<PeerId>,
        allow_local_addrs: bool,
        allow_auto_loopback: bool,
    ) -> Result<(), crate::network::address_hygiene::SubnetPrefix> {
        use crate::network::address_hygiene::{
            SubnetPrefix, classify_observed_subnet, is_loopback_multiaddr,
        };

        if !endpoint.is_listener()
            || trusted_peers.contains(&peer)
            || bootnode_peers.contains(&peer)
            || self.connections.contains_key(&conn_id)
        {
            return Ok(());
        }

        let remote_addr = endpoint.get_remote_address();
        let is_relayed = endpoint.is_relayed()
            || remote_addr
                .iter()
                .any(|p| matches!(p, libp2p::multiaddr::Protocol::P2pCircuit));
        let prefix = if is_relayed {
            SubnetPrefix::Relayed
        } else {
            let Some(prefix) = classify_observed_subnet(remote_addr) else {
                return Ok(());
            };
            prefix
        };
        let cap = match prefix {
            SubnetPrefix::V4(_) | SubnetPrefix::V6(_) => {
                if !prefix.is_public_subnet()
                    && (allow_local_addrs
                        || (allow_auto_loopback && is_loopback_multiaddr(remote_addr)))
                {
                    return Ok(());
                }
                MAX_INBOUND_CONNECTIONS_PER_PUBLIC_SUBNET
            }
            SubnetPrefix::Relayed => MAX_INBOUND_RELAY_CONNECTIONS,
        };
        let count = self.counts.get(&prefix).copied().unwrap_or(0);
        if count >= cap {
            return Err(prefix);
        }
        self.connections.insert(conn_id, prefix);
        self.counts.insert(prefix, count + 1);
        Ok(())
    }

    pub(crate) fn on_closed(&mut self, conn_id: ConnectionId) {
        let Some(prefix) = self.connections.remove(&conn_id) else {
            return;
        };
        let remove = if let Some(count) = self.counts.get_mut(&prefix) {
            *count = count.saturating_sub(1);
            *count == 0
        } else {
            false
        };
        if remove {
            self.counts.remove(&prefix);
        }
    }

    #[cfg(test)]
    pub(crate) fn count_for(&self, prefix: crate::network::address_hygiene::SubnetPrefix) -> usize {
        self.counts.get(&prefix).copied().unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::NetworkProfile;

    #[test]
    fn watermarks_and_soft_discovery_cap_match_profiles() {
        let desktop = NetworkConfig::default();
        let w = Watermarks::from_network_config(&desktop);
        assert_eq!(
            (w.incoming, w.outgoing, w.total, w.discovery_cap),
            (72, 72, 144, 48)
        );
        assert_eq!(w.grace, Duration::from_secs(30));
        assert!(should_run_passive_discovery(47, &desktop));
        assert!(!should_run_passive_discovery(48, &desktop));

        let bootstrap = NetworkConfig {
            profile: NetworkProfile::Bootstrap,
            ..NetworkConfig::default()
        };
        let bw = Watermarks::from_network_config(&bootstrap);
        assert_eq!(
            (bw.incoming, bw.outgoing, bw.total, bw.discovery_cap),
            (768, 192, 960, 128)
        );
    }

    #[test]
    fn pruner_protects_partners_busy_peers_and_fresh_connections() {
        let mut headroom = ConnectionHeadroom::default();
        let t0 = Instant::now();
        let t_old = t0;
        let t_mid = t0 + Duration::from_secs(10);
        let t_now = t0 + Duration::from_secs(40);

        let partner = PeerId::random();
        let friend = PeerId::random();
        let bootnode = PeerId::random();
        let busy = PeerId::random();
        let young = PeerId::random();
        let stale_1 = PeerId::random();
        let stale_2 = PeerId::random();

        let mut next_cid = 1usize;
        let mut add = |h: &mut ConnectionHeadroom, p: PeerId, inbound: bool, ts: Instant| {
            let cid = ConnectionId::new_unchecked(next_cid);
            next_cid += 1;
            h.on_established(p, cid, inbound, ts);
        };

        headroom.set_active_partners([partner].into_iter().collect());
        let trusted: HashSet<PeerId> = [friend].into_iter().collect();
        let bootnodes: HashSet<PeerId> = [bootnode].into_iter().collect();

        // All stale except `young`.
        add(&mut headroom, partner, true, t_old);
        add(&mut headroom, friend, true, t_old);
        add(&mut headroom, bootnode, false, t_old);
        add(&mut headroom, busy, true, t_old);
        add(&mut headroom, stale_1, true, t_old);
        add(&mut headroom, stale_2, true, t_mid);
        add(&mut headroom, young, true, t_now - Duration::from_secs(15));

        let watermarks = Watermarks {
            incoming: 4,
            outgoing: 4,
            total: 5,
            discovery_cap: 4,
            grace: IDLE_PRUNE_GRACE,
        };
        // Incoming = 6 (> 4), Total = 7 (> 5). Need to evict 2 inbound idle non-protected peers.
        let evicted =
            headroom.select_eviction_candidates(t_now, &watermarks, &trusted, &bootnodes, |p| {
                p == busy
            });
        assert_eq!(evicted, vec![stale_1, stale_2]);
    }

    #[test]
    fn redundant_connection_pruner_keeps_primary_direct_and_prunes_settled_extras() {
        let mut headroom = ConnectionHeadroom::default();
        let t0 = Instant::now();
        let peer_autonat = PeerId::random();
        let peer_dcutr = PeerId::random();
        let peer_busy = PeerId::random();

        let cid_primary = ConnectionId::new_unchecked(1);
        let cid_dialback = ConnectionId::new_unchecked(2);
        let cid_relayed = ConnectionId::new_unchecked(3);
        let cid_direct_upgrade = ConnectionId::new_unchecked(4);
        let cid_busy_1 = ConnectionId::new_unchecked(5);
        let cid_busy_2 = ConnectionId::new_unchecked(6);

        // AutoNAT dial-back arrives 10s after primary outbound connection.
        headroom.on_established_with_relay(peer_autonat, cid_primary, false, false, t0);
        headroom.on_established_with_relay(
            peer_autonat,
            cid_dialback,
            true,
            false,
            t0 + Duration::from_secs(10),
        );

        // DCUtR direct upgrade arrives 10s after an older relayed connection.
        headroom.on_established_with_relay(peer_dcutr, cid_relayed, false, true, t0);
        headroom.on_established_with_relay(
            peer_dcutr,
            cid_direct_upgrade,
            false,
            false,
            t0 + Duration::from_secs(10),
        );

        // Busy peer with duplicate connections must be skipped while active.
        headroom.on_established_with_relay(peer_busy, cid_busy_1, false, false, t0);
        headroom.on_established_with_relay(
            peer_busy,
            cid_busy_2,
            true,
            false,
            t0 + Duration::from_secs(10),
        );

        // Before 30s coexistence grace elapses (t0 + 35s -> only 25s coexistence), prune nothing.
        let too_early = headroom.select_redundant_connections(
            t0 + Duration::from_secs(35),
            REDUNDANT_CONN_GRACE,
            |p| p == peer_busy,
        );
        assert!(too_early.is_empty());

        // After 30s coexistence grace (t0 + 40s), prune the AutoNAT dial-back and superseded
        // relayed circuit, while keeping cid_primary, cid_direct_upgrade, and peer_busy intact.
        let mut pruned = headroom.select_redundant_connections(
            t0 + Duration::from_secs(40),
            REDUNDANT_CONN_GRACE,
            |p| p == peer_busy,
        );
        pruned.sort_by_key(|(_, cid)| *cid);
        assert_eq!(
            pruned,
            vec![(peer_autonat, cid_dialback), (peer_dcutr, cid_relayed)]
        );

        // Once marked closing, repeated 5s sweeps must NOT re-select the same ConnectionIds.
        for (_, cid) in &pruned {
            headroom.mark_closing(*cid);
        }
        assert!(
            headroom
                .select_redundant_connections(
                    t0 + Duration::from_secs(45),
                    REDUNDANT_CONN_GRACE,
                    |p| p == peer_busy,
                )
                .is_empty()
        );

        // Closing removes the tracked state cleanly.
        for (_, cid) in &pruned {
            headroom.on_closed(*cid);
        }
        assert!(!headroom.closing_conns.contains(&cid_dialback));
        assert!(!headroom.closing_conns.contains(&cid_relayed));

        // Active relay reservation peers must never have their direct connections pruned,
        // while superseded relayed connections to that peer may still be pruned.
        let relay_peer = PeerId::random();
        let cid_relay_direct_1 = ConnectionId::new_unchecked(10);
        let cid_relay_direct_2 = ConnectionId::new_unchecked(11);
        let cid_relay_relayed = ConnectionId::new_unchecked(12);
        headroom.add_relay_reservation(relay_peer);
        headroom.on_established_with_relay(relay_peer, cid_relay_direct_1, false, false, t0);
        headroom.on_established_with_relay(
            relay_peer,
            cid_relay_direct_2,
            false,
            false,
            t0 + Duration::from_secs(5),
        );
        headroom.on_established_with_relay(
            relay_peer,
            cid_relay_relayed,
            false,
            true,
            t0 + Duration::from_secs(5),
        );
        let relay_pruned = headroom.select_redundant_connections(
            t0 + Duration::from_secs(45),
            REDUNDANT_CONN_GRACE,
            |p| p == peer_busy,
        );
        assert_eq!(relay_pruned, vec![(relay_peer, cid_relay_relayed)]);
    }

    #[test]
    fn inbound_connection_subnet_guard_caps_public_relay_and_exempts_friends_bootnodes_loopback() {
        use crate::network::address_hygiene::SubnetPrefix;
        use libp2p::core::{ConnectedPoint, Endpoint, transport::PortUse};

        let mut guard = InboundConnectionSubnetGuard::default();
        let trusted: HashSet<PeerId> = [PeerId::random()].into_iter().collect();
        let bootnodes: HashSet<PeerId> = [PeerId::random()].into_iter().collect();
        let friend = *trusted.iter().next().unwrap();
        let bootnode = *bootnodes.iter().next().unwrap();
        let local_listen: libp2p::Multiaddr = "/ip4/127.0.0.1/tcp/9010".parse().unwrap();

        let inbound = |remote: &libp2p::Multiaddr| ConnectedPoint::Listener {
            local_addr: local_listen.clone(),
            send_back_addr: remote.clone(),
        };
        let outbound = |remote: &libp2p::Multiaddr| ConnectedPoint::Dialer {
            address: remote.clone(),
            role_override: Endpoint::Dialer,
            port_use: PortUse::Reuse,
        };

        let mut next_cid = 1usize;
        let mut next_id = || {
            let cid = ConnectionId::new_unchecked(next_cid);
            next_cid += 1;
            cid
        };

        // 4 inbound connections from the same public /24 succeed; 5th is rejected.
        let v4_prefix = SubnetPrefix::V4([203, 0, 113]);
        let mut v4_cids = Vec::new();
        for host_octet in 1u8..=4 {
            let cid = next_id();
            let addr: libp2p::Multiaddr = format!("/ip4/203.0.113.{host_octet}/tcp/9010")
                .parse()
                .unwrap();
            assert!(
                guard
                    .admit_or_reject(
                        PeerId::random(),
                        cid,
                        &inbound(&addr),
                        &trusted,
                        &bootnodes,
                        false,
                        false,
                    )
                    .is_ok()
            );
            v4_cids.push(cid);
        }
        assert_eq!(guard.count_for(v4_prefix), 4);
        let addr_5: libp2p::Multiaddr = "/ip4/203.0.113.5/tcp/9010".parse().unwrap();
        assert_eq!(
            guard.admit_or_reject(
                PeerId::random(),
                next_id(),
                &inbound(&addr_5),
                &trusted,
                &bootnodes,
                false,
                false,
            ),
            Err(v4_prefix)
        );

        // Friends and bootnodes bypass the public /24 cap cleanly.
        assert!(
            guard
                .admit_or_reject(
                    friend,
                    next_id(),
                    &inbound(&addr_5),
                    &trusted,
                    &bootnodes,
                    false,
                    false,
                )
                .is_ok()
        );
        assert!(
            guard
                .admit_or_reject(
                    bootnode,
                    next_id(),
                    &inbound(&addr_5),
                    &trusted,
                    &bootnodes,
                    false,
                    false,
                )
                .is_ok()
        );

        // Outbound connections are never blocked by the inbound per-subnet cap.
        assert!(
            guard
                .admit_or_reject(
                    PeerId::random(),
                    next_id(),
                    &outbound(&addr_5),
                    &trusted,
                    &bootnodes,
                    false,
                    false,
                )
                .is_ok()
        );

        // Closing one inbound connection frees a slot.
        guard.on_closed(v4_cids[0]);
        assert_eq!(guard.count_for(v4_prefix), 3);
        assert!(
            guard
                .admit_or_reject(
                    PeerId::random(),
                    next_id(),
                    &inbound(&addr_5),
                    &trusted,
                    &bootnodes,
                    false,
                    false,
                )
                .is_ok()
        );

        // IPv6 /48 cap (4 concurrent inbound).
        let v6_prefix = SubnetPrefix::V6([0x20, 0x01, 0x0d, 0xb8, 0xab, 0xcd]);
        for i in 1u8..=4 {
            let addr: libp2p::Multiaddr =
                format!("/ip6/2001:db8:abcd::{i}/tcp/9010").parse().unwrap();
            assert!(
                guard
                    .admit_or_reject(
                        PeerId::random(),
                        next_id(),
                        &inbound(&addr),
                        &trusted,
                        &bootnodes,
                        false,
                        false,
                    )
                    .is_ok()
            );
        }
        let v6_5: libp2p::Multiaddr = "/ip6/2001:db8:abcd::5/tcp/9010".parse().unwrap();
        assert_eq!(
            guard.admit_or_reject(
                PeerId::random(),
                next_id(),
                &inbound(&v6_5),
                &trusted,
                &bootnodes,
                false,
                false,
            ),
            Err(v6_prefix)
        );

        // Real libp2p-relay 0.22.0 inbound Listener layout (`local_addr` carries `/p2p-circuit`,
        // `send_back_addr` is bare `/p2p/<src_peer>`) caps at MAX_INBOUND_RELAY_CONNECTIONS (24).
        let relay_peer = PeerId::random();
        let circuit_local: libp2p::Multiaddr =
            format!("/ip4/198.51.100.1/udp/9010/quic-v1/p2p/{relay_peer}/p2p-circuit")
                .parse()
                .unwrap();
        for _ in 0..MAX_INBOUND_RELAY_CONNECTIONS {
            let src_peer = PeerId::random();
            let ep = ConnectedPoint::Listener {
                local_addr: circuit_local.clone(),
                send_back_addr: format!("/p2p/{src_peer}").parse().unwrap(),
            };
            assert!(
                guard
                    .admit_or_reject(src_peer, next_id(), &ep, &trusted, &bootnodes, false, false)
                    .is_ok()
            );
        }
        assert_eq!(
            guard.count_for(SubnetPrefix::Relayed),
            MAX_INBOUND_RELAY_CONNECTIONS
        );
        let extra_peer = PeerId::random();
        let extra_ep = ConnectedPoint::Listener {
            local_addr: format!("/ip4/198.51.100.2/udp/9010/quic-v1/p2p/{relay_peer}/p2p-circuit")
                .parse()
                .unwrap(),
            send_back_addr: format!("/p2p/{extra_peer}").parse().unwrap(),
        };
        assert_eq!(
            guard.admit_or_reject(
                extra_peer,
                next_id(),
                &extra_ep,
                &trusted,
                &bootnodes,
                false,
                false,
            ),
            Err(SubnetPrefix::Relayed)
        );

        // Loopback/private addresses bypass cleanly when allow_local_addrs = true (or allow_auto_loopback = true).
        let loopback: libp2p::Multiaddr = "/ip4/127.0.0.1/tcp/9010".parse().unwrap();
        for _ in 0..10 {
            assert!(
                guard
                    .admit_or_reject(
                        PeerId::random(),
                        next_id(),
                        &inbound(&loopback),
                        &trusted,
                        &bootnodes,
                        true,
                        false,
                    )
                    .is_ok()
            );
        }
    }
}
