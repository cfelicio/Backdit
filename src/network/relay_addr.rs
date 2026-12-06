//! Circuit Relay v2 client helpers: which connected peers can act as relays, and how to build the
//! `listen_on` multiaddr for a reservation.
//!
//! `libp2p::relay::client::Transport::listen_on` rejects a bare `/p2p/<relay>/p2p-circuit` with
//! `Error::MissingRelayAddr`: the address must start with the relay's own dialable transport
//! address, i.e. `/ip4/<ip>/udp/9010/quic-v1/p2p/<relay>/p2p-circuit`.

use std::collections::HashMap;
use std::time::Instant;

use libp2p::{Multiaddr, PeerId, identify, multiaddr::Protocol, relay};

use super::address_hygiene::{is_dialable_addr_with_policy, is_routable_external_addr};
use super::ip_family::{IpFamilyGate, dial_family};

const MAX_TRACKED_RELAYS: usize = 256;
const MAX_ADDRS_PER_RELAY: usize = 16;

#[derive(Default)]
struct RelayInfo {
    /// Identify advertised `/libp2p/circuit/relay/0.2.0/hop`.
    hop_capable: bool,
    /// Relay's advertised listen addresses (dialable, non-relayed).
    listen_addrs: Vec<Multiaddr>,
    /// Remote addresses of live direct connections we dialed (inbound ephemeral ports excluded).
    dialed_addrs: Vec<Multiaddr>,
}

/// Directory of connected peers that may serve as relays.
#[derive(Default)]
pub struct RelayDirectory {
    peers: HashMap<PeerId, RelayInfo>,
}

fn is_relayed(addr: &Multiaddr) -> bool {
    addr.iter().any(|p| p == Protocol::P2pCircuit)
}

/// Extract the relay `PeerId` immediately preceding `/p2p-circuit` in a circuit multiaddr.
pub fn relay_peer_id(addr: &Multiaddr) -> Option<PeerId> {
    let mut prev_p2p: Option<PeerId> = None;
    for proto in addr.iter() {
        match proto {
            Protocol::P2p(peer) => prev_p2p = Some(peer),
            Protocol::P2pCircuit => return prev_p2p,
            _ => {}
        }
    }
    None
}

/// Rank a relay/circuit transport address: literal-IP QUIC (0) < literal-IP TCP (1) <
/// DNS QUIC (2) < DNS TCP (3).
pub fn circuit_addr_rank(addr: &Multiaddr) -> u8 {
    let mut is_dns = false;
    let mut is_quic = false;
    for proto in addr.iter() {
        match proto {
            Protocol::P2pCircuit => break,
            Protocol::Dns(_) | Protocol::Dns4(_) | Protocol::Dns6(_) | Protocol::Dnsaddr(_) => {
                is_dns = true;
            }
            Protocol::Quic | Protocol::QuicV1 => is_quic = true,
            _ => {}
        }
    }
    match (is_dns, is_quic) {
        (false, true) => 0,
        (false, false) => 1,
        (true, true) => 2,
        (true, false) => 3,
    }
}

/// Deduplicate `/p2p-circuit` addresses to at most **1 canonical address per relay `PeerId`**.
///
/// Non-circuit addresses are preserved in order. For each relay `PeerId`, addresses whose relay
/// hop belongs to a locally unreachable/suppressed IP family are skipped when a reachable variant
/// exists, and the best-ranked transport (literal-IP QUIC > literal-IP TCP > DNS QUIC > DNS TCP)
/// is kept so Swarm never advertises or dials 5 parallel circuits through the same relay.
pub fn deduplicate_circuit_addrs(
    addrs: impl IntoIterator<Item = Multiaddr>,
    gate: &IpFamilyGate,
    now: Instant,
) -> Vec<Multiaddr> {
    let mut direct = Vec::new();
    let mut best_per_relay: HashMap<PeerId, (bool, u8, Multiaddr)> = HashMap::new();
    let mut relay_order: Vec<PeerId> = Vec::new();
    let mut anonymous_circuit: Option<(bool, u8, Multiaddr)> = None;

    for addr in addrs {
        if !is_relayed(&addr) {
            direct.push(addr);
            continue;
        }
        let family_ok =
            gate.allows_addr(&addr, now) && dial_family(&addr).is_none_or(|f| gate.allows(f, now));
        let rank = circuit_addr_rank(&addr);
        if let Some(relay_id) = relay_peer_id(&addr) {
            match best_per_relay.entry(relay_id) {
                std::collections::hash_map::Entry::Vacant(slot) => {
                    relay_order.push(relay_id);
                    slot.insert((family_ok, rank, addr));
                }
                std::collections::hash_map::Entry::Occupied(mut slot) => {
                    let (cur_ok, cur_rank, _) = *slot.get();
                    if (family_ok && !cur_ok) || (family_ok == cur_ok && rank < cur_rank) {
                        slot.insert((family_ok, rank, addr));
                    }
                }
            }
        } else {
            let replace = anonymous_circuit
                .as_ref()
                .is_none_or(|(cur_ok, cur_rank, _)| {
                    (family_ok && !cur_ok) || (family_ok == *cur_ok && rank < *cur_rank)
                });
            if replace {
                anonymous_circuit = Some((family_ok, rank, addr));
            }
        }
    }

    for relay_id in relay_order {
        if let Some((family_ok, _, addr)) = best_per_relay.remove(&relay_id)
            && family_ok
        {
            direct.push(addr);
        }
    }
    if let Some((family_ok, _, addr)) = anonymous_circuit
        && family_ok
    {
        direct.push(addr);
    }
    direct
}

/// Remove trailing `/p2p/<id>` so exactly one is appended when building circuit addresses.
fn strip_p2p_suffix(mut addr: Multiaddr) -> Multiaddr {
    while matches!(addr.iter().last(), Some(Protocol::P2p(_))) {
        addr.pop();
    }
    addr
}

impl RelayDirectory {
    pub fn note_identify(&mut self, peer: PeerId, info: &identify::Info) {
        if self.peers.len() >= MAX_TRACKED_RELAYS && !self.peers.contains_key(&peer) {
            return;
        }
        let entry = self.peers.entry(peer).or_default();
        entry.hop_capable = info
            .protocols
            .iter()
            .any(|p| p.as_ref() == relay::HOP_PROTOCOL_NAME.as_ref());
        entry.listen_addrs = info
            .listen_addrs
            .iter()
            .filter(|a| !is_relayed(a))
            .take(MAX_ADDRS_PER_RELAY)
            .cloned()
            .collect();
    }

    /// Record a live connection endpoint. Only addresses *we dialed* are dialable by definition.
    pub fn note_connection(&mut self, peer: PeerId, remote: &Multiaddr, we_dialed: bool) {
        if !we_dialed || is_relayed(remote) {
            return;
        }
        if self.peers.len() >= MAX_TRACKED_RELAYS && !self.peers.contains_key(&peer) {
            return;
        }
        let entry = self.peers.entry(peer).or_default();
        let addr = strip_p2p_suffix(remote.clone());
        if !entry.dialed_addrs.contains(&addr) && entry.dialed_addrs.len() < MAX_ADDRS_PER_RELAY {
            entry.dialed_addrs.push(addr);
        }
    }

    pub fn forget(&mut self, peer: &PeerId) {
        self.peers.remove(peer);
    }

    pub fn is_hop_capable(&self, peer: &PeerId) -> bool {
        self.peers.get(peer).is_some_and(|i| i.hop_capable)
    }

    /// Build `<relay transport addr>/p2p/<relay>/p2p-circuit` for `relay_peer`.
    ///
    /// Preference: literal-IP QUIC, then literal-IP TCP, then `/dns*` as a last resort (the
    /// reservation reuses the already-open connection, so the address chiefly has to be non-empty
    /// and well-formed). Families the local host cannot route are skipped.
    pub fn circuit_listen_addr(
        &self,
        relay_peer: PeerId,
        gate: &IpFamilyGate,
        allow_local: bool,
        now: Instant,
    ) -> Option<Multiaddr> {
        let info = self.peers.get(&relay_peer)?;
        if !info.hop_capable {
            return None;
        }
        let mut best: Option<(u8, Multiaddr)> = None;
        // Advertised addresses come first so that a `/dns/`-dialed bootnode still resolves to a
        // literal IP; connection endpoints break ties.
        for addr in info.listen_addrs.iter().chain(&info.dialed_addrs) {
            let addr = strip_p2p_suffix(addr.clone());
            let is_dns = addr
                .iter()
                .any(|p| matches!(p, Protocol::Dns(_) | Protocol::Dns4(_) | Protocol::Dns6(_)));
            let usable = if allow_local {
                is_dialable_addr_with_policy(&addr, true)
            } else {
                is_routable_external_addr(&addr)
            };
            if !usable || !gate.allows_addr(&addr, now) {
                continue;
            }
            if dial_family(&addr).is_some_and(|f| !gate.allows(f, now)) {
                continue;
            }
            let quic = addr.iter().any(|p| p == Protocol::QuicV1);
            let rank = match (is_dns, quic) {
                (false, true) => 0,
                (false, false) => 1,
                (true, true) => 2,
                (true, false) => 3,
            };
            if best.as_ref().is_none_or(|(r, _)| rank < *r) {
                best = Some((rank, addr));
            }
        }
        best.map(|(_, addr)| {
            addr.with(Protocol::P2p(relay_peer))
                .with(Protocol::P2pCircuit)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use libp2p::{StreamProtocol, identity::Keypair};

    fn info(keypair: &Keypair, hop: bool, listen: &[&str]) -> identify::Info {
        let mut protocols = vec![StreamProtocol::new("/backdit/test")];
        if hop {
            protocols.push(relay::HOP_PROTOCOL_NAME);
        }
        identify::Info {
            public_key: keypair.public(),
            protocol_version: "test".into(),
            agent_version: "test".into(),
            listen_addrs: listen.iter().map(|a| a.parse().unwrap()).collect(),
            protocols,
            observed_addr: "/ip4/203.0.113.9/udp/1024/quic-v1".parse().unwrap(),
            signed_peer_record: None,
        }
    }

    #[test]
    fn builds_full_transport_circuit_address_with_single_p2p_component() {
        let kp = Keypair::generate_ed25519();
        let relay = kp.public().to_peer_id();
        let mut dir = RelayDirectory::default();
        let gate = IpFamilyGate::with_capabilities(true, true);
        dir.note_identify(
            relay,
            &info(
                &kp,
                true,
                &[
                    "/ip4/198.51.100.7/tcp/9010",
                    "/ip4/198.51.100.7/udp/9010/quic-v1",
                    "/ip4/10.0.0.4/udp/9010/quic-v1",
                ],
            ),
        );
        // A dialed address that already carries /p2p/<relay> must not produce a duplicate.
        dir.note_connection(
            relay,
            &format!("/dns/boot1.backdit.org/udp/9010/quic-v1/p2p/{relay}")
                .parse()
                .unwrap(),
            true,
        );
        let addr = dir
            .circuit_listen_addr(relay, &gate, false, Instant::now())
            .unwrap();
        assert_eq!(
            addr.to_string(),
            format!("/ip4/198.51.100.7/udp/9010/quic-v1/p2p/{relay}/p2p-circuit")
        );
        assert_eq!(
            addr.iter()
                .filter(|p| matches!(p, Protocol::P2p(_)))
                .count(),
            1
        );
    }

    #[test]
    fn deduplicate_circuit_addrs_emits_one_canonical_addr_per_relay() {
        let relay = Keypair::generate_ed25519().public().to_peer_id();
        let target = Keypair::generate_ed25519().public().to_peer_id();
        let gate_v4_only = IpFamilyGate::with_capabilities(true, false);
        let input: Vec<Multiaddr> = [
            format!("/dns/boot2.backdit.org/tcp/9010/p2p/{relay}/p2p-circuit/p2p/{target}"),
            format!("/dns/boot2.backdit.org/udp/9010/quic-v1/p2p/{relay}/p2p-circuit/p2p/{target}"),
            format!("/ip6/2001:db8::2/tcp/9010/p2p/{relay}/p2p-circuit/p2p/{target}"),
            format!("/ip6/2001:db8::2/udp/9010/quic-v1/p2p/{relay}/p2p-circuit/p2p/{target}"),
            format!("/ip4/198.51.100.2/udp/9010/quic-v1/p2p/{relay}/p2p-circuit/p2p/{target}"),
        ]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect();

        let deduped = deduplicate_circuit_addrs(input, &gate_v4_only, Instant::now());
        assert_eq!(deduped.len(), 1, "must collapse 5 relay variants into 1");
        assert_eq!(
            deduped[0].to_string(),
            format!("/ip4/198.51.100.2/udp/9010/quic-v1/p2p/{relay}/p2p-circuit/p2p/{target}")
        );
    }

    #[test]
    fn requires_hop_support_and_skips_unreachable_families() {
        let kp = Keypair::generate_ed25519();
        let relay = kp.public().to_peer_id();
        let mut dir = RelayDirectory::default();
        let v4_only = IpFamilyGate::with_capabilities(true, false);
        let now = Instant::now();

        dir.note_identify(relay, &info(&kp, false, &["/ip4/198.51.100.7/tcp/9010"]));
        assert!(
            dir.circuit_listen_addr(relay, &v4_only, false, now)
                .is_none()
        );
        assert!(!dir.is_hop_capable(&relay));

        dir.note_identify(
            relay,
            &info(
                &kp,
                true,
                &[
                    "/ip6/2001:4860:4860::1/udp/9010/quic-v1",
                    "/ip4/198.51.100.7/tcp/9010",
                ],
            ),
        );
        let addr = dir
            .circuit_listen_addr(relay, &v4_only, false, now)
            .unwrap();
        assert!(
            addr.to_string()
                .starts_with("/ip4/198.51.100.7/tcp/9010/p2p/")
        );
        assert!(dir.is_hop_capable(&relay));

        dir.forget(&relay);
        assert!(
            dir.circuit_listen_addr(relay, &v4_only, false, now)
                .is_none()
        );
    }

    #[test]
    fn inbound_ephemeral_endpoints_are_not_dialable_relay_addresses() {
        let kp = Keypair::generate_ed25519();
        let relay = kp.public().to_peer_id();
        let mut dir = RelayDirectory::default();
        let gate = IpFamilyGate::with_capabilities(true, true);
        dir.note_identify(relay, &info(&kp, true, &[]));
        dir.note_connection(
            relay,
            &"/ip4/198.51.100.7/udp/54321/quic-v1".parse().unwrap(),
            false,
        );
        assert!(
            dir.circuit_listen_addr(relay, &gate, false, Instant::now())
                .is_none()
        );
    }
}
