//! Multiaddr hygiene, non-routable IP filtering, and RFC 8981 hint bounding.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use libp2p::{Multiaddr, multiaddr::Protocol};

use crate::config::{NetworkConfig, NetworkMode};

/// Maximum number of deduplicated transport multiaddr hints retained per peer.
///
/// Caps storage overhead in `PartnerRouteHint`, `PlacementRoutes`, and
/// `RecoveryRootBody.host_directory` even under daily RFC 8981 IPv6 privacy rotation.
pub const MAX_PEER_ADDRESS_HINTS: usize = 8;

/// Maximum serialized string length accepted for a peer multiaddr hint.
pub const MAX_MULTIADDR_STRING_BYTES: usize = 512;

/// Returns `true` for IPv4 addresses that are never routable anywhere (unspecified,
/// APIPA link-local `169.254.0.0/16`, multicast `224.0.0.0/4`, broadcast).
#[inline]
fn is_always_invalid_v4(ip: Ipv4Addr) -> bool {
    ip.is_unspecified() || ip.is_link_local() || ip.is_multicast() || ip.is_broadcast()
}

/// Returns `true` for IPv4 addresses scoped to local host/LAN/CGNAT (`127/8`, RFC 1918, `100.64/10`).
#[inline]
pub fn is_private_or_loopback_v4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64;
    ip.is_loopback() || ip.is_private() || is_cgnat
}

/// Returns `true` for IPv6 link-local addresses (`fe80::/10`).
#[inline]
pub fn is_ipv6_link_local(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xffc0) == 0xfe80
}

/// Returns `true` for IPv6 Unique Local Addresses (`fc00::/7`, including `fd00::/8`).
#[inline]
pub fn is_ipv6_ula(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xfe00) == 0xfc00
}

/// Returns `true` for IPv6 addresses that must never be advertised or dialed anywhere:
/// unspecified (`::`), multicast (`ff00::/8`), link-local (`fe80::/10`), and
/// IPv4-mapped IPv6 (`::ffff:0:0/96`).
#[inline]
pub fn is_always_invalid_v6(ip: Ipv6Addr) -> bool {
    ip.is_unspecified()
        || ip.is_multicast()
        || is_ipv6_link_local(ip)
        || ip.to_ipv4_mapped().is_some()
}

/// Returns `true` if `ip` is globally routable unicast suitable for public WAN advertisement.
///
/// Rejects loopback (`127/8`, `::1`), unspecified (`0.0.0.0`, `::`), multicast, link-local
/// (`169.254/16`, `fe80::/10`), RFC 1918, CGNAT (`100.64/10`), IPv6 ULA (`fc00::/7`), and
/// IPv4-mapped IPv6 (`::ffff:0:0/96`).
pub fn is_global_unicast_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !is_always_invalid_v4(v4) && !is_private_or_loopback_v4(v4),
        IpAddr::V6(v6) => !is_always_invalid_v6(v6) && !v6.is_loopback() && !is_ipv6_ula(v6),
    }
}

fn validate_transport_structure(addr: &Multiaddr) -> Option<bool> {
    if addr.len() > MAX_MULTIADDR_STRING_BYTES
        || addr.to_string().len() > MAX_MULTIADDR_STRING_BYTES
    {
        return None;
    }

    let mut has_transport = false;
    let mut has_port = false;
    let mut has_ip_or_dns = false;
    let mut all_ips_globally_routable = true;
    let mut is_circuit = false;

    for proto in addr.iter() {
        match proto {
            Protocol::Ip4(v4) => {
                if is_always_invalid_v4(v4) {
                    return None;
                }
                has_ip_or_dns = true;
                has_transport = true;
                if is_private_or_loopback_v4(v4) {
                    all_ips_globally_routable = false;
                }
            }
            Protocol::Ip6(v6) => {
                if is_always_invalid_v6(v6) {
                    return None;
                }
                has_ip_or_dns = true;
                has_transport = true;
                if v6.is_loopback() || is_ipv6_ula(v6) {
                    all_ips_globally_routable = false;
                }
            }
            Protocol::Dns(name) | Protocol::Dns4(name) | Protocol::Dns6(name) => {
                if name.is_empty() {
                    return None;
                }
                has_ip_or_dns = true;
                has_transport = true;
                if is_local_dns_name(&name) {
                    all_ips_globally_routable = false;
                }
            }
            Protocol::Dnsaddr(name) => {
                if name.is_empty() {
                    return None;
                }
                has_ip_or_dns = true;
                has_transport = true;
                has_port = true;
            }
            Protocol::Tcp(0) | Protocol::Udp(0) => return None,
            Protocol::Tcp(_) | Protocol::Udp(_) => {
                has_port = true;
                has_transport = true;
            }
            Protocol::P2pCircuit => {
                is_circuit = true;
                has_transport = true;
                has_port = true;
            }
            Protocol::P2p(_) => {}
            _ => {
                has_transport = true;
            }
        }
    }

    if !has_transport || (!has_port && !is_circuit) {
        return None;
    }
    if !has_ip_or_dns && !is_circuit {
        return None;
    }

    Some(all_ips_globally_routable)
}

fn is_local_dns_name(name: &str) -> bool {
    let lower = name.trim_end_matches('.').to_ascii_lowercase();
    lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
}

/// Returns `true` if `addr` is a valid, globally routable external multiaddress suitable for
/// public WAN advertisement (or a valid `/p2p-circuit` whose relay endpoint, if any, is public).
///
/// Always rejects IPv6 link-local (`fe80::/10`), multicast (`ff00::/8`), unspecified (`::`),
/// IPv6 ULA (`fc00::/7`), IPv4-mapped IPv6 (`::ffff:0:0/96`), loopback, RFC 1918, CGNAT, and
/// port `0`.
pub fn is_routable_external_addr(addr: &Multiaddr) -> bool {
    matches!(validate_transport_structure(addr), Some(true))
}

/// Returns `true` if `addr` is a globally routable **direct** external multiaddress (strictly
/// excluding `/p2p-circuit` relayed addresses). Used for AutoNAT reachability, `PUBLIC` /
/// `DHT: full` promotion, and direct external-address confirmation.
pub fn is_direct_routable_external_addr(addr: &Multiaddr) -> bool {
    !addr.iter().any(|p| p == Protocol::P2pCircuit) && is_routable_external_addr(addr)
}

/// Returns `true` if `addr` is a direct, globally routable UDP/QUIC address on an ephemeral
/// NAT-mapped source port (port `1024` used by Cloud NAT / Linux conntrack, or ephemeral range
/// `>= 32768` used by OS/router outbound source-port randomization).
///
/// Loopback, RFC 1918, and ULA addresses always return `false` so local tests binding `:0` are
/// unaffected. Ephemeral NAT UDP ports are only valid inside an active DCUtR hole-punch session
/// and must never be advertised in Identify, inserted into Kademlia, or persisted in peer caches.
pub fn is_ephemeral_nat_udp_addr(addr: &Multiaddr) -> bool {
    let mut is_global_ip = false;
    let mut udp_port: Option<u16> = None;
    for proto in addr.iter() {
        match proto {
            Protocol::P2pCircuit => return false,
            Protocol::Ip4(v4) => {
                if is_global_unicast_ip(IpAddr::V4(v4)) {
                    is_global_ip = true;
                }
            }
            Protocol::Ip6(v6) => {
                if is_global_unicast_ip(IpAddr::V6(v6)) {
                    is_global_ip = true;
                }
            }
            Protocol::Udp(port) => udp_port = Some(port),
            _ => {}
        }
    }
    is_global_ip && udp_port.is_some_and(|p| p == 1024 || p >= 32_768)
}

/// Returns `true` if `addr` is a valid direct candidate for AutoNAT v1/v2 dial-back probing:
/// - must NOT contain `/p2p-circuit`
/// - must have an IP/DNS + transport layer (rejects bare `/p2p/<id>`)
/// - must NOT be an ephemeral outbound TCP source port (`Tcp(port)` where `listen_port != 0`
///   and `port != listen_port`)
pub fn is_valid_autonat_candidate(addr: &Multiaddr, local_listen_port: u16) -> bool {
    if !is_direct_routable_external_addr(addr) {
        return false;
    }
    if local_listen_port != 0 {
        for proto in addr.iter() {
            if let Protocol::Tcp(port) = proto
                && port != local_listen_port
            {
                return false;
            }
        }
    }
    true
}

/// Validates whether `addr` is dialable/storable under the active network policy.
///
/// Unconditionally rejects link-local (`fe80::/10`, `169.254/16`), multicast (`ff00::/8`,
/// `224/4`), unspecified (`::`, `0.0.0.0`), IPv4-mapped IPv6 (`::ffff:0:0/96`), and port `0`.
/// Loopback, RFC 1918, CGNAT, and IPv6 ULA (`fc00::/7`) are permitted only when
/// `allow_local_or_private` is `true` (localhost bootnodes / `FriendsOnly` / private clusters).
pub fn is_dialable_addr_with_policy(addr: &Multiaddr, allow_local_or_private: bool) -> bool {
    match validate_transport_structure(addr) {
        Some(true) => true,
        Some(false) => allow_local_or_private,
        None => false,
    }
}

/// Returns `true` if `addr` is a valid transport multiaddress targeting only loopback
/// (`127.0.0.0/8`, `::1`, or `localhost`), with no LAN/private or global IPs.
pub fn is_loopback_multiaddr(addr: &Multiaddr) -> bool {
    if validate_transport_structure(addr).is_none() {
        return false;
    }
    let mut saw_loopback = false;
    for proto in addr.iter() {
        match proto {
            Protocol::Ip4(v4) => {
                if !v4.is_loopback() {
                    return false;
                }
                saw_loopback = true;
            }
            Protocol::Ip6(v6) => {
                if !v6.is_loopback() {
                    return false;
                }
                saw_loopback = true;
            }
            Protocol::Dns(name) | Protocol::Dns4(name) | Protocol::Dns6(name) => {
                let lower = name.trim_end_matches('.').to_ascii_lowercase();
                if lower != "localhost" && !lower.ends_with(".localhost") {
                    return false;
                }
                saw_loopback = true;
            }
            Protocol::P2pCircuit => return false,
            _ => {}
        }
    }
    saw_loopback
}

/// Determines whether loopback/private/ULA addresses are expected on this node's network
/// (explicit `allow_local_peers`, `FriendsOnly` / degraded cluster mode, or configured
/// localhost/private bootnode or external addresses).
pub fn allow_local_network(config: &NetworkConfig) -> bool {
    if let Some(explicit) = config.allow_local_peers {
        return explicit;
    }
    if config.mode == NetworkMode::FriendsOnly || config.allow_degraded_backups {
        return true;
    }
    config
        .effective_bootnodes()
        .iter()
        .chain(config.external_addresses.iter())
        .any(|raw| {
            raw.parse::<Multiaddr>()
                .ok()
                .is_some_and(|addr| validate_transport_structure(&addr) == Some(false))
        })
}

/// Strips any trailing `/p2p/<peer_id>` component from a multiaddr so local external
/// addresses are tracked and deduplicated canonically by `(ip, proto, port)`.
pub fn strip_trailing_p2p(addr: &Multiaddr) -> Multiaddr {
    let mut out = addr.clone();
    while matches!(out.iter().last(), Some(Protocol::P2p(_))) {
        let _ = out.pop();
    }
    out
}

/// Extracts the global unicast IP from a non-relayed multiaddr, if present.
pub fn extract_global_ip(addr: &Multiaddr) -> Option<IpAddr> {
    if !is_routable_external_addr(addr) {
        return None;
    }
    addr.iter().find_map(|proto| match proto {
        Protocol::Ip4(v4) if is_global_unicast_ip(IpAddr::V4(v4)) => Some(IpAddr::V4(v4)),
        Protocol::Ip6(v6) if is_global_unicast_ip(IpAddr::V6(v6)) => Some(IpAddr::V6(v6)),
        _ => None,
    })
}

/// Synthesizes TCP and QUIC-v1 dial-back candidate multiaddrs on `listen_port` from a
/// globally routable `observed_addr` reported by Identify.
///
/// Routers such as OPNsense/pfSense randomize outbound NAT source ports by default, so
/// Identify reports `/ip4/<WAN_IP>/udp/<random_port>/quic-v1` even when the operator
/// forwarded `<listen_port>` TCP/UDP. Probing `<WAN_IP>:<listen_port>` lets AutoNAT
/// verify port-forwarded nodes automatically without Static Port or manual `external_addresses`.
pub fn port_mapped_external_candidates(
    observed_addr: &Multiaddr,
    listen_port: u16,
) -> Vec<Multiaddr> {
    if listen_port == 0 {
        return Vec::new();
    }
    let Some(ip) = extract_global_ip(observed_addr) else {
        return Vec::new();
    };
    let ip_proto = match ip {
        IpAddr::V4(v4) => Protocol::Ip4(v4),
        IpAddr::V6(v6) => Protocol::Ip6(v6),
    };
    let mut tcp = Multiaddr::empty();
    tcp.push(ip_proto.clone());
    tcp.push(Protocol::Tcp(listen_port));

    let mut quic = Multiaddr::empty();
    quic.push(ip_proto);
    quic.push(Protocol::Udp(listen_port));
    quic.push(Protocol::QuicV1);

    vec![quic, tcp]
}

/// Given a confirmed global `/ip4|ip6/<IP>/tcp/<port>` address, returns the sibling
/// `/ip4|ip6/<IP>/udp/<port>/quic-v1` address (and vice versa), stripping any trailing `/p2p/...`.
///
/// Advertising both transports after AutoNAT confirms reachability lets peers race QUIC + TCP
/// in parallel so 1-RTT QUIC wins whenever UDP is forwarded, while seamlessly falling back to TCP.
pub fn sibling_transport_addr(addr: &Multiaddr) -> Option<Multiaddr> {
    if !is_routable_external_addr(addr) {
        return None;
    }
    let ip_proto = addr.iter().find_map(|p| match p {
        Protocol::Ip4(v4) if is_global_unicast_ip(IpAddr::V4(v4)) => Some(Protocol::Ip4(v4)),
        Protocol::Ip6(v6) if is_global_unicast_ip(IpAddr::V6(v6)) => Some(Protocol::Ip6(v6)),
        _ => None,
    })?;
    let mut tcp_port = None;
    let mut udp_port = None;
    let mut has_quic = false;
    for proto in addr.iter() {
        match proto {
            Protocol::Tcp(p) if p > 0 => tcp_port = Some(p),
            Protocol::Udp(p) if p > 0 => udp_port = Some(p),
            Protocol::QuicV1 => has_quic = true,
            _ => {}
        }
    }
    if let Some(port) = tcp_port {
        let mut quic = Multiaddr::empty();
        quic.push(ip_proto);
        quic.push(Protocol::Udp(port));
        quic.push(Protocol::QuicV1);
        Some(quic)
    } else if let Some(port) = udp_port
        && has_quic
    {
        let mut tcp = Multiaddr::empty();
        tcp.push(ip_proto);
        tcp.push(Protocol::Tcp(port));
        Some(tcp)
    } else {
        None
    }
}

/// Coarse network prefix derived from observed remote connection endpoints (`/24` IPv4, `/48` IPv6, or relayed).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum SubnetPrefix {
    V4([u8; 3]),
    V6([u8; 6]),
    Relayed,
}

impl SubnetPrefix {
    /// Returns `true` for global unicast IPv4 `/24` and IPv6 `/48` prefixes (not loopback, private, ULA, or relayed).
    pub(crate) fn is_public_subnet(self) -> bool {
        match self {
            SubnetPrefix::V4([a, b, c]) => {
                is_global_unicast_ip(IpAddr::V4(Ipv4Addr::new(a, b, c, 1)))
            }
            SubnetPrefix::V6([a, b, c, d, e, f]) => {
                is_global_unicast_ip(IpAddr::V6(Ipv6Addr::from([
                    a, b, c, d, e, f, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
                ])))
            }
            SubnetPrefix::Relayed => false,
        }
    }

    /// Returns `true` when per-subnet limits should apply under `allow_local_network`.
    ///
    /// Public `/24` & `/48` prefixes and `/p2p-circuit` relays are always enforced;
    /// loopback/private/ULA prefixes are bypassed when `allow_local_network` is `true`.
    pub(crate) fn enforces_inbound_cap(self, allow_local_network: bool) -> bool {
        match self {
            SubnetPrefix::V4(_) | SubnetPrefix::V6(_) => {
                !allow_local_network || self.is_public_subnet()
            }
            SubnetPrefix::Relayed => true,
        }
    }
}

impl std::fmt::Display for SubnetPrefix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SubnetPrefix::V4([a, b, c]) => write!(f, "{a}.{b}.{c}.0/24"),
            SubnetPrefix::V6([a, b, c, d, e, f_oct]) => {
                let s0 = u16::from_be_bytes([*a, *b]);
                let s1 = u16::from_be_bytes([*c, *d]);
                let s2 = u16::from_be_bytes([*e, *f_oct]);
                write!(f, "{s0:x}:{s1:x}:{s2:x}::/48")
            }
            SubnetPrefix::Relayed => write!(f, "p2p-circuit"),
        }
    }
}

/// Classify a single observed transport `Multiaddr` into a `SubnetPrefix`.
///
/// Any address containing `/p2p-circuit` is classified as `SubnetPrefix::Relayed` so
/// relayed peers never share the relay server's `/24` or `/48`.
pub(crate) fn classify_observed_subnet(addr: &Multiaddr) -> Option<SubnetPrefix> {
    if addr.iter().any(|p| p == Protocol::P2pCircuit) {
        return Some(SubnetPrefix::Relayed);
    }
    for proto in addr.iter() {
        match proto {
            Protocol::Ip4(ip) => {
                if is_always_invalid_v4(ip) {
                    continue;
                }
                let o = ip.octets();
                return Some(SubnetPrefix::V4([o[0], o[1], o[2]]));
            }
            Protocol::Ip6(ip) => {
                if let Some(mapped_v4) = ip.to_ipv4_mapped() {
                    if is_always_invalid_v4(mapped_v4) {
                        continue;
                    }
                    let o = mapped_v4.octets();
                    return Some(SubnetPrefix::V4([o[0], o[1], o[2]]));
                }
                if is_always_invalid_v6(ip) {
                    continue;
                }
                let o = ip.octets();
                return Some(SubnetPrefix::V6([o[0], o[1], o[2], o[3], o[4], o[5]]));
            }
            _ => {}
        }
    }
    None
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AddrBucket {
    V4,
    V6,
    Other,
}

fn classify_bucket(addr: &Multiaddr) -> AddrBucket {
    let mut is_circuit = false;
    let mut seen_v4 = false;
    let mut seen_v6 = false;
    for proto in addr.iter() {
        match proto {
            Protocol::P2pCircuit => is_circuit = true,
            Protocol::Ip4(_) => seen_v4 = true,
            Protocol::Ip6(_) => seen_v6 = true,
            _ => {}
        }
    }
    if is_circuit {
        AddrBucket::Other
    } else if seen_v6 {
        AddrBucket::V6
    } else if seen_v4 {
        AddrBucket::V4
    } else {
        AddrBucket::Other
    }
}

fn is_quic_addr(addr: &Multiaddr) -> bool {
    addr.iter()
        .any(|p| matches!(p, Protocol::Quic | Protocol::QuicV1))
}

/// Bounds and prioritizes parsed multiaddrs for a peer against `max_addrs` (`<= 8` recommended).
///
/// - Drops unspecified, link-local (`fe80::/10`, `169.254/16`), multicast, `::ffff:0:0/96`, and port `0`.
/// - When global unicast addresses are present, filters out local/private/ULA addresses so LAN/ULA
///   noise never pollutes public hints.
/// - Balances IPv4 and IPv6 budgets (`limit / 2` soft quota each) while prioritizing QUIC/TCP and
///   preserving caller order within each family so rotating RFC 8981 IPv6 privacy addresses cannot
///   crowd out stable IPv4 routes (and if `keep_first_slot` is true, index `0` always stays first).
pub fn prioritize_and_bound_multiaddrs(
    addrs: Vec<Multiaddr>,
    max_addrs: usize,
    keep_first_slot: bool,
) -> Vec<Multiaddr> {
    if max_addrs == 0 {
        return Vec::new();
    }

    let mut clean: Vec<(Multiaddr, bool)> = Vec::new();
    let mut seen = HashSet::new();
    let mut best_circuit_by_relay: std::collections::HashMap<libp2p::PeerId, (u8, usize)> =
        std::collections::HashMap::new();
    let mut any_global = false;
    for addr in addrs {
        let Some(is_global) = validate_transport_structure(&addr) else {
            continue;
        };
        if !seen.insert(addr.clone()) {
            continue;
        }
        if let Some(relay_id) = super::relay_addr::relay_peer_id(&addr) {
            let rank = super::relay_addr::circuit_addr_rank(&addr);
            if let Some((cur_rank, idx)) = best_circuit_by_relay.get_mut(&relay_id) {
                if rank < *cur_rank {
                    *cur_rank = rank;
                    clean[*idx] = (addr, is_global);
                    if is_global {
                        any_global = true;
                    }
                }
                continue;
            }
            best_circuit_by_relay.insert(relay_id, (rank, clean.len()));
        }
        if is_global {
            any_global = true;
        }
        clean.push((addr, is_global));
    }

    let filtered: Vec<Multiaddr> = if any_global {
        clean
            .into_iter()
            .filter_map(|(addr, is_global)| is_global.then_some(addr))
            .collect()
    } else {
        clean.into_iter().map(|(addr, _)| addr).collect()
    };

    if filtered.len() <= max_addrs {
        return filtered;
    }

    let mut out = Vec::with_capacity(max_addrs);
    let mut used = HashSet::new();

    if keep_first_slot && let Some(first) = filtered.first() {
        out.push(first.clone());
        used.insert(first.clone());
    }

    // Reserve balanced per-family slots so RFC 8981 temporary IPv6 rotation never evicts IPv4.
    let family_cap = (max_addrs / 2).max(1);
    let mut v4_pool = Vec::new();
    let mut v6_pool = Vec::new();
    let mut other_pool = Vec::new();

    for addr in &filtered {
        if used.contains(addr) {
            continue;
        }
        match classify_bucket(addr) {
            AddrBucket::V4 => v4_pool.push(addr.clone()),
            AddrBucket::V6 => v6_pool.push(addr.clone()),
            AddrBucket::Other => other_pool.push(addr.clone()),
        }
    }

    // Within each family, prefer QUIC addresses first while preserving recency order among peers.
    let sort_quic_first = |pool: &mut Vec<Multiaddr>| {
        let mut quic = Vec::with_capacity(pool.len());
        let mut rest = Vec::with_capacity(pool.len());
        for a in pool.drain(..) {
            if is_quic_addr(&a) {
                quic.push(a);
            } else {
                rest.push(a);
            }
        }
        pool.extend(quic);
        pool.extend(rest);
    };
    sort_quic_first(&mut v4_pool);
    sort_quic_first(&mut v6_pool);

    let initial_v4 = out
        .iter()
        .filter(|a| classify_bucket(a) == AddrBucket::V4)
        .count();
    let initial_v6 = out
        .iter()
        .filter(|a| classify_bucket(a) == AddrBucket::V6)
        .count();

    let mut v4_take = family_cap.saturating_sub(initial_v4);
    let mut v6_take = family_cap.saturating_sub(initial_v6);

    let mut v4_iter = v4_pool.into_iter().peekable();
    let mut v6_iter = v6_pool.into_iter().peekable();
    let mut overflow = Vec::new();

    while out.len() < max_addrs && (v4_take > 0 || v6_take > 0) {
        let mut progressed = false;
        if v4_take > 0
            && out.len() < max_addrs
            && let Some(addr) = v4_iter.next()
        {
            used.insert(addr.clone());
            out.push(addr);
            v4_take -= 1;
            progressed = true;
        }
        if v6_take > 0
            && out.len() < max_addrs
            && let Some(addr) = v6_iter.next()
        {
            used.insert(addr.clone());
            out.push(addr);
            v6_take -= 1;
            progressed = true;
        }
        if !progressed {
            break;
        }
    }

    overflow.extend(other_pool);
    overflow.extend(v4_iter);
    overflow.extend(v6_iter);
    for addr in overflow {
        if out.len() >= max_addrs {
            break;
        }
        if used.insert(addr.clone()) {
            out.push(addr);
        }
    }

    out
}

/// Sanitizes, prioritizes (global unicast IPv4 + IPv6 QUIC/TCP), and bounds raw multiaddr strings.
pub fn sanitize_and_bound_address_strings(addrs: &[String], max_addrs: usize) -> Vec<String> {
    let parsed: Vec<Multiaddr> = addrs
        .iter()
        .filter(|s| !s.is_empty() && s.len() <= MAX_MULTIADDR_STRING_BYTES)
        .filter_map(|s| s.parse::<Multiaddr>().ok())
        .collect();
    prioritize_and_bound_multiaddrs(parsed, max_addrs, false)
        .into_iter()
        .map(|a| a.to_string())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::AccountId;
    use crate::config::{MetadataConfig, NetworkConfig};
    use crate::metadata::{MetadataDb, PlacementId};
    use crate::recovery::capsule::RecoveryCapsuleHeader;
    use crate::recovery::segment::{
        CapsuleHostDirEntry, CapsuleSegmentKind, CapsuleSegmentRef, ROOT_BODY_VERSION,
        RecoveryRootBody, SegmentPlacementRef,
    };
    use libp2p::PeerId;
    use tempfile::TempDir;
    use uuid::Uuid;

    #[test]
    fn test_ipv6_address_hygiene_filters_link_local_ula_and_bounds_rfc8981_hints() {
        let peer = PeerId::random();
        let relay = PeerId::random();

        // Reject non-global addresses unconditionally from public external advertisement.
        for bad_public in [
            "/ip6/fe80::1/tcp/9010".to_string(),
            "/ip6/ff02::1/udp/9010/quic-v1".to_string(),
            "/ip6/::/tcp/9010".to_string(),
            "/ip6/fc00::1/tcp/9010".to_string(),
            "/ip6/fd12:3456:789a::1/udp/9010/quic-v1".to_string(),
            "/ip6/::ffff:203.0.113.5/tcp/9010".to_string(),
            "/ip6/::ffff:192.0.2.10/tcp/9010".to_string(),
            "/ip6/::1/tcp/9010".to_string(),
            "/ip4/0.0.0.0/tcp/9010".to_string(),
            "/ip4/127.0.0.1/tcp/9010".to_string(),
            "/ip4/10.1.2.3/tcp/9010".to_string(),
            "/ip4/192.168.1.40/udp/9010/quic-v1".to_string(),
            "/ip4/100.64.5.6/tcp/9010".to_string(),
            "/ip4/169.254.1.2/tcp/9010".to_string(),
            "/ip4/203.0.113.5/tcp/0".to_string(),
            format!("/p2p/{peer}"),
        ] {
            let parsed: Multiaddr = bad_public.parse().unwrap();
            assert!(
                !is_routable_external_addr(&parsed),
                "expected non-routable public address to be rejected: {bad_public}"
            );
        }

        // Valid global IPv4, global IPv6, DNS, and public circuit addresses must pass.
        for good_public in [
            "/ip4/203.0.113.5/tcp/9010".to_string(),
            "/ip4/203.0.113.5/udp/9010/quic-v1".to_string(),
            "/ip6/2001:db8:42::1/tcp/9010".to_string(),
            "/ip6/2001:db8:42::1/udp/9010/quic-v1".to_string(),
            format!("/dns/boot1.backdit.org/tcp/9010/p2p/{relay}"),
            format!("/dns/boot1.backdit.org/udp/9010/quic-v1/p2p/{relay}"),
            format!("/dns6/bootstrap.example.org/udp/9010/quic-v1/p2p/{relay}"),
            format!("/ip6/2001:db8:1::10/udp/9010/quic-v1/p2p/{relay}/p2p-circuit/p2p/{peer}"),
        ] {
            let parsed: Multiaddr = good_public.parse().unwrap();
            assert!(
                is_routable_external_addr(&parsed),
                "expected valid public address to pass: {good_public}"
            );
        }

        // Verify /dns/ TCP + QUIC-v1 bootnodes normalize cleanly and stay in WAN mode.
        let dns_bootnodes = vec![
            format!("/dns/boot1.backdit.org/tcp/9010/p2p/{relay}"),
            format!("/dns/boot1.backdit.org/udp/9010/quic-v1/p2p/{relay}"),
        ];
        let normalized_dns = NetworkConfig::normalize_bootnodes(&dns_bootnodes).unwrap();
        assert_eq!(normalized_dns.len(), 2);
        let dns_wan_cfg = NetworkConfig {
            bootnodes: normalized_dns,
            ..NetworkConfig::default()
        };
        assert!(!allow_local_network(&dns_wan_cfg));

        // Even under explicit local/private testnet policy, link-local, multicast, unspecified,
        // and IPv4-mapped IPv6 MUST remain rejected, while loopback/LAN/ULA are allowed.
        for banned_everywhere in [
            "/ip6/fe80::1/tcp/9010",
            "/ip6/ff02::1/tcp/9010",
            "/ip6/::/tcp/9010",
            "/ip6/::ffff:192.0.2.1/tcp/9010",
            "/ip4/169.254.1.1/tcp/9010",
        ] {
            assert!(
                !is_dialable_addr_with_policy(&banned_everywhere.parse().unwrap(), true),
                "link-local/multicast/unspecified/mapped addr must fail even in local policy: {banned_everywhere}"
            );
        }
        assert!(is_dialable_addr_with_policy(
            &"/ip6/::1/udp/9010/quic-v1".parse().unwrap(),
            true
        ));
        assert!(is_dialable_addr_with_policy(
            &"/ip6/fd00:dead:beef::2/tcp/9010".parse().unwrap(),
            true
        ));

        let open_public = NetworkConfig {
            bootnodes: vec![format!("/dns/bootstrap.example.org/tcp/9010/p2p/{relay}")],
            ..NetworkConfig::default()
        };
        assert!(!allow_local_network(&open_public));
        let local_net = NetworkConfig {
            bootnodes: vec![format!("/ip6/::1/tcp/9010/p2p/{relay}")],
            ..NetworkConfig::default()
        };
        assert!(allow_local_network(&local_net));
        let forced_local = NetworkConfig {
            allow_local_peers: Some(true),
            bootnodes: vec![format!("/dns/bootstrap.example.org/tcp/9010/p2p/{relay}")],
            ..NetworkConfig::default()
        };
        assert!(allow_local_network(&forced_local));
        let forced_wan = NetworkConfig {
            allow_local_peers: Some(false),
            mode: NetworkMode::FriendsOnly,
            ..NetworkConfig::default()
        };
        assert!(!allow_local_network(&forced_wan));
        assert!(is_loopback_multiaddr(
            &"/ip4/127.0.0.1/tcp/19001".parse().unwrap()
        ));
        assert!(is_loopback_multiaddr(
            &"/ip6/::1/udp/19001/quic-v1".parse().unwrap()
        ));
        assert!(!is_loopback_multiaddr(
            &"/ip4/192.168.1.50/tcp/19001".parse().unwrap()
        ));
        assert!(!is_loopback_multiaddr(
            &"/ip4/203.0.113.5/tcp/9010".parse().unwrap()
        ));

        // RFC 8981 daily privacy rotation: 12 rotating global IPv6 addresses plus poison
        // entries alongside 2 global IPv4 addresses must stay <= 8 AND retain IPv4 routes.
        let mut raw_hints = vec![
            "/ip6/fe80::abcd/tcp/9010".to_string(),
            "/ip6/fd00:1234::5/tcp/9010".to_string(),
            "/ip6/::ffff:198.51.100.7/tcp/9010".to_string(),
            "/ip4/198.51.100.7/tcp/9010".to_string(),
            "/ip4/198.51.100.7/udp/9010/quic-v1".to_string(),
        ];
        for i in 1..=12u16 {
            raw_hints.push(format!("/ip6/2001:db8:99::{i:x}/udp/9010/quic-v1"));
        }
        let bounded = sanitize_and_bound_address_strings(&raw_hints, MAX_PEER_ADDRESS_HINTS);
        assert_eq!(bounded.len(), MAX_PEER_ADDRESS_HINTS);
        assert!(
            bounded
                .iter()
                .all(|a| !a.contains("fe80::") && !a.contains("fd00:") && !a.contains("::ffff:")),
            "poisoned non-global addresses leaked into bounded hints: {bounded:?}"
        );
        assert!(
            bounded.contains(&"/ip4/198.51.100.7/udp/9010/quic-v1".to_string())
                && bounded.contains(&"/ip4/198.51.100.7/tcp/9010".to_string()),
            "RFC 8981 IPv6 churn evicted stable global IPv4 routes: {bounded:?}"
        );

        // PartnerRouteHint in MetadataDb enforces the exact same cap and filtering.
        let temp = TempDir::new().unwrap();
        let db = MetadataDb::open(
            &temp.path().join("hygiene.redb"),
            &MetadataConfig::default(),
        )
        .unwrap();
        let keypair = libp2p::identity::Keypair::generate_ed25519();
        let acc =
            AccountId::from_public_key(keypair.public().try_into_ed25519().unwrap().to_bytes())
                .unwrap();
        db.update_bilateral_ledger(acc, 1_000, |l| l.bytes_hosted_for_peer = 4096)
            .unwrap();
        db.record_partner_route_hint(acc, &peer.to_bytes(), &raw_hints, 1_000)
            .unwrap();
        let ranked = db.list_sticky_bilateral_partners(1_010, 10).unwrap();
        assert_eq!(ranked.len(), 1);
        assert_eq!(ranked[0].addresses.len(), MAX_PEER_ADDRESS_HINTS);
        assert!(ranked[0].addresses.iter().all(|a| !a.contains("fe80::")));

        // RecoveryRootBody validation rejects > MAX_PEER_ADDRESS_HINTS hints cleanly.
        let header = RecoveryCapsuleHeader {
            magic: *b"BKDTCAP1",
            version: 1,
            subtype: crate::recovery::capsule::CAPSULE_SUBTYPE_ROOT,
            owner_account_id: acc,
            locator: [9u8; 32],
            sequence: 1,
            created_at: 1_000,
            prev_sequence: 0,
            prev_capsule_hash: [0u8; 32],
            nonce: [1u8; 24],
            ciphertext_len: 128,
            ciphertext_hash: [2u8; 32],
            signature: [3u8; 64],
        };
        let mut dummy_placements = [SegmentPlacementRef {
            host_idx: 0,
            placement_id: PlacementId::random(),
            sealed_root: [6u8; 32],
            source_hash: [7u8; 32],
        }; crate::config::TOTAL_SHARDS];
        let mut host_directory = Vec::with_capacity(crate::config::TOTAL_SHARDS);
        for (idx, slot) in dummy_placements.iter_mut().enumerate() {
            let hkp = libp2p::identity::Keypair::generate_ed25519();
            let hacc =
                AccountId::from_public_key(hkp.public().try_into_ed25519().unwrap().to_bytes())
                    .unwrap();
            let hpeer = hkp.public().to_peer_id();
            host_directory.push(CapsuleHostDirEntry {
                account_id: hacc,
                device_peer_id: hpeer.to_bytes(),
                address_hints: if idx == 0 {
                    bounded.clone()
                } else {
                    vec![format!("/ip6/2001:db8:{idx:x}::1/tcp/9010")]
                },
            });
            *slot = SegmentPlacementRef {
                host_idx: idx as u32,
                placement_id: PlacementId::random(),
                sealed_root: [6u8; 32],
                source_hash: [7u8; 32],
            };
        }
        let dummy_seg = CapsuleSegmentRef {
            segment_id: Uuid::new_v4(),
            kind: CapsuleSegmentKind::Base,
            sequence: 1,
            plaintext_blake3: [4u8; 32],
            compressed_len: 64,
            shard_sealed_size: 128,
            nonce: [5u8; 24],
            placements: dummy_placements,
        };
        let valid_root = RecoveryRootBody {
            format_version: ROOT_BODY_VERSION,
            account_id: acc,
            sequence: 1,
            timestamp: 1_000,
            host_directory: host_directory.clone(),
            segments: vec![dummy_seg.clone()],
        };
        valid_root.validate(&header, false).unwrap();

        let mut oversized_hints = raw_hints;
        oversized_hints.truncate(MAX_PEER_ADDRESS_HINTS + 1);
        host_directory[0].address_hints = oversized_hints;
        let invalid_root = RecoveryRootBody {
            format_version: ROOT_BODY_VERSION,
            account_id: acc,
            sequence: 1,
            timestamp: 1_000,
            host_directory,
            segments: vec![dummy_seg],
        };
        let err = invalid_root.validate(&header, false).unwrap_err();
        assert!(err.to_string().contains("Excessive address hints"));
    }
}
