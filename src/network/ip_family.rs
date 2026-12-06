//! Local IP-family capability detection and dynamic per-family dial-failure tracking.
//!
//! Dialing a global address of a family the host cannot route (an IPv6 peer from an IPv4-only
//! Linux/Windows host, or an IPv4 peer from an IPv6-only host with a blackholed private IPv4
//! route) never succeeds, but `libp2p-quic` still waits out its full 5s handshake timeout and the
//! sequential `/dns/` resolver burns the whole TCP dial timeout on the dead family. [`IpFamilyGate`]
//! lets dial sites drop those addresses up front.
//!
//! Only *global* unicast addresses are ever filtered: loopback, RFC1918, link-local and ULA
//! addresses (LAN peers, tests) are passed through untouched, and `/p2p-circuit` addresses are
//! judged solely by the family of their **relay hop**, never by the destination peer's family.

use std::io;
use std::net::{IpAddr, UdpSocket};
use std::pin::Pin;
use std::sync::{Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use libp2p::core::transport::{
    DialOpts as TransportDialOpts, ListenerId, Transport, TransportEvent,
};
use libp2p::swarm::DialError;
use libp2p::{Multiaddr, TransportError, multiaddr::Protocol};

use super::address_hygiene::is_global_unicast_ip;

/// Consecutive failures on a family (with the other family still healthy) before suppression.
const SUPPRESS_AFTER_FAILURES: u32 = 3;
/// First suppression window; doubles on each failed re-probe up to [`MAX_SUPPRESSION`].
const MIN_SUPPRESSION: Duration = Duration::from_secs(15 * 60);
const MAX_SUPPRESSION: Duration = Duration::from_secs(30 * 60);
/// How often the OS routing table is re-inspected.
pub const CAPABILITY_REFRESH_INTERVAL: Duration = Duration::from_secs(5 * 60);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IpFamily {
    V4,
    V6,
}

impl IpFamily {
    pub fn of_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(_) => Self::V4,
            IpAddr::V6(_) => Self::V6,
        }
    }

    pub(crate) fn index(self) -> usize {
        match self {
            Self::V4 => 0,
            Self::V6 => 1,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::V4 => "IPv4",
            Self::V6 => "IPv6",
        }
    }
}

/// The part of `addr` that is dialed directly: everything before `/p2p-circuit` (the relay hop),
/// or the whole address for non-relayed multiaddrs.
fn direct_hop(addr: &Multiaddr) -> impl Iterator<Item = Protocol<'_>> {
    addr.iter().take_while(|p| *p != Protocol::P2pCircuit)
}

/// Family of the first IP/DNS component of the dialed hop. Family-agnostic `/dns/` is `None`.
pub fn dial_family(addr: &Multiaddr) -> Option<IpFamily> {
    direct_hop(addr).find_map(|p| match p {
        Protocol::Ip4(_) | Protocol::Dns4(_) => Some(IpFamily::V4),
        Protocol::Ip6(_) | Protocol::Dns6(_) => Some(IpFamily::V6),
        _ => None,
    })
}

/// Literal IP of the dialed hop, if it is addressed by IP (not by DNS name).
fn dial_ip(addr: &Multiaddr) -> Option<IpAddr> {
    direct_hop(addr).find_map(|p| match p {
        Protocol::Ip4(ip) => Some(IpAddr::V4(ip)),
        Protocol::Ip6(ip) => Some(IpAddr::V6(ip)),
        _ => None,
    })
}

/// Soft (timeout-based) suppression is never triggered while a family has any active direct
/// connection or succeeded within this recent grace window.
const RECENT_SUCCESS_GRACE: Duration = Duration::from_secs(15 * 60);
/// Maximum time a single half-open re-probe dial may remain in flight before the gate
/// re-suppresses automatically if no result callback arrives.
const HALF_OPEN_PROBE_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, Default)]
struct Health {
    consecutive_failures: u32,
    /// A dial over this family has ever succeeded since the last suppression decision.
    ever_succeeded: bool,
    /// Number of currently open direct global-unicast connections on this family.
    active_direct_conns: usize,
    /// Most recent timestamp a direct connection succeeded on this family.
    last_success: Option<Instant>,
    suppressed_until: Option<Instant>,
    suppressions: u32,
    /// Timestamp when the single half-open re-probe dial was admitted after `suppressed_until`
    /// expired. While `Some`, all other dials on this family are rejected so an expired
    /// suppression window never unleashes a multi-peer dial storm.
    half_open_probe_started: Option<Instant>,
}

#[derive(Debug)]
struct State {
    routable: [bool; 2],
    health: [Health; 2],
}

/// Thread-safe local IP-family gate.
#[derive(Debug)]
pub struct IpFamilyGate {
    state: Mutex<State>,
}

/// Result of [`IpFamilyGate::filter_dial_addrs`].
#[derive(Debug, PartialEq, Eq)]
pub struct FilteredDialAddrs {
    pub addrs: Vec<Multiaddr>,
    /// Number of addresses dropped because the local host has no route for their family.
    pub dropped_unroutable: usize,
    /// Number of addresses dropped because their family is temporarily suppressed.
    pub dropped_suppressed: usize,
}

impl IpFamilyGate {
    pub fn with_capabilities(v4: bool, v6: bool) -> Self {
        Self {
            state: Mutex::new(State {
                routable: [v4, v6],
                health: [Health::default(); 2],
            }),
        }
    }

    /// Inspect the OS routing table (no packets are sent).
    pub fn detect(enable_ipv6: bool) -> Self {
        let (v4, v6) = detect_capabilities(enable_ipv6);
        Self::with_capabilities(v4, v6)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Re-run capability detection (call on a timer to follow interface/route changes).
    pub fn refresh(&self, enable_ipv6: bool) {
        let (v4, v6) = detect_capabilities(enable_ipv6);
        self.lock().routable = [v4, v6];
    }

    pub fn is_routable(&self, family: IpFamily) -> bool {
        self.lock().routable[family.index()]
    }

    pub fn is_suppressed(&self, family: IpFamily, now: Instant) -> bool {
        self.lock().health[family.index()]
            .suppressed_until
            .is_some_and(|until| until > now)
    }

    /// Whether direct dials for `family` are currently worthwhile (not unroutable, not
    /// suppressed, and not already holding an in-flight half-open re-probe).
    pub fn allows(&self, family: IpFamily, now: Instant) -> bool {
        let state = self.lock();
        let idx = family.index();
        if !state.routable[idx] {
            return false;
        }
        let health = &state.health[idx];
        if health.suppressed_until.is_some_and(|until| until > now) {
            return false;
        }
        if health
            .half_open_probe_started
            .is_some_and(|started| now.saturating_duration_since(started) < HALF_OPEN_PROBE_TIMEOUT)
        {
            return false;
        }
        true
    }

    /// Returns `true` if `family` is locally routable AND NOT currently suppressed (including
    /// during a half-open re-probe window before a direct global connection succeeds).
    ///
    /// Used by `DialPolicy::is_cross_family_incompatible` so an IPv6-only host with an RFC1918
    /// IPv4 interface immediately treats IPv4-only peers as cross-family incompatible once IPv4
    /// is dynamically suppressed, and keeps them incompatible until an IPv4 dial actually succeeds.
    pub fn is_effectively_routable(&self, family: IpFamily, now: Instant) -> bool {
        let state = self.lock();
        let idx = family.index();
        if !state.routable[idx] {
            return false;
        }
        let health = &state.health[idx];
        if health.suppressed_until.is_some() {
            // Even if `until <= now` (half-open re-probe), remain effectively unroutable until
            // a direct global connection on this family actually succeeds and clears suppression.
            let _ = now;
            return false;
        }
        true
    }

    /// Admit a transport dial to `addr`, enforcing static unroutability, dynamic suppression, and
    /// half-open single-probe gating.
    ///
    /// When a suppression window expires (`now >= suppressed_until`), at most **1** probe dial on
    /// that family is admitted; all concurrent dials are rejected until that probe either succeeds
    /// (lifting suppression) or fails (extending suppression up to `MAX_SUPPRESSION`).
    pub fn try_admit_dial(&self, addr: &Multiaddr, now: Instant) -> bool {
        let Some(family) = dial_family(addr) else {
            return true;
        };
        if let Some(ip) = dial_ip(addr)
            && !is_global_unicast_ip(ip)
        {
            return true;
        }
        let mut state = self.lock();
        let idx = family.index();
        if !state.routable[idx] {
            return false;
        }
        let health = &mut state.health[idx];
        let Some(until) = health.suppressed_until else {
            return true;
        };
        if now < until {
            return false;
        }
        // Suppression window expired: half-open single-probe state.
        if let Some(started) = health.half_open_probe_started {
            if now.saturating_duration_since(started) < HALF_OPEN_PROBE_TIMEOUT {
                return false;
            }
            // Previous probe never reported back within timeout; re-suppress immediately.
            let window = MIN_SUPPRESSION
                .saturating_mul(1 << health.suppressions.min(1))
                .min(MAX_SUPPRESSION);
            health.suppressions = health.suppressions.saturating_add(1);
            health.suppressed_until = Some(now + window);
            health.half_open_probe_started = None;
            return false;
        }
        health.half_open_probe_started = Some(now);
        true
    }

    /// Whether a single address is worth dialing. Non-global and family-agnostic addresses are
    /// always allowed; relayed addresses are judged by their relay hop only.
    pub fn allows_addr(&self, addr: &Multiaddr, now: Instant) -> bool {
        self.classify(addr, now) == Verdict::Allow
    }

    /// Returns `true` if `addr` targets a global unicast address in an IP family that the local
    /// host cannot route at all.
    pub fn is_unroutable_addr(&self, addr: &Multiaddr) -> bool {
        self.classify(addr, Instant::now()) == Verdict::Unroutable
    }

    /// Returns `true` if the local host currently has routing capability for `family`.
    pub fn is_family_routable(&self, family: IpFamily) -> bool {
        self.lock().routable[family.index()]
    }

    fn classify(&self, addr: &Multiaddr, now: Instant) -> Verdict {
        let Some(family) = dial_family(addr) else {
            return Verdict::Allow;
        };
        if let Some(ip) = dial_ip(addr)
            && !is_global_unicast_ip(ip)
        {
            return Verdict::Allow;
        }
        let state = self.lock();
        let idx = family.index();
        if !state.routable[idx] {
            Verdict::Unroutable
        } else if state.health[idx]
            .suppressed_until
            .is_some_and(|until| until > now)
            || state.health[idx]
                .half_open_probe_started
                .is_some_and(|started| {
                    now.saturating_duration_since(started) < HALF_OPEN_PROBE_TIMEOUT
                })
        {
            Verdict::Suppressed
        } else {
            Verdict::Allow
        }
    }

    /// Drop addresses of unroutable or suppressed families.
    pub fn filter_dial_addrs(&self, addrs: Vec<Multiaddr>, now: Instant) -> FilteredDialAddrs {
        let mut kept = Vec::with_capacity(addrs.len());
        let mut dropped_unroutable = 0;
        let mut dropped_suppressed = 0;
        for addr in addrs {
            match self.classify(&addr, now) {
                Verdict::Allow => kept.push(addr),
                Verdict::Unroutable => dropped_unroutable += 1,
                Verdict::Suppressed => dropped_suppressed += 1,
            }
        }
        FilteredDialAddrs {
            addrs: kept,
            dropped_unroutable,
            dropped_suppressed,
        }
    }

    /// Record the outcome of a direct dial to `addr`. Relayed, DNS-named, loopback/LAN and other
    /// non-global addresses say nothing about WAN family health and are ignored. Returns the
    /// family when this failure started a suppression window.
    pub fn note_dial_result(
        &self,
        addr: &Multiaddr,
        ok: bool,
        hard: bool,
        now: Instant,
    ) -> Option<IpFamily> {
        if addr.iter().any(|p| p == Protocol::P2pCircuit) {
            return None;
        }
        let ip = dial_ip(addr)?;
        if !is_global_unicast_ip(ip) {
            return None;
        }
        let family = IpFamily::of_ip(ip);
        if ok {
            self.record_success_at(family, now);
            None
        } else {
            self.record_failure(family, hard, now).then_some(family)
        }
    }

    /// Track an established direct global-unicast connection (outbound or inbound).
    /// Relayed and non-global addresses are ignored.
    pub fn note_connection_opened(&self, addr: &Multiaddr, now: Instant) {
        if addr.iter().any(|p| p == Protocol::P2pCircuit) {
            return;
        }
        let Some(ip) = dial_ip(addr) else {
            return;
        };
        if !is_global_unicast_ip(ip) {
            return;
        }
        let family = IpFamily::of_ip(ip);
        let mut state = self.lock();
        let health = &mut state.health[family.index()];
        health.active_direct_conns = health.active_direct_conns.saturating_add(1);
        health.consecutive_failures = 0;
        health.ever_succeeded = true;
        health.last_success = Some(now);
        health.suppressed_until = None;
        health.suppressions = 0;
        health.half_open_probe_started = None;
    }

    /// Track closure of a direct global-unicast connection previously passed to
    /// [`Self::note_connection_opened`].
    pub fn note_connection_closed(&self, addr: &Multiaddr) {
        if addr.iter().any(|p| p == Protocol::P2pCircuit) {
            return;
        }
        let Some(ip) = dial_ip(addr) else {
            return;
        };
        if !is_global_unicast_ip(ip) {
            return;
        }
        let family = IpFamily::of_ip(ip);
        let mut state = self.lock();
        let health = &mut state.health[family.index()];
        health.active_direct_conns = health.active_direct_conns.saturating_sub(1);
    }

    /// A direct connection over `family` succeeded: clear failures and any suppression.
    pub fn record_success(&self, family: IpFamily) {
        self.record_success_at(family, Instant::now());
    }

    /// Timestamped variant of [`Self::record_success`] (useful for deterministic tests).
    pub fn record_success_at(&self, family: IpFamily, now: Instant) {
        let mut state = self.lock();
        let health = &mut state.health[family.index()];
        health.consecutive_failures = 0;
        health.ever_succeeded = true;
        health.last_success = Some(now);
        health.suppressed_until = None;
        health.suppressions = 0;
        health.half_open_probe_started = None;
    }

    /// A direct dial over `family` failed. `hard` failures (`ENETUNREACH`/`EHOSTUNREACH`) count as
    /// a full strike budget; soft ones (timeouts) need repeating. Suppression only starts while the
    /// other family is demonstrably working, so a fully offline host never blackholes itself.
    ///
    /// Soft failures (`hard == false`) NEVER suppress a family that currently has any active
    /// direct connection or succeeded within `RECENT_SUCCESS_GRACE`, preventing timeouts against
    /// firewalled NAT peers from disabling a working IP family on dual-stack hosts.
    ///
    /// Returns `true` when this call started (or extended) a suppression window.
    pub fn record_failure(&self, family: IpFamily, hard: bool, now: Instant) -> bool {
        let mut state = self.lock();
        if !state.routable[family.index()] {
            // Never record soft-suppression strikes or log suppression warnings for an IP family
            // that is already statically unroutable on this host.
            return false;
        }
        let other_ok = state.health[1 - family.index()].ever_succeeded
            && state.health[1 - family.index()].consecutive_failures == 0;
        let health = &mut state.health[family.index()];
        if health.suppressed_until.is_some_and(|until| until > now) {
            return false;
        }
        health.half_open_probe_started = None;
        if !hard {
            if health.active_direct_conns > 0 {
                return false;
            }
            if health
                .last_success
                .is_some_and(|t| now.saturating_duration_since(t) < RECENT_SUCCESS_GRACE)
            {
                return false;
            }
        }
        health.consecutive_failures = health.consecutive_failures.saturating_add(if hard {
            SUPPRESS_AFTER_FAILURES
        } else {
            1
        });
        if health.consecutive_failures < SUPPRESS_AFTER_FAILURES || !other_ok {
            return false;
        }
        let window = MIN_SUPPRESSION
            .saturating_mul(1 << health.suppressions.min(1))
            .min(MAX_SUPPRESSION);
        health.suppressions = health.suppressions.saturating_add(1);
        health.suppressed_until = Some(now + window);
        // One more failed re-probe after the window re-suppresses immediately.
        health.consecutive_failures = SUPPRESS_AFTER_FAILURES - 1;
        true
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Allow,
    Unroutable,
    Suppressed,
}

/// Process-wide gate used by dial sites that have no access to the swarm event loop state.
pub fn global() -> &'static IpFamilyGate {
    static GATE: OnceLock<IpFamilyGate> = OnceLock::new();
    GATE.get_or_init(|| IpFamilyGate::detect(true))
}

fn detect_capabilities(enable_ipv6: bool) -> (bool, bool) {
    // `connect` on a UDP socket only consults the routing table and picks a source address; no
    // packet leaves the host.
    let v4 = route_source("0.0.0.0:0", "8.8.8.8:53").is_some_and(|ip| !ip.is_unspecified());
    let v6 = enable_ipv6
        && route_source("[::]:0", "[2001:4860:4860::8888]:53")
            .is_some_and(|ip| is_global_unicast_ip(ip) && !is_ipv6_link_local_ip(ip));
    (v4, v6)
}

fn is_ipv6_link_local_ip(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V6(v6) if super::address_hygiene::is_ipv6_link_local(v6))
}

fn route_source(bind: &str, target: &str) -> Option<IpAddr> {
    let socket = UdpSocket::bind(bind).ok()?;
    socket.connect(target).ok()?;
    socket.local_addr().ok().map(|a| a.ip())
}

/// Extract `(address, is_hard_failure)` pairs from a failed outgoing dial.
///
/// Local rejections (`TransportError::MultiaddrNotSupported`, emitted in 0ms by
/// `IpFamilyGuardTransport` / `DialPolicyGuardTransport`) are excluded so they never count as
/// network dial failures or trigger spurious soft-suppression warnings.
pub fn classify_dial_error(error: &DialError) -> Vec<(Multiaddr, bool)> {
    let DialError::Transport(failures) = error else {
        return Vec::new();
    };
    failures
        .iter()
        .filter_map(|(addr, err)| match err {
            TransportError::MultiaddrNotSupported(_) => None,
            TransportError::Other(io) => Some((addr.clone(), is_unreachable(io))),
        })
        .collect()
}

fn is_unreachable(error: &io::Error) -> bool {
    // ENETUNREACH / EHOSTUNREACH (Linux 101/113, macOS 51/65) and WSAENETUNREACH/WSAEHOSTUNREACH.
    matches!(
        error.raw_os_error(),
        Some(101 | 113 | 51 | 65 | 10051 | 10065)
    ) || matches!(
        error.kind(),
        io::ErrorKind::NetworkUnreachable | io::ErrorKind::HostUnreachable
    )
}

/// Central transport wrapper that enforces local IP-family routability at the dial boundary.
///
/// Any dial to a global address whose IP family is locally unroutable (e.g., `/ip6/` on an
/// IPv4-only host, or `/ip4/` on an IPv6-only host) is rejected immediately with
/// `TransportError::MultiaddrNotSupported` before touching a TCP/QUIC socket. This guarantees
/// that internal libp2p behaviours (Kademlia, DCUtR, AutoNAT, Identify, cached reconnects, and
/// `recovery restore`) never transmit packets to an unroutable IP family.
pub struct IpFamilyGuardTransport<T> {
    inner: T,
    gate: &'static IpFamilyGate,
}

impl<T> IpFamilyGuardTransport<T> {
    pub fn new(inner: T) -> Self {
        Self {
            inner,
            gate: global(),
        }
    }

    #[cfg(test)]
    pub fn with_gate(inner: T, gate: &'static IpFamilyGate) -> Self {
        Self { inner, gate }
    }
}

impl<T: Transport> Transport for IpFamilyGuardTransport<T> {
    type Output = T::Output;
    type Error = T::Error;
    type ListenerUpgrade = T::ListenerUpgrade;
    type Dial = T::Dial;

    fn listen_on(
        &mut self,
        id: ListenerId,
        addr: Multiaddr,
    ) -> Result<(), TransportError<Self::Error>> {
        self.inner.listen_on(id, addr)
    }

    fn remove_listener(&mut self, id: ListenerId) -> bool {
        self.inner.remove_listener(id)
    }

    fn dial(
        &mut self,
        addr: Multiaddr,
        opts: TransportDialOpts,
    ) -> Result<Self::Dial, TransportError<Self::Error>> {
        if !self.gate.try_admit_dial(&addr, Instant::now()) {
            tracing::trace!(
                addr = %addr,
                "IpFamilyGuardTransport blocked dial to unroutable/suppressed IP family"
            );
            return Err(TransportError::MultiaddrNotSupported(addr));
        }
        self.inner.dial(addr, opts)
    }

    fn poll(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<TransportEvent<Self::ListenerUpgrade, Self::Error>> {
        // SAFETY: structural projection to pinned `inner` field; `IpFamilyGuardTransport` is not `Drop`.
        let inner = unsafe { self.map_unchecked_mut(|s| &mut s.inner) };
        inner.poll(cx)
    }
}

/// Outer transport dial guard enforcing [`crate::network::relay_addr::DialPolicy`] across ALL
/// Swarm dials — including Kademlia internal routing dials, DCUtR, Identify, and cached reconnects.
///
/// Rejects unroutable IP-family hops and outbound `/p2p-circuit/p2p/<target>` dials to peers in
/// DCUtR backoff or marked cross-family incompatible in 0ms without touching any socket.
/// `listen_on` is always passed through untouched so relay reservations are never blocked.
pub struct DialPolicyGuardTransport<T> {
    inner: T,
    policy: std::sync::Arc<crate::network::relay_addr::DialPolicy>,
}

impl<T> DialPolicyGuardTransport<T> {
    pub fn new(inner: T, policy: std::sync::Arc<crate::network::relay_addr::DialPolicy>) -> Self {
        Self { inner, policy }
    }
}

impl<T: Transport> Transport for DialPolicyGuardTransport<T> {
    type Output = T::Output;
    type Error = T::Error;
    type ListenerUpgrade = T::ListenerUpgrade;
    type Dial = T::Dial;

    fn listen_on(
        &mut self,
        id: ListenerId,
        addr: Multiaddr,
    ) -> Result<(), TransportError<Self::Error>> {
        self.inner.listen_on(id, addr)
    }

    fn remove_listener(&mut self, id: ListenerId) -> bool {
        self.inner.remove_listener(id)
    }

    fn dial(
        &mut self,
        addr: Multiaddr,
        opts: TransportDialOpts,
    ) -> Result<Self::Dial, TransportError<Self::Error>> {
        if self.policy.should_block_dial(&addr, Instant::now()) {
            tracing::trace!(
                addr = %addr,
                "DialPolicyGuardTransport blocked dial (unroutable family, DCUtR backoff, or cross-family circuit)"
            );
            return Err(TransportError::MultiaddrNotSupported(addr));
        }
        self.inner.dial(addr, opts)
    }

    fn poll(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<TransportEvent<Self::ListenerUpgrade, Self::Error>> {
        // SAFETY: structural projection to pinned `inner` field; `DialPolicyGuardTransport` is not `Drop`.
        let inner = unsafe { self.map_unchecked_mut(|s| &mut s.inner) };
        inner.poll(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use libp2p::PeerId;

    fn ma(s: &str) -> Multiaddr {
        s.parse().unwrap()
    }

    #[test]
    fn unroutable_family_drops_only_global_direct_addrs() {
        let gate = IpFamilyGate::with_capabilities(true, false);
        let now = Instant::now();
        let relay = PeerId::random();
        let out = gate.filter_dial_addrs(
            vec![
                ma("/ip6/2600:1900::1/udp/9010/quic-v1"),
                ma("/ip4/35.210.2.3/udp/9010/quic-v1"),
                ma("/ip6/::1/udp/9010/quic-v1"),
                ma("/ip6/fe80::1/tcp/9010"),
                ma("/dns/boot1.backdit.org/tcp/9010"),
                ma("/dns6/boot1.backdit.org/tcp/9010"),
                // Relay hop is IPv4 (reachable) even though the destination peer is IPv6-only.
                ma(&format!(
                    "/ip4/35.210.2.3/udp/9010/quic-v1/p2p/{relay}/p2p-circuit"
                )),
                // Relay hop itself is IPv6: unreachable from this host.
                ma(&format!(
                    "/ip6/2600:1900::1/udp/9010/quic-v1/p2p/{relay}/p2p-circuit"
                )),
            ],
            now,
        );
        assert_eq!(out.dropped_unroutable, 3);
        let kept: Vec<_> = out.addrs.iter().map(|a| a.to_string()).collect();
        assert!(
            kept.iter()
                .any(|a| a.starts_with("/ip4/35.210.2.3/udp/9010/quic-v1/p2p/"))
        );
        assert!(kept.iter().any(|a| a == "/ip6/::1/udp/9010/quic-v1"));
        assert!(kept.iter().any(|a| a == "/ip6/fe80::1/tcp/9010"));
        assert!(kept.iter().any(|a| a == "/dns/boot1.backdit.org/tcp/9010"));
        assert!(!kept.iter().any(|a| a.contains("2600:1900")));
    }

    #[test]
    fn repeated_failures_suppress_dead_family_only_while_other_family_works() {
        let t0 = Instant::now();
        // Offline host: IPv4 failing with nothing else working must never self-blackhole.
        let offline = IpFamilyGate::with_capabilities(true, true);
        assert!(!offline.record_failure(IpFamily::V4, true, t0));
        assert!(offline.allows(IpFamily::V4, t0));

        let gate = IpFamilyGate::with_capabilities(true, true);
        gate.record_success(IpFamily::V6);
        assert!(!gate.record_failure(IpFamily::V4, false, t0));
        assert!(!gate.record_failure(IpFamily::V4, false, t0));
        assert!(gate.record_failure(IpFamily::V4, false, t0));
        assert!(gate.is_suppressed(IpFamily::V4, t0 + Duration::from_secs(60)));
        assert!(gate.allows(IpFamily::V6, t0));

        // After the window one probe is let through; a failure extends to the 30 min cap.
        let t1 = t0 + MIN_SUPPRESSION + Duration::from_secs(1);
        assert!(gate.allows(IpFamily::V4, t1));
        assert!(gate.record_failure(IpFamily::V4, false, t1));
        assert!(gate.is_suppressed(IpFamily::V4, t1 + MIN_SUPPRESSION + Duration::from_secs(1)));
        assert!(!gate.is_suppressed(IpFamily::V4, t1 + MAX_SUPPRESSION + Duration::from_secs(1)));

        gate.record_success(IpFamily::V4);
        assert!(gate.allows(IpFamily::V4, t1));
    }

    #[test]
    fn half_open_reprobe_admits_single_dial_and_resuppresses_on_failure() {
        let gate = IpFamilyGate::with_capabilities(true, true);
        let t0 = Instant::now();
        gate.record_success_at(IpFamily::V6, t0);
        let v4_a = ma("/ip4/35.210.2.3/udp/9010/quic-v1");
        let v4_b = ma("/ip4/35.211.176.102/udp/9010/quic-v1");
        let v6_a = ma("/ip6/2600:1900::1/udp/9010/quic-v1");

        // Suppress IPv4.
        assert!(gate.record_failure(IpFamily::V4, true, t0));
        assert!(gate.is_suppressed(IpFamily::V4, t0));
        assert!(!gate.is_effectively_routable(IpFamily::V4, t0));
        assert!(!gate.try_admit_dial(&v4_a, t0));

        // While suppressed, filter_dial_addrs drops suppressed addresses instead of unleashing them.
        let only_v4 = vec![v4_a.clone()];
        let out = gate.filter_dial_addrs(only_v4, t0);
        assert!(out.addrs.is_empty());
        assert_eq!(out.dropped_suppressed, 1);

        let mixed = vec![v4_a.clone(), v6_a.clone()];
        let out = gate.filter_dial_addrs(mixed, t0);
        assert_eq!(out.addrs, vec![v6_a]);
        assert_eq!(out.dropped_suppressed, 1);

        // Once suppression window expires, half-open allows AT MOST 1 probe dial.
        let t1 = t0 + MIN_SUPPRESSION + Duration::from_secs(1);
        assert!(!gate.is_effectively_routable(IpFamily::V4, t1));
        assert!(
            gate.try_admit_dial(&v4_a, t1),
            "first half-open probe must be admitted"
        );
        assert!(
            !gate.try_admit_dial(&v4_b, t1),
            "second concurrent dial during half-open probe must be blocked"
        );

        // If the single probe fails, suppression immediately extends to MAX_SUPPRESSION (30 min).
        assert!(gate.record_failure(IpFamily::V4, false, t1 + Duration::from_secs(5)));
        assert!(gate.is_suppressed(IpFamily::V4, t1 + Duration::from_secs(60)));
        assert!(!gate.try_admit_dial(&v4_a, t1 + Duration::from_secs(60)));

        // Direct global success lifts suppression completely.
        let t2 = t1 + Duration::from_secs(5) + MAX_SUPPRESSION + Duration::from_secs(1);
        assert!(gate.try_admit_dial(&v4_a, t2));
        gate.note_connection_opened(&v4_a, t2);
        assert!(gate.is_effectively_routable(IpFamily::V4, t2));
        assert!(gate.try_admit_dial(&v4_b, t2));
    }

    #[test]
    fn statically_unroutable_family_and_multiaddr_not_supported_never_trigger_soft_suppression() {
        let gate = IpFamilyGate::with_capabilities(true, false);
        let t0 = Instant::now();
        gate.record_success_at(IpFamily::V4, t0);

        // Even repeated failures on statically unroutable IPv6 must NEVER start suppression.
        let v6_global = ma("/ip6/2600:1900::1/udp/9010/quic-v1");
        for _ in 0..5 {
            assert!(
                gate.note_dial_result(&v6_global, false, false, t0)
                    .is_none()
            );
            assert!(!gate.is_suppressed(IpFamily::V6, t0));
        }

        // MultiaddrNotSupported from IpFamilyGuardTransport is excluded by classify_dial_error.
        let rejected = DialError::Transport(vec![(
            v6_global.clone(),
            TransportError::MultiaddrNotSupported(v6_global),
        )]);
        assert!(classify_dial_error(&rejected).is_empty());
    }

    #[test]
    fn unreachable_errors_are_hard_failures() {
        let hard = DialError::Transport(vec![(
            ma("/ip6/2600:1900::1/udp/9010/quic-v1"),
            TransportError::Other(io::Error::from_raw_os_error(if cfg!(windows) {
                10051
            } else {
                101
            })),
        )]);
        assert_eq!(
            classify_dial_error(&hard),
            vec![(ma("/ip6/2600:1900::1/udp/9010/quic-v1"), true)]
        );
        let soft = DialError::Transport(vec![(
            ma("/ip4/35.210.2.3/tcp/9010"),
            TransportError::Other(io::Error::from(io::ErrorKind::TimedOut)),
        )]);
        assert_eq!(
            classify_dial_error(&soft),
            vec![(ma("/ip4/35.210.2.3/tcp/9010"), false)]
        );
    }

    #[test]
    fn detection_never_panics_and_respects_ipv6_opt_out() {
        let (_, v6) = detect_capabilities(false);
        assert!(!v6);
        let _ = detect_capabilities(true);
    }

    #[test]
    fn active_direct_conn_or_recent_success_prevents_false_soft_suppression() {
        let gate = IpFamilyGate::with_capabilities(true, true);
        let t0 = Instant::now();
        gate.record_success_at(IpFamily::V6, t0);
        // Dual-stack NAT node has an active direct IPv4 connection (e.g. to boot1/boot2).
        let boot_v4 = ma("/ip4/198.51.100.1/udp/9010/quic-v1");
        gate.note_connection_opened(&boot_v4, t0);

        // Repeated soft timeouts dialing unreachable/firewalled IPv4 peers must NOT suppress IPv4.
        let firewalled_v4 = ma("/ip4/35.212.150.76/udp/9010/quic-v1");
        for i in 0..10 {
            let t = t0 + Duration::from_secs(i * 60);
            assert!(
                gate.note_dial_result(&firewalled_v4, false, false, t)
                    .is_none(),
                "active direct IPv4 connection must prevent soft suppression"
            );
            assert!(gate.allows(IpFamily::V4, t));
        }

        // Even right after closing the direct IPv4 connection, recent success within 15 min
        // prevents soft suppression.
        gate.note_connection_closed(&boot_v4);
        let t_recent = t0 + Duration::from_secs(5 * 60);
        for _ in 0..5 {
            assert!(
                gate.note_dial_result(&firewalled_v4, false, false, t_recent)
                    .is_none()
            );
            assert!(gate.allows(IpFamily::V4, t_recent));
        }

        // Once there are 0 active direct IPv4 connections AND the recent-success grace has expired,
        // repeated soft timeouts DO suppress IPv4 (catching a broken/blackholed IPv4 route).
        let t_stale = t0 + RECENT_SUCCESS_GRACE + Duration::from_secs(1);
        assert!(
            gate.note_dial_result(&firewalled_v4, false, false, t_stale)
                .is_none()
        );
        assert!(
            gate.note_dial_result(&firewalled_v4, false, false, t_stale)
                .is_none()
        );
        assert_eq!(
            gate.note_dial_result(&firewalled_v4, false, false, t_stale),
            Some(IpFamily::V4)
        );
        assert!(gate.is_suppressed(IpFamily::V4, t_stale));
    }

    #[test]
    fn guard_transport_blocks_unroutable_family_and_allows_routable_and_loopback() {
        use libp2p::core::transport::MemoryTransport;

        static V4_ONLY: OnceLock<IpFamilyGate> = OnceLock::new();
        let v4_gate = V4_ONLY.get_or_init(|| IpFamilyGate::with_capabilities(true, false));
        let mut t_v4 = IpFamilyGuardTransport::with_gate(MemoryTransport::default(), v4_gate);

        let v6_global: Multiaddr = "/ip6/2600:1900::7/udp/9010/quic-v1".parse().unwrap();
        let v4_global: Multiaddr = "/ip4/198.51.100.7/udp/9010/quic-v1".parse().unwrap();
        let v6_loopback: Multiaddr = "/ip6/::1/tcp/9010".parse().unwrap();

        assert!(v4_gate.is_unroutable_addr(&v6_global));
        assert!(!v4_gate.is_unroutable_addr(&v4_global));
        assert!(!v4_gate.is_unroutable_addr(&v6_loopback));

        let err = match t_v4.dial(
            v6_global.clone(),
            TransportDialOpts {
                role: libp2p::core::Endpoint::Dialer,
                port_use: libp2p::core::transport::PortUse::Reuse,
            },
        ) {
            Err(e) => e,
            Ok(_) => panic!("IPv4-only guard transport must reject global /ip6/ dial"),
        };
        assert!(matches!(err, TransportError::MultiaddrNotSupported(a) if a == v6_global));

        static V6_ONLY: OnceLock<IpFamilyGate> = OnceLock::new();
        let v6_gate = V6_ONLY.get_or_init(|| IpFamilyGate::with_capabilities(false, true));
        let mut t_v6 = IpFamilyGuardTransport::with_gate(MemoryTransport::default(), v6_gate);
        assert!(v6_gate.is_unroutable_addr(&v4_global));
        let err = match t_v6.dial(
            v4_global.clone(),
            TransportDialOpts {
                role: libp2p::core::Endpoint::Dialer,
                port_use: libp2p::core::transport::PortUse::Reuse,
            },
        ) {
            Err(e) => e,
            Ok(_) => panic!("IPv6-only guard transport must reject global /ip4/ dial"),
        };
        assert!(matches!(err, TransportError::MultiaddrNotSupported(a) if a == v4_global));
    }

    #[test]
    fn dial_policy_guard_blocks_backed_off_and_cross_family_circuit_dials_outside_placement_routes()
    {
        use crate::network::relay_addr::DialPolicy;
        use libp2p::core::transport::MemoryTransport;
        use libp2p::identity::Keypair;

        static V4_ONLY_POLICY_GATE: OnceLock<IpFamilyGate> = OnceLock::new();
        let gate = V4_ONLY_POLICY_GATE.get_or_init(|| IpFamilyGate::with_capabilities(true, false));
        let policy = DialPolicy::with_gate(gate);
        let mut transport =
            DialPolicyGuardTransport::new(MemoryTransport::default(), policy.clone());

        let relay = Keypair::generate_ed25519().public().to_peer_id();
        let target = Keypair::generate_ed25519().public().to_peer_id();
        let circuit_dial: Multiaddr =
            format!("/ip4/198.51.100.1/tcp/9010/p2p/{relay}/p2p-circuit/p2p/{target}")
                .parse()
                .unwrap();
        let reservation_listen: Multiaddr =
            format!("/ip4/198.51.100.1/tcp/9010/p2p/{relay}/p2p-circuit")
                .parse()
                .unwrap();

        let dial_opts = TransportDialOpts {
            role: libp2p::core::Endpoint::Dialer,
            port_use: libp2p::core::transport::PortUse::Reuse,
        };

        // 1. Before backoff, DialPolicy does NOT block the circuit dial.
        assert!(!policy.should_block_dial(&circuit_dial, Instant::now()));

        // 2. After DCUtR failure, DialPolicyGuardTransport blocks the circuit dial in 0ms
        //    (closing the Kademlia ToSwarm::Dial bypass), while relay listen_on is unaffected.
        policy.record_dcutr_failure(target, Instant::now());
        assert!(policy.should_block_dial(&circuit_dial, Instant::now()));
        assert!(!policy.should_block_dial(&reservation_listen, Instant::now()));
        let err = match transport.dial(circuit_dial.clone(), dial_opts) {
            Err(e) => e,
            Ok(_) => panic!("backed-off circuit dial must be rejected"),
        };
        assert!(matches!(err, TransportError::MultiaddrNotSupported(a) if a == circuit_dial));

        // 3. Clearing backoff re-allows the circuit dial.
        policy.clear_peer(&target);
        assert!(!policy.should_block_dial(&circuit_dial, Instant::now()));

        // 4. Marking peer cross-family incompatible (IPv6-only direct addr on IPv4-only host)
        //    also blocks outbound /p2p-circuit dials at the transport layer.
        let v6_only_addrs: Vec<Multiaddr> =
            vec!["/ip6/2600:1900::7/udp/9010/quic-v1".parse().unwrap()];
        policy.note_peer_addrs(target, &v6_only_addrs);
        assert!(policy.should_block_dial(&circuit_dial, Instant::now()));
        let err = match transport.dial(circuit_dial.clone(), dial_opts) {
            Err(e) => e,
            Ok(_) => panic!("cross-family circuit dial must be rejected"),
        };
        assert!(matches!(err, TransportError::MultiaddrNotSupported(a) if a == circuit_dial));
    }

    #[tokio::test]
    async fn dns_wrapped_ip_family_guard_skips_unroutable_resolved_record_and_dials_routable() {
        // Verify that placing `IpFamilyGuardTransport` *underneath* DNS causes resolved
        // unroutable family records to be rejected in 0ms before touching the inner transport,
        // while the routable family record reaches the inner transport cleanly.
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct RecordingTransport {
            dialed: std::sync::Arc<Mutex<Vec<Multiaddr>>>,
            calls: std::sync::Arc<AtomicUsize>,
        }

        impl Transport for RecordingTransport {
            type Output = ();
            type Error = io::Error;
            type ListenerUpgrade = futures::future::Pending<Result<(), io::Error>>;
            type Dial = futures::future::Ready<Result<(), io::Error>>;

            fn listen_on(
                &mut self,
                _: ListenerId,
                addr: Multiaddr,
            ) -> Result<(), TransportError<Self::Error>> {
                Err(TransportError::MultiaddrNotSupported(addr))
            }

            fn remove_listener(&mut self, _: ListenerId) -> bool {
                false
            }

            fn dial(
                &mut self,
                addr: Multiaddr,
                _: TransportDialOpts,
            ) -> Result<Self::Dial, TransportError<Self::Error>> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                self.dialed.lock().unwrap().push(addr);
                Ok(futures::future::ready(Ok(())))
            }

            fn poll(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
            ) -> Poll<TransportEvent<Self::ListenerUpgrade, Self::Error>> {
                Poll::Pending
            }
        }

        static V4_ONLY_DNS_GATE: OnceLock<IpFamilyGate> = OnceLock::new();
        let gate = V4_ONLY_DNS_GATE.get_or_init(|| IpFamilyGate::with_capabilities(true, false));
        let dialed = std::sync::Arc::new(Mutex::new(Vec::new()));
        let calls = std::sync::Arc::new(AtomicUsize::new(0));
        let mut guarded = IpFamilyGuardTransport::with_gate(
            RecordingTransport {
                dialed: dialed.clone(),
                calls: calls.clone(),
            },
            gate,
        );

        let dial_opts = TransportDialOpts {
            role: libp2p::core::Endpoint::Dialer,
            port_use: libp2p::core::transport::PortUse::Reuse,
        };

        // Simulate libp2p-dns iterating over resolved [AAAA, A] records in order:
        let resolved_records: Vec<Multiaddr> = vec![
            "/ip6/2600:1900::7/udp/9010/quic-v1".parse().unwrap(),
            "/ip4/198.51.100.7/udp/9010/quic-v1".parse().unwrap(),
        ];
        let mut succeeded = false;
        for addr in resolved_records {
            match guarded.dial(addr, dial_opts) {
                Ok(fut) => {
                    fut.await.unwrap();
                    succeeded = true;
                    break;
                }
                Err(TransportError::MultiaddrNotSupported(_)) => {
                    // libp2p-dns immediately skips MultiaddrNotSupported without touching OS sockets.
                    continue;
                }
                Err(other) => panic!("unexpected error: {other:?}"),
            }
        }
        assert!(succeeded);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            *dialed.lock().unwrap(),
            vec![
                "/ip4/198.51.100.7/udp/9010/quic-v1"
                    .parse::<Multiaddr>()
                    .unwrap()
            ]
        );
    }
}
