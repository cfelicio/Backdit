use serde::{Deserialize, Serialize};

use super::DEFAULT_POW_DIFFICULTY;

fn default_port() -> u16 {
    9010
}
fn default_api_port() -> u16 {
    crate::api::DEFAULT_API_PORT
}
fn default_pow_difficulty() -> u32 {
    DEFAULT_POW_DIFFICULTY
}
fn default_true() -> bool {
    true
}
fn default_attestation_quorum() -> usize {
    0
}
fn default_attestation_window_secs() -> u64 {
    3600
}

/// Network peering policy.
///
/// - `open`: current/default behavior (discover/peer with anyone)
/// - `friends_only`: only connect to and exchange shards with peers listed in `network.friends`
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum NetworkMode {
    /// Open network (default).
    #[default]
    Open,
    /// Friends-only mode (trusted cluster / allowlist).
    FriendsOnly,
}

/// Build hash enforcement policy for Identify metadata.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum BuildHashPolicy {
    /// Do not enforce build hash checks.
    #[default]
    Off,
    /// Require peer build hash to be in the allowlist.
    Allowlist,
    /// Require peer build hash to match a strict majority of trusted peers.
    FriendsMajority,
}

/// Connection-budget profile for desktop nodes vs public bootstrap/seed relays.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum NetworkProfile {
    #[default]
    Desktop,
    Bootstrap,
    Seed,
}

pub const DEFAULT_DESKTOP_MAX_INCOMING_CONNECTIONS: u32 = 96;
pub const DEFAULT_DESKTOP_MAX_OUTGOING_CONNECTIONS: u32 = 96;
pub const DEFAULT_BOOTSTRAP_MAX_INCOMING_CONNECTIONS: u32 = 1024;
pub const DEFAULT_BOOTSTRAP_MAX_OUTGOING_CONNECTIONS: u32 = 256;
pub const DEFAULT_MAX_ESTABLISHED_PER_PEER: u32 = 8;
pub const DEFAULT_IDLE_CONNECTION_TIMEOUT_SECS: u64 = 300;
pub const DEFAULT_MAX_READY_SESSIONS: usize = 256;
pub const BOOTSTRAP_MAX_READY_SESSIONS: usize = 512;
pub const MAX_CONFIGURABLE_READY_SESSIONS: usize = 512;

/// Circuit Relay v2 server caps enforced on `Bootstrap` / `Seed` profiles (and any node with the
/// relay server enabled). Circuits are strictly signaling-only (Noise + Yamux + Identify + DCUtR
/// `CONNECT`/`SYNC` hole-punch coordination + margin); bulk storage data is enforced direct-only
/// and must never traverse `/p2p-circuit`.
pub const RELAY_MAX_CIRCUIT_DURATION_SECS: u64 = 60;
pub const RELAY_MAX_CIRCUIT_BYTES: u64 = 128 * 1024;
/// Reservation lifetime advertised by relays; clients renew automatically before expiry.
pub const RELAY_RESERVATION_DURATION_SECS: u64 = 60 * 60;
pub const RELAY_MAX_RESERVATIONS: usize = 256;
pub const RELAY_MAX_RESERVATIONS_PER_PEER: usize = 2;
pub const RELAY_MAX_CIRCUITS: usize = 64;
pub const RELAY_MAX_CIRCUITS_PER_PEER: usize = 4;

/// QUIC keep-alive probe interval; kept below typical GCP / home-router UDP mapping timeouts
/// (~30s) so NAT mappings and bootnode connections survive idle periods.
pub const QUIC_KEEP_ALIVE_INTERVAL_SECS: u64 = 20;
/// QUIC idle timeout: must stay comfortably above the keep-alive interval.
pub const QUIC_MAX_IDLE_TIMEOUT_MILLIS: u32 = 60_000;

/// Compiled-in dual-stack DNS bootnodes used when `NetworkConfig::bootnodes` is empty in
/// `NetworkMode::Open` (automatically skipped in `NetworkMode::FriendsOnly`).
pub const DEFAULT_BOOTNODES: &[&str] = &[
    "/dns/boot1.backdit.org/tcp/9010/p2p/12D3KooWBbeiX8C7E2wNUvdEWSHHYHCUqZaZ87iBCQBMJKziz45d",
    "/dns/boot1.backdit.org/udp/9010/quic-v1/p2p/12D3KooWBbeiX8C7E2wNUvdEWSHHYHCUqZaZ87iBCQBMJKziz45d",
    "/dns/boot2.backdit.org/tcp/9010/p2p/12D3KooWJvZsA7CR7DMZVH57os5PbLi1VRc4REpHBeHev4fc49Qm",
    "/dns/boot2.backdit.org/udp/9010/quic-v1/p2p/12D3KooWJvZsA7CR7DMZVH57os5PbLi1VRc4REpHBeHev4fc49Qm",
];

/// Network-related configuration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NetworkConfig {
    /// Network peering policy.
    #[serde(default)]
    pub mode: NetworkMode,
    /// Resource/connection profile (`desktop`, `bootstrap`, or `seed`).
    #[serde(default)]
    pub profile: NetworkProfile,
    /// Explicit private-cluster opt-in; repeated host accounts never claim
    /// independent-host durability. Unsupported for the public network.
    #[serde(default)]
    pub allow_degraded_backups: bool,

    /// Alpha convenience for `open` mode: when fewer than 14 distinct eligible hosts (or fewer
    /// than 7 distinct `/24`/`/48` subnets) are reachable on the public mesh, maximize distinct
    /// accounts/subnets first and wrap round-robin to complete all 14 RS(8+6) shards.
    #[serde(default = "default_true")]
    pub allow_degraded_open_mesh: bool,

    /// Optional override for maximum established inbound connections.
    #[serde(default)]
    pub max_incoming_connections: Option<u32>,

    /// Optional override for maximum established outbound connections.
    #[serde(default)]
    pub max_outgoing_connections: Option<u32>,

    /// Optional host override for maximum authenticated `Ready` placement sessions (up to 512).
    #[serde(default)]
    pub max_ready_sessions: Option<usize>,

    /// Port to listen on for P2P connections.
    #[serde(default = "default_port")]
    pub port: u16,

    /// Port to listen on for the local Web UI / HTTP API (`BACKDIT_API_PORT`).
    #[serde(default = "default_api_port")]
    pub api_port: u16,

    /// Enable dual-stack IPv6 listeners alongside IPv4 (`BACKDIT_ENABLE_IPV6`). Best-effort on IPv4-only OSes.
    #[serde(default = "default_true")]
    pub enable_ipv6: bool,

    /// Override router UPnP port mapping (`BACKDIT_ENABLE_UPNP`). Defaults to `true` on Desktop and `false` on Bootstrap/Seed.
    #[serde(default)]
    pub enable_upnp: Option<bool>,

    /// Override signaling-only Circuit Relay v2 server (`BACKDIT_ENABLE_RELAY_SERVER`). Defaults to `true` on Bootstrap/Seed and `false` on Desktop.
    #[serde(default)]
    pub enable_relay_server: Option<bool>,

    /// Allow dialing and storing loopback/private (RFC 1918 / CGNAT / ULA) peer addresses in
    /// Kademlia (`BACKDIT_ALLOW_LOCAL_PEERS`). When unset, local routing is enabled
    /// automatically for `FriendsOnly` / `allow_degraded_backups`, local/private bootnodes or
    /// external addresses, and unanchored standalone nodes accepting direct loopback peers.
    #[serde(default)]
    pub allow_local_peers: Option<bool>,

    /// List of bootstrap node multiaddresses.
    #[serde(default)]
    pub bootnodes: Vec<String>,

    /// Explicit external multiaddresses to announce to the swarm.
    #[serde(default)]
    pub external_addresses: Vec<String>,

    /// List of allowlisted device `PeerId`s for `friends_only` peering and `friends_majority`
    /// build-hash attestation. Does not bypass bilateral storage credit; use
    /// `[[economy.trusted_accounts]]` keyed by `AccountId` for explicit asymmetric hosting quotas.
    #[serde(default)]
    pub friends: Vec<String>,

    /// Permanently banned peer IDs.
    ///
    /// These peers should be considered operator-blocked and should be disconnected
    /// and refused service.
    #[serde(default)]
    pub banned_peers: Vec<String>,

    /// POW puzzle difficulty (leading zero bits required for handshake).
    #[serde(default = "default_pow_difficulty")]
    pub pow_difficulty: u32,

    /// Build hash enforcement policy for Identify metadata.
    #[serde(default)]
    pub build_hash_policy: BuildHashPolicy,

    /// Trusted build hashes (lowercase hex), used by the allowlist policy.
    #[serde(default)]
    pub trusted_build_hashes: Vec<String>,

    /// Required number of trusted peers that must be observed with the same build hash.
    /// Set to 0 to disable quorum attestation checks.
    #[serde(default = "default_attestation_quorum")]
    pub attestation_quorum: usize,

    /// Time window (in seconds) for trusted peer build hash observations.
    #[serde(default = "default_attestation_window_secs")]
    pub attestation_window_secs: u64,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            mode: NetworkMode::Open,
            profile: NetworkProfile::Desktop,
            allow_degraded_backups: false,
            allow_degraded_open_mesh: default_true(),
            max_incoming_connections: None,
            max_outgoing_connections: None,
            max_ready_sessions: None,
            port: default_port(),
            api_port: default_api_port(),
            enable_ipv6: default_true(),
            enable_upnp: None,
            enable_relay_server: None,
            allow_local_peers: None,
            bootnodes: Vec::new(),
            external_addresses: Vec::new(),
            friends: Vec::new(),
            banned_peers: Vec::new(),
            pow_difficulty: default_pow_difficulty(),
            build_hash_policy: BuildHashPolicy::Off,
            trusted_build_hashes: Vec::new(),
            attestation_quorum: default_attestation_quorum(),
            attestation_window_secs: default_attestation_window_secs(),
        }
    }
}

impl NetworkConfig {
    /// Trim, deduplicate, and validate explicit bootnode multiaddresses (`<transport>/p2p/<PeerId>`).
    pub fn normalize_bootnodes<I, S>(entries: I) -> Result<Vec<String>, String>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut normalized = Vec::new();
        for entry in entries {
            let trimmed = entry.as_ref().trim();
            if trimmed.is_empty() {
                continue;
            }
            let addr = trimmed
                .parse::<libp2p::Multiaddr>()
                .map_err(|e| format!("Invalid bootnode multiaddress '{trimmed}': {e}"))?;
            let has_peer_id = addr
                .iter()
                .any(|p| matches!(p, libp2p::multiaddr::Protocol::P2p(_)));
            if !has_peer_id {
                return Err(format!(
                    "Invalid bootnode multiaddress '{trimmed}': missing /p2p/<PeerId>"
                ));
            }
            if !normalized.iter().any(|existing| existing == trimmed) {
                normalized.push(trimmed.to_string());
            }
        }
        Ok(normalized)
    }

    /// Effective bootstrap peer list: configured `bootnodes` when non-empty, or compiled-in
    /// `DEFAULT_BOOTNODES` in `NetworkMode::Open` (skipped in `FriendsOnly`, standalone
    /// `NetworkProfile::Bootstrap` servers, or explicit `allow_local_peers = true` configs).
    pub fn effective_bootnodes(&self) -> Vec<String> {
        if !self.bootnodes.is_empty()
            || self.mode == NetworkMode::FriendsOnly
            || self.profile == NetworkProfile::Bootstrap
            || self.allow_local_peers == Some(true)
        {
            self.bootnodes.clone()
        } else {
            DEFAULT_BOOTNODES.iter().map(|s| (*s).to_string()).collect()
        }
    }

    /// Effective UPnP auto-mapping setting: defaults `true` on Desktop and `false` on Bootstrap/Seed.
    pub fn effective_enable_upnp(&self) -> bool {
        self.enable_upnp
            .unwrap_or(self.profile == NetworkProfile::Desktop)
    }

    /// Effective Circuit Relay v2 signaling server setting: defaults `true` on Bootstrap/Seed and `false` on Desktop.
    pub fn effective_enable_relay_server(&self) -> bool {
        self.enable_relay_server.unwrap_or(matches!(
            self.profile,
            NetworkProfile::Bootstrap | NetworkProfile::Seed
        ))
    }

    /// Single source of truth for `< 14`-peer degraded-host wrapping across uploads,
    /// recovery capsule publishing, sentinel republishing, and clean-machine recovery restore.
    ///
    /// - `allow_degraded_open_mesh` (`Open` mode): temporary pre-launch alpha switch (default
    ///   `true`) for small `< 14`-peer public testnets.
    /// - `allow_degraded_backups` (`FriendsOnly` mode): permanent opt-in for private friend
    ///   clusters with fewer than 14 peers (default `false`).
    pub fn allows_degraded_hosts(&self) -> bool {
        (self.mode == NetworkMode::Open && self.allow_degraded_open_mesh)
            || (self.mode == NetworkMode::FriendsOnly && self.allow_degraded_backups)
    }
    /// Effective inbound established connection ceiling for `connection_limits::Behaviour`.
    pub fn effective_max_incoming_connections(&self) -> u32 {
        self.max_incoming_connections.unwrap_or(match self.profile {
            NetworkProfile::Desktop => DEFAULT_DESKTOP_MAX_INCOMING_CONNECTIONS,
            NetworkProfile::Bootstrap | NetworkProfile::Seed => {
                DEFAULT_BOOTSTRAP_MAX_INCOMING_CONNECTIONS
            }
        })
    }

    /// Effective outbound established connection ceiling for `connection_limits::Behaviour`.
    pub fn effective_max_outgoing_connections(&self) -> u32 {
        self.max_outgoing_connections.unwrap_or(match self.profile {
            NetworkProfile::Desktop => DEFAULT_DESKTOP_MAX_OUTGOING_CONNECTIONS,
            NetworkProfile::Bootstrap | NetworkProfile::Seed => {
                DEFAULT_BOOTSTRAP_MAX_OUTGOING_CONNECTIONS
            }
        })
    }

    /// Effective total established connection ceiling (`incoming + outgoing`).
    pub fn effective_max_established_connections(&self) -> u32 {
        self.effective_max_incoming_connections()
            .saturating_add(self.effective_max_outgoing_connections())
    }

    /// Effective host-side `Admission` `Ready` session ceiling.
    pub fn effective_max_ready_sessions(&self) -> usize {
        self.max_ready_sessions
            .unwrap_or(match self.profile {
                NetworkProfile::Desktop => DEFAULT_MAX_READY_SESSIONS,
                NetworkProfile::Bootstrap | NetworkProfile::Seed => BOOTSTRAP_MAX_READY_SESSIONS,
            })
            .min(MAX_CONFIGURABLE_READY_SESSIONS)
    }

    /// Effective Kademlia `max_provided_keys` budget for DHT `MemoryStoreConfig`.
    pub fn effective_kad_max_provided_keys(&self) -> usize {
        match self.profile {
            NetworkProfile::Desktop => 16_384,
            NetworkProfile::Bootstrap | NetworkProfile::Seed => 65_536,
        }
    }

    /// Passive Kademlia random-walk dial ceiling (`max_outgoing / 2`, e.g., `48` on Desktop).
    pub fn effective_soft_discovery_cap(&self) -> usize {
        let outgoing = self.effective_max_outgoing_connections();
        if outgoing == 0 {
            0
        } else {
            (outgoing / 2).max(1) as usize
        }
    }

    /// Inbound connection pruning watermark (`75%` of `effective_max_incoming_connections`, e.g., `72` on Desktop).
    pub fn effective_soft_incoming_watermark(&self) -> usize {
        let incoming = self.effective_max_incoming_connections();
        if incoming == 0 {
            0
        } else {
            ((incoming as u64).saturating_mul(3) / 4).max(1) as usize
        }
    }

    /// Outbound connection pruning watermark (`75%` of `effective_max_outgoing_connections`, e.g., `72` on Desktop).
    pub fn effective_soft_outgoing_watermark(&self) -> usize {
        let outgoing = self.effective_max_outgoing_connections();
        if outgoing == 0 {
            0
        } else {
            ((outgoing as u64).saturating_mul(3) / 4).max(1) as usize
        }
    }

    /// Total connection pruning watermark (`75%` of `effective_max_established_connections`, e.g., `144` on Desktop).
    pub fn effective_soft_total_watermark(&self) -> usize {
        let total = self.effective_max_established_connections();
        if total == 0 {
            0
        } else {
            ((total as u64).saturating_mul(3) / 4).max(1) as usize
        }
    }

    /// Parse a configured `friends` entry (either bare `PeerId` or multiaddr containing `/p2p/<PeerId>`).
    pub fn parse_friend_peer_id(entry: &str) -> Option<libp2p::PeerId> {
        let trimmed = entry.trim();
        if let Ok(id) = trimmed.parse::<libp2p::PeerId>() {
            Some(id)
        } else if let Ok(ma) = trimmed.parse::<libp2p::Multiaddr>() {
            ma.iter().find_map(|p| match p {
                libp2p::multiaddr::Protocol::P2p(id) => Some(id),
                _ => None,
            })
        } else {
            None
        }
    }

    /// Returns `true` when `peer` is in the configured `network.friends` allowlist.
    pub fn is_friend_peer(&self, peer: &libp2p::PeerId) -> bool {
        self.friends
            .iter()
            .filter_map(|entry| Self::parse_friend_peer_id(entry))
            .any(|id| id == *peer)
    }
}
