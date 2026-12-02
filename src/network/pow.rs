//! Proof-of-Work puzzle functions for Sybil resistance.

use libp2p::PeerId;
use sha2::{Digest, Sha256};

/// Agent version prefix for Identify protocol.
pub const AGENT_VERSION_PREFIX: &str = "backdit/1.1.0";

/// Coarse storage capacity band advertised in Identify (`;tier=S|M|L|XL`) for 50/50 tier sampling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CapacityTier {
    /// `< 100 GiB`
    Small,
    /// `100 GiB .. 1000 GiB`
    Medium,
    /// `1 TiB .. 4 TiB`
    Large,
    /// `>= 4 TiB`
    XLarge,
}

impl CapacityTier {
    pub fn from_offered_gb(offered_gb: u64) -> Self {
        if offered_gb < 100 {
            Self::Small
        } else if offered_gb < 1_000 {
            Self::Medium
        } else if offered_gb < 4_000 {
            Self::Large
        } else {
            Self::XLarge
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Small => "S",
            Self::Medium => "M",
            Self::Large => "L",
            Self::XLarge => "XL",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "S" => Some(Self::Small),
            "M" => Some(Self::Medium),
            "L" => Some(Self::Large),
            "XL" => Some(Self::XLarge),
            _ => None,
        }
    }

    pub fn is_same_or_adjacent(self, other: Self) -> bool {
        let rank = |t: Self| match t {
            Self::Small => 0i8,
            Self::Medium => 1,
            Self::Large => 2,
            Self::XLarge => 3,
        };
        (rank(self) - rank(other)).abs() <= 1
    }
}

/// Count the number of leading zero bits in a byte slice.
#[inline]
pub fn count_leading_zero_bits(hash: &[u8]) -> u32 {
    let mut count = 0u32;
    for byte in hash {
        if *byte == 0 {
            count += 8;
        } else {
            count += byte.leading_zeros();
            break;
        }
    }
    count
}

/// Solve a POW puzzle for the given peer ID.
/// Returns a nonce such that SHA256(peer_id_bytes || nonce) has `difficulty` leading zero bits.
pub fn solve_puzzle(peer_id: &PeerId, difficulty: u32) -> u64 {
    let peer_bytes = peer_id.to_bytes();
    let mut nonce: u64 = 0;

    loop {
        let mut hasher = Sha256::new();
        hasher.update(&peer_bytes);
        hasher.update(nonce.to_le_bytes());
        let result = hasher.finalize();

        if count_leading_zero_bits(&result) >= difficulty {
            return nonce;
        }
        nonce = nonce.wrapping_add(1);
    }
}

/// Verify that a nonce is a valid POW solution for the given peer ID.
pub fn verify_puzzle(peer_id: &PeerId, nonce: u64, difficulty: u32) -> bool {
    let peer_bytes = peer_id.to_bytes();
    let mut hasher = Sha256::new();
    hasher.update(&peer_bytes);
    hasher.update(nonce.to_le_bytes());
    let result = hasher.finalize();
    let leading_zeros = count_leading_zero_bits(&result);
    let valid = leading_zeros >= difficulty;

    if !valid {
        tracing::debug!(
            peer_id = %peer_id,
            nonce = nonce,
            leading_zeros = leading_zeros,
            required_difficulty = difficulty,
            "POW verification failed: {} < {} leading zeros",
            leading_zeros, difficulty
        );
    }

    valid
}

/// Verify a POW solution and also return the computed leading-zero-bit count.
///
/// Useful for diagnostics when peers are repeatedly disconnected due to POW failures
/// (e.g., mismatched difficulty settings or non-Backdit peers).
pub fn verify_puzzle_detailed(peer_id: &PeerId, nonce: u64, difficulty: u32) -> (bool, u32) {
    let peer_bytes = peer_id.to_bytes();
    let mut hasher = Sha256::new();
    hasher.update(&peer_bytes);
    hasher.update(nonce.to_le_bytes());
    let result = hasher.finalize();
    let leading_zeros = count_leading_zero_bits(&result);
    (leading_zeros >= difficulty, leading_zeros)
}

/// Read the compile-time build hash, if provided.
pub fn current_build_hash() -> Option<&'static str> {
    option_env!("BACKDIT_BUILD_HASH")
}

/// Read the compile-time provenance hex blob, if provided.
pub fn current_provenance_hex() -> Option<&'static str> {
    option_env!("BACKDIT_PROVENANCE_HEX")
}

/// Read the compile-time provenance sha256, if provided.
pub fn current_provenance_sha256() -> Option<&'static str> {
    option_env!("BACKDIT_PROVENANCE_SHA256")
}

fn parse_agent_field<'a>(agent_version: &'a str, key: &str) -> Option<&'a str> {
    if !agent_version.starts_with(AGENT_VERSION_PREFIX) {
        return None;
    }

    agent_version.split(';').skip(1).find_map(|segment| {
        segment
            .split_once('=')
            .filter(|(k, _)| *k == key)
            .map(|(_, v)| v)
    })
}

/// Format the agent version string with the POW nonce and optional build hash / storage role.
pub fn format_agent_version(
    nonce: u64,
    build_hash: Option<&str>,
    provenance_hex: Option<&str>,
    provenance_sha256: Option<&str>,
) -> String {
    format_agent_version_with_storage(nonce, build_hash, provenance_hex, provenance_sha256, false)
}

/// Format the agent version string including whether the node operates in zero-storage (`Bootstrap`) mode.
pub fn format_agent_version_with_storage(
    nonce: u64,
    build_hash: Option<&str>,
    provenance_hex: Option<&str>,
    provenance_sha256: Option<&str>,
    zero_storage: bool,
) -> String {
    format_agent_version_with_storage_and_pool(
        nonce,
        build_hash,
        provenance_hex,
        provenance_sha256,
        zero_storage,
        !zero_storage,
    )
}

/// Format the agent version string including storage mode (`;storage=0`), bootstrap pool status (`;pool=open|closed`),
/// and optional coarse capacity tier (`;tier=S|M|L|XL`).
pub fn format_agent_version_with_storage_and_pool(
    nonce: u64,
    build_hash: Option<&str>,
    provenance_hex: Option<&str>,
    provenance_sha256: Option<&str>,
    zero_storage: bool,
    pool_open: bool,
) -> String {
    format_agent_version_with_storage_pool_and_tier(
        nonce,
        build_hash,
        provenance_hex,
        provenance_sha256,
        zero_storage,
        pool_open,
        None,
    )
}

pub fn format_agent_version_with_storage_pool_and_tier(
    nonce: u64,
    build_hash: Option<&str>,
    provenance_hex: Option<&str>,
    provenance_sha256: Option<&str>,
    zero_storage: bool,
    pool_open: bool,
    capacity_tier: Option<CapacityTier>,
) -> String {
    let mut version = format!("{};pow={}", AGENT_VERSION_PREFIX, nonce);
    if let Some(hash) = build_hash
        && !hash.trim().is_empty()
    {
        version.push_str(";build=");
        version.push_str(hash.trim());
    }
    if let Some(hex) = provenance_hex
        && !hex.trim().is_empty()
    {
        version.push_str(";prov=");
        version.push_str(hex.trim());
    }
    if let Some(sha) = provenance_sha256
        && !sha.trim().is_empty()
    {
        version.push_str(";provsha=");
        version.push_str(sha.trim());
    }
    if zero_storage {
        version.push_str(";storage=0");
    } else if let Some(tier) = capacity_tier {
        version.push_str(";tier=");
        version.push_str(tier.as_str());
    }
    version.push_str(if pool_open && !zero_storage {
        ";pool=open"
    } else {
        ";pool=closed"
    });
    version
}

/// Parse coarse capacity tier (`;tier=S|M|L|XL`) from an Identify agent version string.
pub fn parse_capacity_tier(agent_version: &str) -> Option<CapacityTier> {
    parse_agent_field(agent_version, "tier").and_then(CapacityTier::parse)
}

/// Parse whether the peer advertised pure zero-storage (`;storage=0`) routing/bootstrap mode.
pub fn parse_is_zero_storage(agent_version: &str) -> bool {
    parse_agent_field(agent_version, "storage").is_some_and(|v| v == "0")
}

/// Parse whether the peer advertised `;pool=open` (`Some(true)`) or `;pool=closed` (`Some(false)`).
pub fn parse_is_pool_open(agent_version: &str) -> Option<bool> {
    match parse_agent_field(agent_version, "pool") {
        Some("open") => Some(true),
        Some("closed") => Some(false),
        _ => None,
    }
}

/// Parse the POW nonce from an agent version string.
pub fn parse_pow_nonce(agent_version: &str) -> Option<u64> {
    // Format: "backdit/1.0.0;pow=12345;build=..."
    parse_agent_field(agent_version, "pow").and_then(|s| s.parse().ok())
}

/// Parse the build hash from an agent version string.
pub fn parse_build_hash(agent_version: &str) -> Option<String> {
    parse_agent_field(agent_version, "build").map(|s| s.to_string())
}

/// Parse the provenance hex blob from an agent version string.
pub fn parse_provenance_hex(agent_version: &str) -> Option<String> {
    parse_agent_field(agent_version, "prov").map(|s| s.to_string())
}

/// Parse the provenance hex blob from *any* Backdit agent version string (`backdit/<proto>;...`),
/// regardless of wire protocol version. Used solely to extract bootnode `crate_version` for
/// cross-version update notifications before disconnecting incompatible wire versions.
pub fn parse_any_backdit_provenance_hex(agent_version: &str) -> Option<String> {
    if !agent_version.starts_with("backdit/") {
        return None;
    }
    agent_version.split(';').skip(1).find_map(|segment| {
        segment
            .split_once('=')
            .filter(|(k, _)| *k == "prov")
            .map(|(_, v)| v.to_string())
    })
}

/// Parse the provenance sha256 from an agent version string.
pub fn parse_provenance_sha256(agent_version: &str) -> Option<String> {
    parse_agent_field(agent_version, "provsha").map(|s| s.to_string())
}

/// Decode provenance hex into a UTF-8 JSON string.
pub fn decode_provenance_hex(hex_str: &str) -> Option<String> {
    let bytes = hex::decode(hex_str).ok()?;
    String::from_utf8(bytes).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_agent_version_includes_provenance_fields() {
        let version = format_agent_version(42, Some("deadbeef"), Some("abcd"), Some("1234"));
        assert!(version.contains(";pow=42"));
        assert!(version.contains(";build=deadbeef"));
        assert!(version.contains(";prov=abcd"));
        assert!(version.contains(";provsha=1234"));
        assert!(version.contains(";pool=open"));
        assert_eq!(parse_is_pool_open(&version), Some(true));

        let closed = format_agent_version_with_storage_and_pool(42, None, None, None, false, false);
        assert!(closed.contains(";pool=closed"));
        assert_eq!(parse_is_pool_open(&closed), Some(false));
    }

    #[test]
    fn provenance_schema_is_present() {
        let Some(prov_hex) = current_provenance_hex() else {
            panic!("BACKDIT_PROVENANCE_HEX not set");
        };
        let json = decode_provenance_hex(prov_hex).expect("provenance hex should decode");
        let value: serde_json::Value =
            serde_json::from_str(&json).expect("provenance should be valid JSON");

        for key in [
            "schema_version",
            "git_commit",
            "rustc_version",
            "rustflags",
            "profile",
            "target",
            "crate_version",
            "build_timestamp",
        ] {
            assert!(
                value.get(key).is_some(),
                "missing provenance field: {}",
                key
            );
        }
    }
}
