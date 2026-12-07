//! Offline IP-to-ASN lookup table for same-ASN Sybil and provider-outage diversity.
//!
//! Embeds a compact Zstd-compressed binary snapshot (`data/ip2asn.bin.zst`, compiled from
//! `iptoasn.com`'s PDDL / public-domain `ip2asn-combined.tsv.gz` via `scripts/build-ip2asn.py`)
//! and lazily decompresses it once into a sorted in-memory prefix table via `OnceLock`.
//! If `<config_dir>/ip2asn.bin.zst` exists and decodes cleanly, it overrides the embedded snapshot
//! without requiring any network calls at build time or runtime.

use std::net::IpAddr;
use std::sync::OnceLock;

use libp2p::{Multiaddr, multiaddr::Protocol};

const EMBEDDED_IP2ASN_ZST: &[u8] = include_bytes!("../../data/ip2asn.bin.zst");
const TABLE_MAGIC: &[u8; 8] = b"BKDTASN1";
const MAX_DECOMPRESSED_BYTES: usize = 32 * 1024 * 1024;

#[derive(Clone, Copy, Debug)]
struct V4Range {
    start: u32,
    end: u32,
    asn: u32,
}

#[derive(Clone, Copy, Debug)]
struct V6Range {
    start: u128,
    end: u128,
    asn: u32,
}

#[derive(Default)]
struct AsnTable {
    v4: Vec<V4Range>,
    v6: Vec<V6Range>,
}

static ASN_TABLE: OnceLock<AsnTable> = OnceLock::new();

fn decode_varint_u128(data: &[u8], cursor: &mut usize) -> Option<u128> {
    let mut result: u128 = 0;
    let mut shift: u32 = 0;
    loop {
        let byte = *data.get(*cursor)?;
        *cursor += 1;
        if shift >= 128 {
            return None;
        }
        let low = u128::from(byte & 0x7F);
        let shifted = low.checked_shl(shift)?;
        result |= shifted;
        if (byte & 0x80) == 0 {
            return Some(result);
        }
        shift += 7;
    }
}

fn decode_compressed_table(compressed: &[u8]) -> Option<AsnTable> {
    let mut decoder = zstd::stream::read::Decoder::new(compressed).ok()?;
    let mut raw = Vec::new();
    let mut limited = std::io::Read::take(&mut decoder, (MAX_DECOMPRESSED_BYTES + 1) as u64);
    std::io::Read::read_to_end(&mut limited, &mut raw).ok()?;
    if raw.len() > MAX_DECOMPRESSED_BYTES || raw.len() < 16 {
        return None;
    }
    if &raw[..8] != TABLE_MAGIC {
        return None;
    }
    let v4_count = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize;
    let v6_count = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]) as usize;

    let mut cursor = 16usize;
    let mut v4 = Vec::with_capacity(v4_count);
    let mut prev_end_v4: u32 = 0;
    for idx in 0..v4_count {
        let gap = u32::try_from(decode_varint_u128(&raw, &mut cursor)?).ok()?;
        let span = u32::try_from(decode_varint_u128(&raw, &mut cursor)?).ok()?;
        let asn = u32::try_from(decode_varint_u128(&raw, &mut cursor)?).ok()?;
        let start = if idx == 0 {
            gap
        } else {
            prev_end_v4.checked_add(gap)?
        };
        let end = start.checked_add(span)?;
        prev_end_v4 = end;
        if asn != 0 {
            v4.push(V4Range { start, end, asn });
        }
    }

    let mut v6 = Vec::with_capacity(v6_count);
    let mut prev_end_v6: u128 = 0;
    for idx in 0..v6_count {
        let gap = decode_varint_u128(&raw, &mut cursor)?;
        let span = decode_varint_u128(&raw, &mut cursor)?;
        let asn = u32::try_from(decode_varint_u128(&raw, &mut cursor)?).ok()?;
        let start = if idx == 0 {
            gap
        } else {
            prev_end_v6.checked_add(gap)?
        };
        let end = start.checked_add(span)?;
        prev_end_v6 = end;
        if asn != 0 {
            v6.push(V6Range { start, end, asn });
        }
    }

    if cursor != raw.len() {
        return None;
    }
    Some(AsnTable { v4, v6 })
}

fn load_asn_table() -> AsnTable {
    if let Ok(config_dir) = crate::paths::try_config_dir() {
        let override_path = config_dir.join("ip2asn.bin.zst");
        if override_path.is_file()
            && let Ok(bytes) = std::fs::read(&override_path)
        {
            if let Some(table) = decode_compressed_table(&bytes) {
                tracing::info!(
                    path = %override_path.display(),
                    v4_ranges = table.v4.len(),
                    v6_ranges = table.v6.len(),
                    "Loaded runtime override IP-to-ASN table"
                );
                return table;
            }
            tracing::warn!(
                path = %override_path.display(),
                "Failed to decode runtime override ip2asn.bin.zst; falling back to embedded snapshot"
            );
        }
    }
    decode_compressed_table(EMBEDDED_IP2ASN_ZST).unwrap_or_default()
}

fn table() -> &'static AsnTable {
    ASN_TABLE.get_or_init(load_asn_table)
}

impl AsnTable {
    fn lookup_v4(&self, ip_u32: u32) -> Option<u32> {
        let idx = self.v4.partition_point(|r| r.start <= ip_u32);
        if idx == 0 {
            return None;
        }
        let range = self.v4[idx - 1];
        if ip_u32 <= range.end && range.asn != 0 {
            Some(range.asn)
        } else {
            None
        }
    }

    fn lookup_v6(&self, ip_u128: u128) -> Option<u32> {
        let idx = self.v6.partition_point(|r| r.start <= ip_u128);
        if idx == 0 {
            return None;
        }
        let range = self.v6[idx - 1];
        if ip_u128 <= range.end && range.asn != 0 {
            Some(range.asn)
        } else {
            None
        }
    }
}

/// Resolves a globally routable IPv4 or IPv6 address to its Autonomous System Number (ASN).
///
/// Normalizes IPv4-mapped IPv6 addresses to IPv4, and returns `None` for private, loopback,
/// link-local, documentation, unmapped, or `asn == 0` ("Not routed") ranges.
pub fn lookup_asn(ip: IpAddr) -> Option<u32> {
    let normalized = match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    };
    if !crate::network::address_hygiene::is_global_unicast_ip(normalized) {
        return None;
    }
    match normalized {
        IpAddr::V4(v4) => table().lookup_v4(u32::from(v4)),
        IpAddr::V6(v6) => table().lookup_v6(u128::from(v6)),
    }
}

/// Extracts all unique public ASNs observed across a peer's direct (non-`/p2p-circuit`) multiaddrs.
pub fn extract_public_asns(addrs: &[String]) -> Vec<u32> {
    let mut asns = Vec::new();
    for raw in addrs {
        let Ok(addr) = raw.parse::<Multiaddr>() else {
            continue;
        };
        if addr.iter().any(|p| p == Protocol::P2pCircuit) {
            continue;
        }
        for proto in addr.iter() {
            let ip = match proto {
                Protocol::Ip4(v4) => IpAddr::V4(v4),
                Protocol::Ip6(v6) => IpAddr::V6(v6),
                _ => continue,
            };
            if let Some(asn) = lookup_asn(ip)
                && !asns.contains(&asn)
            {
                asns.push(asn);
            }
        }
    }
    asns.sort_unstable();
    asns
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn offline_asn_table_resolves_ipv4_ipv6_and_maps_private_unrouted_to_none() {
        // Well-known public IPv4 & IPv6 prefixes.
        assert_eq!(
            lookup_asn(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
            Some(13335)
        );
        assert_eq!(
            lookup_asn(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
            Some(15169)
        );
        assert_eq!(
            lookup_asn(IpAddr::V6(
                "2606:4700:4700::1111".parse::<Ipv6Addr>().unwrap()
            )),
            Some(13335)
        );
        assert_eq!(
            lookup_asn(IpAddr::V6(
                "2001:4860:4860::8888".parse::<Ipv6Addr>().unwrap()
            )),
            Some(15169)
        );

        // IPv4-mapped IPv6 normalizes to IPv4.
        assert_eq!(
            lookup_asn(IpAddr::V6("::ffff:1.1.1.1".parse::<Ipv6Addr>().unwrap())),
            Some(13335)
        );

        // Private, loopback, documentation, and link-local addresses return None.
        assert_eq!(lookup_asn(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))), None);
        assert_eq!(lookup_asn(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))), None);
        assert_eq!(lookup_asn(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))), None);
        assert_eq!(lookup_asn(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))), None);
        assert_eq!(
            lookup_asn(IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap())),
            None
        );

        // Dual-stack multiaddr extraction deduplicates and ignores /p2p-circuit.
        let asns = extract_public_asns(&[
            "/ip4/1.1.1.1/tcp/9010".to_string(),
            "/ip6/2001:4860:4860::8888/udp/9010/quic-v1".to_string(),
            "/ip4/8.8.8.8/udp/9010/quic-v1/p2p/12D3KooWRKPgi6mUeZwLsQvo5Yj78BNzwtGLu7ahcVs172wPpaKA/p2p-circuit".to_string(),
        ]);
        assert_eq!(asns, vec![13335, 15169]);
    }
}
