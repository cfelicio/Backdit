//! Unit tests for network module.

use crate::network::pow::{
    count_leading_zero_bits, format_agent_version, parse_build_hash, parse_pow_nonce, solve_puzzle,
    verify_puzzle,
};

#[test]
fn test_count_leading_zero_bits() {
    // First byte all zeros = 8 bits
    assert_eq!(count_leading_zero_bits(&[0x00, 0xFF]), 8);
    // First byte 0, second byte 0 = 16 bits
    assert_eq!(count_leading_zero_bits(&[0x00, 0x00, 0xFF]), 16);
    // 0b00001111 = 4 leading zeros
    assert_eq!(count_leading_zero_bits(&[0x0F]), 4);
    // 0b01111111 = 1 leading zero
    assert_eq!(count_leading_zero_bits(&[0x7F]), 1);
    // 0b10000000 = 0 leading zeros
    assert_eq!(count_leading_zero_bits(&[0x80]), 0);
}

#[test]
fn test_solve_verify_puzzle() {
    use libp2p::identity::Keypair;

    let keypair = Keypair::generate_ed25519();
    let peer_id = keypair.public().to_peer_id();
    let difficulty = 8; // Low difficulty for fast test

    let nonce = solve_puzzle(&peer_id, difficulty);
    assert!(verify_puzzle(&peer_id, nonce, difficulty));
}

#[test]
fn test_verify_puzzle_wrong_nonce() {
    use libp2p::identity::Keypair;

    let keypair = Keypair::generate_ed25519();
    let peer_id = keypair.public().to_peer_id();
    let difficulty = 16;

    // A random nonce is extremely unlikely to be valid
    assert!(!verify_puzzle(&peer_id, 12345, difficulty));
}

#[test]
fn test_format_parse_agent_version() {
    let nonce = 987654321u64;
    let agent_version = format_agent_version(nonce, Some("deadbeef"), None, None);
    assert_eq!(
        agent_version,
        "backdit/1.1.0;pow=987654321;build=deadbeef;pool=open"
    );

    let parsed = parse_pow_nonce(&agent_version);
    assert_eq!(parsed, Some(nonce));

    let parsed_build = parse_build_hash(&agent_version);
    assert_eq!(parsed_build.as_deref(), Some("deadbeef"));

    assert_eq!(
        crate::network::pow::parse_is_pool_open(&agent_version),
        Some(true)
    );
}

#[test]
fn test_parse_pow_nonce_invalid() {
    // Wrong prefix
    assert_eq!(parse_pow_nonce("other-agent/1.0;pow=123"), None);
    // No pow field
    assert_eq!(parse_pow_nonce("backdit/1.0.0"), None);
    // Invalid nonce value
    assert_eq!(parse_pow_nonce("backdit/1.0.0;pow=notanumber"), None);
}

#[test]
fn test_parse_build_hash_missing() {
    assert_eq!(parse_build_hash("backdit/1.0.0;pow=123"), None);
}
