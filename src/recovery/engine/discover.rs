use super::*;
use crate::recovery::capsule::{CAPSULE_SUBTYPE_ROOT, RecoveryCapsuleHeader};

/// Maximum number of distinct DHT/known providers polled during capsule discovery.
pub const MAX_DISCOVERY_PROVIDERS: usize = 64;

/// Summary metadata for a discovered Recovery Capsule before hydrating local tables.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct DiscoveredRecoveryCapsule {
    pub capsule_sequence: u64,
    pub capsule_published_unix: u64,
    pub confirming_hosts: usize,
    pub total_valid_replicas: usize,
    pub equivocation_detected: bool,
}

async fn prioritize_discovery_providers(
    network: &NetworkHandle,
    metadata: Option<&MetadataDb>,
    known_hosts: Option<&[PeerId]>,
    dht_providers: Vec<PeerId>,
) -> Vec<PeerId> {
    let mut selected = Vec::with_capacity(MAX_DISCOVERY_PROVIDERS);
    let mut seen = HashSet::new();

    // 1. Explicit caller-supplied known hosts first.
    if let Some(hosts) = known_hosts {
        for &peer in hosts {
            if seen.insert(peer) {
                selected.push(peer);
                if selected.len() >= MAX_DISCOVERY_PROVIDERS {
                    return selected;
                }
            }
        }
    }

    // 2. Sticky bilateral partners & reliable cached peers from local metadata (if available).
    if let Some(db) = metadata {
        let now = current_time().unwrap_or(0);
        if let Ok(partners) = db.list_sticky_bilateral_partners(now, MAX_DISCOVERY_PROVIDERS) {
            for partner in partners {
                if seen.insert(partner.peer_id) {
                    selected.push(partner.peer_id);
                    if selected.len() >= MAX_DISCOVERY_PROVIDERS {
                        return selected;
                    }
                }
            }
        }
        if let Ok(peers) = db.list_all_peers() {
            let mut scored: Vec<(i32, PeerId)> = peers
                .into_iter()
                .filter_map(|(peer_bytes, stats)| {
                    if stats.ban_state(now).is_banned() || stats.score < 0 {
                        return None;
                    }
                    let peer = PeerId::from_bytes(&peer_bytes).ok()?;
                    Some((stats.score, peer))
                })
                .collect();
            scored.sort_by(|a, b| {
                b.0.cmp(&a.0)
                    .then_with(|| a.1.to_bytes().cmp(&b.1.to_bytes()))
            });
            for (_, peer) in scored {
                if seen.insert(peer) {
                    selected.push(peer);
                    if selected.len() >= MAX_DISCOVERY_PROVIDERS {
                        return selected;
                    }
                }
            }
        }
    }

    // 3. Diversify remaining DHT & connected providers by observed /24 or /48 subnet
    //    so >32 Sybil advertisements from one subnet cannot eclipse honest replicas.
    let mut remaining: Vec<PeerId> = Vec::new();
    for peer in dht_providers {
        if seen.insert(peer) {
            remaining.push(peer);
        }
    }
    if remaining.is_empty()
        && selected.is_empty()
        && let Ok(peers) = network.get_connected_peers().await
    {
        for peer in peers {
            if seen.insert(peer) {
                remaining.push(peer);
            }
        }
    }
    if remaining.is_empty() {
        return selected;
    }

    let mut by_subnet: std::collections::BTreeMap<
        Option<String>,
        std::collections::VecDeque<PeerId>,
    > = std::collections::BTreeMap::new();
    for peer in remaining {
        let subnet_key = network
            .placement_addresses(peer)
            .await
            .ok()
            .and_then(|addrs| {
                addrs.iter().find_map(|a| {
                    let ma: libp2p::Multiaddr = a.parse().ok()?;
                    crate::network::address_hygiene::classify_observed_subnet(&ma)
                        .map(|p| p.to_string())
                })
            });
        by_subnet.entry(subnet_key).or_default().push_back(peer);
    }

    while selected.len() < MAX_DISCOVERY_PROVIDERS && !by_subnet.is_empty() {
        let mut empty_keys = Vec::new();
        for (key, queue) in &mut by_subnet {
            if let Some(peer) = queue.pop_front() {
                selected.push(peer);
                if selected.len() >= MAX_DISCOVERY_PROVIDERS {
                    break;
                }
            }
            if queue.is_empty() {
                empty_keys.push(key.clone());
            }
        }
        for key in empty_keys {
            by_subnet.remove(&key);
        }
    }

    selected
}

/// Deterministically ranks valid capsule replicas by `(sequence DESC, created_at DESC,
/// distinct confirming AccountId count DESC, ciphertext_hash ASC)` so equal-timestamp ties
/// are deterministic and Sybil peers under one account cannot inflate confirmation counts.
pub(super) fn sort_valid_replicas(valid_replicas: &mut [(ClientSession, RecoveryCapsuleHeader)]) {
    let mut group_accounts: HashMap<(u64, u64, [u8; 32]), HashSet<AccountId>> = HashMap::new();
    for (session, header) in valid_replicas.iter() {
        group_accounts
            .entry((header.sequence, header.created_at, header.ciphertext_hash))
            .or_default()
            .insert(session.host);
    }
    valid_replicas.sort_by(|(sa, ha), (sb, hb)| {
        let count_a = group_accounts
            .get(&(ha.sequence, ha.created_at, ha.ciphertext_hash))
            .map_or(0, HashSet::len);
        let count_b = group_accounts
            .get(&(hb.sequence, hb.created_at, hb.ciphertext_hash))
            .map_or(0, HashSet::len);
        hb.sequence
            .cmp(&ha.sequence)
            .then_with(|| hb.created_at.cmp(&ha.created_at))
            .then_with(|| count_b.cmp(&count_a))
            .then_with(|| ha.ciphertext_hash.cmp(&hb.ciphertext_hash))
            .then_with(|| sa.host.as_bytes().cmp(sb.host.as_bytes()))
            .then_with(|| sa.peer.to_bytes().cmp(&sb.peer.to_bytes()))
    });
}

pub(super) async fn poll_valid_capsule_replicas(
    identity: &IdentityBundle,
    network: &NetworkHandle,
    metadata: Option<&MetadataDb>,
    known_hosts: Option<&[PeerId]>,
) -> Result<Vec<(ClientSession, RecoveryCapsuleHeader)>, RecoveryError> {
    let account = identity.account();
    let locator = compute_capsule_locator(account);

    info!(
        "Querying DHT for Recovery Capsule providers with locator {:?}...",
        hex::encode(locator)
    );
    let dht_providers: Vec<PeerId> = network
        .get_providers(locator)
        .await
        .unwrap_or_default()
        .into_iter()
        .collect();
    let provider_list =
        prioritize_discovery_providers(network, metadata, known_hosts, dht_providers).await;
    if provider_list.is_empty() {
        return Err(RecoveryError::NoBackupFound);
    }
    info!(
        "Polling {} prioritized provider(s) for Recovery Capsule",
        provider_list.len()
    );

    let poll_futures = provider_list.iter().map(|&peer| {
        let identity = identity.clone();
        async move {
            let session = establish_client_session(network, &identity, peer).await?;
            let now = current_time().map_err(|e| RecoveryError::InvalidBackup(e.to_string()))?;
            let req = Request::signed(
                &identity,
                Some(session.host),
                session.session,
                RequestOperation::GetCapsuleHeader { locator },
                None,
                now,
            )
            .map_err(|e| RecoveryError::InvalidBackup(e.to_string()))?;

            let resp = network.placement_request(peer, req, vec![]).await?;
            match resp.control.body {
                ResponseOperation::CapsuleHeaderFound { header } => {
                    header.verify_signature()?;
                    if header.owner_account_id != identity.account().account_id() {
                        return Err(RecoveryError::InvalidBackup("Owner mismatch".into()));
                    }
                    if header.locator != locator {
                        return Err(RecoveryError::InvalidBackup("Locator mismatch".into()));
                    }
                    if header.subtype != CAPSULE_SUBTYPE_ROOT {
                        return Err(RecoveryError::InvalidBackup(
                            "Unexpected capsule subtype (expected root)".into(),
                        ));
                    }
                    Ok::<_, RecoveryError>((session, *header))
                }
                _ => Err(RecoveryError::CapsuleResolutionFailed),
            }
        }
    });

    let results = join_all(poll_futures).await;
    let mut valid_replicas = Vec::new();
    for (idx, res) in results.into_iter().enumerate() {
        match res {
            Ok((session, header)) => {
                info!(
                    "Provider {} has valid capsule seq {} (created at {})",
                    provider_list[idx], header.sequence, header.created_at
                );
                valid_replicas.push((session, header));
            }
            Err(e) => {
                debug!(
                    "Provider {} failed header poll: {:?}",
                    provider_list[idx], e
                );
            }
        }
    }

    if valid_replicas.is_empty() {
        return Err(RecoveryError::CapsuleResolutionFailed);
    }

    sort_valid_replicas(&mut valid_replicas);
    Ok(valid_replicas)
}

pub(super) fn summarize_discovered_replicas(
    valid_replicas: &[(ClientSession, RecoveryCapsuleHeader)],
) -> Option<DiscoveredRecoveryCapsule> {
    let (_, winner) = valid_replicas.first()?;
    let confirming_accounts: HashSet<AccountId> = valid_replicas
        .iter()
        .filter(|(_, h)| {
            h.sequence == winner.sequence
                && h.created_at == winner.created_at
                && h.ciphertext_hash == winner.ciphertext_hash
        })
        .map(|(s, _)| s.host)
        .collect();
    let equivocating_hashes: HashSet<[u8; 32]> = valid_replicas
        .iter()
        .filter(|(_, h)| h.sequence == winner.sequence)
        .map(|(_, h)| h.canonical_hash())
        .collect();
    let equivocation_detected = equivocating_hashes.len() > 1;
    if equivocation_detected {
        warn!(
            sequence = winner.sequence,
            created_at = winner.created_at,
            distinct_hashes = equivocating_hashes.len(),
            winning_hash = %hex::encode(winner.canonical_hash()),
            "Recovery Capsule equivocation detected: multiple valid signed capsules share winning sequence"
        );
    }
    Some(DiscoveredRecoveryCapsule {
        capsule_sequence: winner.sequence,
        capsule_published_unix: winner.created_at,
        confirming_hosts: confirming_accounts.len(),
        total_valid_replicas: valid_replicas.len(),
        equivocation_detected,
    })
}

/// Discovers and verifies the latest Recovery Capsule header across DHT providers without
/// mutating or hydrating local metadata, returning rollback sanity metadata (`sequence`,
/// `created_at`, `confirming_hosts`, `equivocation_detected`).
pub async fn discover_recovery_capsule(
    identity: &IdentityBundle,
    network: &NetworkHandle,
    known_hosts: Option<&[PeerId]>,
) -> Result<DiscoveredRecoveryCapsule, RecoveryError> {
    let valid_replicas = poll_valid_capsule_replicas(identity, network, None, known_hosts).await?;
    summarize_discovered_replicas(&valid_replicas).ok_or(RecoveryError::CapsuleResolutionFailed)
}

#[cfg(test)]
mod discover_tests {
    use super::*;
    use crate::account::AccountKeys;
    use crate::recovery::capsule::{
        CAPSULE_MAGIC, CAPSULE_SUBTYPE_ROOT, CAPSULE_VERSION, RecoveryCapsuleHeader,
        compute_capsule_locator,
    };

    #[test]
    fn summarize_discovered_replicas_detects_same_sequence_different_created_at_equivocation() {
        let keys = AccountKeys::from_mnemonic(
            &bip39::Mnemonic::parse(
                "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            )
            .unwrap(),
        )
        .unwrap();
        let host_a = AccountKeys::from_mnemonic(
            &bip39::Mnemonic::parse(
                "legal winner thank year wave sausage worth useful legal winner thank yellow",
            )
            .unwrap(),
        )
        .unwrap();
        let locator = compute_capsule_locator(&keys);
        let make_header = |created_at: u64, byte: u8| -> RecoveryCapsuleHeader {
            let mut h = RecoveryCapsuleHeader {
                magic: CAPSULE_MAGIC,
                version: CAPSULE_VERSION,
                subtype: CAPSULE_SUBTYPE_ROOT,
                owner_account_id: keys.account_id(),
                locator,
                sequence: 100,
                created_at,
                prev_sequence: 0,
                prev_capsule_hash: [0u8; 32],
                nonce: [byte; 24],
                ciphertext_len: 128,
                ciphertext_hash: [byte; 32],
                signature: [0u8; 64],
            };
            let sig = keys.sign(&h.signing_message()).unwrap();
            h.signature.copy_from_slice(&sig);
            h
        };
        let hdr_a = make_header(1_700_000_000, 0x11);
        let hdr_b = make_header(1_700_000_005, 0x22);
        let mut replicas = vec![
            (
                ClientSession {
                    peer: PeerId::random(),
                    host: keys.account_id(),
                    session: [1u8; 32],
                },
                hdr_b,
            ),
            (
                ClientSession {
                    peer: PeerId::random(),
                    host: host_a.account_id(),
                    session: [2u8; 32],
                },
                hdr_a,
            ),
        ];
        let summary = summarize_discovered_replicas(&replicas).unwrap();
        assert!(summary.equivocation_detected);
        assert_eq!(summary.capsule_sequence, 100);
        replicas.pop();
        let no_equiv = summarize_discovered_replicas(&replicas).unwrap();
        assert!(!no_equiv.equivocation_detected);
    }
}
