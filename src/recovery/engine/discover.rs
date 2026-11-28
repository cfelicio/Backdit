use super::*;
use crate::recovery::capsule::RecoveryCapsuleHeader;

/// Summary metadata for a discovered Recovery Capsule before hydrating local tables.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct DiscoveredRecoveryCapsule {
    pub capsule_sequence: u64,
    pub capsule_published_unix: u64,
    pub confirming_hosts: usize,
    pub total_valid_replicas: usize,
}

pub(super) async fn poll_valid_capsule_replicas(
    identity: &IdentityBundle,
    network: &NetworkHandle,
    known_hosts: Option<&[PeerId]>,
) -> Result<Vec<(ClientSession, RecoveryCapsuleHeader)>, RecoveryError> {
    let account = identity.account();
    let locator = compute_capsule_locator(account);

    info!(
        "Querying DHT for Recovery Capsule providers with locator {:?}...",
        hex::encode(locator)
    );
    let mut providers: HashSet<PeerId> = network
        .get_providers(locator)
        .await
        .unwrap_or_default()
        .into_iter()
        .collect();
    if let Some(hosts) = known_hosts {
        for &h in hosts {
            providers.insert(h);
        }
    }
    if providers.is_empty()
        && let Ok(peers) = network.get_connected_peers().await
    {
        providers.extend(peers);
    }
    if providers.is_empty() {
        return Err(RecoveryError::NoBackupFound);
    }
    info!("Discovered {} provider(s) in DHT", providers.len());

    let provider_list: Vec<PeerId> = providers.into_iter().take(32).collect();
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

    valid_replicas.sort_by_key(|(_, h)| (h.sequence, h.created_at));
    valid_replicas.reverse();
    Ok(valid_replicas)
}

pub(super) fn summarize_discovered_replicas(
    valid_replicas: &[(ClientSession, RecoveryCapsuleHeader)],
) -> Option<DiscoveredRecoveryCapsule> {
    let (_, winner) = valid_replicas.first()?;
    let confirming_hosts: HashSet<PeerId> = valid_replicas
        .iter()
        .filter(|(_, h)| h.sequence == winner.sequence && h.created_at == winner.created_at)
        .map(|(s, _)| s.peer)
        .collect();
    Some(DiscoveredRecoveryCapsule {
        capsule_sequence: winner.sequence,
        capsule_published_unix: winner.created_at,
        confirming_hosts: confirming_hosts.len(),
        total_valid_replicas: valid_replicas.len(),
    })
}

/// Discovers and verifies the latest Recovery Capsule header across DHT providers without
/// mutating or hydrating local metadata, returning rollback sanity metadata (`sequence`,
/// `created_at`, `confirming_hosts`).
pub async fn discover_recovery_capsule(
    identity: &IdentityBundle,
    network: &NetworkHandle,
    known_hosts: Option<&[PeerId]>,
) -> Result<DiscoveredRecoveryCapsule, RecoveryError> {
    let valid_replicas = poll_valid_capsule_replicas(identity, network, known_hosts).await?;
    summarize_discovered_replicas(&valid_replicas).ok_or(RecoveryError::CapsuleResolutionFailed)
}
