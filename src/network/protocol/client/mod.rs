//! Owner-side authenticated placement operations. One shared client per host route.
use crate::network::protocol::{
    RemoteError, Request, RequestOperation, Response, ResponseOperation, wire::current_time,
};
use crate::{
    account::AccountId,
    device::DeviceRevocation,
    identity::IdentityBundle,
    metadata::{PlacementId, StorageReceipt},
    network::{NetworkError, NetworkHandle},
    storage::{
        memory::LockedBuffer,
        sealing::{self, ProofRecipientContext, StorageConnection, UnsealedPayload},
    },
    workers::{PlacementCpu, WorkerSet},
};
use libp2p::PeerId;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::{
    sync::{Arc, RwLock},
    time::Duration,
};
use tokio::sync::Mutex;

mod session;
#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HostEndpoint {
    pub account: AccountId,
    pub peer: PeerId,
}
pub(super) struct Session {
    pub(super) token: [u8; 32],
    pub(super) expires_at: u64,
}
#[cfg(test)]
type VerificationHook = Box<dyn FnOnce() + Send>;

pub struct PlacementClient {
    pub(super) identity: Arc<IdentityBundle>,
    pub(super) network: NetworkHandle,
    pub(super) endpoint: HostEndpoint,
    pub(super) revocations: RwLock<Vec<DeviceRevocation>>,
    pub(super) workers: WorkerSet,
    pub(super) cpu: PlacementCpu,
    pub(super) session: Mutex<Option<Session>>,
    pub(super) discovery_challenge: Mutex<Option<Response>>,
    pub(super) pool_closed_peers: Option<Arc<std::sync::Mutex<HashSet<PeerId>>>>,
    #[cfg(test)]
    verification_hook: std::sync::Mutex<Option<VerificationHook>>,
}
pub(crate) fn is_outbound_audit_unreachable(err: &NetworkError) -> bool {
    matches!(
        err,
        NetworkError::PeerUnreachable(_)
            | NetworkError::ChannelClosed
            | NetworkError::ResourceUnavailable
            | NetworkError::PlacementRejected(
                RemoteError::ResourceUnavailable | RemoteError::Internal
            )
    )
}

impl PlacementClient {
    pub fn new(
        identity: Arc<IdentityBundle>,
        network: NetworkHandle,
        endpoint: HostEndpoint,
        revocations: Vec<DeviceRevocation>,
        workers: WorkerSet,
    ) -> Result<Self, NetworkError> {
        if revocations.len() > crate::metadata::MAX_HOST_REVOCATIONS
            || revocations
                .iter()
                .any(|revocation| revocation.validate(endpoint.account).is_err())
        {
            return Err(NetworkError::PlacementAuthenticationFailed);
        }
        Ok(Self {
            identity,
            network,
            endpoint,
            revocations: RwLock::new(revocations),
            cpu: PlacementCpu::with_workers(workers.clone()),
            workers,
            session: Mutex::new(None),
            discovery_challenge: Mutex::new(None),
            pool_closed_peers: None,
            #[cfg(test)]
            verification_hook: std::sync::Mutex::new(None),
        })
    }
    pub(super) fn with_pool_closed_peers(
        mut self,
        pool_closed: Arc<std::sync::Mutex<HashSet<PeerId>>>,
    ) -> Self {
        self.pool_closed_peers = Some(pool_closed);
        self
    }
    pub fn endpoint(&self) -> HostEndpoint {
        self.endpoint
    }

    pub(super) fn accept_discovery_challenge(&mut self, reply: Response) {
        self.discovery_challenge = Mutex::new(Some(reply));
    }

    pub(super) fn revocations(&self) -> Vec<DeviceRevocation> {
        self.revocations
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Merge permanent cutoffs; a stale caller cannot remove or delay a revocation.
    pub(super) async fn refresh_revocations(
        &self,
        incoming: Vec<DeviceRevocation>,
    ) -> Result<(), NetworkError> {
        if incoming.len() > crate::metadata::MAX_HOST_REVOCATIONS
            || incoming
                .iter()
                .any(|r| r.validate(self.endpoint.account).is_err())
        {
            return Err(NetworkError::PlacementAuthenticationFailed);
        }
        let mut session = self.session.lock().await;
        let mut current = self.revocations.write().unwrap_or_else(|e| e.into_inner());
        let mut merged = current.clone();
        for revocation in incoming {
            if let Some(old) = merged
                .iter_mut()
                .find(|old| old.peer_id == revocation.peer_id)
            {
                if revocation.revoked_at < old.revoked_at {
                    *old = revocation;
                }
            } else {
                merged.push(revocation);
            }
        }
        if merged.len() > crate::metadata::MAX_HOST_REVOCATIONS {
            return Err(NetworkError::ResourceUnavailable);
        }
        if *current != merged {
            *session = None;
            *current = merged;
        }
        Ok(())
    }

    /// Stored means an authenticated durable host receipt. Owner verification by
    /// Get is still required before the placement satisfies a verified-data claim.
    pub async fn store(
        &self,
        placement: PlacementId,
        source: &[u8],
        expected_hash: [u8; 32],
    ) -> Result<StorageReceipt, NetworkError> {
        if source.is_empty() || source.len() > sealing::MAX_REMOTE_BYTES {
            return Err(NetworkError::CorruptedPlacement);
        }
        self.store_owned(placement, Arc::from(source), expected_hash)
            .await
    }

    /// Production callers retain shared source ownership across bounded CPU jobs
    /// and retries, avoiding a large copy on the network reactor.
    pub async fn store_owned(
        &self,
        placement: PlacementId,
        source: Arc<[u8]>,
        expected_hash: [u8; 32],
    ) -> Result<StorageReceipt, NetworkError> {
        self.store_owned_with_progress(placement, source, expected_hash, None)
            .await
    }

    pub async fn store_owned_with_progress(
        &self,
        placement: PlacementId,
        source: Arc<[u8]>,
        expected_hash: [u8; 32],
        on_progress: Option<crate::network::protocol::wire::WireProgressCallback>,
    ) -> Result<StorageReceipt, NetworkError> {
        if source.is_empty() || source.len() > sealing::MAX_REMOTE_BYTES {
            return Err(NetworkError::CorruptedPlacement);
        }
        #[cfg(debug_assertions)]
        debug_assert_eq!(
            Sha256::digest(&source)[..],
            expected_hash[..],
            "outbound store_owned_with_progress digest mismatch"
        );
        let identity = self.identity.clone();
        let sealed = self
            .cpu
            .run(move || {
                sealing::seal_for_owner(placement, identity.account(), &source)
                    .map_err(sealing_error)
            })
            .await
            .map_err(cpu_error)??;
        let reply = self
            .exchange_with_progress(
                RequestOperation::Store {
                    placement,
                    length: sealed.source_size,
                    digest: expected_hash,
                    sealed_length: sealed.sealed_size,
                    sealed_root: sealed.sealed_root,
                },
                Some(Arc::clone(&sealed.ciphertext)),
                true,
                on_progress,
            )
            .await?;
        let ResponseOperation::Stored { receipt } = reply.control.body else {
            return Err(NetworkError::PlacementAuthenticationFailed);
        };
        if receipt.source_size != sealed.source_size
            || receipt.sealed_size != sealed.sealed_size
            || receipt.sealed_root != sealed.sealed_root
            || receipt.sealed_audit_root != sealed.sealed_audit_root
        {
            return Err(NetworkError::CorruptedPlacement);
        }
        Ok(receipt)
    }

    pub async fn get_verified(
        &self,
        expected: &StorageReceipt,
        expected_hash: [u8; 32],
    ) -> Result<LockedBuffer, NetworkError> {
        self.get_verified_retained(expected, expected_hash, ())
            .await
            .map(|(buffer, ())| buffer)
    }

    /// Once verification starts, admission follows its owned producer and output
    /// even when the caller stops awaiting a slow hedge.
    pub(crate) async fn get_verified_retained<G: Send + 'static>(
        &self,
        expected: &StorageReceipt,
        expected_hash: [u8; 32],
        guard: G,
    ) -> Result<(LockedBuffer, G), NetworkError> {
        let ciphertext = self.get_sealed(expected).await?;
        let receipt = expected.clone();
        let identity = self.identity.clone();
        #[cfg(test)]
        let hook = self.verification_hook.lock().unwrap().take();
        self.cpu
            .run(move || {
                #[cfg(test)]
                if let Some(hook) = hook {
                    hook();
                }
                let buffer = sealing::unseal_received(
                    identity.account(),
                    receipt.placement_id,
                    receipt.storage_recipient_public_key,
                    &ciphertext,
                )
                .map_err(sealing_error)?;
                if buffer.as_slice().len() as u64 != receipt.source_size
                    || Sha256::digest(buffer.as_slice())[..] != expected_hash[..]
                {
                    return Err(NetworkError::CorruptedPlacement);
                }
                Ok((buffer, guard))
            })
            .await
            .map_err(cpu_error)?
    }

    #[cfg(test)]
    pub(crate) fn test_before_unseal(&self, hook: impl FnOnce() + Send + 'static) {
        *self.verification_hook.lock().unwrap() = Some(Box::new(hook));
    }

    pub async fn get_sealed(&self, expected: &StorageReceipt) -> Result<Vec<u8>, NetworkError> {
        self.validate_receipt(expected)?;
        let reply = self
            .exchange(
                RequestOperation::Get {
                    placement: expected.placement_id,
                },
                None,
            )
            .await?;
        let ResponseOperation::Found { receipt } = reply.control.body else {
            return Err(NetworkError::PlacementAuthenticationFailed);
        };
        if receipt != *expected {
            return Err(NetworkError::CorruptedPlacement);
        }
        Ok(reply.payload)
    }

    /// Fetch and authenticate an encrypted placement during disaster recovery when the
    /// full host `StorageReceipt` was omitted from the compact Root Capsule reference.
    /// Verifies both the host-sealed ciphertext (`expected_sealed_root`) and the unsealed
    /// shard plaintext (`expected_source_hash`).
    pub async fn get_recovered(
        &self,
        placement: PlacementId,
        expected_sealed_root: [u8; 32],
        expected_source_hash: [u8; 32],
    ) -> Result<(StorageReceipt, LockedBuffer), NetworkError> {
        let reply = self
            .exchange(RequestOperation::Get { placement }, None)
            .await?;
        let ResponseOperation::Found { receipt } = reply.control.body else {
            return Err(NetworkError::PlacementAuthenticationFailed);
        };
        self.validate_receipt(&receipt)?;
        if receipt.placement_id != placement || receipt.sealed_root != expected_sealed_root {
            return Err(NetworkError::CorruptedPlacement);
        }
        let ciphertext = reply.payload;
        if Sha256::digest(&ciphertext)[..] != expected_sealed_root[..] {
            return Err(NetworkError::CorruptedPlacement);
        }
        let identity = self.identity.clone();
        let buffer = self
            .cpu
            .run(move || {
                let buffer = sealing::unseal_received(
                    identity.account(),
                    receipt.placement_id,
                    receipt.storage_recipient_public_key,
                    &ciphertext,
                )
                .map_err(sealing_error)?;
                if buffer.as_slice().len() as u64 != receipt.source_size
                    || Sha256::digest(buffer.as_slice())[..] != expected_source_hash[..]
                {
                    return Err(NetworkError::CorruptedPlacement);
                }
                Ok::<_, NetworkError>(buffer)
            })
            .await
            .map_err(cpu_error)??;
        Ok((receipt, buffer))
    }

    /// Challenge an unpredictable sealed block using only its signed receipt.
    pub async fn audit(&self, receipt: &StorageReceipt) -> Result<(), NetworkError> {
        self.audit_with_notice(receipt).await.map(|_| ())
    }

    /// Challenge an unpredictable sealed block and return any graceful `Draining` deadline
    /// advertised by the host in its `1.1.0` audit response.
    pub async fn audit_with_notice(
        &self,
        receipt: &StorageReceipt,
    ) -> Result<Option<u64>, NetworkError> {
        self.validate_receipt(receipt)?;
        let count = crate::storage::audit::block_count(receipt.sealed_size)
            .map_err(|_| NetworkError::CorruptedPlacement)? as u64;
        let limit = u64::MAX - u64::MAX % count;
        let index = loop {
            let mut entropy = [0; 8];
            getrandom::fill(&mut entropy).map_err(|_| NetworkError::ResourceUnavailable)?;
            let value = u64::from_le_bytes(entropy);
            if value < limit {
                break (value % count) as u32;
            }
        };
        self.audit_block_with_notice(receipt, index).await
    }

    /// An explicit index supports diagnostics; normal audit chooses it randomly.
    pub async fn audit_block(
        &self,
        receipt: &StorageReceipt,
        block_index: u32,
    ) -> Result<(), NetworkError> {
        self.audit_block_with_notice(receipt, block_index)
            .await
            .map(|_| ())
    }

    /// Challenge a specific sealed block and return any host `Draining` deadline notice.
    pub async fn audit_block_with_notice(
        &self,
        receipt: &StorageReceipt,
        block_index: u32,
    ) -> Result<Option<u64>, NetworkError> {
        let block_len = crate::storage::audit::block_length(receipt.sealed_size, block_index)
            .map_err(|_| NetworkError::CorruptedPlacement)?;
        let result = self.audit_block_inner(receipt, block_index).await;
        match &result {
            Ok(_) => {
                crate::metrics::inc_outbound_audit_passed();
                crate::metrics::add_peer_upload_bytes(128);
                crate::metrics::add_peer_download_bytes(block_len as u64);
            }
            Err(err) if is_outbound_audit_unreachable(err) => {
                crate::metrics::inc_outbound_audit_unreachable();
            }
            Err(NetworkError::PlacementRejected(RemoteError::Evicted)) => {
                // Honest GC eviction is neutral: triggers replacement repair without
                // incrementing outbound audit failure counters.
            }
            Err(_) => {
                crate::metrics::inc_outbound_audit_failed();
            }
        }
        result
    }

    async fn audit_block_inner(
        &self,
        receipt: &StorageReceipt,
        block_index: u32,
    ) -> Result<Option<u64>, NetworkError> {
        self.validate_receipt(receipt)?;
        crate::storage::audit::block_length(receipt.sealed_size, block_index)
            .map_err(|_| NetworkError::CorruptedPlacement)?;
        let mut challenge = [0; 32];
        getrandom::fill(&mut challenge).map_err(|_| NetworkError::ResourceUnavailable)?;
        if challenge == [0; 32] {
            return Err(NetworkError::ResourceUnavailable);
        }
        let reply = self
            .exchange(
                RequestOperation::Audit {
                    placement: receipt.placement_id,
                    block_index,
                    challenge,
                },
                None,
            )
            .await?;
        let ResponseOperation::Audit {
            sealed_root,
            sealed_audit_root,
            sealed_size,
            draining_deadline,
            ..
        } = &reply.control.body
        else {
            return Err(NetworkError::CorruptedPlacement);
        };
        let draining_deadline = *draining_deadline;
        if *sealed_root != receipt.sealed_root
            || *sealed_audit_root != receipt.sealed_audit_root
            || *sealed_size != receipt.sealed_size
        {
            return Err(NetworkError::CorruptedPlacement);
        }
        let size = receipt.sealed_size;
        let root = receipt.sealed_audit_root;
        // Keep the signed reply through the worker so CPU waiting cannot extend
        // its lifetime. Merkle membership is checked against the stored receipt.
        let reply = self
            .cpu
            .run(move || {
                let ResponseOperation::Audit { proof, .. } = &reply.control.body else {
                    return Err(NetworkError::CorruptedPlacement);
                };
                crate::storage::audit::verify(size, block_index, &reply.payload, proof, root)
                    .map_err(|_| NetworkError::CorruptedPlacement)?;
                Ok::<_, NetworkError>(reply)
            })
            .await
            .map_err(cpu_error)??;
        let wall_time = current_time().map_err(|_| NetworkError::PlacementAuthenticationFailed)?;
        reply
            .recheck_auth(wall_time)
            .map_err(|_| NetworkError::PlacementAuthenticationFailed)?;
        reply
            .control
            .auth
            .certificate
            .authorize(
                self.endpoint.account,
                self.endpoint.peer,
                wall_time,
                &self.revocations(),
            )
            .map_err(|_| NetworkError::PlacementAuthenticationFailed)?;
        self.validate_receipt(receipt)?;
        Ok(draining_deadline)
    }
    pub async fn delete(&self, placement: PlacementId) -> Result<(), NetworkError> {
        let reply = self
            .exchange(RequestOperation::Delete { placement }, None)
            .await?;
        if matches!(reply.control.body, ResponseOperation::Deleted { .. }) {
            Ok(())
        } else {
            Err(NetworkError::PlacementAuthenticationFailed)
        }
    }
    pub async fn revoke(&self, revocation: DeviceRevocation) -> Result<(), NetworkError> {
        revocation
            .validate(self.identity.account().account_id())
            .map_err(|_| NetworkError::PlacementAuthenticationFailed)?;
        let reply = self
            .exchange(RequestOperation::Revoke { revocation }, None)
            .await?;
        if matches!(reply.control.body, ResponseOperation::Revoked) {
            Ok(())
        } else {
            Err(NetworkError::PlacementAuthenticationFailed)
        }
    }

    /// Store an owner-signed Recovery Capsule over the shared authenticated `PlacementClient` session.
    /// Does not retry `PeerUnreachable` multiple times so 24-replica fanouts fail fast onto healthy hosts.
    pub async fn store_capsule(
        &self,
        locator: [u8; 32],
        capsule: Arc<[u8]>,
    ) -> Result<(), NetworkError> {
        let reply = self
            .exchange_with_retry_policy(
                RequestOperation::StoreCapsule {
                    locator,
                    length: capsule.len() as u64,
                },
                Some(capsule),
                false,
            )
            .await?;
        match reply.control.body {
            ResponseOperation::CapsuleStored { .. } => Ok(()),
            ResponseOperation::Error { code } => Err(NetworkError::PlacementRejected(code)),
            _ => Err(NetworkError::PlacementAuthenticationFailed),
        }
    }
}
pub(super) fn now() -> Result<u64, NetworkError> {
    current_time().map_err(|_| NetworkError::PlacementAuthenticationFailed)
}
pub(super) fn reject_error(reply: &Response) -> Result<(), NetworkError> {
    if let ResponseOperation::Error { code } = reply.control.body {
        Err(NetworkError::PlacementRejected(code))
    } else {
        Ok(())
    }
}
pub(super) fn sealing_error(error: sealing::SealingError) -> NetworkError {
    match error {
        sealing::SealingError::Memory(_) | sealing::SealingError::Busy => {
            NetworkError::ResourceUnavailable
        }
        sealing::SealingError::Unauthorized => NetworkError::PlacementAuthenticationFailed,
        _ => NetworkError::CorruptedPlacement,
    }
}

/// Cached discovery challenges expire after REQUEST_TTL (120s); require >=10s margin
/// and valid auth before skipping a fresh Hello handshake.
pub(super) fn discovery_challenge_is_fresh(reply: &Response, wall_time: u64) -> bool {
    let ResponseOperation::Challenge { challenge } = &reply.control.body else {
        return false;
    };
    reply.recheck_auth(wall_time).is_ok()
        && challenge.issued_at <= wall_time.saturating_add(120)
        && wall_time.saturating_add(10) < challenge.expires_at
}

pub(super) fn cpu_error(_error: std::io::Error) -> NetworkError {
    // PlacementCpu reports local admission/producer failures here. Payload
    // verification returns its own result and must not blame hosts for these.
    NetworkError::ResourceUnavailable
}

#[cfg(test)]
impl PlacementClient {
    pub(crate) async fn set_discovery_challenge_for_test(&self, reply: Response) {
        *self.discovery_challenge.lock().await = Some(reply);
    }
}
