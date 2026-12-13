use super::super::PlacementCodec;
use super::*;
use crate::{
    config::BackditConfig,
    device::DeviceRevocation,
    runtime_config::RuntimeConfig,
    storage::sealing::{ProofRecipientContext, UnsealedPayload, answer_challenge, unseal},
};
use futures::io::Cursor;
use sha2::{Digest, Sha256};
use std::time::Duration;

pub(super) struct Fixture {
    temp: tempfile::TempDir,
    owner: Arc<IdentityBundle>,
    host: Arc<IdentityBundle>,
    service: Arc<HostService>,
    config: Arc<RuntimeConfig>,
    workers: WorkerSet,
}
impl Fixture {
    async fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let now = current_time().unwrap();
        let owner = identity(51, now);
        let host = identity(73, now);
        let workers = WorkerSet::new(tokio_util::sync::CancellationToken::new());
        let config = Arc::new(
            RuntimeConfig::new(BackditConfig::default(), &temp.path().join("config.toml")).unwrap(),
        );
        let db = Arc::new(
            MetadataDb::open(&temp.path().join("metadata.redb"), &Default::default()).unwrap(),
        );
        let objects =
            HostedObjectStore::open(temp.path().join("hosted"), config.clone(), workers.clone())
                .await
                .unwrap();
        let service = HostService::open(host.clone(), db, objects, workers.clone())
            .await
            .unwrap();
        Self {
            temp,
            owner,
            host,
            service,
            config,
            workers,
        }
    }
    async fn restart(&mut self) {
        self.workers.drain(Duration::from_secs(5)).await.unwrap();
        self.service.metadata.shutdown().unwrap();
        let workers = WorkerSet::new(tokio_util::sync::CancellationToken::new());
        // A disposable placeholder releases both exclusive handles before reopening.
        let scratch = tempfile::tempdir().unwrap();
        let db = Arc::new(
            MetadataDb::open(&scratch.path().join("scratch.redb"), &Default::default()).unwrap(),
        );
        let objects = HostedObjectStore::open(
            scratch.path().join("scratch-hosted"),
            self.config.clone(),
            workers.clone(),
        )
        .await
        .unwrap();
        let placeholder = HostService::open(self.host.clone(), db, objects, workers.clone())
            .await
            .unwrap();
        let previous = std::mem::replace(&mut self.service, placeholder);
        drop(previous);
        let db = Arc::new(
            MetadataDb::open(&self.temp.path().join("metadata.redb"), &Default::default()).unwrap(),
        );
        let objects = HostedObjectStore::open(
            self.temp.path().join("hosted"),
            self.config.clone(),
            workers.clone(),
        )
        .await
        .unwrap();
        self.service = HostService::open(self.host.clone(), db, objects, workers.clone())
            .await
            .unwrap();
        self.workers = workers;
    }
    fn hook(&self, point: Checkpoint, hook: impl FnOnce() -> io::Result<()> + Send + 'static) {
        *self.service.checkpoint_hook.lock().unwrap() = Some((point, Box::new(hook)));
    }
}
fn identity(entropy: u8, now: u64) -> Arc<IdentityBundle> {
    Arc::new(
        IdentityBundle::from_mnemonic(
            &bip39::Mnemonic::from_entropy(&[entropy; 32]).unwrap(),
            now - 1,
        )
        .unwrap(),
    )
}
async fn roundtrip(
    service: &Arc<HostService>,
    owner: &IdentityBundle,
    request: Request,
) -> Response {
    let control = request.control.clone();
    let mut output = Cursor::new(Vec::new());
    PlacementCodec::default()
        .write_request(&mut output, request)
        .await
        .unwrap();
    let decoded = PlacementCodec::with_admission(service.admission())
        .read_request(&mut Cursor::new(output.into_inner()))
        .await
        .unwrap();
    let reply = service
        .handle(decoded, owner.device_keypair().public().to_peer_id())
        .await
        .unwrap();
    reply
        .verify_for(
            &control,
            service.identity.device_keypair().public().to_peer_id(),
            Some(service.host_account()),
            &[],
            current_time().unwrap(),
        )
        .unwrap();
    reply
}
pub(super) async fn session(service: &Arc<HostService>, owner: &IdentityBundle) -> [u8; 32] {
    let hello = Request::signed(
        owner,
        Some(service.host_account()),
        [0; 32],
        RequestOperation::Hello,
        None,
        current_time().unwrap(),
    )
    .unwrap();
    let response = roundtrip(service, owner, hello).await;
    let ResponseOperation::Challenge { challenge } = response.control.body else {
        panic!("expected proof challenge")
    };
    let challenge = challenge.into_challenge().unwrap();
    let token = challenge.connection.session;
    let proof = answer_challenge(
        owner.account(),
        owner.device_keypair(),
        &challenge,
        ProofRecipientContext {
            host: service.host_account(),
            connection: &challenge.connection,
            now: current_time().unwrap(),
        },
    )
    .unwrap();
    let response = operation(
        service,
        owner,
        token,
        RequestOperation::Prove {
            proof: proof.into(),
        },
    )
    .await;
    assert!(matches!(
        response.control.body,
        ResponseOperation::Ready { .. }
    ));
    token
}
async fn operation(
    service: &Arc<HostService>,
    owner: &IdentityBundle,
    token: [u8; 32],
    body: RequestOperation,
) -> Response {
    let request = Request::signed(
        owner,
        Some(service.host_account()),
        token,
        body,
        None,
        current_time().unwrap(),
    )
    .unwrap();
    roundtrip(service, owner, request).await
}
pub(super) fn store_request(
    service: &Arc<HostService>,
    owner: &IdentityBundle,
    token: [u8; 32],
    placement: crate::metadata::PlacementId,
    bytes: &[u8],
) -> Request {
    let sealed =
        crate::storage::sealing::seal_for_owner(placement, owner.account(), bytes).unwrap();
    let mut payload = UnsealedPayload::allocate(sealed.ciphertext.len()).unwrap();
    payload.as_mut_slice().copy_from_slice(&sealed.ciphertext);
    Request::signed(
        owner,
        Some(service.host_account()),
        token,
        RequestOperation::Store {
            placement,
            length: sealed.source_size,
            digest: Sha256::digest(bytes).into(),
            sealed_length: sealed.sealed_size,
            sealed_root: sealed.sealed_root,
        },
        Some(payload),
        current_time().unwrap(),
    )
    .unwrap()
}
pub(super) async fn store(
    f: &Fixture,
    token: [u8; 32],
    placement: crate::metadata::PlacementId,
    bytes: &[u8],
) -> Response {
    roundtrip(
        &f.service,
        &f.owner,
        store_request(&f.service, &f.owner, token, placement, bytes),
    )
    .await
}
pub(super) fn stored(reply: Response) -> StorageReceipt {
    let ResponseOperation::Stored { receipt } = reply.control.body else {
        panic!("expected committed receipt")
    };
    receipt
}
pub(super) fn assert_error(reply: Response, expected: RemoteError) {
    let ResponseOperation::Error { code } = reply.control.body else {
        panic!("expected signed error")
    };
    assert!(code == expected);
    assert!(reply.payload.is_empty());
}
fn scan(root: &std::path::Path, marker: &[u8]) {
    for entry in std::fs::read_dir(root).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_dir() {
            scan(&entry.path(), marker);
        } else {
            assert!(
                !std::fs::read(entry.path())
                    .unwrap()
                    .windows(marker.len())
                    .any(|window| window == marker)
            );
        }
    }
}

#[tokio::test]
async fn durable_host_store_get_audit_delete_and_retry_use_owner_bound_receipts() {
    let f = Fixture::new().await;
    let token = session(&f.service, &f.owner).await;
    let id = crate::metadata::PlacementId::random();
    let marker = b"HOST_COORDINATOR_RAW_RAM_ONLY_77f84591";
    let bytes = marker.repeat(8);
    let receipt = stored(store(&f, token, id, &bytes).await);
    let usage = f.service.objects.usage().await.unwrap();
    assert_eq!(usage.object_count, 1);
    assert_eq!(stored(store(&f, token, id, &bytes).await), receipt);
    assert_eq!(
        f.service.objects.usage().await.unwrap().committed_bytes,
        usage.committed_bytes
    );
    assert_error(
        store(&f, token, id, b"different content").await,
        RemoteError::Conflict,
    );
    let returned = operation(
        &f.service,
        &f.owner,
        token,
        RequestOperation::Get { placement: id },
    )
    .await;
    assert!(matches!(
        returned.control.body,
        ResponseOperation::Found { .. }
    ));
    let object = f.service.objects.get_sealed(id).await.unwrap().unwrap();
    assert_eq!(returned.payload, object.sealed_bytes());
    assert_eq!(
        unseal(f.owner.account(), &object).unwrap().as_slice(),
        bytes
    );
    assert!(unseal(f.host.account(), &object).is_err());
    let challenge = [83; 32];
    let audit = operation(
        &f.service,
        &f.owner,
        token,
        RequestOperation::Audit {
            placement: id,
            block_index: 0,
            challenge,
        },
    )
    .await;
    let ResponseOperation::Audit {
        proof,
        sealed_audit_root,
        sealed_size,
        ..
    } = audit.control.body
    else {
        panic!("expected sealed block audit")
    };
    assert_eq!(audit.payload, returned.payload);
    assert_eq!(sealed_audit_root, receipt.sealed_audit_root);
    crate::storage::audit::verify(
        sealed_size,
        0,
        &audit.payload,
        &proof,
        receipt.sealed_audit_root,
    )
    .unwrap();
    let stranger = identity(92, current_time().unwrap());
    let stranger_token = session(&f.service, &stranger).await;
    assert_error(
        operation(
            &f.service,
            &stranger,
            stranger_token,
            RequestOperation::Get { placement: id },
        )
        .await,
        RemoteError::Unauthorized,
    );
    assert_error(
        operation(
            &f.service,
            &stranger,
            stranger_token,
            RequestOperation::Delete { placement: id },
        )
        .await,
        RemoteError::Unauthorized,
    );
    assert!(f.service.objects.get_sealed(id).await.unwrap().is_some());
    for _ in 0..2 {
        assert!(matches!(
            operation(
                &f.service,
                &f.owner,
                token,
                RequestOperation::Delete { placement: id }
            )
            .await
            .control
            .body,
            ResponseOperation::Deleted { .. }
        ));
    }
    assert_eq!(f.service.objects.usage().await.unwrap().object_count, 0);
    assert_eq!(
        f.service
            .metadata
            .get_hosted_placement(id)
            .unwrap()
            .unwrap()
            .state,
        HostedPlacementState::Deleted
    );
    assert_error(store(&f, token, id, &bytes).await, RemoteError::Conflict);
    assert_error(
        operation(
            &f.service,
            &f.owner,
            token,
            RequestOperation::Get { placement: id },
        )
        .await,
        RemoteError::NotFound,
    );
    f.workers.drain(Duration::from_secs(5)).await.unwrap();
    f.service.metadata.shutdown().unwrap();
    drop(f.service);
    scan(f.temp.path(), marker);
    scan(f.temp.path(), &Sha256::digest(&bytes));
}

#[tokio::test]
async fn host_retry_after_prepare_or_publication_reconciles_reopened_disk_and_receipt() {
    for point in [Checkpoint::Prepared, Checkpoint::Published] {
        let mut f = Fixture::new().await;
        let token = session(&f.service, &f.owner).await;
        let id = crate::metadata::PlacementId::random();
        f.hook(point, || Err(internal()));
        assert_error(
            store(&f, token, id, b"interrupted Store needs a genuine retry").await,
            RemoteError::Internal,
        );
        let prepared = f
            .service
            .metadata
            .get_hosted_placement(id)
            .unwrap()
            .unwrap();
        assert_eq!(prepared.state, HostedPlacementState::Prepared);
        assert_eq!(
            f.service.objects.usage().await.unwrap().object_count,
            u64::from(point == Checkpoint::Published)
        );
        f.restart().await;
        let token = session(&f.service, &f.owner).await;
        let receipt =
            stored(store(&f, token, id, b"interrupted Store needs a genuine retry").await);
        if point == Checkpoint::Published {
            assert_eq!(receipt, prepared.receipt);
        } else {
            // Deterministic owner-side sealing produces the identical sealed_root on retry.
            assert_eq!(receipt.sealed_root, prepared.receipt.sealed_root);
            assert_eq!(
                receipt.sealed_audit_root,
                prepared.receipt.sealed_audit_root
            );
        }
        assert_eq!(f.service.objects.usage().await.unwrap().object_count, 1);
        assert_eq!(
            f.service
                .metadata
                .get_hosted_placement(id)
                .unwrap()
                .unwrap()
                .state,
            HostedPlacementState::Committed
        );
    }
}

#[tokio::test]
async fn actual_metadata_commit_failure_never_returns_stored_then_retry_recovers_original_receipt()
{
    let mut f = Fixture::new().await;
    let token = session(&f.service, &f.owner).await;
    let id = crate::metadata::PlacementId::random();
    let db = f.service.metadata.clone();
    f.hook(Checkpoint::Published, move || {
        db.shutdown().map_err(metadata_error)
    });
    assert_error(
        store(
            &f,
            token,
            id,
            b"durable ciphertext with interrupted DB commit",
        )
        .await,
        RemoteError::Internal,
    );
    let receipt = f
        .service
        .metadata
        .get_hosted_placement(id)
        .unwrap()
        .unwrap()
        .receipt;
    f.restart().await;
    let token = session(&f.service, &f.owner).await;
    assert_eq!(
        stored(
            store(
                &f,
                token,
                id,
                b"durable ciphertext with interrupted DB commit"
            )
            .await
        ),
        receipt
    );
}

#[tokio::test]
async fn interrupted_delete_intent_or_unlink_completes_after_reopen_without_resurrection() {
    for point in [Checkpoint::DeleteIntent, Checkpoint::ObjectDeleted] {
        let mut f = Fixture::new().await;
        let token = session(&f.service, &f.owner).await;
        let id = crate::metadata::PlacementId::random();
        stored(store(&f, token, id, b"delete across two persistence domains").await);
        f.hook(point, || Err(internal()));
        assert_error(
            operation(
                &f.service,
                &f.owner,
                token,
                RequestOperation::Delete { placement: id },
            )
            .await,
            RemoteError::Internal,
        );
        assert_eq!(
            f.service
                .metadata
                .get_hosted_placement(id)
                .unwrap()
                .unwrap()
                .state,
            HostedPlacementState::DeletePending
        );
        f.restart().await;
        let token = session(&f.service, &f.owner).await;
        assert_error(
            store(&f, token, id, b"delete across two persistence domains").await,
            RemoteError::Conflict,
        );
        assert!(matches!(
            operation(
                &f.service,
                &f.owner,
                token,
                RequestOperation::Delete { placement: id }
            )
            .await
            .control
            .body,
            ResponseOperation::Deleted { .. }
        ));
        assert_eq!(f.service.objects.usage().await.unwrap().object_count, 0);
        f.restart().await;
        let token = session(&f.service, &f.owner).await;
        assert_error(
            store(&f, token, id, b"delete across two persistence domains").await,
            RemoteError::Conflict,
        );
    }
}

mod adversarial;
mod lifecycle;

#[tokio::test]
async fn concurrent_store_admissions_do_not_overshoot_5_percent_bootstrap_pool() {
    let f = Fixture::new().await;
    let now = current_time().unwrap();
    let owner_a = f.owner.clone();
    let owner_b = identity(89, now);

    // Pre-fill bootstrap debt across dummy accounts (each <= 64 MiB cap) just shy of the 5% pool
    // limit so only a single 256-byte unbacked Store can fit without exceeding the pool.
    let active_cfg = f.config.active();
    let pool_limit = active_cfg
        .storage
        .bootstrap_pool_limit_bytes_for(active_cfg.network.profile);
    let payload_len = 256usize;
    let sealed_len = payload_len as u64 + 72;
    let mut remaining_prefill = pool_limit.saturating_sub(sealed_len + 10);
    let mut dummy_seed = 90u8;
    while remaining_prefill > 0 {
        let chunk_debt =
            remaining_prefill.min(crate::metadata::bilateral::MAX_BOOTSTRAP_DEBT_BYTES);
        let dummy_acct = identity(dummy_seed, now).account().account_id();
        dummy_seed = dummy_seed.wrapping_add(1);
        f.service
            .metadata
            .update_bilateral_ledger(dummy_acct, now, |l| {
                l.bootstrap_debt_bytes = chunk_debt;
                l.bytes_hosted_for_peer = chunk_debt;
            })
            .unwrap();
        remaining_prefill -= chunk_debt;
    }

    let token_a = session(&f.service, &owner_a).await;
    let token_b = session(&f.service, &owner_b).await;
    let id_a = crate::metadata::PlacementId::random();
    let id_b = crate::metadata::PlacementId::random();
    let bytes = vec![0xABu8; payload_len];

    let req_a = store_request(&f.service, &owner_a, token_a, id_a, &bytes);
    let req_b = store_request(&f.service, &owner_b, token_b, id_b, &bytes);

    let (resp_a, resp_b) = tokio::join!(
        roundtrip(&f.service, &owner_a, req_a),
        roundtrip(&f.service, &owner_b, req_b),
    );
    let resps = [resp_a, resp_b];
    let ok_count = resps
        .iter()
        .filter(|r| matches!(r.control.body, ResponseOperation::Stored { .. }))
        .count();
    let credit_err_count = resps
        .iter()
        .filter(|r| {
            matches!(
                r.control.body,
                ResponseOperation::Error {
                    code: RemoteError::InsufficientCredit,
                    ..
                }
            )
        })
        .count();
    assert_eq!(
        ok_count, 1,
        "at most one concurrent store may consume remaining pool"
    );
    assert_eq!(
        credit_err_count, 1,
        "second concurrent store must fail closed without TOCTOU overshoot"
    );
    assert!(
        f.service.metadata.total_bootstrap_debt().unwrap() <= pool_limit,
        "committed bootstrap debt must never exceed pool_limit"
    );
    assert_eq!(
        f.service
            .bootstrap_reservations
            .lock()
            .unwrap()
            .total_unbacked(),
        0
    );
}
