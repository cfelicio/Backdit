//! A canceled restore waiter cannot release admission owned by running verification.
use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_get_cancelled_during_unseal_retains_operation_and_stripe_admission() {
    use crate::controller::placements::OwnerTransfers;

    tokio::time::timeout(Duration::from_secs(45), async {
        let host = Disk::new(171).launch(false).await;
        let owner = Disk::new(172).launch(false).await;
        let transfers = OwnerTransfers::new(
            owner.disk.identity.clone(),
            owner.db.clone(),
            owner_pool(&owner, &host).await,
            owner.workers.clone(),
        );
        let bytes: Arc<[u8]> =
            Arc::from(b"RUNNING_UNSEAL_OWNS_RESTORE_ADMISSION_29f804".repeat(64));
        let journal = transfers
            .prepare_store(owner_intent(&host, &bytes))
            .await
            .unwrap();
        let placement = transfers.apply_store(journal, bytes).await.unwrap();
        assert_eq!(transfers.test_available_operations(), 8);

        let source_budget = Arc::new(tokio::sync::Semaphore::new(4));
        let stripe = Arc::new(source_budget.clone().acquire_many_owned(4).await.unwrap());
        let stripe_lifetime = Arc::downgrade(&stripe);
        let (started_tx, started) = tokio::sync::oneshot::channel();
        let (release, held) = std::sync::mpsc::channel();
        transfers
            .test_before_unseal(placement.id, move || {
                let _ = started_tx.send(());
                // Bound the blocking hook even if an earlier assertion panics.
                held.recv_timeout(Duration::from_secs(10)).unwrap();
            })
            .await
            .unwrap();
        let worker = transfers.clone();
        let call =
            tokio::spawn(async move { worker.get_verified_leased(placement.id, stripe).await });
        tokio::time::timeout(Duration::from_secs(10), started)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(transfers.test_available_operations(), 7);
        assert_eq!(source_budget.available_permits(), 0);

        call.abort();
        assert!(matches!(call.await, Err(error) if error.is_cancelled()));
        assert_eq!(transfers.test_available_operations(), 7);
        assert_eq!(source_budget.available_permits(), 0);
        assert!(stripe_lifetime.upgrade().is_some());

        release.send(()).unwrap();
        owner.workers.drain(Duration::from_secs(5)).await.unwrap();
        assert_eq!(transfers.test_available_operations(), 8);
        assert_eq!(source_budget.available_permits(), 4);
        assert!(stripe_lifetime.upgrade().is_none());
        drop(transfers);
        owner.stop().await;
        host.stop().await;
    })
    .await
    .unwrap();
}
