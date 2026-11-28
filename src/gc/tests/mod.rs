use super::*;
use crate::common::time::SECONDS_PER_DAY;
use crate::metadata::PeerStats;

mod tests_pressure;

#[test]
fn test_gc_constants() {
    assert_eq!(GC_INTERVAL, Duration::from_secs(24 * 60 * 60));
    assert_eq!(SECONDS_PER_DAY, 86400);
}

#[test]
fn test_is_peer_abandoned() {
    // Use a realistic Unix timestamp (e.g., Jan 1, 2025 = ~1735689600)
    let now = 1735689600u64;

    // Case 1: Peer never seen (last_seen = 0) - should NOT be abandoned (safety)
    // (Logic is handled in is_peer_abandoned)

    // Case 2: Peer seen recently, 0 credit - should NOT be abandoned while online
    // For 0 credit nodes, they only get abandoned if age > 0.
    let stats_none = PeerStats {
        last_seen: now,
        retention_credit: 0,
        ..Default::default()
    };
    // Age is 0, node is not abandoned.
    let age = now.saturating_sub(stats_none.last_seen);
    let threshold = stats_none.compute_retention_days() * 86400;
    assert!(age <= threshold);

    // Case 3: Peer seen 24h ago, 0 credit - should BE abandoned
    let stats_old_none = PeerStats {
        last_seen: now - 86400,
        retention_credit: 0,
        ..Default::default()
    };
    // Age is 86400, threshold is 0. Abandoned.
    let age = now.saturating_sub(stats_old_none.last_seen);
    let threshold = stats_old_none.compute_retention_days() * 86400;
    assert!(age > threshold);

    // Case 4: Peer seen 10 days ago, 30 days retention credit (720 hours)
    // Should NOT be abandoned
    let stats_mature = PeerStats {
        last_seen: now - (10 * 86400),
        retention_credit: 720, // 30 days in hours (Issue #11: credit now in hours)
        ..Default::default()
    };
    // Age is 10 days, threshold is 30 days. Not abandoned.
    let age = now.saturating_sub(stats_mature.last_seen);
    let threshold = stats_mature.compute_retention_days() * 86400;
    assert!(age <= threshold);
}

#[test]
fn test_gc_result_display() {
    let result = GcResult {
        peers_scanned: 10,
        peers_abandoned: 2,
        shards_deleted: 50,
    };
    assert_eq!(result.peers_scanned, 10);
    assert_eq!(result.peers_abandoned, 2);
    assert_eq!(result.shards_deleted, 50);
}
#[tokio::test]
async fn device_abandonment_and_hard_ban_do_not_delete_account_data() {
    use crate::{
        account::AccountId,
        runtime_config::RuntimeConfig,
        storage::{OwnedShardStore, SealedHostedObject},
        workers::WorkerSet,
    };
    use sha2::{Digest, Sha256};
    let temp = tempfile::tempdir().unwrap();
    let config = crate::config::BackditConfig::default();
    let db =
        Arc::new(MetadataDb::open(&temp.path().join("metadata.redb"), &config.metadata).unwrap());
    let owner = Arc::new(RuntimeConfig::new(config, &temp.path().join("config.toml")).unwrap());
    let workers = WorkerSet::new(tokio_util::sync::CancellationToken::new());
    let store = Arc::new(
        HostedObjectStore::open(temp.path().join("hosted"), owner, workers.clone())
            .await
            .unwrap(),
    );
    let owned = OwnedShardStore::open(temp.path().join("owned"), workers)
        .await
        .unwrap();
    let data = b"owned encrypted reconstruction input";
    let hash: [u8; 32] = Sha256::digest(data).into();
    owned.put(&hash, data).await.unwrap();
    let gc = GarbageCollector::new(db.clone(), store.clone());
    let now = unix_timestamp().unwrap();
    for hard_banned in [false, true] {
        let key = libp2p::identity::Keypair::generate_ed25519();
        let peer = key.public().to_peer_id().to_bytes();
        let account =
            AccountId::from_public_key(key.public().try_into_ed25519().unwrap().to_bytes())
                .unwrap();
        let object = SealedHostedObject::fixture_for_storage_tests(
            crate::metadata::PlacementId::random(),
            account,
        );
        let id = object.placement_id();
        let mut stats = PeerStats {
            last_seen: 1,
            ..PeerStats::default()
        };
        if hard_banned {
            stats.apply_hard_ban(now.saturating_sub(20 * SECONDS_PER_DAY));
        }
        assert!(matches!(
            gc.policy.peer_action(&mut stats, now),
            PeerPolicyAction::DeleteShards(_)
        ));
        db.put_peer(&peer, &stats).unwrap();
        store.put(object.clone()).await.unwrap();
        let result = gc.gc_cycle().await.unwrap();
        assert_eq!(result.shards_deleted, 0);
        assert_eq!(store.get_sealed(id).await.unwrap(), Some(object));
        assert_eq!(
            owned.get(&hash).await.unwrap().as_deref(),
            Some(data.as_slice())
        );
    }
}

#[tokio::test]
async fn test_gc_hosted_placements_lifecycle() {
    use crate::{
        identity::IdentityBundle,
        metadata::{PlacementId, ReceiptBinding, StorageReceipt},
        runtime_config::RuntimeConfig,
        workers::WorkerSet,
    };
    let temp = tempfile::tempdir().unwrap();
    let config = crate::config::BackditConfig::default();
    let db =
        Arc::new(MetadataDb::open(&temp.path().join("metadata.redb"), &config.metadata).unwrap());
    let owner = Arc::new(RuntimeConfig::new(config, &temp.path().join("config.toml")).unwrap());
    let workers = WorkerSet::new(tokio_util::sync::CancellationToken::new());
    let store = Arc::new(
        HostedObjectStore::open(temp.path().join("hosted"), owner, workers.clone())
            .await
            .unwrap(),
    );
    let gc = GarbageCollector::new(db.clone(), store.clone());
    let now = unix_timestamp().unwrap();

    let mnemonic = bip39::Mnemonic::parse(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
    )
    .unwrap();
    let identity = IdentityBundle::from_mnemonic(&mnemonic, now - 20000).unwrap();
    let account = identity.account().account_id();

    // 1. Expired Prepared record (> 2 hours old)
    let expired_id = PlacementId::random();
    let expired_binding = ReceiptBinding {
        placement_id: expired_id,
        owner_account_id: account,
        storage_recipient_public_key: identity.account().storage_recipient_public(),
        source_size: 100,
        sealed_size: 172,
        sealed_root: [5; 32],
        sealed_audit_root: [6; 32],
        store_fingerprint: [7; 32],
    };
    let expired_receipt = StorageReceipt::sign(
        expired_binding,
        now.saturating_sub(10000),
        identity.certificate(),
        identity.device_keypair(),
    )
    .unwrap();
    let _ = db.prepare_hosted_placement(expired_receipt).unwrap();

    // 2. DeletePending record
    let delete_id = PlacementId::random();
    let delete_binding = ReceiptBinding {
        placement_id: delete_id,
        owner_account_id: account,
        storage_recipient_public_key: identity.account().storage_recipient_public(),
        source_size: 100,
        sealed_size: 172,
        sealed_root: [5; 32],
        sealed_audit_root: [6; 32],
        store_fingerprint: [7; 32],
    };
    let delete_receipt = StorageReceipt::sign(
        delete_binding,
        now,
        identity.certificate(),
        identity.device_keypair(),
    )
    .unwrap();
    let _ = db.prepare_hosted_placement(delete_receipt).unwrap();
    let _ = db.begin_hosted_delete(delete_id, account).unwrap();

    // 3. Committed record
    let committed_id = PlacementId::random();
    let committed_binding = ReceiptBinding {
        placement_id: committed_id,
        owner_account_id: account,
        storage_recipient_public_key: identity.account().storage_recipient_public(),
        source_size: 100,
        sealed_size: 172,
        sealed_root: [5; 32],
        sealed_audit_root: [6; 32],
        store_fingerprint: [7; 32],
    };
    let committed_receipt = StorageReceipt::sign(
        committed_binding,
        now,
        identity.certificate(),
        identity.device_keypair(),
    )
    .unwrap();
    let prepared = db.prepare_hosted_placement(committed_receipt).unwrap();
    let _ = db.commit_hosted_placement(&prepared).unwrap();

    // Run GC
    let cleaned = gc.gc_hosted_placements().await.unwrap();
    assert_eq!(cleaned, 2);

    // Expired Prepared should be completely deleted from DB
    assert_eq!(db.get_hosted_placement(expired_id).unwrap(), None);

    // DeletePending should now be Deleted
    let del = db.get_hosted_placement(delete_id).unwrap().unwrap();
    assert_eq!(del.state, HostedPlacementState::Deleted);

    // Committed must remain Committed!
    let comm = db.get_hosted_placement(committed_id).unwrap().unwrap();
    assert_eq!(comm.state, HostedPlacementState::Committed);
}
