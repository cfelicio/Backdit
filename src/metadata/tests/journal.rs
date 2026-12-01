use super::*;

#[test]
fn schema_rejects_legacy_and_unknown_versions_without_adopting_data() {
    use redb::{Database, ReadableTable};
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("alpha.redb");
    {
        let db = Database::create(&path).unwrap();
        let transaction = db.begin_write().unwrap();
        transaction
            .open_table(TABLE_FILES)
            .unwrap()
            .insert(b"alpha".as_slice(), b"old record".as_slice())
            .unwrap();
        transaction.commit().unwrap();
    }
    assert!(matches!(
        MetadataDb::open(&path, &Default::default()),
        Err(MetadataError::UnsupportedSchema(_))
    ));
    {
        let db = Database::open(&path).unwrap();
        let transaction = db.begin_read().unwrap();
        assert_eq!(
            transaction
                .open_table(TABLE_FILES)
                .unwrap()
                .get(b"alpha".as_slice())
                .unwrap()
                .unwrap()
                .value(),
            b"old record"
        );
        assert!(transaction.open_table(TABLE_SCHEMA).is_err());
    }
    let fresh = dir.path().join("fresh.redb");
    let db = MetadataDb::open(&fresh, &Default::default()).unwrap();
    assert_eq!(
        db.db
            .begin_read()
            .unwrap()
            .open_table(TABLE_SCHEMA)
            .unwrap()
            .get(0)
            .unwrap()
            .unwrap()
            .value(),
        METADATA_SCHEMA_VERSION
    );
    db.shutdown().unwrap();
    drop(db);
    {
        let db = Database::open(&fresh).unwrap();
        let transaction = db.begin_write().unwrap();
        transaction
            .open_table(TABLE_SCHEMA)
            .unwrap()
            .insert(0, 999)
            .unwrap();
        transaction.commit().unwrap();
    }
    assert!(matches!(
        MetadataDb::open(&fresh, &Default::default()),
        Err(MetadataError::UnsupportedSchema(_))
    ));
    let db = Database::open(&fresh).unwrap();
    assert_eq!(
        db.begin_read()
            .unwrap()
            .open_table(TABLE_SCHEMA)
            .unwrap()
            .get(0)
            .unwrap()
            .unwrap()
            .value(),
        999
    );

    // Previously generated v0.1.2 (schema 1) and unknown future schemas are rejected intact
    // rather than silently adopted.
    for version in (1u32..14).filter(|&v| v != crate::metadata::METADATA_SCHEMA_VERSION) {
        let old_v2 = dir.path().join(format!("old-schema-{version}.redb"));
        {
            let db = redb::Database::create(&old_v2).unwrap();
            let transaction = db.begin_write().unwrap();
            transaction
                .open_table(TABLE_SCHEMA)
                .unwrap()
                .insert(0, version)
                .unwrap();
            transaction
                .open_table(TABLE_FILES)
                .unwrap()
                .insert(b"old-schema".as_slice(), b"unchanged".as_slice())
                .unwrap();
            transaction.commit().unwrap();
        }
        assert!(matches!(
            MetadataDb::open(&old_v2, &Default::default()),
            Err(MetadataError::UnsupportedSchema(_))
        ));
        let old_db = redb::Database::open(&old_v2).unwrap();
        let read = old_db.begin_read().unwrap();
        assert_eq!(
            read.open_table(TABLE_SCHEMA)
                .unwrap()
                .get(0)
                .unwrap()
                .unwrap()
                .value(),
            version
        );
        assert_eq!(
            read.open_table(TABLE_FILES)
                .unwrap()
                .get(b"old-schema".as_slice())
                .unwrap()
                .unwrap()
                .value(),
            b"unchanged"
        );
        drop(read);
        drop(old_db);
    }

    let incomplete = dir.path().join("incomplete.redb");
    drop(MetadataDb::open(&incomplete, &Default::default()).unwrap());
    {
        let db = Database::open(&incomplete).unwrap();
        let transaction = db.begin_write().unwrap();
        transaction.delete_table(TABLE_PLACEMENTS).unwrap();
        transaction.commit().unwrap();
    }
    assert!(matches!(
        MetadataDb::open(&incomplete, &Default::default()),
        Err(MetadataError::InvalidRecord(_))
    ));

    let empty_alpha = dir.path().join("empty-alpha.redb");
    let db = Database::create(&empty_alpha).unwrap();
    let transaction = db.begin_write().unwrap();
    drop(transaction.open_table(TABLE_FILES).unwrap());
    transaction.commit().unwrap();
    drop(db);
    assert!(matches!(
        MetadataDb::open(&empty_alpha, &Default::default()),
        Err(MetadataError::UnsupportedSchema(_))
    ));
}

#[test]
fn record_envelopes_reject_wrong_type_future_version_corruption_and_unbounded_lengths() {
    use super::envelope::{MAX_RECORD_BYTES, deserialize, serialize};
    use sha2::{Digest, Sha256};
    let encoded = serialize(&[5u8; 32]).unwrap();
    assert_eq!(deserialize::<[u8; 32]>(&encoded).unwrap(), [5; 32]);
    assert!(matches!(
        deserialize::<PeerStats>(&encoded),
        Err(MetadataError::InvalidRecord(_))
    ));
    let mut future = encoded.clone();
    future[8..10].copy_from_slice(&99u16.to_be_bytes());
    assert!(matches!(
        deserialize::<[u8; 32]>(&future),
        Err(MetadataError::UnsupportedRecordVersion(99))
    ));
    let mut corrupt = encoded.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    assert!(matches!(
        deserialize::<[u8; 32]>(&corrupt),
        Err(MetadataError::InvalidRecord(_))
    ));
    let mut oversized = encoded.clone();
    oversized[12..16].copy_from_slice(&((MAX_RECORD_BYTES + 1) as u32).to_be_bytes());
    assert!(deserialize::<[u8; 32]>(&oversized).is_err());
    assert!(deserialize::<[u8; 32]>(&postcard::to_allocvec(&[5u8; 32]).unwrap()).is_err());
    // A checksummed payload advertising an enormous Vec still obeys the
    // decoder's byte budget instead of trusting its sequence length.
    let mut vector = serialize(&Vec::<Vec<u8>>::new()).unwrap();
    vector.truncate(48);
    vector.extend_from_slice(&[0xFF; 9]);
    vector.push(0x01);
    vector[12..16].copy_from_slice(&10u32.to_be_bytes());
    let checksum = Sha256::digest(&vector[48..]);
    vector[16..48].copy_from_slice(&checksum);
    assert!(deserialize::<Vec<Vec<u8>>>(&vector).is_err());
    let mut trailing = encoded;
    trailing.push(0);
    trailing[12..16].copy_from_slice(&33u32.to_be_bytes());
    let checksum = Sha256::digest(&trailing[48..]);
    trailing[16..48].copy_from_slice(&checksum);
    assert!(deserialize::<[u8; 32]>(&trailing).is_err());
}

pub(super) fn journal_fixture() -> (
    JournalEntry,
    Vec<PlacementRecord>,
    crate::identity::IdentityBundle,
) {
    let host_key = crate::identity::IdentityBundle::from_mnemonic(
        &crate::identity::generate_mnemonic().unwrap(),
        10,
    )
    .unwrap();
    let account_key =
        crate::account::AccountKeys::from_mnemonic(&crate::identity::generate_mnemonic().unwrap())
            .unwrap();
    let account = account_key.account_id();
    let file = Uuid::new_v4();
    let version = Uuid::new_v4();
    let placements: Vec<_> = (0..2)
        .map(|shard_index| PlacementRecord {
            id: PlacementId::random(),
            owner_account_id: account,
            file_id: file,
            file_version_id: version,
            chunk_index: 0,
            shard_index,
            source_size: 8192 - 72,
            source_hash: [44; 32],
            storage_recipient_public_key: [9; 32],
            host: None,
            state: PlacementState::Pending,
            receipt: None,
            created_at: 10,
            updated_at: 10,
        })
        .collect();
    let journal = JournalEntry {
        id: Uuid::new_v4(),
        owner_account_id: account,
        kind: JournalKind::Upload,
        state: JournalState::Prepared,
        revision: 0,
        placements: placements.iter().map(|p| p.id).collect(),
        created_at: 10,
        updated_at: 10,
    };
    (journal, placements, host_key)
}

#[test]
fn placement_index_scopes_file_version_chunk_and_refuses_corrupt_journal_binding() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("indexed.redb");
    let db = MetadataDb::open(&path, &Default::default()).unwrap();
    let (journal, rows, _) = journal_fixture();
    db.begin_journal(&journal, &rows).unwrap();
    let file = rows[0].file_id;
    let version = rows[0].file_version_id;
    assert_eq!(db.placements_for_chunk(file, version, 0).unwrap().len(), 2);
    assert!(
        db.placements_for_chunk(file, Uuid::new_v4(), 0)
            .unwrap()
            .is_empty()
    );
    assert!(
        db.placements_for_chunk(file, version, 1)
            .unwrap()
            .is_empty()
    );
    db.shutdown().unwrap();
    drop(db);
    let db = MetadataDb::open(&path, &Default::default()).unwrap();
    assert_eq!(db.placements_for_chunk(file, version, 0).unwrap().len(), 2);
    let transaction = db.begin_write_critical().unwrap();
    transaction
        .open_table(TABLE_PLACEMENT_INDEX)
        .unwrap()
        .insert(
            super::backup_ops::placement_index_key(&rows[0]).as_slice(),
            Uuid::new_v4().as_bytes().as_slice(),
        )
        .unwrap();
    transaction.commit().unwrap();
    assert!(matches!(
        db.placements_for_chunk(file, version, 0),
        Err(MetadataError::InvalidRecord(_))
    ));
}

#[test]
fn independent_shard_failure_domains_require_matching_not_union_cardinality() {
    let hosts: Vec<_> = (0..14)
        .map(|_| {
            crate::account::AccountId::from_public_key(
                libp2p::identity::Keypair::generate_ed25519()
                    .public()
                    .try_into_ed25519()
                    .unwrap()
                    .to_bytes(),
            )
            .unwrap()
        })
        .collect();
    let mut graph = vec![vec![hosts[0]]; 14];
    graph[0] = hosts.clone();
    // Fourteen hosts in the union cannot protect thirteen siblings on one host.
    assert_eq!(independent_shard_hosts(&graph), 2);
    for shard in 1..14 {
        graph[shard] = vec![hosts[shard - 1]];
    }
    assert_eq!(independent_shard_hosts(&graph), 14);
}

#[test]
fn prepared_owner_source_and_host_bindings_cannot_change_during_unknown_outcome() {
    let dir = tempfile::tempdir().unwrap();
    let db = MetadataDb::open(&dir.path().join("owner.redb"), &Default::default()).unwrap();
    let (journal, mut placements, host) = journal_fixture();
    let route = PlacementHost {
        account_id: host.account().account_id(),
        device_peer_id: host.device_keypair().public().to_peer_id().to_bytes(),
        addresses: vec![],
    };
    for row in &mut placements {
        row.host = Some(route.clone());
    }
    db.begin_journal(&journal, &placements).unwrap();
    let mut changed = placements[0].clone();
    changed.source_hash = [55; 32];
    assert!(
        db.advance_journal(journal.id, 0, JournalState::Applying, 11, &[changed])
            .is_err()
    );
    let mut changed = placements[0].clone();
    changed.source_size += 1;
    assert!(
        db.advance_journal(journal.id, 0, JournalState::Applying, 11, &[changed])
            .is_err()
    );
    let mut changed = placements[0].clone();
    changed.host.as_mut().unwrap().account_id = journal.owner_account_id;
    assert!(
        db.advance_journal(journal.id, 0, JournalState::Applying, 11, &[changed])
            .is_err()
    );
    assert_eq!(
        db.get_placement(placements[0].id).unwrap().unwrap(),
        placements[0]
    );
    assert_eq!(db.get_journal(journal.id).unwrap().unwrap(), journal);
}

pub(super) fn commit_placement(
    mut placement: PlacementRecord,
    key: &crate::identity::IdentityBundle,
) -> PlacementRecord {
    placement.host = Some(PlacementHost {
        account_id: key.account().account_id(),
        device_peer_id: key.device_keypair().public().to_peer_id().to_bytes(),
        addresses: vec![],
    });
    placement.receipt = Some(
        StorageReceipt::sign(
            ReceiptBinding {
                placement_id: placement.id,
                owner_account_id: placement.owner_account_id,
                storage_recipient_public_key: placement.storage_recipient_public_key,
                source_size: 8192 - 72,
                sealed_size: 8192,
                sealed_root: [42; 32],
                sealed_audit_root: [44; 32],
                store_fingerprint: placement_store_fingerprint(
                    placement.id,
                    placement.owner_account_id,
                    placement.storage_recipient_public_key,
                    placement.source_size,
                    placement.source_hash,
                ),
            },
            20,
            key.certificate(),
            key.device_keypair(),
        )
        .unwrap(),
    );
    placement.state = PlacementState::Committed;
    placement.updated_at = 20;
    placement
}

#[test]
fn v2_journal_atomic_updates_and_stale_callbacks_survive_reopen() {
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("db.redb");
    let db = MetadataDb::open(&path, &Default::default()).unwrap();
    let (journal, placements, key) = journal_fixture();
    db.begin_journal(&journal, &placements).unwrap();
    assert!(db.begin_journal(&journal, &placements).is_err());
    let mut first = placements[0].clone();
    first.state = PlacementState::OrphanCandidate;
    first.updated_at = 20;
    let mut invalid_second = placements[1].clone();
    invalid_second.state = PlacementState::Committed; // No receipt: entire transaction must abort.
    assert!(
        db.advance_journal(
            journal.id,
            0,
            JournalState::Applying,
            20,
            &[first, invalid_second]
        )
        .is_err()
    );
    assert_eq!(
        db.get_placement(placements[0].id).unwrap().unwrap().state,
        PlacementState::Pending
    );
    assert_eq!(db.get_journal(journal.id).unwrap().unwrap(), journal);
    drop(db);
    let db = MetadataDb::open(&path, &Default::default()).unwrap();
    assert_eq!(db.unfinished_journals().unwrap(), vec![journal.clone()]);
    let completed: Vec<_> = placements
        .iter()
        .cloned()
        .map(|p| commit_placement(p, &key))
        .collect();
    let progress = db
        .advance_journal(journal.id, 0, JournalState::Applying, 20, &completed)
        .unwrap();
    assert_eq!(progress.revision, 1);
    assert!(matches!(
        db.advance_journal(journal.id, 0, JournalState::Committed, 20, &[]),
        Err(MetadataError::JournalConflict(_))
    ));
    db.advance_journal(journal.id, 1, JournalState::Committed, 21, &[])
        .unwrap();
    drop(db);
    let db = MetadataDb::open(&path, &Default::default()).unwrap();
    assert!(db.unfinished_journals().unwrap().is_empty());
    assert_eq!(
        db.get_placement(placements[0].id).unwrap().unwrap(),
        completed[0]
    );
    assert_eq!(
        db.get_journal(journal.id).unwrap().unwrap().state,
        JournalState::Committed
    );
}

#[test]
fn v2_journal_batch_late_conflict_rolls_back_every_row_and_index_then_reopens_atomically() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("batch.redb");
    let db = MetadataDb::open(&path, &Default::default()).unwrap();
    let (template, rows, _) = journal_fixture();
    let mut first = template.clone();
    first.placements = vec![rows[0].id];
    let mut second = template.clone();
    second.id = Uuid::new_v4();
    second.placements = vec![rows[1].id];
    db.begin_journal(&second, &rows[1..]).unwrap();
    // The first journal/placement/index was already inserted into the writer
    // when the second journal conflicts. None may survive transaction abort.
    assert!(
        db.begin_journals(&[(&first, &rows[..1]), (&second, &rows[1..])])
            .is_err()
    );
    assert!(db.get_journal(first.id).unwrap().is_none());
    assert!(db.get_placement(rows[0].id).unwrap().is_none());
    assert_eq!(
        db.placements_for_chunk(rows[0].file_id, rows[0].file_version_id, 0)
            .unwrap()
            .len(),
        1
    );
    drop(db);
    let db = MetadataDb::open(&path, &Default::default()).unwrap();
    assert_eq!(db.unfinished_journals().unwrap(), vec![second]);
    assert!(db.get_journal(first.id).unwrap().is_none());
    assert!(db.get_placement(rows[0].id).unwrap().is_none());
    assert!(db.begin_journals(&[]).is_err());
    assert!(db.begin_journals(&vec![(&first, &rows[..1]); 65]).is_err());
    drop(db);

    let path = dir.path().join("complete.redb");
    let db = MetadataDb::open(&path, &Default::default()).unwrap();
    let mut second = template;
    second.id = Uuid::new_v4();
    second.placements = vec![rows[1].id];
    let batch = [(&first, &rows[..1]), (&second, &rows[1..])];
    db.begin_journals(&batch).unwrap();
    drop(db);
    let db = MetadataDb::open(&path, &Default::default()).unwrap();
    assert_eq!(db.get_journal(first.id).unwrap().unwrap(), first);
    assert_eq!(db.get_journal(second.id).unwrap().unwrap(), second);
    for row in &rows {
        assert_eq!(db.get_placement(row.id).unwrap().as_ref(), Some(row));
    }
    let indexed = db
        .placements_for_chunk(rows[0].file_id, rows[0].file_version_id, 0)
        .unwrap();
    assert_eq!(indexed.len(), 2);
    assert!(
        indexed
            .iter()
            .all(|(journal, row)| journal.placements == [row.id])
    );
}

#[test]
fn v2_delete_journal_resumes_without_losing_receipt_or_authorizing_other_account() {
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("db.redb");
    let db = MetadataDb::open(&path, &Default::default()).unwrap();
    let (journal, placements, key) = journal_fixture();
    db.begin_journal(&journal, &placements).unwrap();
    let mut committed: Vec<_> = placements
        .into_iter()
        .map(|p| commit_placement(p, &key))
        .collect();
    db.advance_journal(journal.id, 0, JournalState::Applying, 20, &committed)
        .unwrap();
    db.advance_journal(journal.id, 1, JournalState::Committed, 21, &[])
        .unwrap();
    let mut delete = JournalEntry {
        id: Uuid::new_v4(),
        kind: JournalKind::Delete,
        state: JournalState::Prepared,
        revision: 0,
        created_at: 30,
        updated_at: 30,
        ..journal
    };
    for record in &mut committed {
        record.state = PlacementState::DeletePending;
        record.updated_at = 30;
    }
    let other = libp2p::identity::Keypair::generate_ed25519();
    let original_owner = delete.owner_account_id;
    delete.owner_account_id = crate::account::AccountId::from_public_key(
        other.public().try_into_ed25519().unwrap().to_bytes(),
    )
    .unwrap();
    assert!(db.begin_journal(&delete, &committed).is_err());
    assert_eq!(
        db.get_placement(committed[0].id).unwrap().unwrap().state,
        PlacementState::Committed
    );
    delete.owner_account_id = original_owner;
    db.begin_journal(&delete, &committed).unwrap();
    drop(db);
    let db = MetadataDb::open(&path, &Default::default()).unwrap();
    assert_eq!(db.unfinished_journals().unwrap(), vec![delete.clone()]);
    db.advance_journal(delete.id, 0, JournalState::Applying, 31, &[])
        .unwrap();
    assert!(
        db.advance_journal(delete.id, 1, JournalState::Committed, 32, &[])
            .is_err()
    );
    for record in &mut committed {
        record.state = PlacementState::Deleted;
        record.updated_at = 32;
    }
    db.advance_journal(delete.id, 1, JournalState::Committed, 32, &committed)
        .unwrap();
    assert_eq!(
        db.get_placement(committed[0].id).unwrap().unwrap(),
        committed[0]
    );
}

#[test]
fn v2_signed_receipt_binds_object_and_authorized_host() {
    let (_journal, placements, key) = journal_fixture();
    let receipt = StorageReceipt::sign(
        ReceiptBinding {
            placement_id: placements[0].id,
            owner_account_id: placements[0].owner_account_id,
            storage_recipient_public_key: placements[0].storage_recipient_public_key,
            source_size: 4096 - 72,
            sealed_size: 4096,
            sealed_root: [42; 32],
            sealed_audit_root: [44; 32],
            store_fingerprint: [43; 32],
        },
        20,
        key.certificate(),
        key.device_keypair(),
    )
    .unwrap();
    receipt
        .verify_host(
            key.account().account_id(),
            key.device_keypair().public().to_peer_id(),
        )
        .unwrap();
    let mut altered = receipt.clone();
    altered.sealed_root[0] ^= 1;
    assert!(altered.validate().is_err());
    let mut altered_audit = receipt.clone();
    altered_audit.sealed_audit_root[0] ^= 1;
    assert!(altered_audit.validate().is_err());
    let mut old_version = receipt.clone();
    old_version.format_version = 2;
    assert!(old_version.validate().is_err());
    let mut swapped = receipt.clone();
    swapped.placement_id = placements[1].id;
    assert!(swapped.validate().is_err());
    assert!(
        receipt
            .verify_host(
                key.account().account_id(),
                libp2p::identity::Keypair::generate_ed25519()
                    .public()
                    .to_peer_id()
            )
            .is_err()
    );
}

#[test]
fn v2_shutdown_durably_flushes_queued_work_joins_and_releases_database_lock() {
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("db.redb");
    let mut config = crate::config::MetadataConfig::default();
    config.soft_state.enabled = true;
    config.soft_state.flush_interval_ms = 60_000;
    config.soft_state.durability = crate::config::MetadataDurability::None;
    let db = MetadataDb::open(&path, &config).unwrap();
    let peer = b"flush-at-shutdown";
    db.update_last_seen(peer, 100).unwrap();
    db.update_last_shard_served(peer, 120).unwrap();
    db.shutdown().unwrap();
    db.shutdown().unwrap();
    assert!(matches!(
        db.update_last_seen(peer, 200),
        Err(MetadataError::Closed)
    ));
    drop(db);
    let reopened = MetadataDb::open(&path, &config).unwrap();
    let stats = reopened.get_peer(peer).unwrap().unwrap();
    assert_eq!(stats.last_seen, 100);
    assert_eq!(stats.last_shard_served, 120);
    // Drop has the same final-flush contract when callers omit explicit shutdown.
    reopened.update_last_seen(peer, 300).unwrap();
    drop(reopened);
    let reopened = MetadataDb::open(&path, &config).unwrap();
    assert_eq!(reopened.get_peer(peer).unwrap().unwrap().last_seen, 300);
}

#[test]
fn v2_shutdown_reports_failed_flush_and_keeps_work_available_for_retry() {
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("db.redb");
    let mut config = crate::config::MetadataConfig::default();
    config.soft_state.enabled = true;
    config.soft_state.flush_interval_ms = 60_000;
    let db = MetadataDb::open(&path, &config).unwrap();
    let peer = b"corrupt-peer";
    {
        let transaction = db.begin_write_critical().unwrap();
        transaction
            .open_table(TABLE_PEERS)
            .unwrap()
            .insert(peer.as_slice(), b"corrupt".as_slice())
            .unwrap();
        transaction.commit().unwrap();
    }
    db.update_last_seen(peer, 300).unwrap();
    assert!(matches!(
        db.shutdown(),
        Err(MetadataError::InvalidRecord(_))
    ));
    // Simulate explicit local repair through redb, outside the closed runtime's
    // public write APIs. The queued observation must remain available to retry.
    {
        let transaction = db.db.begin_write().unwrap();
        let record = super::envelope::serialize(&PeerStats::default()).unwrap();
        transaction
            .open_table(TABLE_PEERS)
            .unwrap()
            .insert(peer.as_slice(), record.as_slice())
            .unwrap();
        transaction.commit().unwrap();
    }
    db.shutdown().unwrap();
    drop(db);
    let reopened = MetadataDb::open(&path, &config).unwrap();
    assert_eq!(reopened.get_peer(peer).unwrap().unwrap().last_seen, 300);
}

#[test]
fn v2_placement_routes_can_follow_a_new_device_without_rebinding_the_signed_host_account() {
    let (_, placements, host) = journal_fixture();
    let original = commit_placement(placements[0].clone(), &host);
    let mut updated = original.clone();
    updated.host.as_mut().unwrap().device_peer_id = libp2p::identity::Keypair::generate_ed25519()
        .public()
        .to_peer_id()
        .to_bytes();
    original.validate_update(&updated).unwrap();
    assert_eq!(updated.receipt, original.receipt);
    let foreign = crate::identity::IdentityBundle::from_mnemonic(
        &crate::identity::generate_mnemonic().unwrap(),
        10,
    )
    .unwrap();
    updated.host.as_mut().unwrap().account_id = foreign.account().account_id();
    assert!(original.validate_update(&updated).is_err());
}

#[test]
fn owner_delete_severance_grants_full_30d_credit_on_50gib_to_zero_without_floor_clamp() {
    let fifty_gib = 50 * 1024 * 1024 * 1024u64;
    let (_, _, host) = journal_fixture();
    let mut ledger = super::bilateral::BilateralAccountLedger::new(host.account().account_id(), 20);
    ledger.bytes_hosted_for_peer = fifty_gib;
    ledger.bytes_stored_by_peer = fifty_gib;

    ledger.apply_owner_delete_severance(fifty_gib, 45 * 86_400);
    assert_eq!(ledger.bytes_stored_by_peer, 0);
    assert_eq!(
        ledger.balance_byte_seconds,
        -(fifty_gib as i128) * super::bilateral::BANK_HORIZON_SECS,
        "Deleting 50 GiB down to 0 must grant full 50 GiB * 30d severance credit, not clamp to 1 GiB"
    );
}

#[test]
fn owner_delete_severance_immediate_delete_bounded_by_age() {
    let three_gib = 3 * 1024 * 1024 * 1024u64;
    let hosted = 10 * 1024 * 1024 * 1024u64;
    let (_, _, host) = journal_fixture();
    let mut ledger = super::bilateral::BilateralAccountLedger::new(host.account().account_id(), 20);
    ledger.bytes_hosted_for_peer = hosted;
    ledger.bytes_stored_by_peer = three_gib;

    ledger.apply_owner_delete_severance(three_gib, 120);
    assert_eq!(ledger.bytes_stored_by_peer, 0);
    let max_expected = -((three_gib.min(hosted) as i128) * 120);
    assert_eq!(ledger.balance_byte_seconds, max_expected);
    assert!(
        ledger.balance_byte_seconds.abs() <= (three_gib.min(hosted) as i128) * 120,
        "Immediate delete at 120s must not charge 30 days of synthetic severance"
    );
}

#[test]
fn owner_delete_severance_zero_overlap_adds_zero_synthetic_credit() {
    let ten_gib = 10 * 1024 * 1024 * 1024u64;
    let (_, _, host) = journal_fixture();
    let mut ledger = super::bilateral::BilateralAccountLedger::new(host.account().account_id(), 20);
    ledger.bytes_hosted_for_peer = 0;
    ledger.bytes_stored_by_peer = ten_gib;

    ledger.apply_owner_delete_severance(ten_gib, 45 * 86_400);
    assert_eq!(ledger.bytes_stored_by_peer, 0);
    assert_eq!(
        ledger.balance_byte_seconds, 0,
        "Zero-overlap delete (X == 0) must add 0 synthetic severance"
    );
}

#[test]
fn owner_delete_severance_multi_stripe_capped_by_hosted_overlap() {
    let gib = 1024 * 1024 * 1024u64;
    let hosted = 20 * gib;
    let (_, _, host) = journal_fixture();
    let mut ledger = super::bilateral::BilateralAccountLedger::new(host.account().account_id(), 20);
    ledger.bytes_hosted_for_peer = hosted;
    ledger.bytes_stored_by_peer = 30 * gib;

    // Delete 15 GiB first: overlap drops 20 -> 15 (5 GiB exposed), then second 15 GiB exposes 15 GiB.
    ledger.apply_owner_delete_severance(15 * gib, 45 * 86_400);
    ledger.apply_owner_delete_severance(15 * gib, 45 * 86_400);
    assert_eq!(ledger.bytes_stored_by_peer, 0);
    assert_eq!(
        ledger.balance_byte_seconds,
        -(hosted as i128) * super::bilateral::BANK_HORIZON_SECS,
        "Sequential deletes must never mint more total severance than bytes_hosted_for_peer * 30d"
    );
}

#[test]
fn owner_delete_severance_subtracts_size_once_when_deleting_10gib_of_25gib() {
    let ten_gib = 10 * 1024 * 1024 * 1024u64;
    let fifteen_gib = 15 * 1024 * 1024 * 1024u64;
    let (_, _, host) = journal_fixture();
    let mut ledger = super::bilateral::BilateralAccountLedger::new(host.account().account_id(), 20);
    ledger.bytes_hosted_for_peer = fifteen_gib + ten_gib;
    ledger.bytes_stored_by_peer = fifteen_gib + ten_gib;

    ledger.apply_owner_delete_severance(ten_gib, 30 * 86_400);
    assert_eq!(
        ledger.bytes_stored_by_peer, fifteen_gib,
        "Owner delete must decrement bytes_stored_by_peer strictly once (25 GiB - 10 GiB = 15 GiB)"
    );

    // Also verify MetadataDb::begin_journal(JournalKind::Delete) applies single decrement + full severance.
    let dir = tempfile::tempdir().unwrap();
    let db = MetadataDb::open(&dir.path().join("sevdb.redb"), &Default::default()).unwrap();
    let (mut upload_journal, mut placements, host) = journal_fixture();
    upload_journal.created_at = 20;
    upload_journal.updated_at = 20;
    let route = PlacementHost {
        account_id: host.account().account_id(),
        device_peer_id: host.device_keypair().public().to_peer_id().to_bytes(),
        addresses: vec![],
    };
    for p in &mut placements {
        p.created_at = 20;
        p.updated_at = 20;
        p.host = Some(route.clone());
    }
    db.begin_journal(&upload_journal, &placements).unwrap();

    let c0 = commit_placement(placements[0].clone(), &host);
    let c1 = commit_placement(placements[1].clone(), &host);
    let sealed_size = c0.receipt.as_ref().unwrap().sealed_size;
    db.advance_journal(
        upload_journal.id,
        0,
        JournalState::Applying,
        20,
        &[c0.clone(), c1],
    )
    .unwrap();
    db.advance_journal(upload_journal.id, 1, JournalState::Committed, 20, &[])
        .unwrap();

    let host_acct = host.account().account_id();
    assert_eq!(
        db.get_bilateral_ledger(host_acct)
            .unwrap()
            .unwrap()
            .bytes_stored_by_peer,
        sealed_size * 2
    );
    db.update_bilateral_ledger(host_acct, 20, |l| {
        l.bytes_hosted_for_peer = sealed_size * 2;
    })
    .unwrap();

    let delete_ts = 20 + 30 * 86_400;
    let mut del_row = c0;
    del_row.state = PlacementState::DeletePending;
    del_row.updated_at = delete_ts;
    let del_journal = JournalEntry {
        id: Uuid::new_v4(),
        owner_account_id: upload_journal.owner_account_id,
        kind: JournalKind::Delete,
        state: JournalState::Prepared,
        revision: 0,
        placements: vec![del_row.id],
        created_at: delete_ts,
        updated_at: delete_ts,
    };
    db.begin_journal(&del_journal, &[del_row]).unwrap();

    let post = db.get_bilateral_ledger(host_acct).unwrap().unwrap();
    assert_eq!(
        post.bytes_stored_by_peer, sealed_size,
        "DB Delete journal must subtract sealed_size strictly once"
    );
    assert_eq!(
        post.balance_byte_seconds,
        -(sealed_size as i128) * super::bilateral::BANK_HORIZON_SECS
    );
}
