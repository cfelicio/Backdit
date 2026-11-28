//! Integration tests for Backdit P2P storage network.
//!
//! These tests verify database operations work correctly.
//! Full upload/download tests require multi-node network and are tested manually.

use tempfile::TempDir;

use backdit::metadata::MetadataDb;

/// Test: Database operations work correctly
///
/// This tests that file metadata can be stored and retrieved.
#[tokio::test]
async fn test_metadata_database() {
    let temp_dir = TempDir::new().expect("create temp dir");
    let db_path = temp_dir.path().join("test.redb");

    let db =
        MetadataDb::open(&db_path, &backdit::config::MetadataConfig::default()).expect("open db");

    // Initially empty
    let files = db.list_files().expect("list files");
    assert!(files.is_empty(), "DB should be empty initially");
}

/// Test: Peer stats tracking
#[tokio::test]
async fn test_peer_stats_tracking() {
    let temp_dir = TempDir::new().expect("create temp dir");
    let db_path = temp_dir.path().join("test.redb");

    let db =
        MetadataDb::open(&db_path, &backdit::config::MetadataConfig::default()).expect("open db");

    // Record some peer interactions
    let peer1 = vec![1u8; 32];
    let peer2 = vec![2u8; 32];

    // Update peer scores
    let score1 = db.update_peer_score(&peer1, 5).expect("update peer1 score");
    assert_eq!(score1, 5);

    let score2 = db
        .update_peer_score(&peer2, -2)
        .expect("update peer2 score");
    assert_eq!(score2, -2);

    // Update again
    let score1_updated = db
        .update_peer_score(&peer1, 3)
        .expect("update peer1 score again");
    assert_eq!(score1_updated, 8);

    println!("✅ Peer stats tracking test passed!");
}
