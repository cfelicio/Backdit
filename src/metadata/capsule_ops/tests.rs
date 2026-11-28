use super::*;
use crate::config::MetadataConfig;
use crate::metadata::StripeProfile;
use tempfile::TempDir;

#[test]
fn test_capsule_file_overwrite_hydration() {
    let temp_dir = TempDir::new().unwrap();
    let db_path = temp_dir.path().join("capsule_test.redb");
    let db = MetadataDb::open(&db_path, &MetadataConfig::default()).unwrap();

    let file_id = Uuid::new_v4();
    let older = FileManifest {
        storage: FileStorage::Direct,
        profile: StripeProfile::default(),
        id: file_id,
        name: "file-v1.bin".into(),
        size: 1024,
        content_hash: [1u8; 32],
        nonce: [1u8; 24],
        merkle_root: [0u8; 32],
        created_at: 1001,
        expires_at: None,
    };
    db.put_file(&older).unwrap();

    let newer = FileManifest {
        storage: FileStorage::Direct,
        profile: StripeProfile::default(),
        id: file_id,
        name: "file-v2.bin".into(),
        size: 2048,
        content_hash: [2u8; 32],
        nonce: [2u8; 24],
        merkle_root: [0u8; 32],
        created_at: 1002,
        expires_at: None,
    };

    let payload = RecoveryCapsulePayload::new(
        vec![CapsuleFileEntry { manifest: newer }],
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );

    db.hydrate_recovery_capsule(&payload).unwrap();

    let file_manifest = db.get_file(&file_id).unwrap();
    assert_eq!(file_manifest.name, "file-v2.bin");
    assert_eq!(file_manifest.size, 2048);
}
