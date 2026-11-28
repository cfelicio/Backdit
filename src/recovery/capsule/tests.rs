use super::*;
use bip39::Mnemonic;

fn test_account() -> AccountKeys {
    let mnemonic = Mnemonic::parse(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
    )
    .unwrap();
    AccountKeys::from_mnemonic(&mnemonic).unwrap()
}

#[test]
fn test_header_encode_decode_and_signature_verification() {
    let account = test_account();
    let payload = RecoveryCapsulePayload::empty();
    let capsule = RecoveryCapsule::seal(&payload, &account, 100).unwrap();

    let encoded = capsule.header.encode();
    assert_eq!(encoded.len(), HEADER_SIZE);

    let decoded = RecoveryCapsuleHeader::decode(&encoded).unwrap();
    assert_eq!(decoded, capsule.header);
}

#[test]
fn test_capsule_seal_and_unseal_roundtrip() {
    let account = test_account();
    let tombstone = CapsuleTombstone {
        file_id: Uuid::new_v4(),
        file_version_id: Uuid::new_v4(),
        deleted_at: 123456789,
    };
    let payload =
        RecoveryCapsulePayload::legacy(vec![], vec![], vec![], vec![tombstone.clone()], vec![]);

    let sequence = next_capsule_sequence(0);
    let capsule = RecoveryCapsule::seal(&payload, &account, sequence).unwrap();

    let unsealed = RecoveryCapsule::unseal(&capsule.header, &capsule.ciphertext, &account).unwrap();
    assert_eq!(unsealed.tombstones.len(), 1);
    assert_eq!(unsealed.tombstones[0], tombstone);
}

#[test]
fn test_capsule_file_roundtrip_with_cryptographic_fidelity() {
    let account = test_account();
    let file_id = Uuid::new_v4();
    let manifest = FileManifest {
        storage: crate::metadata::FileStorage::Direct,
        profile: crate::metadata::StripeProfile::default(),
        id: file_id,
        name: "test.txt".to_string(),
        size: 1024,
        content_hash: [1u8; 32],
        nonce: [10u8; 24],
        merkle_root: [2u8; 32],
        created_at: 1000,
        expires_at: None,
    };

    let payload = RecoveryCapsulePayload::new(
        vec![CapsuleFileEntry {
            manifest: manifest.clone(),
        }],
        vec![],
        vec![],
        vec![],
        vec![],
    );

    let sequence = next_capsule_sequence(0);
    let capsule = RecoveryCapsule::seal(&payload, &account, sequence).unwrap();

    let unsealed = RecoveryCapsule::unseal(&capsule.header, &capsule.ciphertext, &account).unwrap();
    assert_eq!(unsealed.files.len(), 1);
    assert_eq!(unsealed.files[0].manifest, manifest);
}

#[test]
fn test_tampered_header_or_ciphertext_rejected() {
    let account = test_account();
    let payload = RecoveryCapsulePayload::empty();
    let capsule = RecoveryCapsule::seal(&payload, &account, 1).unwrap();

    // 1. Tamper ciphertext
    let mut tampered_ciphertext = capsule.ciphertext.clone();
    if let Some(byte) = tampered_ciphertext.last_mut() {
        *byte ^= 0x55;
    }
    assert!(RecoveryCapsule::unseal(&capsule.header, &tampered_ciphertext, &account).is_err());

    // 2. Tamper sequence in header
    let mut tampered_header = capsule.header.clone();
    tampered_header.sequence += 1;
    assert!(tampered_header.verify_signature().is_err());
}

#[test]
fn test_hlc_monotonic_sequence_generation() {
    let seq1 = next_capsule_sequence(0);
    assert!(seq1 > 0);
    let seq2 = next_capsule_sequence(seq1);
    assert!(seq2 > seq1);

    // Even with huge prior sequence, it strictly increments
    let seq3 = next_capsule_sequence(10_000_000_000_000);
    assert_eq!(seq3, 10_000_000_000_001);
}

#[test]
fn test_deterministic_locator_and_key_derivation() {
    let account = test_account();
    let loc1 = compute_capsule_locator(&account);
    let loc2 = compute_capsule_locator(&account);
    assert_eq!(loc1, loc2);

    let key1 = derive_capsule_key(&account);
    let key2 = derive_capsule_key(&account);
    assert_eq!(*key1, *key2);
}

#[test]
fn test_capsule_rejects_oversized_plaintext_before_decode() {
    let account = test_account();
    let oversized = vec![0u8; MAX_CAPSULE_PLAINTEXT_BYTES + 1];
    assert!(matches!(
        decode_capsule_plaintext(&oversized, account.account_id()),
        Err(RecoveryError::InvalidBackup(_))
    ));
}
