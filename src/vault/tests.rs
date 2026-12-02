use super::*;

fn test_ctx(chunk_index: u32) -> StripeContext {
    StripeContext {
        owner_account_id: [0x11; 32],
        object_id: [0x22; 16],
        version_id: [0x33; 16],
        chunk_index,
    }
}

#[test]
fn reconstruction_rejects_oversized_output_and_malformed_lengths() {
    let source = vec![0; 1024 * 1024];
    let ctx = test_ctx(0);
    let (manifest, shards) = process_chunk(&source, &[7; 32], &[8; 24], &ctx).unwrap();
    let mut available: Vec<_> = shards.into_iter().map(Some).collect();
    for index in [0, 1, 3, 5, 7, 13] {
        available[index] = None;
    }
    assert!(matches!(
        reconstruct_chunk_bounded(&available, &manifest, &[7; 32], &[8; 24], &ctx, 1024),
        Err(VaultError::Decompression(_))
    ));
    assert_eq!(
        reconstruct_chunk_bounded(
            &available,
            &manifest,
            &[7; 32],
            &[8; 24],
            &ctx,
            source.len()
        )
        .unwrap(),
        source
    );
    let mut malformed = manifest.clone();
    malformed.shard_hashes.pop();
    assert!(reconstruct_chunk(&available, &malformed, &[7; 32], &[8; 24], &ctx).is_err());
    malformed = manifest;
    malformed.data_len += ERASURE_K;
    assert!(reconstruct_chunk(&available, &malformed, &[7; 32], &[8; 24], &ctx).is_err());
}
use rand::Rng;

#[test]
fn test_vault_chunk_processing() {
    // Generate 1MB of random data
    let mut original_data = vec![0u8; 1024 * 1024];
    rand::rng().fill_bytes(&mut original_data);

    // Generate random key and nonce
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 24];
    rand::rng().fill_bytes(&mut key);
    rand::rng().fill_bytes(&mut nonce);
    let ctx = test_ctx(0);

    // Process the chunk
    let (manifest, shards) =
        process_chunk(&original_data, &key, &nonce, &ctx).expect("process_chunk should succeed");

    // Verify we got 14 shards
    assert_eq!(shards.len(), TOTAL_SHARDS);
    assert_eq!(manifest.shard_hashes.len(), TOTAL_SHARDS);

    // Simulate losing 6 shards (peers went offline)
    let mut available_shards: Vec<Option<Shard>> = shards.into_iter().map(Some).collect();

    // Delete shards at indices 2, 5, 7, 10, 11, 13 (6 shards = 42% loss)
    for &i in &[2, 5, 7, 10, 11, 13] {
        available_shards[i] = None;
    }

    // Verify we only have 8 shards left
    let remaining = available_shards.iter().filter(|s| s.is_some()).count();
    assert_eq!(remaining, 8);

    // Reconstruct from remaining shards
    let reconstructed = reconstruct_chunk(&available_shards, &manifest, &key, &nonce, &ctx)
        .expect("reconstruct_chunk should succeed");

    // Verify reconstruction matches original
    assert_eq!(reconstructed.len(), original_data.len());
    assert_eq!(reconstructed, original_data);
}

#[test]
fn test_small_data_processing() {
    // Test with small data (< 1KB)
    let original_data = b"Hello, Backdit! This is a small test payload.";

    let mut key = [0u8; 32];
    let mut nonce = [0u8; 24];
    rand::rng().fill_bytes(&mut key);
    rand::rng().fill_bytes(&mut nonce);
    let ctx = test_ctx(0);

    let (manifest, shards) =
        process_chunk(original_data, &key, &nonce, &ctx).expect("process_chunk should succeed");

    assert_eq!(shards.len(), TOTAL_SHARDS);

    // Reconstruct with all shards
    let available_shards: Vec<Option<Shard>> = shards.into_iter().map(Some).collect();
    let reconstructed = reconstruct_chunk(&available_shards, &manifest, &key, &nonce, &ctx)
        .expect("reconstruct_chunk should succeed");

    assert_eq!(reconstructed, original_data);
}

#[test]
fn test_insufficient_shards_error() {
    let original_data = b"Test data";

    let mut key = [0u8; 32];
    let mut nonce = [0u8; 24];
    rand::rng().fill_bytes(&mut key);
    rand::rng().fill_bytes(&mut nonce);
    let ctx = test_ctx(0);

    let (manifest, shards) =
        process_chunk(original_data, &key, &nonce, &ctx).expect("process_chunk should succeed");

    // Only keep 7 shards (below threshold)
    let mut available_shards: Vec<Option<Shard>> = shards.into_iter().map(Some).collect();
    for shard in available_shards.iter_mut().take(7) {
        *shard = None;
    }

    // This should fail
    let result = reconstruct_chunk(&available_shards, &manifest, &key, &nonce, &ctx);
    assert!(matches!(result, Err(VaultError::InsufficientShards { .. })));
}

#[test]
fn test_download_survives_corrupted_host_shard_via_fallback() {
    // High-entropy data payload
    let mut original_data = vec![0u8; 100 * 1024];
    rand::rng().fill_bytes(&mut original_data);
    let original_hash: [u8; 32] = Sha256::digest(&original_data).into();

    let mut key = [0u8; 32];
    let mut nonce = [0u8; 24];
    rand::rng().fill_bytes(&mut key);
    rand::rng().fill_bytes(&mut nonce);
    let ctx = test_ctx(0);

    // Encode 8 data + 6 parity = 14 Reed-Solomon shards
    let (manifest, shards) =
        process_chunk(&original_data, &key, &nonce, &ctx).expect("process_chunk must succeed");
    assert_eq!(shards.len(), TOTAL_SHARDS);

    // Simulate Host 0 suffering silent bit-rot (flip bits in shard 0 ciphertext)
    let mut corrupted_shard0 = shards[0].clone();
    corrupted_shard0.data[10] ^= 0xFF;

    // Verify that verifying/reconstructing with the bit-rotted shard immediately fails with HashMismatch
    let mut attempt_with_corrupt = vec![None; TOTAL_SHARDS];
    attempt_with_corrupt[0] = Some(corrupted_shard0);
    for i in 1..8 {
        attempt_with_corrupt[i] = Some(shards[i].clone());
    }
    let corrupt_result = reconstruct_chunk(&attempt_with_corrupt, &manifest, &key, &nonce, &ctx);
    assert!(
        matches!(corrupt_result, Err(VaultError::HashMismatch { .. })),
        "Corrupted shard from malicious or bit-rotting host must fail hash verification"
    );

    // Resilient fallback: discard corrupted shard 0, demote host 0, and fall back to parity shard 8
    let mut resilient_shards = vec![None; TOTAL_SHARDS];
    // Shard 0 discarded (None)
    for i in 1..8 {
        resilient_shards[i] = Some(shards[i].clone()); // Shards 1..7 (data)
    }
    resilient_shards[8] = Some(shards[8].clone()); // Shard 8 (parity)

    // Verify exactly 8 valid shards available
    assert_eq!(resilient_shards.iter().filter(|s| s.is_some()).count(), 8);

    // Reconstruct chunk with parity fallback
    let reconstructed = reconstruct_chunk(&resilient_shards, &manifest, &key, &nonce, &ctx)
        .expect("Reconstruction must succeed using parity fallback");

    // Verify 100% byte-for-byte SHA-256 match
    let reconstructed_hash: [u8; 32] = Sha256::digest(&reconstructed).into();
    assert_eq!(
        reconstructed_hash, original_hash,
        "Reconstructed data must match original SHA-256 exactly"
    );
    assert_eq!(reconstructed, original_data);
}

#[test]
fn test_stripe_context_rejects_cross_object_version_owner_or_chunk_swap() {
    let original_data = b"Confidential stripe payload for AAD & HKDF subkey binding test.";
    let key = [0x5Au8; 32];
    let nonce = [0xA5u8; 24];
    let ctx = test_ctx(0);

    let (manifest, shards) = process_chunk(original_data, &key, &nonce, &ctx).unwrap();
    let available: Vec<Option<Shard>> = shards.into_iter().map(Some).collect();

    let mut wrong_owner = ctx;
    wrong_owner.owner_account_id[0] ^= 0x01;
    assert!(matches!(
        reconstruct_chunk(&available, &manifest, &key, &nonce, &wrong_owner),
        Err(VaultError::Decryption(_))
    ));

    let mut wrong_object = ctx;
    wrong_object.object_id[0] ^= 0x01;
    assert!(matches!(
        reconstruct_chunk(&available, &manifest, &key, &nonce, &wrong_object),
        Err(VaultError::Decryption(_))
    ));

    let mut wrong_version = ctx;
    wrong_version.version_id[0] ^= 0x01;
    assert!(matches!(
        reconstruct_chunk(&available, &manifest, &key, &nonce, &wrong_version),
        Err(VaultError::Decryption(_))
    ));

    let wrong_chunk = test_ctx(1);
    assert!(matches!(
        reconstruct_chunk(&available, &manifest, &key, &nonce, &wrong_chunk),
        Err(VaultError::Reconstruction(_))
    ));
}

#[test]
fn test_pad_to_multiple() {
    assert_eq!(pad_to_multiple(&[1, 2, 3], 8).len(), 8);
    assert_eq!(pad_to_multiple(&[1, 2, 3, 4, 5, 6, 7, 8], 8).len(), 8);
    assert_eq!(pad_to_multiple(&[1], 8).len(), 8);
}
