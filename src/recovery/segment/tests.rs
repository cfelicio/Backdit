use super::*;

#[test]
fn postcard_decode_rejects_oversized_payload_before_deserialization() {
    let oversized = vec![0u8; (MAX_SEGMENT_UNCOMPRESSED_BYTES as usize) + 1];
    assert!(matches!(
        postcard_decode::<SegmentPayload>(&oversized),
        Err(RecoveryError::InvalidBackup(_))
    ));
}
