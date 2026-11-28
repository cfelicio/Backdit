//! Checked byte-slice decoding helpers to avoid panicking slice conversions on wire/disk inputs.

/// Reads a fixed-size array starting at `offset` without panicking on short buffers.
#[inline]
pub fn read_array<const N: usize>(bytes: &[u8], offset: usize) -> Option<[u8; N]> {
    let end = offset.checked_add(N)?;
    bytes.get(offset..end)?.try_into().ok()
}

/// Reads a big-endian `u16` starting at `offset`.
#[inline]
pub fn read_u16_be(bytes: &[u8], offset: usize) -> Option<u16> {
    read_array::<2>(bytes, offset).map(u16::from_be_bytes)
}

/// Reads a big-endian `u32` starting at `offset`.
#[inline]
pub fn read_u32_be(bytes: &[u8], offset: usize) -> Option<u32> {
    read_array::<4>(bytes, offset).map(u32::from_be_bytes)
}

/// Reads a big-endian `u64` starting at `offset`.
#[inline]
pub fn read_u64_be(bytes: &[u8], offset: usize) -> Option<u64> {
    read_array::<8>(bytes, offset).map(u64::from_be_bytes)
}
