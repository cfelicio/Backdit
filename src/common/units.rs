//! Unit conversion utilities.

/// Bytes per gigabyte (1,073,741,824).
pub const BYTES_PER_GB: u64 = 1024 * 1024 * 1024;

/// Bytes per megabyte (1,048,576).
pub const BYTES_PER_MB: u64 = 1024 * 1024;

/// Bytes per kilobyte (1,024).
pub const BYTES_PER_KB: u64 = 1024;

/// Convert gigabytes to bytes.
#[inline]
pub fn gb_to_bytes(gb: u64) -> u64 {
    gb * BYTES_PER_GB
}

/// Convert bytes to gigabytes (integer division).
#[inline]
pub fn bytes_to_gb(bytes: u64) -> u64 {
    bytes / BYTES_PER_GB
}

/// Format a byte count into human-readable form.
///
/// # Examples
/// ```
/// use backdit::common::units::format_bytes;
/// assert_eq!(format_bytes(1536), "1.50 KB");
/// assert_eq!(format_bytes(1073741824), "1.00 GB");
/// ```
pub fn format_bytes(bytes: u64) -> String {
    const TB: u64 = 1024 * 1024 * 1024 * 1024;

    if bytes >= TB {
        format!("{:.2} TB", bytes as f64 / TB as f64)
    } else if bytes >= BYTES_PER_GB {
        format!("{:.2} GB", bytes as f64 / BYTES_PER_GB as f64)
    } else if bytes >= BYTES_PER_MB {
        format!("{:.2} MB", bytes as f64 / BYTES_PER_MB as f64)
    } else if bytes >= BYTES_PER_KB {
        format!("{:.2} KB", bytes as f64 / BYTES_PER_KB as f64)
    } else {
        format!("{} bytes", bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_gb_to_bytes() {
        assert_eq!(gb_to_bytes(1), 1073741824);
        assert_eq!(gb_to_bytes(10), 10737418240);
    }

    #[test]
    fn test_bytes_to_gb() {
        assert_eq!(bytes_to_gb(1073741824), 1);
        assert_eq!(bytes_to_gb(10737418240), 10);
    }

    #[test]
    fn test_format_bytes() {
        assert_eq!(format_bytes(0), "0 bytes");
        assert_eq!(format_bytes(512), "512 bytes");
        assert_eq!(format_bytes(1024), "1.00 KB");
        assert_eq!(format_bytes(1048576), "1.00 MB");
        assert_eq!(format_bytes(1073741824), "1.00 GB");
    }
}
