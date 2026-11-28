//! Time-related utilities and constants.

use std::time::{SystemTime, UNIX_EPOCH};

use thiserror::Error;

/// Seconds in a day (86,400).
pub const SECONDS_PER_DAY: u64 = 24 * 60 * 60;

#[derive(Debug, Error, Clone)]
#[non_exhaustive]
pub enum TimeError {
    #[error("System time is before Unix epoch: {0}")]
    BeforeUnixEpoch(String),
}

/// Get current Unix timestamp in seconds.
///
/// Returns an error if the system clock is misconfigured (before the Unix epoch),
/// so callers can handle clock sync issues explicitly.
pub fn unix_timestamp() -> Result<u64, TimeError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|dur| dur.as_secs())
        .map_err(|e| TimeError::BeforeUnixEpoch(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_seconds_per_day() {
        assert_eq!(SECONDS_PER_DAY, 86400);
    }

    #[test]
    fn test_unix_timestamp() {
        let ts = unix_timestamp().expect("unix_timestamp should succeed on normal system clocks");
        // Should be a reasonable timestamp (after 2024-01-01)
        assert!(ts > 1704067200);
    }
}
