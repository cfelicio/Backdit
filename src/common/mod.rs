//! Common utilities shared across Backdit modules.
//!
//! This module centralizes frequently-used constants and helper functions
//! to avoid duplication and ensure consistency across the codebase.
//!
//! # Submodules
//!
//! - [`time`]: Time-related constants and helpers (timestamps, durations)
//! - [`units`]: Unit conversion (bytes ↔ GB, human-readable formatting)
//!
//! # Usage
//!
//! ```rust
//! use backdit::common::{time, units};
//!
//! let now = time::unix_timestamp().expect("system clock after epoch");
//! assert!(now > 0);
//! let quota = units::gb_to_bytes(10);
//! let display = units::format_bytes(quota);
//! assert!(!display.is_empty());
//! ```

pub mod bytes;
pub mod fs;
pub mod lru;
pub mod time;
pub mod units;

// Re-export commonly used items at module level
pub use time::{SECONDS_PER_DAY, unix_timestamp};
pub use units::{BYTES_PER_GB, bytes_to_gb, format_bytes, gb_to_bytes};
