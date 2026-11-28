//! Authenticated placement protocol; legacy shard messages cannot enter it.
mod admission;
mod client;
pub(crate) mod host;
mod pool;
pub(crate) mod wire;
pub use admission::{Admission, RequestPermit};
pub use client::{HostEndpoint, PlacementClient};
pub use host::HostService;
pub use pool::{
    BOOTSTRAP_ONLY_TTL_SECS, INSUFFICIENT_CREDIT_TTL_SECS, PlacementClientPool,
    QUOTA_EXCEEDED_TTL_SECS, UNREACHABLE_DIAL_TTL_SECS,
};
pub use wire::*;
#[cfg(test)]
mod tests;
