//! CLI helpers and utilities.
//!
//! This module re-exports common utilities for CLI use.

pub use backdit::common::units::format_bytes;
use backdit::config::BackditConfig;

pub async fn build_hosted_store(
    config: std::sync::Arc<backdit::runtime_config::RuntimeConfig>,
    workers: backdit::workers::WorkerSet,
) -> anyhow::Result<backdit::storage::HostedObjectStore> {
    let root = config.active().storage.chunks_dir.join("hosted");
    Ok(backdit::storage::HostedObjectStore::open(root, config, workers).await?)
}

/// Owned cache is under the account data root, never the offered hosted root.
pub async fn build_owned_store(
    config: &BackditConfig,
    workers: backdit::workers::WorkerSet,
) -> anyhow::Result<backdit::storage::OwnedShardStore> {
    Ok(
        backdit::storage::OwnedShardStore::open(config.storage.data_dir.join("owned"), workers)
            .await?,
    )
}
