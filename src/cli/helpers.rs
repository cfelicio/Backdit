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

/// True when `err` (anywhere in its chain) is redb's "Database already open" lock failure.
pub fn is_db_lock_error(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<backdit::metadata::MetadataError>(),
            Some(backdit::metadata::MetadataError::DatabaseError(
                redb::DatabaseError::DatabaseAlreadyOpen
            ))
        )
    })
}

/// Wrap a metadata lock failure with an actionable hint; other errors pass through.
///
/// `daemon_route_available` is true when omitting `--direct` would use the daemon API.
pub fn map_db_lock_error(err: anyhow::Error, daemon_route_available: bool) -> anyhow::Error {
    if !is_db_lock_error(&err) {
        return err;
    }
    let hint = if daemon_route_available {
        "The metadata database is locked by a running Backdit daemon. Omit --direct to use \
         the running daemon, or stop the daemon first."
    } else {
        "The metadata database is locked by a running Backdit daemon, and this command has no \
         daemon API route. Stop the daemon (and retry), or run it against a stopped node."
    };
    err.context(hint)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lock_error() -> anyhow::Error {
        anyhow::Error::new(backdit::metadata::MetadataError::DatabaseError(
            redb::DatabaseError::DatabaseAlreadyOpen,
        ))
    }

    #[test]
    fn lock_error_gets_actionable_hint_and_keeps_cause() {
        let mapped = map_db_lock_error(lock_error().context("Failed to open db"), true);
        let top = mapped.to_string();
        assert!(top.contains("Omit --direct") && top.contains("stop the daemon"));
        assert!(format!("{mapped:#}").contains("Database already open. Cannot acquire lock."));

        let no_route = map_db_lock_error(lock_error(), false).to_string();
        assert!(no_route.contains("Stop the daemon") && !no_route.contains("Omit --direct"));
    }

    #[test]
    fn other_errors_pass_through_unchanged() {
        let other = anyhow::anyhow!("File not found");
        assert!(!is_db_lock_error(&other));
        assert_eq!(map_db_lock_error(other, true).to_string(), "File not found");
        let io = anyhow::Error::new(backdit::metadata::MetadataError::Closed);
        assert!(!is_db_lock_error(&io));
    }
}
