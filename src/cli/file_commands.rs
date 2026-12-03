//! File commands: put, get, repair, file delete.
//!
//! Without `--direct` every command is delegated to the running daemon over its local
//! HTTP API (see [`super::daemon_delegate`]) and never opens the metadata database,
//! which the daemon locks exclusively. `--direct` runs the operation in-process.

use std::path::PathBuf;

use backdit::config::BackditConfig;
use backdit::identity;
use backdit::network::start_network_runtime;

use super::daemon_delegate;
use super::helpers::{build_owned_store, format_bytes, map_db_lock_error};

/// Run the put (upload) command.
pub fn run_put(file: PathBuf, direct: bool) -> anyhow::Result<()> {
    if !file.exists() {
        anyhow::bail!("File not found: {}", file.display());
    }
    if !direct {
        return daemon_delegate::put(&file);
    }

    let file_size = std::fs::metadata(&file)?.len();
    let size_str = format_bytes(file_size);

    if direct {
        tracing::info!("🚀 Direct Mode Upload: {}", file.display());
        tracing::info!("   Size: {}", size_str);
        tracing::info!("   Mode: Bypassing HTTP daemon, streaming directly to network");
        tracing::info!("");
    } else {
        tracing::info!("📤 Uploading: {}", file.display());
        tracing::info!("   Size: {}", size_str);
        tracing::info!("");
    }

    // Load configuration
    let config = BackditConfig::load()?;

    // Load identity
    let bundle = identity::IdentityBundle::load(&backdit::paths::try_identity_bundle_path()?)?;

    // Create tokio runtime
    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(async { upload_file(config, bundle, file, direct).await })
        .map_err(|e| map_db_lock_error(e, true))?;

    Ok(())
}

async fn upload_file(
    config: BackditConfig,
    bundle: identity::IdentityBundle,
    file: PathBuf,
    direct: bool,
) -> anyhow::Result<()> {
    use backdit::controller::Controller;
    use backdit::metadata::MetadataDb;
    use std::sync::Arc;
    use tokio_util::sync::CancellationToken;

    backdit::init::validate_runtime_identity(&config, &bundle)?;
    let keypair = bundle.device_keypair().clone();
    // Initialize database
    let db_path = config.storage.data_dir.join("metadata.redb");
    let db = Arc::new(MetadataDb::open(&db_path, &config.metadata)?);

    // Initialize shard store
    let storage_workers = backdit::workers::WorkerSet::new(CancellationToken::new());
    let shard_store = Arc::new(build_owned_store(&config, storage_workers.clone()).await?);

    // Best-effort cleanup of stale shard temp files left behind by crashes.
    // Use a conservative threshold to avoid interfering with any in-progress writer.
    let deleted_tmp = shard_store
        .cleanup_stale_temp_files(std::time::Duration::from_secs(10 * 60))
        .await?;
    if deleted_tmp > 0 {
        tracing::info!(deleted_tmp, "Cleaned up stale shard temp files");
    }

    // CLI uses only the owned cache; it does not host remote storage.
    let runtime_config = Arc::new(backdit::runtime_config::RuntimeConfig::new(
        config.clone(),
        &BackditConfig::try_default_config_path()?,
    )?);
    let cancel = CancellationToken::new();
    let network = start_network_runtime(
        keypair.clone(),
        runtime_config.clone(),
        Some(db.clone()),
        cancel.clone(),
    )
    .await?;

    let handle = network.handle.clone();

    // Create controller
    let controller = Controller::new(
        handle,
        db.clone(),
        shard_store,
        runtime_config,
        Arc::new(bundle),
        storage_workers.clone(),
    );

    if direct {
        tracing::info!("   📡 Connecting to network...");
    }

    // Upload the file - streaming directly, no HTTP
    let upload_result = controller.upload_file(file.clone()).await;

    // Stop producers before the durable final metadata flush.
    cancel.cancel();
    tokio::time::timeout(std::time::Duration::from_secs(35), network.task)
        .await
        .map_err(|_| anyhow::anyhow!("Network shutdown deadline exceeded"))???;
    storage_workers
        .drain(std::time::Duration::from_secs(30))
        .await?;
    let final_db = db.clone();
    tokio::task::spawn_blocking(move || final_db.shutdown()).await??;

    let file_id = upload_result?;

    tracing::info!("");
    tracing::info!("✅ Upload complete!");
    tracing::info!("");
    tracing::info!("   File ID: {}", file_id);
    tracing::info!("");
    tracing::info!("   Save this ID to download the file later:");
    tracing::info!("   backdit get {} <output_path>", file_id);
    if direct {
        tracing::info!("");
        tracing::info!("   ℹ️  Uploaded in direct mode (no HTTP daemon required)");
    }
    tracing::info!("");

    Ok(())
}

/// Run the get (download) command.
pub fn run_get(file_id: String, output: PathBuf, direct: bool) -> anyhow::Result<()> {
    tracing::info!("📥 Downloading: {}", file_id);
    tracing::info!("   Output: {}", output.display());
    tracing::info!("");

    // Parse UUID
    let uuid: uuid::Uuid = file_id.parse()?;
    if !direct {
        return daemon_delegate::get(uuid, &output);
    }

    // Load configuration
    let config = BackditConfig::load()?;

    // Load identity
    let bundle = identity::IdentityBundle::load(&backdit::paths::try_identity_bundle_path()?)?;

    // Create tokio runtime
    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(async { download_file(config, bundle, uuid, output).await })
        .map_err(|e| map_db_lock_error(e, true))?;

    Ok(())
}

async fn download_file(
    config: BackditConfig,
    bundle: identity::IdentityBundle,
    file_id: uuid::Uuid,
    output: PathBuf,
) -> anyhow::Result<()> {
    use backdit::controller::Controller;
    use backdit::metadata::MetadataDb;
    use std::sync::Arc;
    use tokio_util::sync::CancellationToken;

    backdit::init::validate_runtime_identity(&config, &bundle)?;
    let keypair = bundle.device_keypair().clone();
    // Initialize database
    let db_path = config.storage.data_dir.join("metadata.redb");
    let db = Arc::new(MetadataDb::open(&db_path, &config.metadata)?);

    // Initialize shard store
    let storage_workers = backdit::workers::WorkerSet::new(CancellationToken::new());
    let shard_store = Arc::new(build_owned_store(&config, storage_workers.clone()).await?);

    // Best-effort cleanup of stale shard temp files left behind by crashes.
    // Use a conservative threshold to avoid interfering with any in-progress writer.
    let deleted_tmp = shard_store
        .cleanup_stale_temp_files(std::time::Duration::from_secs(10 * 60))
        .await?;
    if deleted_tmp > 0 {
        tracing::info!(deleted_tmp, "Cleaned up stale shard temp files");
    }

    // CLI uses only the owned cache.
    let runtime_config = Arc::new(backdit::runtime_config::RuntimeConfig::new(
        config.clone(),
        &BackditConfig::try_default_config_path()?,
    )?);
    let cancel = CancellationToken::new();
    let network = start_network_runtime(
        keypair.clone(),
        runtime_config.clone(),
        Some(db.clone()),
        cancel.clone(),
    )
    .await?;

    let handle = network.handle.clone();

    // Create controller
    let controller = Controller::new(
        handle,
        db.clone(),
        shard_store,
        runtime_config,
        Arc::new(bundle),
        storage_workers.clone(),
    );

    // Download the file
    let download_result = controller.download_file(file_id, output.clone()).await;

    // Stop producers before the durable final metadata flush.
    cancel.cancel();
    tokio::time::timeout(std::time::Duration::from_secs(35), network.task)
        .await
        .map_err(|_| anyhow::anyhow!("Network shutdown deadline exceeded"))???;
    storage_workers
        .drain(std::time::Duration::from_secs(30))
        .await?;
    let final_db = db.clone();
    tokio::task::spawn_blocking(move || final_db.shutdown()).await??;

    download_result?;

    tracing::info!("");
    tracing::info!("✅ Download complete!");
    tracing::info!("   Saved to: {}", output.display());
    tracing::info!("");

    Ok(())
}

/// Run the repair command.
pub fn run_repair(file_id: String, direct: bool) -> anyhow::Result<()> {
    tracing::info!("🔧 Repairing file: {}", file_id);
    tracing::info!("");

    // Parse UUID
    let uuid: uuid::Uuid = file_id.parse()?;
    if !direct {
        return daemon_delegate::repair(uuid);
    }

    // Load configuration
    let config = BackditConfig::load()?;

    // Load identity
    let bundle = identity::IdentityBundle::load(&backdit::paths::try_identity_bundle_path()?)?;

    // Create tokio runtime
    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(async { repair_file_async(config, bundle, uuid).await })
        .map_err(|e| map_db_lock_error(e, true))?;

    Ok(())
}

async fn repair_file_async(
    config: BackditConfig,
    bundle: identity::IdentityBundle,
    file_id: uuid::Uuid,
) -> anyhow::Result<()> {
    use backdit::controller::Controller;
    use backdit::controller::repair::FileHealth;
    use backdit::metadata::MetadataDb;
    use std::sync::Arc;
    use tokio_util::sync::CancellationToken;

    backdit::init::validate_runtime_identity(&config, &bundle)?;
    let keypair = bundle.device_keypair().clone();
    // Initialize database
    let db_path = config.storage.data_dir.join("metadata.redb");
    let db = Arc::new(MetadataDb::open(&db_path, &config.metadata)?);

    // Initialize shard store
    let storage_workers = backdit::workers::WorkerSet::new(CancellationToken::new());
    let shard_store = Arc::new(build_owned_store(&config, storage_workers.clone()).await?);

    // Best-effort cleanup of stale shard temp files left behind by crashes.
    // Use a conservative threshold to avoid interfering with any in-progress writer.
    let deleted_tmp = shard_store
        .cleanup_stale_temp_files(std::time::Duration::from_secs(10 * 60))
        .await?;
    if deleted_tmp > 0 {
        tracing::info!(deleted_tmp, "Cleaned up stale shard temp files");
    }

    // CLI repair uses only its owned reconstruction cache.
    let runtime_config = Arc::new(backdit::runtime_config::RuntimeConfig::new(
        config.clone(),
        &BackditConfig::try_default_config_path()?,
    )?);
    let cancel = CancellationToken::new();
    let network = start_network_runtime(
        keypair.clone(),
        runtime_config.clone(),
        Some(db.clone()),
        cancel.clone(),
    )
    .await?;

    let handle = network.handle.clone();

    // Create controller
    let controller = Controller::new(
        handle,
        db.clone(),
        shard_store,
        runtime_config,
        Arc::new(bundle),
        storage_workers.clone(),
    );

    // Check file health first
    let health = controller.get_file_health(&file_id).await?;

    match &health {
        FileHealth::Healthy => {
            tracing::info!("✅ File is healthy (all shards available)");
            tracing::info!("   No repair needed.");
            cancel.cancel();
            let _ = network.task.await;
            storage_workers
                .drain(std::time::Duration::from_secs(30))
                .await?;
            let final_db = db.clone();
            tokio::task::spawn_blocking(move || final_db.shutdown()).await??;
            return Ok(());
        }
        FileHealth::Degraded {
            min_shards,
            degraded_chunks,
        } => {
            tracing::warn!("⚠️  File is degraded:");
            tracing::warn!("   Minimum shards per chunk: {}/14", min_shards);
            tracing::warn!("   Degraded chunks: {}", degraded_chunks);
            tracing::info!("");
            tracing::info!("   Starting repair...");
        }
        FileHealth::Critical {
            min_shards,
            worst_chunk,
        } => {
            tracing::error!("❌ File is CRITICAL:");
            tracing::error!(
                "   Minimum shards: {}/8 (below recovery threshold)",
                min_shards
            );
            tracing::error!("   Worst chunk: {}", worst_chunk);
            tracing::info!("");
            cancel.cancel();
            let _ = network.task.await;
            storage_workers
                .drain(std::time::Duration::from_secs(30))
                .await?;
            let final_db = db.clone();
            tokio::task::spawn_blocking(move || final_db.shutdown()).await??;
            anyhow::bail!("Cannot repair: insufficient shards for recovery");
        }
    }

    let repair_result = controller.repair_file(file_id).await;

    // Stop producers before the durable final metadata flush.
    cancel.cancel();
    tokio::time::timeout(std::time::Duration::from_secs(35), network.task)
        .await
        .map_err(|_| anyhow::anyhow!("Network shutdown deadline exceeded"))???;
    storage_workers
        .drain(std::time::Duration::from_secs(30))
        .await?;
    let final_db = db.clone();
    tokio::task::spawn_blocking(move || final_db.shutdown()).await??;

    let result = repair_result?;

    tracing::info!("");
    tracing::info!("✅ Repair complete!");
    tracing::info!("   Chunks repaired: {}", result.chunks_repaired);
    tracing::info!("   Shards regenerated: {}", result.shards_regenerated);
    tracing::info!("   New peer assignments: {}", result.new_peer_assignments);
    if !result.excluded_peers.is_empty() {
        tracing::info!("   Excluded peers: {}", result.excluded_peers.len());
    }
    tracing::info!("");

    Ok(())
}

#[derive(clap::Subcommand)]
pub enum FileAction {
    /// Delete a file and destroy all remote shards immediately
    Delete {
        /// File ID (UUID)
        file_id: String,

        /// Direct mode: operate in-process instead of through the running daemon.
        /// Fails while a daemon holds the metadata database.
        #[arg(long, short = 'd')]
        direct: bool,
    },
}

pub fn run_file_action(action: FileAction) -> anyhow::Result<()> {
    match action {
        FileAction::Delete { file_id, direct } => run_file_delete(file_id, direct),
    }
}

fn run_file_delete(file_id_str: String, direct: bool) -> anyhow::Result<()> {
    let file_id: uuid::Uuid = file_id_str.parse()?;
    if !direct {
        return daemon_delegate::delete(file_id);
    }
    run_file_delete_direct(file_id).map_err(|e| map_db_lock_error(e, true))
}

fn run_file_delete_direct(file_id: uuid::Uuid) -> anyhow::Result<()> {
    let config = BackditConfig::load()?;
    let bundle = identity::IdentityBundle::load(&backdit::paths::try_identity_bundle_path()?)?;
    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(async {
        use backdit::controller::Controller;
        use backdit::metadata::MetadataDb;
        use std::sync::Arc;
        use tokio_util::sync::CancellationToken;

        backdit::init::validate_runtime_identity(&config, &bundle)?;
        let keypair = bundle.device_keypair().clone();
        let db_path = config.storage.data_dir.join("metadata.redb");
        let db = Arc::new(MetadataDb::open(&db_path, &config.metadata)?);
        let storage_workers = backdit::workers::WorkerSet::new(CancellationToken::new());
        let shard_store = Arc::new(build_owned_store(&config, storage_workers.clone()).await?);

        let runtime_config = Arc::new(backdit::runtime_config::RuntimeConfig::new(
            config.clone(),
            &BackditConfig::try_default_config_path()?,
        )?);
        let cancel = CancellationToken::new();
        let network = start_network_runtime(
            keypair.clone(),
            runtime_config.clone(),
            Some(db.clone()),
            cancel.clone(),
        )
        .await?;

        let controller = Controller::new(
            network.handle.clone(),
            db.clone(),
            shard_store,
            runtime_config,
            Arc::new(bundle),
            storage_workers.clone(),
        );

        controller.delete_file_from_network(file_id).await?;
        controller.invalidate_file_durability(file_id);
        let _ = db.delete_file_health(&file_id);
        db.delete_file(&file_id)?;

        cancel.cancel();
        let _ = network.task.await;
        storage_workers
            .drain(std::time::Duration::from_secs(30))
            .await?;
        let final_db = db.clone();
        tokio::task::spawn_blocking(move || final_db.shutdown()).await??;
        println!("Deleted file {} from network", file_id);
        Ok(())
    })
}
