//! CLI delegation to the running daemon's local HTTP API.
//!
//! These paths load only the config (for the API port) and the API token; they never
//! open the metadata database or the identity bundle, so they work while the daemon
//! holds the database lock.

use std::path::Path;
use std::time::Duration;

use backdit::api::local_client::{DaemonClient, TransferOutcome};
use uuid::Uuid;

/// How long to wait for the daemon to register the queued transfer before giving up
/// on following it (the job itself keeps running in the daemon).
const APPEAR_GRACE: Duration = Duration::from_secs(60);
const POLL_INTERVAL: Duration = Duration::from_millis(750);

fn runtime() -> anyhow::Result<tokio::runtime::Runtime> {
    Ok(tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?)
}

fn progress_printer() -> impl FnMut(f64) {
    let mut last = -1.0_f64;
    move |percent| {
        if percent - last >= 10.0 || (percent >= 100.0 && last < 100.0) {
            last = percent;
            tracing::info!("   Progress: {percent:.0}%");
        }
    }
}

pub fn put(file: &Path) -> anyhow::Result<()> {
    if !file.is_file() {
        anyhow::bail!(
            "Not a regular file: {} (use the Web UI to back up folders)",
            file.display()
        );
    }
    let client = DaemonClient::from_local_config()?;
    tracing::info!("📤 Uploading via daemon: {}", file.display());
    let outcome = runtime()?.block_on(client.put_file(
        file,
        APPEAR_GRACE,
        POLL_INTERVAL,
        progress_printer(),
    ))?;
    match outcome {
        TransferOutcome::Completed { file_id } => {
            tracing::info!("✅ Upload complete!");
            if let Some(id) = file_id {
                tracing::info!("   File ID: {id}");
                tracing::info!("   Save this ID to download the file later:");
                tracing::info!("   backdit get {id} <output_path>");
            }
            Ok(())
        }
        other => finish_unsuccessful("Upload", other),
    }
}

pub fn get(file_id: Uuid, output: &Path) -> anyhow::Result<()> {
    let client = DaemonClient::from_local_config()?;
    let outcome = runtime()?.block_on(client.get_file(
        file_id,
        output,
        false,
        APPEAR_GRACE,
        POLL_INTERVAL,
        progress_printer(),
    ))?;
    match outcome {
        TransferOutcome::Completed { .. } => {
            tracing::info!("✅ Download complete!");
            tracing::info!("   Saved to: {}", output.display());
            Ok(())
        }
        other => finish_unsuccessful("Download", other),
    }
}

pub fn repair(file_id: Uuid) -> anyhow::Result<()> {
    let client = DaemonClient::from_local_config()?;
    let result = runtime()?.block_on(client.repair(file_id))?;
    tracing::info!("✅ Repair complete!");
    tracing::info!("   Chunks repaired: {}", result["chunks_repaired"]);
    tracing::info!("   Shards regenerated: {}", result["shards_regenerated"]);
    tracing::info!(
        "   New peer assignments: {}",
        result["new_peer_assignments"]
    );
    Ok(())
}

pub fn delete(file_id: Uuid) -> anyhow::Result<()> {
    let client = DaemonClient::from_local_config()?;
    runtime()?.block_on(client.delete_file(file_id))?;
    println!("Deleted file {file_id} from network");
    Ok(())
}

fn finish_unsuccessful(what: &str, outcome: TransferOutcome) -> anyhow::Result<()> {
    match outcome {
        TransferOutcome::Failed { error } => anyhow::bail!("{what} failed: {error}"),
        TransferOutcome::Paused { reason } => match reason.as_deref().filter(|s| !s.is_empty()) {
            Some(detail) => anyhow::bail!(
                "{what} paused in the daemon: {detail} (resume it from the Web UI transfers panel)"
            ),
            None => anyhow::bail!(
                "{what} is paused in the daemon; resume it from the Web UI transfers panel"
            ),
        },
        TransferOutcome::NotObserved => {
            anyhow::bail!(
                "{what} was queued, but no transfer appeared within {APPEAR_GRACE:?}; \
                 it may still be running, check the Web UI or daemon logs"
            )
        }
        TransferOutcome::Completed { .. } => Ok(()),
    }
}
