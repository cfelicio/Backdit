//! Headless-friendly recovery command.
//!
//! This is primarily intended for container/self-host deployments where there is
//! no GUI wizard available.

use std::path::PathBuf;

use backdit::paths;
use zeroize::Zeroizing;

pub fn run_recover(
    mnemonic: Option<String>,
    mnemonic_file: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    chunks_dir: Option<PathBuf>,
    quota_gb: Option<u64>,
    port: Option<u16>,
) -> anyhow::Result<()> {
    let words = Zeroizing::new(if let Some(m) = mnemonic {
        let m = Zeroizing::new(m);
        m.split_whitespace()
            .map(|w| w.to_string())
            .collect::<Vec<_>>()
    } else if let Some(path) = mnemonic_file {
        let content = Zeroizing::new(std::fs::read_to_string(&path)?);
        content
            .split_whitespace()
            .map(|w| w.to_string())
            .collect::<Vec<_>>()
    } else {
        anyhow::bail!("Provide --mnemonic or --mnemonic-file");
    });

    if words.len() != 24 {
        anyhow::bail!(
            "Mnemonic must be exactly 24 words (got {}). Tip: pass as a single quoted string.",
            words.len()
        );
    }

    let resolved_data_dir = match data_dir {
        Some(p) => p,
        None => paths::try_data_dir().map_err(|e| anyhow::anyhow!(e.to_string()))?,
    };
    let is_bootstrap_env = std::env::var("BACKDIT_NODE_PROFILE")
        .ok()
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("bootstrap"));
    let resolved_quota = quota_gb.unwrap_or(if is_bootstrap_env { 0 } else { 10 });
    let resolved_port = port.unwrap_or(9010);

    let rt = tokio::runtime::Runtime::new()?;
    let result = rt.block_on(async {
        backdit::init::recover_node(backdit::init::RecoverParams {
            data_dir: resolved_data_dir.clone(),
            chunks_dir: chunks_dir.clone(),
            quota_gb: resolved_quota,
            port: resolved_port,
            mnemonic: words.to_vec(),
            bootnodes: Vec::new(),
        })
        .await
    })?;

    tracing::info!("✅ Backdit recovered successfully");
    tracing::info!(peer_id = %result.peer_id, "Peer ID");
    tracing::info!(data_dir = %resolved_data_dir.display(), "Data dir");
    if let Some(ref cd) = chunks_dir {
        tracing::info!(chunks_dir = %cd.display(), "Chunks dir");
    } else {
        tracing::info!(chunks_dir = %resolved_data_dir.join("chunks").display(), "Chunks dir");
    }

    Ok(())
}
