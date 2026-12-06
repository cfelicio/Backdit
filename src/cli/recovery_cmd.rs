//! CLI commands for Disaster Recovery Capsules.

use anyhow::{Context, Result, bail};
use clap::Subcommand;
use std::path::PathBuf;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use backdit::config::{BackditConfig, NetworkMode};
use backdit::identity::IdentityBundle;
use backdit::metadata::MetadataDb;
use backdit::network::start_network_runtime;
use backdit::paths;
use backdit::recovery::{
    RecoveryCapsule, RecoveryRestoreOptions, next_capsule_sequence,
    restore_clean_machine_with_config,
};
use backdit::runtime_config::RuntimeConfig;

#[derive(Subcommand)]
pub enum RecoveryAction {
    /// Export a sealed disaster recovery capsule from local metadata
    Export {
        /// Optional destination path for the exported capsule binary
        #[arg(long, short = 'o')]
        output: Option<PathBuf>,

        /// Optional metadata data directory override
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },

    /// Restore clean machine from DHT/network capsule providers using 24-word mnemonic
    Restore {
        /// 24-word mnemonic as a single space-delimited string
        #[arg(long, conflicts_with = "mnemonic_file")]
        mnemonic: Option<String>,

        /// Path to a file containing the 24-word mnemonic
        #[arg(long, value_name = "PATH", conflicts_with = "mnemonic")]
        mnemonic_file: Option<PathBuf>,

        /// Target data directory to restore metadata into
        #[arg(long)]
        data_dir: Option<PathBuf>,

        /// Optional bootstrap peers to dial (multiaddr format)
        #[arg(long)]
        peer: Vec<String>,

        /// Explicitly allow hydrating an older/stale capsule if the newest replicas are unreachable
        /// or behind the local metadata monotonic sequence floor
        #[arg(long, default_value_t = false)]
        allow_stale_capsule: bool,

        /// Allow restoring capsules published under the `< 14`-peer relaxation switch
        /// (`BACKDIT_ALLOW_DEGRADED_OPEN_MESH` / `BACKDIT_ALLOW_DEGRADED_BACKUPS`).
        /// When omitted, inherits the active config/environment switch.
        #[arg(long, num_args = 0..=1, default_missing_value = "true")]
        allow_degraded_hosts: Option<bool>,
    },
}

pub fn run_recovery(action: RecoveryAction) -> Result<()> {
    match action {
        RecoveryAction::Export { output, data_dir } => run_export(output, data_dir),
        RecoveryAction::Restore {
            mnemonic,
            mnemonic_file,
            data_dir,
            peer,
            allow_stale_capsule,
            allow_degraded_hosts,
        } => run_restore(
            mnemonic,
            mnemonic_file,
            data_dir,
            peer,
            allow_stale_capsule,
            allow_degraded_hosts,
        ),
    }
}

fn run_export(output: Option<PathBuf>, data_dir: Option<PathBuf>) -> Result<()> {
    let resolved_data_dir = match data_dir {
        Some(p) => p,
        None => paths::try_data_dir().context("Failed to determine data directory")?,
    };

    let identity_path =
        paths::try_identity_bundle_path().context("Failed to determine identity path")?;
    if !identity_path.exists() {
        bail!(
            "Identity bundle not found at {}. Is this node initialized?",
            identity_path.display()
        );
    }
    let bundle = IdentityBundle::load(&identity_path).context("Failed to load node identity")?;

    let db_path = resolved_data_dir.join("metadata.redb");
    if !db_path.exists() {
        bail!("Metadata database not found at {}", db_path.display());
    }
    let config = BackditConfig::load().unwrap_or_default();
    let db = MetadataDb::open(&db_path, &config.metadata).map_err(|e| {
        super::helpers::map_db_lock_error(
            anyhow::Error::new(e).context("Failed to open metadata database"),
            false,
        )
    })?;

    let payload = db
        .export_recovery_payload()
        .context("Failed to export recovery payload")?;
    let sequence = next_capsule_sequence(0);
    let capsule = RecoveryCapsule::seal(&payload, bundle.account(), sequence)
        .context("Failed to seal recovery capsule")?;
    let encoded = capsule.encode();

    let out_path = match output {
        Some(p) => p,
        None => {
            let account_id = bundle.account().account_id();
            let hex_id = hex::encode(account_id.as_bytes());
            resolved_data_dir.join(format!("recovery-capsule-{}.bin", &hex_id[..8]))
        }
    };

    if let Some(parent) = out_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&out_path, &encoded).context("Failed to write recovery capsule file")?;

    tracing::info!(
        sequence = sequence,
        bytes = encoded.len(),
        files = payload.files.len(),
        packs = payload.packs.len(),
        placements = payload.placements.len(),
        path = %out_path.display(),
        "Recovery capsule successfully exported"
    );
    println!("Exported recovery capsule to {}", out_path.display());

    Ok(())
}

fn run_restore(
    mnemonic: Option<String>,
    mnemonic_file: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    peers: Vec<String>,
    allow_stale_capsule: bool,
    allow_degraded_hosts_flag: Option<bool>,
) -> Result<()> {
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
        bail!("Must specify --mnemonic or --mnemonic-file");
    });

    if words.len() != 24 {
        bail!("Mnemonic must be exactly 24 words (got {}).", words.len());
    }

    let mnemonic_str = words.join(" ");
    let parsed_mnemonic = bip39::Mnemonic::parse(&mnemonic_str)
        .map_err(|e| anyhow::anyhow!("Invalid BIP-39 mnemonic: {e}"))?;

    let resolved_data_dir = match data_dir {
        Some(p) => p,
        None => paths::try_data_dir().context("Failed to determine data directory")?,
    };
    std::fs::create_dir_all(&resolved_data_dir)?;

    let config_path = BackditConfig::try_default_config_path()
        .unwrap_or_else(|_| resolved_data_dir.join("config.toml"));
    let mut config = BackditConfig::load().unwrap_or_else(|_| {
        let mut cfg = BackditConfig::default();
        cfg.storage.data_dir = resolved_data_dir.clone();
        cfg.normalized_for(&config_path).unwrap_or(cfg)
    });
    // Use an ephemeral listen port for one-shot recovery restore so port is not held in TIME_WAIT
    config.network.port = 0;
    apply_recovery_peers(&mut config, peers);

    let allow_degraded_hosts = allow_degraded_hosts_flag.unwrap_or_else(|| {
        (config.network.mode == NetworkMode::Open && config.network.allow_degraded_open_mesh)
            || (config.network.mode == NetworkMode::FriendsOnly
                && config.network.allow_degraded_backups)
    });

    let db_path = resolved_data_dir.join("metadata.redb");
    let existing_sequence_floor = if db_path.exists() {
        MetadataDb::open(&db_path, &config.metadata)
            .ok()
            .and_then(|existing| existing.last_published_capsule_seq().ok())
            .filter(|&seq| seq > 0)
    } else {
        None
    };

    // Hydrate into a temporary staging database and atomically move it into `metadata.redb`
    // only after decode and hydration succeed, so failed restores never leave a dirty DB.
    let staging_db_path = resolved_data_dir.join(format!(
        "metadata.redb.restore-{}.tmp",
        uuid::Uuid::new_v4()
    ));
    let staging_db = Arc::new(
        MetadataDb::open(&staging_db_path, &config.metadata)
            .context("Failed to open staging metadata database")?,
    );

    let runtime_config = Arc::new(RuntimeConfig::new(config, &config_path)?);

    let now = backdit::common::time::unix_timestamp().unwrap_or(0);
    let identity = match paths::try_identity_bundle_path() {
        Ok(bundle_path) if bundle_path.exists() => match IdentityBundle::load(&bundle_path) {
            Ok(loaded) => loaded,
            Err(_) => IdentityBundle::from_mnemonic(&parsed_mnemonic, now)?,
        },
        _ => IdentityBundle::from_mnemonic(&parsed_mnemonic, now)?,
    };

    let node_keypair = identity.device_keypair().clone();
    let cancel = CancellationToken::new();

    let restore_options = RecoveryRestoreOptions {
        allow_stale: allow_stale_capsule,
        allow_degraded_hosts,
        min_sequence_floor: existing_sequence_floor,
    };

    let rt = tokio::runtime::Runtime::new()?;
    let restore_res = rt.block_on(async {
        let network =
            start_network_runtime(node_keypair, runtime_config, None, cancel.clone()).await?;

        tokio::time::sleep(std::time::Duration::from_millis(500)).await;

        let res = restore_clean_machine_with_config(
            &identity,
            &staging_db,
            &network.handle,
            None,
            restore_options,
        )
        .await;

        cancel.cancel();
        let _ = network.task.await;
        res
    });

    // Release the redb file handle before cleaning up or renaming `staging_db_path`.
    drop(staging_db);

    let (header, payload, discovery_summary) = match restore_res {
        Ok(ok) => ok,
        Err(err) => {
            let _ = std::fs::remove_file(&staging_db_path);
            return Err(err.into());
        }
    };

    if let Err(err) = replace_file_atomically(&staging_db_path, &db_path) {
        let _ = std::fs::remove_file(&staging_db_path);
        return Err(err).context("Failed to move hydrated staging database into place");
    }

    if let Some(summary) = discovery_summary {
        println!(
            "Discovered Recovery Capsule #{} · Published {} · Confirmed across {} hosts",
            summary.capsule_sequence, summary.capsule_published_unix, summary.confirming_hosts
        );
        if summary.equivocation_detected {
            eprintln!(
                "WARNING: Capsule equivocation detected — multiple valid signed capsules share sequence #{} (timestamp {}).",
                summary.capsule_sequence, summary.capsule_published_unix
            );
        }
    }

    // Ensure the restored identity bundle is persisted in the config dir
    if let Ok(bundle_path) = paths::try_identity_bundle_path()
        && !bundle_path.exists()
    {
        if let Some(parent) = bundle_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = identity.save(&bundle_path);
    }

    tracing::info!(
        sequence = header.sequence,
        created_at = header.created_at,
        files = payload.files.len(),
        packs = payload.packs.len(),
        placements = payload.placements.len(),
        db_path = %db_path.display(),
        "Disaster recovery successfully restored clean machine from capsule"
    );
    println!("Disaster recovery successfully completed!");
    println!("Capsule sequence: {}", header.sequence);
    println!("Ciphertext size: {} bytes", header.ciphertext_len);
    println!("Database atomically hydrated at: {}", db_path.display());
    println!(
        "Restored: {} files, {} packs, {} placements",
        payload.files.len(),
        payload.packs.len(),
        payload.placements.len(),
    );

    Ok(())
}

fn apply_recovery_peers(config: &mut BackditConfig, peers: Vec<String>) {
    config.network.bootnodes.extend(peers);
}

fn replace_file_atomically(src: &std::path::Path, dst: &std::path::Path) -> std::io::Result<()> {
    match std::fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(err) if dst.exists() => {
            // Windows `std::fs::rename` does not overwrite an existing destination file.
            let _ = err;
            std::fs::remove_file(dst)?;
            std::fs::rename(src, dst)
        }
        Err(err) => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_peers_are_dialed_as_bootnodes_and_never_written_to_friends() {
        let mut config = BackditConfig::default();
        let peer_multiaddr =
            "/ip4/198.51.100.10/tcp/9010/p2p/12D3KooWRBhwfeP2Y4TCx1SM6s9rUoHhR5STiGwxBhgFRm3U3d3U"
                .to_string();
        apply_recovery_peers(&mut config, vec![peer_multiaddr.clone()]);
        assert_eq!(config.network.bootnodes, vec![peer_multiaddr]);
        assert!(config.network.friends.is_empty());
    }

    #[test]
    fn atomic_restore_replace_cleans_up_staging_and_replaces_target() {
        let dir = tempfile::tempdir().unwrap();
        let dst = dir.path().join("metadata.redb");
        let staging = dir.path().join("metadata.redb.restore-test.tmp");
        std::fs::write(&staging, b"hydrated-db").unwrap();

        replace_file_atomically(&staging, &dst).unwrap();
        assert!(!staging.exists());
        assert_eq!(std::fs::read(&dst).unwrap(), b"hydrated-db");

        // Overwriting an existing metadata.redb also succeeds cleanly on Windows & Unix.
        let staging2 = dir.path().join("metadata.redb.restore-test2.tmp");
        std::fs::write(&staging2, b"hydrated-db-v2").unwrap();
        replace_file_atomically(&staging2, &dst).unwrap();
        assert!(!staging2.exists());
        assert_eq!(std::fs::read(&dst).unwrap(), b"hydrated-db-v2");
    }
}
