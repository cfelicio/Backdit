//! Init wizard for first-time setup.

use std::path::PathBuf;

use inquire::{Confirm, CustomType, Text};

use backdit::config::BackditConfig;
use backdit::identity::generate_mnemonic;
use backdit::paths;
use zeroize::Zeroizing;

/// Shared init entry point.
///
/// - Interactive mode: existing wizard UX.
/// - Non-interactive mode: intended for Docker/headless bootstrap.
pub fn run_init(
    non_interactive: bool,
    accept_recovery_words_risk: bool,
    data_dir: Option<PathBuf>,
    chunks_dir: Option<PathBuf>,
    quota_gb: Option<u64>,
    port: Option<u16>,
    print_mnemonic: bool,
) -> anyhow::Result<()> {
    if !non_interactive {
        return run_init_wizard();
    }

    if !accept_recovery_words_risk {
        anyhow::bail!(
            "Non-interactive init requires --accept-recovery-words-risk.\n\
This acknowledges that the generated recovery words are the ONLY way to recover your node if you lose the metadata/config volume."
        );
    }

    // Resolve defaults (respect env overrides, e.g. BACKDIT_DATA_DIR / BACKDIT_CONFIG_DIR).
    let resolved_data_dir = match data_dir {
        Some(p) => p,
        None => paths::try_data_dir().map_err(|e| anyhow::anyhow!(e.to_string()))?,
    };
    let resolved_chunks_dir = chunks_dir;
    let is_bootstrap_env = std::env::var("BACKDIT_NODE_PROFILE")
        .ok()
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("bootstrap"));
    let resolved_quota = quota_gb.unwrap_or(if is_bootstrap_env { 0 } else { 10 });
    let resolved_port = port.unwrap_or(9010);

    // Use the shared domain logic so init stays consistent across CLI/API/GUI.
    let rt = tokio::runtime::Runtime::new()?;
    let init_quota = if is_bootstrap_env && resolved_quota == 0 {
        1
    } else {
        resolved_quota
    };
    let result = rt.block_on(async {
        backdit::init::initialize_node(backdit::init::InitParams {
            data_dir: resolved_data_dir.clone(),
            chunks_dir: resolved_chunks_dir.clone(),
            quota_gb: init_quota,
            port: resolved_port,
            bootnodes: Vec::new(),
        })
        .await
    })?;
    if is_bootstrap_env && resolved_quota == 0 {
        let cfg_path = BackditConfig::try_default_config_path()?;
        if let Ok(mut cfg) = BackditConfig::load_from(&cfg_path) {
            cfg.network.profile = backdit::config::NetworkProfile::Bootstrap;
            cfg.storage.max_capacity_gb = 0;
            cfg.storage.offered_storage_gb = Some(0);
            let _ = cfg.save_to(&cfg_path);
        }
    }

    // Persist recovery words to a well-known location in the config dir.
    // This is specifically for headless/container setups where there is no GUI wizard.
    let config_dir = BackditConfig::try_default_config_dir()?;
    std::fs::create_dir_all(&config_dir)?;
    let words_path = config_dir.join("recovery_words.txt");
    let words_line = Zeroizing::new(result.mnemonic.join(" "));
    backdit::common::fs::atomic_write(&words_path, words_line.as_bytes(), Some(0o600))?;

    tracing::info!("✅ Backdit initialized successfully (non-interactive)");
    tracing::info!(peer_id = %result.peer_id, "Peer ID");
    tracing::info!(data_dir = %resolved_data_dir.display(), "Data dir");
    if let Some(ref cd) = resolved_chunks_dir {
        tracing::info!(chunks_dir = %cd.display(), "Chunks dir");
    } else {
        tracing::info!(chunks_dir = %resolved_data_dir.join("chunks").display(), "Chunks dir");
    }
    tracing::info!(words_path = %words_path.display(), "Recovery words saved");

    if print_mnemonic {
        // Intentionally stdout (so Docker users can capture it from logs).
        println!("{}", words_line.as_str());
    }

    Ok(())
}

/// Run the interactive initialization wizard.
pub fn run_init_wizard() -> anyhow::Result<()> {
    tracing::info!("");
    tracing::info!("🔷 Welcome to Backdit Setup Wizard");
    tracing::info!("═══════════════════════════════════════════════════════════════");
    tracing::info!("");

    // Check if already initialized
    let config_path = BackditConfig::try_default_config_path()?;
    if config_path.exists() {
        let overwrite = Confirm::new("Configuration already exists. Overwrite?")
            .with_default(false)
            .with_help_message("This will generate a new identity and reset your configuration")
            .prompt()?;

        if !overwrite {
            tracing::info!("Setup cancelled.");
            return Ok(());
        }
    }

    // Step 1: Storage path
    let default_data_dir = paths::try_data_dir().map_err(|e| anyhow::anyhow!(e.to_string()))?;

    let data_dir_str = Text::new("Storage directory:")
        .with_default(&default_data_dir.to_string_lossy())
        .with_help_message("Where Backdit will store its data and shards")
        .prompt()?;

    let data_dir = PathBuf::from(&data_dir_str);

    // Step 2: Storage quota
    let quota_gb: u64 = CustomType::new("Storage quota (GB):")
        .with_default(10)
        .with_help_message("How much disk space to offer to the network (1-1000 GB)")
        .with_error_message("Please enter a valid number between 1 and 1000")
        .with_parser(&|input| {
            input
                .parse::<u64>()
                .ok()
                .filter(|&v| (1..=1000).contains(&v))
                .ok_or(())
        })
        .prompt()?;

    // Step 3: Network port
    let port: u16 = CustomType::new("Network port:")
        .with_default(9010)
        .with_help_message("Port for P2P connections (1024-65535)")
        .with_error_message("Please enter a valid port number")
        .with_parser(&|input| input.parse::<u16>().ok().filter(|&v| v >= 1024).ok_or(()))
        .prompt()?;

    // Step 4: Generate identity
    tracing::info!("");
    tracing::info!("🔑 Generating your unique identity...");
    tracing::info!("");

    let mnemonic = generate_mnemonic()?;

    // Display mnemonic strictly to stdout so it is never persisted in tracing log files.
    let words: Vec<&str> = mnemonic.words().collect();
    write_mnemonic_banner(&mut std::io::stdout(), &words)?;

    // Confirm user has written it down
    let confirmed = Confirm::new("I have written down my recovery phrase")
        .with_default(false)
        .with_help_message("You must confirm before proceeding")
        .prompt()?;

    if !confirmed {
        tracing::warn!("❌ Setup cancelled. Please write down your recovery phrase and try again.");
        return Ok(());
    }

    let result =
        tokio::runtime::Runtime::new()?.block_on(backdit::init::initialize_node_with_mnemonic(
            backdit::init::InitParams {
                data_dir: data_dir.clone(),
                chunks_dir: None,
                quota_gb,
                port,
                bootnodes: Vec::new(),
            },
            &mnemonic,
        ))?;

    // Display summary
    tracing::info!("");
    tracing::info!("✅ Backdit initialized successfully!");
    tracing::info!("");
    tracing::info!("📁 Configuration:");
    tracing::info!("   Data directory: {}", data_dir.display());
    tracing::info!("   Storage quota:  {} GB", quota_gb);
    tracing::info!("   Network port:   {}", port);
    tracing::info!("   Peer ID:        {}", result.peer_id);
    tracing::info!("");
    tracing::info!("🚀 Next steps:");
    tracing::info!("   1. Run 'backdit daemon' to start your node");
    tracing::info!("   2. Run 'backdit put <file>' to upload files");
    tracing::info!(
        "   3. Run 'backdit service install' (Linux/macOS) or 'backdit autostart enable' (Windows)"
    );
    tracing::info!("");

    Ok(())
}

/// Write the 24-word recovery phrase banner directly to a terminal writer (never `tracing`).
fn write_mnemonic_banner<W: std::io::Write>(writer: &mut W, words: &[&str]) -> std::io::Result<()> {
    writeln!(
        writer,
        "╔═══════════════════════════════════════════════════════════════╗"
    )?;
    writeln!(
        writer,
        "║              ⚠️  CRITICAL: BACKUP YOUR RECOVERY PHRASE  ⚠️      ║"
    )?;
    writeln!(
        writer,
        "╠═══════════════════════════════════════════════════════════════╣"
    )?;
    writeln!(
        writer,
        "║                                                               ║"
    )?;
    writeln!(
        writer,
        "║  Write down these 24 words IN ORDER and store them safely:   ║"
    )?;
    writeln!(
        writer,
        "║                                                               ║"
    )?;
    writeln!(
        writer,
        "╚═══════════════════════════════════════════════════════════════╝"
    )?;
    writeln!(writer)?;

    for row in 0..6 {
        let mut line = String::from("  ");
        for col in 0..4 {
            let idx = row * 4 + col;
            if let Some(word) = words.get(idx) {
                line.push_str(&format!("{:2}. {:<12}  ", idx + 1, word));
            }
        }
        writeln!(writer, "{line}")?;
    }

    writeln!(writer)?;
    writeln!(
        writer,
        "╔═══════════════════════════════════════════════════════════════╗"
    )?;
    writeln!(
        writer,
        "║  🚨 WARNING: This phrase is your ONLY way to recover your     ║"
    )?;
    writeln!(
        writer,
        "║     identity and files if you lose access to this device.    ║"
    )?;
    writeln!(
        writer,
        "║                                                               ║"
    )?;
    writeln!(
        writer,
        "║  • Write it down on paper (not digitally)                    ║"
    )?;
    writeln!(
        writer,
        "║  • Store it in a secure location                             ║"
    )?;
    writeln!(
        writer,
        "║  • NEVER share it with anyone                                ║"
    )?;
    writeln!(
        writer,
        "║  • This phrase will NOT be shown again                       ║"
    )?;
    writeln!(
        writer,
        "╚═══════════════════════════════════════════════════════════════╝"
    )?;
    writeln!(writer)?;
    writer.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tracing_subscriber::fmt::MakeWriter;

    #[derive(Clone, Default)]
    struct BufferWriter(Arc<Mutex<Vec<u8>>>);

    struct BufferGuard(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for BufferGuard {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for BufferWriter {
        type Writer = BufferGuard;

        fn make_writer(&'a self) -> Self::Writer {
            BufferGuard(self.0.clone())
        }
    }

    #[test]
    fn mnemonic_banner_writes_only_to_terminal_and_never_to_tracing_logs() {
        let mnemonic = generate_mnemonic().expect("mnemonic");
        let words: Vec<&str> = mnemonic.words().collect();
        let log_buf = BufferWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(log_buf.clone())
            .with_max_level(tracing::Level::TRACE)
            .finish();

        let mut stdout_buf = Vec::new();
        tracing::subscriber::with_default(subscriber, || {
            write_mnemonic_banner(&mut stdout_buf, &words).expect("write banner");
        });

        let rendered = String::from_utf8(stdout_buf).expect("utf8 stdout");
        let logged = String::from_utf8(log_buf.0.lock().expect("lock").clone()).expect("utf8 logs");
        for word in &words {
            assert!(
                rendered.contains(word),
                "stdout banner missing recovery word"
            );
            assert!(
                !logged.contains(word),
                "tracing log must never contain recovery word: {word}"
            );
        }
        assert!(logged.is_empty(), "expected zero tracing log output");
    }
}
