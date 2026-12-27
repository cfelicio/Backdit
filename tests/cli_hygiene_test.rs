use std::process::Command;

#[test]
fn cli_version_and_help_do_not_create_logs_or_pollute_stdout() {
    let bin = env!("CARGO_BIN_EXE_backdit");
    let expected_version = format!("backdit {}", env!("CARGO_PKG_VERSION"));

    for flag in ["--version", "--help"] {
        let temp = tempfile::tempdir().unwrap();
        let cfg_dir = temp.path().join("cfg");
        let data_dir = temp.path().join("data");

        let output = Command::new(bin)
            .arg(flag)
            .env("BACKDIT_CONFIG_DIR", &cfg_dir)
            .env("BACKDIT_DATA_DIR", &data_dir)
            .output()
            .expect("failed to spawn backdit binary");

        assert!(
            output.status.success(),
            "backdit {flag} failed: stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            !stdout.contains("Logs written to"),
            "backdit {flag} polluted stdout with log banner: {stdout:?}"
        );
        if flag == "--version" {
            assert_eq!(stdout.trim(), expected_version);
        } else {
            assert!(stdout.contains("Usage:"));
        }
        assert!(
            !data_dir.join("logs").exists(),
            "backdit {flag} unexpectedly created logs directory under {}",
            data_dir.display()
        );
        assert!(
            !cfg_dir.exists(),
            "backdit {flag} unexpectedly created config directory under {}",
            cfg_dir.display()
        );
    }
}
