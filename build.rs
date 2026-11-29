use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::json;
use sha2::{Digest, Sha256};

fn command_output(command: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(command).args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if text.is_empty() { None } else { Some(text) }
}

fn git_commit() -> Option<String> {
    nonempty_env("BACKDIT_BUILD_COMMIT").or_else(|| command_output("git", &["rev-parse", "HEAD"]))
}

fn git_branch() -> Option<String> {
    nonempty_env("BACKDIT_BUILD_BRANCH")
        .or_else(|| command_output("git", &["rev-parse", "--abbrev-ref", "HEAD"]))
}

fn nonempty_env(name: &str) -> Option<String> {
    env::var(name).ok().filter(|value| !value.trim().is_empty())
}

fn git_dirty() -> Option<bool> {
    if let Some(value) = nonempty_env("BACKDIT_BUILD_DIRTY") {
        return Some(
            value
                .parse()
                .expect("BACKDIT_BUILD_DIRTY must be true or false"),
        );
    }
    let output = Command::new("git")
        .args(["status", "--porcelain"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    Some(!text.trim().is_empty())
}

fn rustc_version() -> Option<String> {
    let rustc = env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
    command_output(&rustc, &["--version"])
}

fn build_timestamp() -> u64 {
    if let Some(value) = nonempty_env("SOURCE_DATE_EPOCH") {
        return value
            .parse()
            .expect("SOURCE_DATE_EPOCH must be Unix seconds");
    }
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn build_features() -> Vec<String> {
    let mut features: Vec<String> = env::vars()
        .filter_map(|(key, _)| key.strip_prefix("CARGO_FEATURE_").map(|f| f.to_string()))
        .map(|feature| feature.to_lowercase().replace('_', "-"))
        .collect();
    features.sort();
    features
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src");
    println!("cargo:rerun-if-changed=Cargo.toml");
    println!("cargo:rerun-if-changed=Cargo.lock");
    println!("cargo:rerun-if-env-changed=RUSTFLAGS");
    println!("cargo:rerun-if-env-changed=PROFILE");
    println!("cargo:rerun-if-env-changed=TARGET");
    println!("cargo:rerun-if-env-changed=RUSTC");
    for variable in [
        "BACKDIT_BUILD_COMMIT",
        "BACKDIT_BUILD_BRANCH",
        "BACKDIT_BUILD_DIRTY",
        "SOURCE_DATE_EPOCH",
    ] {
        println!("cargo:rerun-if-env-changed={variable}");
    }

    if Path::new(".git/HEAD").exists() {
        println!("cargo:rerun-if-changed=.git/HEAD");
    }
    if Path::new(".git/refs").exists() {
        println!("cargo:rerun-if-changed=.git/refs");
    }
    if Path::new(".git/index").exists() {
        println!("cargo:rerun-if-changed=.git/index");
    }

    let provenance = json!({
        "schema_version": 1,
        "git_commit": git_commit().unwrap_or_else(|| "unknown".to_string()),
        "git_branch": git_branch().unwrap_or_else(|| "unknown".to_string()),
        "git_dirty": git_dirty(),
        "rustc_version": rustc_version().unwrap_or_else(|| "unknown".to_string()),
        "rustflags": env::var("RUSTFLAGS").unwrap_or_default(),
        "profile": env::var("PROFILE").unwrap_or_else(|_| "unknown".to_string()),
        "target": env::var("TARGET").unwrap_or_else(|_| "unknown".to_string()),
        "host": env::var("HOST").unwrap_or_else(|_| "unknown".to_string()),
        "crate_version": env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "unknown".to_string()),
        "opt_level": env::var("OPT_LEVEL").unwrap_or_else(|_| "unknown".to_string()),
        "debug": env::var("DEBUG").is_ok_and(|value| value == "true" || value == "1"),
        "features": build_features(),
        "build_timestamp": build_timestamp(),
    });

    let json_str =
        serde_json::to_string(&provenance).expect("failed to serialize build provenance");

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));
    let path = out_dir.join("backdit_provenance.json");
    fs::write(&path, &json_str).expect("failed to write provenance file");

    let json_hex = hex::encode(json_str.as_bytes());
    let mut hasher = Sha256::new();
    hasher.update(json_str.as_bytes());
    let json_sha = hex::encode(hasher.finalize());

    println!("cargo:rustc-env=BACKDIT_PROVENANCE_HEX={}", json_hex);
    println!("cargo:rustc-env=BACKDIT_PROVENANCE_SHA256={}", json_sha);

    #[cfg(windows)]
    {
        println!("cargo:rerun-if-changed=assets/backdit.ico");
        if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
            && Path::new("assets/backdit.ico").exists()
        {
            let mut res = winresource::WindowsResource::new();
            res.set_icon("assets/backdit.ico");
            res.set("ProductName", "Backdit");
            res.set(
                "FileDescription",
                "Backdit Encrypted P2P Offsite Backup Daemon",
            );
            if let Err(err) = res.compile() {
                println!("cargo:warning=failed to embed Windows icon resource: {err}");
            }
        }
    }
}
