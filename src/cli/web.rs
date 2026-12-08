//! Launch the Backdit Web UI in the default browser using a one-time `#code=` handshake.

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroizing;

/// Format the bare local Web UI URL for the configured API port (never includes secrets).
pub fn web_ui_url(port: u16) -> String {
    format!("http://127.0.0.1:{port}")
}

/// Active credential path for the node (`init_token` prior to setup, otherwise `api_token`).
pub fn active_token_file(config_dir: &Path) -> PathBuf {
    let init_token = config_dir.join("init_token");
    if !config_dir.join("config.toml").exists() && init_token.exists() {
        init_token
    } else {
        config_dir.join("api_token")
    }
}

/// Log clean Web UI startup guidance for interactive terminals and Docker (never logs tokens).
pub fn log_web_ui_access_hint(port: u16, config_dir: &Path) {
    let url = web_ui_url(port);
    let token_path = active_token_file(config_dir);
    tracing::info!(
        url = %url,
        token_file = %token_path.display(),
        "Web UI available. Run 'backdit web' to open the Web UI automatically, or authenticate with the token file"
    );
}

fn has_desktop_browser_opener() -> bool {
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty())
            || std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty())
    }
    #[cfg(not(all(unix, not(target_os = "macos"))))]
    {
        true
    }
}

/// Validate that a launch code is strictly 64 ASCII hex characters.
fn validate_launch_code(code: &str) -> anyhow::Result<()> {
    if code.len() != 64 || !code.bytes().all(|b| b.is_ascii_hexdigit()) {
        anyhow::bail!("Invalid launch code format returned by Backdit API");
    }
    Ok(())
}

/// Validate that `url` is strictly a loopback `http://127.0.0.1:<port>[/...]` URL with no
/// `@` userinfo, whitespace, or control characters.
fn validate_loopback_url(url: &str) -> anyhow::Result<()> {
    if url
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '@')
    {
        anyhow::bail!("Refusing to open malformed or non-loopback Backdit Web UI URL");
    }
    let Some(after_scheme) = url.strip_prefix("http://127.0.0.1:") else {
        anyhow::bail!("Refusing to open non-loopback Backdit Web UI URL");
    };
    let (port_str, rest) = match after_scheme.find('/') {
        Some(idx) => (&after_scheme[..idx], &after_scheme[idx..]),
        None => (after_scheme, ""),
    };
    let port: u16 = port_str
        .parse()
        .map_err(|_| anyhow::anyhow!("Refusing to open non-loopback Backdit Web UI URL"))?;
    if port == 0 {
        anyhow::bail!("Refusing to open invalid loopback port 0");
    }
    if !rest.is_empty() && !rest.starts_with('/') {
        anyhow::bail!("Refusing to open non-loopback Backdit Web UI URL");
    }
    Ok(())
}

/// Open a URL in the OS default browser.
pub fn open_browser(url: &str) -> anyhow::Result<()> {
    validate_loopback_url(url)?;
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        // Invoke rundll32 directly rather than `cmd /C start` so shell metacharacters
        // can never be interpreted.
        Command::new("rundll32.exe")
            .args(["url.dll,FileProtocolHandler", url])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()?;
    }

    #[cfg(target_os = "macos")]
    {
        Command::new("open").arg(url).spawn()?;
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        Command::new("xdg-open").arg(url).spawn()?;
    }

    Ok(())
}

fn print_headless_guidance(port: u16, token_path: &Path) {
    let url = web_ui_url(port);
    tracing::info!(
        url = %url,
        token_file = %token_path.display(),
        "No desktop browser opener detected; access the Web UI manually"
    );
    println!("Backdit Web UI URL: {url}");
    println!("Token file path:    {}", token_path.display());
    println!("If accessing remotely over SSH, forward the local loopback port first:");
    println!("  ssh -L {port}:127.0.0.1:{port} <user>@<host>");
    println!("Then open {url} in your browser and paste the contents of the token file above.");
}

/// Open the embedded Web UI using an already-minted single-use launch code in `#code=`.
pub fn open_web_with_launch_code(
    port: u16,
    code: &backdit::api::IssuedLaunchCode,
    config_dir: &Path,
) -> anyhow::Result<()> {
    let bare_url = web_ui_url(port);
    let token_path = active_token_file(config_dir);

    if !has_desktop_browser_opener() {
        print_headless_guidance(port, &token_path);
        return Ok(());
    }

    let launch_url = Zeroizing::new(format!("{bare_url}/#code={}", code.as_str()));
    tracing::info!(url = %bare_url, "Opening Backdit Web UI with one-time launch code");
    if let Err(err) = open_browser(launch_url.as_str()) {
        tracing::warn!(error = %err, url = %bare_url, "Could not launch default browser automatically");
        print_headless_guidance(port, &token_path);
    }
    Ok(())
}

#[derive(Deserialize)]
struct MintLaunchCodeBody {
    code: String,
}

async fn request_launch_code(port: u16, token: &str) -> anyhow::Result<Zeroizing<String>> {
    let mut stream = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port)),
    )
    .await
    .map_err(|_| anyhow::anyhow!("Timed out connecting to Backdit API on 127.0.0.1:{port}"))??;

    let req = format!(
        "POST /api/v1/auth/launch-code HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        token.trim()
    );
    stream.write_all(req.as_bytes()).await?;

    const MAX_LAUNCH_CODE_RESPONSE_BYTES: u64 = 64 * 1024;
    let mut response = Zeroizing::new(Vec::new());
    tokio::time::timeout(
        Duration::from_secs(5),
        stream
            .take(MAX_LAUNCH_CODE_RESPONSE_BYTES + 1)
            .read_to_end(&mut response),
    )
    .await
    .map_err(|_| anyhow::anyhow!("Timed out reading launch code response from Backdit API"))??;
    if response.len() as u64 > MAX_LAUNCH_CODE_RESPONSE_BYTES {
        anyhow::bail!("Launch code response from Backdit API exceeded maximum size");
    }
    let parsed_http = backdit::api::local_client::parse_response(&response)
        .map_err(|e| anyhow::anyhow!("Invalid HTTP response from Backdit API: {e}"))?;
    if parsed_http.status != 200 {
        anyhow::bail!("Launch code request rejected (HTTP {})", parsed_http.status);
    }
    let body = Zeroizing::new(
        String::from_utf8(parsed_http.body)
            .map_err(|_| anyhow::anyhow!("Non-UTF-8 launch code response from Backdit API"))?,
    );
    let parsed: MintLaunchCodeBody = serde_json::from_str(body.trim())?;
    validate_launch_code(&parsed.code)?;
    Ok(Zeroizing::new(parsed.code))
}

fn candidate_token_files(config_dir: &Path) -> Vec<PathBuf> {
    let init_token = config_dir.join("init_token");
    let api_token = config_dir.join("api_token");
    if !config_dir.join("config.toml").exists() && init_token.exists() {
        vec![init_token, api_token]
    } else {
        vec![api_token, init_token]
    }
}

/// Request a fresh one-time launch code from the running daemon and launch the browser.
pub fn run_web(port: Option<u16>) -> anyhow::Result<()> {
    let loaded_config = backdit::config::BackditConfig::load().ok();
    let resolved_port =
        port.unwrap_or_else(|| backdit::api::configured_api_port_for(loaded_config.as_ref()));
    let config_dir = backdit::paths::try_config_dir()?;
    let primary_token_path = active_token_file(&config_dir);

    if !has_desktop_browser_opener() {
        print_headless_guidance(resolved_port, &primary_token_path);
        return Ok(());
    }

    let rt = tokio::runtime::Runtime::new()?;
    let mut minted_code: Option<Zeroizing<String>> = None;
    let mut last_error: Option<anyhow::Error> = None;

    for token_path in candidate_token_files(&config_dir) {
        if !token_path.exists() {
            continue;
        }
        let token = Zeroizing::new(std::fs::read_to_string(&token_path)?);
        match rt.block_on(request_launch_code(resolved_port, token.as_str())) {
            Ok(code) => {
                minted_code = Some(code);
                break;
            }
            Err(err) => {
                last_error = Some(err);
            }
        }
    }

    let Some(code) = minted_code else {
        if let Some(err) = last_error {
            anyhow::bail!(
                "Could not authenticate with running Backdit API on 127.0.0.1:{resolved_port} ({err}). Check that 'backdit daemon' is running."
            );
        }
        anyhow::bail!(
            "No token file found in {}. Start 'backdit daemon' first.",
            config_dir.display()
        );
    };

    let bare_url = web_ui_url(resolved_port);
    let launch_url = Zeroizing::new(format!("{bare_url}/#code={}", code.as_str()));
    println!("{bare_url}");
    tracing::info!(url = %bare_url, "Opening Backdit Web UI with one-time launch code");
    if let Err(err) = open_browser(launch_url.as_str()) {
        tracing::warn!(error = %err, url = %bare_url, "Could not launch default browser automatically");
        print_headless_guidance(resolved_port, &primary_token_path);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{validate_launch_code, validate_loopback_url};

    #[test]
    fn launch_code_validation_rejects_malformed_and_injection_payloads() {
        let valid = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert!(validate_launch_code(valid).is_ok());
        assert!(validate_launch_code("short").is_err());
        assert!(validate_launch_code(&format!("{}&calc", &valid[..59])).is_err());
        assert!(validate_launch_code(&format!("{}\" & calc", &valid[..55])).is_err());
        assert!(validate_launch_code(&format!("{}g", &valid[..63])).is_err());
    }

    #[test]
    fn loopback_url_validation_rejects_userinfo_and_non_loopback_authorities() {
        assert!(validate_loopback_url("http://127.0.0.1:9011").is_ok());
        assert!(validate_loopback_url("http://127.0.0.1:9011/#code=deadbeef").is_ok());
        assert!(validate_loopback_url("http://127.0.0.1:9011@evil.example/").is_err());
        assert!(validate_loopback_url("http://127.0.0.1:9011.evil.example/").is_err());
        assert!(validate_loopback_url("http://127.0.0.1:0/").is_err());
        assert!(validate_loopback_url("https://127.0.0.1:9011/").is_err());
        assert!(validate_loopback_url("http://127.0.0.1:9011/\n").is_err());
    }
}
