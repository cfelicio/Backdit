//! CLI command for inspecting node status, storage metrics, and economic runway.

use std::net::Ipv4Addr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use backdit::common::units::format_bytes;

/// Runs the `backdit status` command.
pub fn run_status() -> anyhow::Result<()> {
    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(async { print_status().await })
}

async fn print_status() -> anyhow::Result<()> {
    let loaded_config = backdit::config::BackditConfig::load().ok();
    let port = backdit::api::configured_api_port_for(loaded_config.as_ref());
    let config_dir = backdit::paths::try_config_dir().unwrap_or_else(|_| {
        loaded_config
            .map(|c| c.storage.data_dir)
            .unwrap_or_else(|| std::path::PathBuf::from("."))
    });
    let token_path = config_dir.join("api_token");

    let token_str = match std::fs::read_to_string(&token_path) {
        Ok(t) => t.trim().to_string(),
        Err(_) => {
            eprintln!(
                "⚠️  API token not found at {}. Is the daemon initialized?",
                token_path.display()
            );
            return Ok(());
        }
    };

    let stream_res = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port)),
    )
    .await;

    let mut stream = match stream_res {
        Ok(Ok(s)) => s,
        _ => {
            println!("🔷 Backdit Node Status");
            println!(
                "=============================================================================="
            );
            println!("Daemon Status:       OFFLINE (Cannot connect to 127.0.0.1:{port})");
            println!("Hint:                Start the daemon using 'backdit daemon'");
            println!(
                "=============================================================================="
            );
            return Ok(());
        }
    };

    let request = format!(
        "GET /api/v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
        token_str
    );

    stream.write_all(request.as_bytes()).await?;
    let mut response = String::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_string(&mut response)).await??;

    let (head, raw_body) = match response.split_once("\r\n\r\n") {
        Some((h, b)) => (h, b),
        None => anyhow::bail!("Malformed HTTP response from local API daemon"),
    };
    let status_line = head.lines().next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let body = if head.lines().any(|l| {
        l.to_ascii_lowercase()
            .contains("transfer-encoding: chunked")
    }) {
        decode_chunked_body(raw_body)?
    } else {
        raw_body.to_string()
    };
    if status_code != 200 {
        if let Ok(err_json) = serde_json::from_str::<serde_json::Value>(&body)
            && let Some(msg) = err_json
                .get("message")
                .or_else(|| err_json.get("error"))
                .and_then(|v| v.as_str())
        {
            anyhow::bail!("Local API returned HTTP {status_code}: {msg}");
        }
        anyhow::bail!("Local API returned HTTP {status_code} ({status_line})");
    }

    let status: serde_json::Value = serde_json::from_str(&body)?;

    let version = status["version"]
        .as_str()
        .unwrap_or(env!("CARGO_PKG_VERSION"));
    let peer_id = status["peer_id"].as_str().unwrap_or("Unknown");
    let connected_peers = status["connected_peers"].as_u64().unwrap_or(0);
    let nat_reachability = status["nat_reachability"]
        .as_str()
        .unwrap_or(status["nat_status"].as_str().unwrap_or("unknown"));
    let dht_mode = status["dht_mode"].as_str().unwrap_or("unknown");

    let files_count = status["files_count"].as_u64().unwrap_or(0);
    let storage_used_bytes = status["storage_used_bytes"].as_u64().unwrap_or(0);
    let owned_cache_used_bytes = status["owned_cache_used_bytes"].as_u64().unwrap_or(0);

    let hosted_objects_count = status["hosted_objects_count"].as_u64().unwrap_or(0);
    let shard_storage_used_bytes = status["shard_storage_used_bytes"].as_u64().unwrap_or(0);
    let storage_usable_bytes = status["storage_usable_bytes"].as_u64().unwrap_or(0);
    let storage_quota_bytes = status["storage_quota_bytes"].as_u64().unwrap_or(0);
    let storage_reserve_bytes = status["storage_reserve_bytes"].as_u64().unwrap_or(0);
    let storage_disk_available_bytes = status["storage_disk_available_bytes"].as_u64().unwrap_or(0);

    let balance_gib_hours = status["bilateral_balance_gib_hours"]
        .as_f64()
        .unwrap_or(0.0);
    let bootstrap_debt = status["bootstrap_debt_bytes"].as_u64().unwrap_or(0);
    let runway_days = status.get("storage_runway_days").and_then(|v| v.as_f64());

    println!("🔷 Backdit Node Status (v{version})");
    println!("==============================================================================");
    println!("Peer ID:             {peer_id}");
    println!("Daemon Status:       ONLINE (127.0.0.1:{port})");
    println!("Connected Peers:     {connected_peers}");
    if let Some(diag) = status.get("reachability_diagnostic")
        && let Some(label) = diag.get("label").and_then(|v| v.as_str())
    {
        println!("NAT Reachability:    {label}");
        if let Some(detail) = diag.get("detail").and_then(|v| v.as_str()) {
            println!("Reachability Note:   {detail}");
        }
    } else {
        println!("NAT Reachability:    {nat_reachability}");
    }
    println!("DHT Mode:            {dht_mode}");
    println!();
    println!("YOUR STORAGE");
    println!("------------------------------------------------------------------------------");
    println!(
        "Backed Up Files:     {files_count} files ({})",
        format_bytes(storage_used_bytes)
    );
    println!(
        "Owned Shard Cache:   {}",
        format_bytes(owned_cache_used_bytes)
    );
    println!();
    println!("HOSTED STORAGE");
    println!("------------------------------------------------------------------------------");
    println!("Hosted Shards:       {hosted_objects_count} sealed objects");
    let pct = if storage_usable_bytes > 0 {
        (shard_storage_used_bytes as f64 / storage_usable_bytes as f64) * 100.0
    } else {
        0.0
    };
    println!(
        "Committed Usage:     {} ({:.1}% of {} usable)",
        format_bytes(shard_storage_used_bytes),
        pct,
        format_bytes(storage_usable_bytes)
    );
    println!("Configured Quota:    {}", format_bytes(storage_quota_bytes));
    println!(
        "Reserved Capacity:   {} (20% reserve)",
        format_bytes(storage_reserve_bytes)
    );
    println!(
        "Hosting Disk Free:   {}",
        format_bytes(storage_disk_available_bytes)
    );
    println!();
    println!("BILATERAL ECONOMY & STORAGE RUNWAY");
    println!("------------------------------------------------------------------------------");
    println!("Net Bilateral Credit:{}", format_credit(balance_gib_hours));
    println!("Active Bootstrap Debt:{}", format_bytes(bootstrap_debt));
    match runway_days {
        Some(days) if days <= 0.0 => {
            println!("Storage Runway:      0.0 Days (Credit depleted / relying on bootstrap debt)");
        }
        Some(days) => {
            println!("Storage Runway:      {days:.1} Days at current consumption");
        }
        None => {
            println!("Storage Runway:      Infinite (No remote storage consumed)");
        }
    }
    println!("==============================================================================");

    Ok(())
}

fn decode_chunked_body(raw: &str) -> anyhow::Result<String> {
    let mut out = String::new();
    let mut rest = raw;
    loop {
        let Some((size_line, after_size)) = rest.split_once("\r\n") else {
            anyhow::bail!("Malformed chunked HTTP response from local API daemon");
        };
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| anyhow::anyhow!("Invalid chunk length in HTTP response"))?;
        if size == 0 {
            break;
        }
        if after_size.len() < size + 2 {
            anyhow::bail!("Truncated chunked HTTP response from local API daemon");
        }
        out.push_str(&after_size[..size]);
        rest = &after_size[size + 2..];
    }
    Ok(out)
}

/// Round tiny and non-finite values to a clean `0.00` so `-0.0`/`-0.001` never prints as `+-0.00`.
fn normalize_zero(value: f64) -> f64 {
    if value.is_finite() && value.abs() >= 0.005 {
        value
    } else {
        0.0
    }
}

fn format_credit(balance_gib_hours: f64) -> String {
    let hours = normalize_zero(balance_gib_hours);
    let days = normalize_zero(balance_gib_hours / 24.0);
    format!("{hours:+.2} GiB-hours ({days:+.2} GiB-days)")
}

#[cfg(test)]
mod tests {
    use super::format_credit;

    #[test]
    fn credit_never_prints_negative_zero() {
        assert_eq!(format_credit(-0.0), "+0.00 GiB-hours (+0.00 GiB-days)");
        assert_eq!(format_credit(-0.001), "+0.00 GiB-hours (+0.00 GiB-days)");
        assert_eq!(format_credit(f64::NAN), "+0.00 GiB-hours (+0.00 GiB-days)");
        // -0.06 h is a visible -0.06 but rounds to a clean zero day figure.
        assert_eq!(format_credit(-0.06), "-0.06 GiB-hours (+0.00 GiB-days)");
        assert_eq!(format_credit(48.0), "+48.00 GiB-hours (+2.00 GiB-days)");
    }
}
