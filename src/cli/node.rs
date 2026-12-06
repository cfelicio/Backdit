//! Own the daemon workers and join producers before flushing metadata.

use super::helpers::{build_hosted_store, build_owned_store};
use backdit::{
    api::{ApiState, ApiToken, resolve_web_ui_source},
    config::{BackditConfig, NetworkProfile},
    controller::Controller,
    gc::GarbageCollector,
    identity::IdentityBundle,
    metadata::MetadataDb,
    network::start_placement_network_runtime,
    runtime_config::RuntimeConfig,
    sentinel::Sentinel,
    workers::WorkerSet,
};
use std::{sync::Arc, time::Duration};
use tokio::{sync::RwLock, task::JoinSet};
use tokio_util::sync::CancellationToken;

async fn ready_after(cancel: &CancellationToken, delay: Duration) -> bool {
    tokio::select! {
        biased;
        _ = cancel.cancelled() => false,
        _ = tokio::time::sleep(delay) => true,
    }
}

pub(super) async fn run_node_with_tray(
    config: BackditConfig,
    bundle: Arc<IdentityBundle>,
    no_web_ui: bool,
    open: bool,
    cancel: CancellationToken,
    tray: super::daemon::DesktopTray,
) -> anyhow::Result<()> {
    let config_path = BackditConfig::try_default_config_path()?;
    let runtime_config = Arc::new(RuntimeConfig::new(config, &config_path)?);
    let active_cfg = runtime_config.active();
    let api_port = backdit::api::configured_api_port_for(Some(&active_cfg));
    run_owned_node_with_tray(
        runtime_config,
        bundle,
        cancel,
        api_port,
        no_web_ui,
        open,
        Some(tray),
    )
    .await
}

#[cfg_attr(not(test), allow(dead_code))]
async fn run_owned_node(
    runtime_config: Arc<RuntimeConfig>,
    bundle: Arc<IdentityBundle>,
    cancel: CancellationToken,
    api_port: u16,
    no_web_ui: bool,
    open: bool,
) -> anyhow::Result<()> {
    run_owned_node_with_tray(
        runtime_config,
        bundle,
        cancel,
        api_port,
        no_web_ui,
        open,
        None,
    )
    .await
}

async fn run_owned_node_with_tray(
    runtime_config: Arc<RuntimeConfig>,
    bundle: Arc<IdentityBundle>,
    cancel: CancellationToken,
    api_port: u16,
    no_web_ui: bool,
    open: bool,
    tray: Option<super::daemon::DesktopTray>,
) -> anyhow::Result<()> {
    let config = runtime_config.active();
    backdit::init::validate_runtime_identity(&config, &bundle)?;
    let workers = WorkerSet::new(cancel.clone());
    let mut tasks = JoinSet::new();
    let fatal = Arc::new(std::sync::Mutex::new(None::<String>));

    // Finish fallible disk/token setup before starting any network producers.
    let token = ApiToken::load_or_create_at(
        &runtime_config
            .path()
            .parent()
            .ok_or_else(|| anyhow::anyhow!("Configuration has no parent directory"))?
            .join("api_token"),
    )?;
    let db = Arc::new(MetadataDb::open(
        &config.storage.data_dir.join("metadata.redb"),
        &config.metadata,
    )?);
    let hosted_store = Arc::new(build_hosted_store(runtime_config.clone(), workers.clone()).await?);
    let store = Arc::new(build_owned_store(&config, workers.clone()).await?);
    #[cfg(target_os = "linux")]
    log_linux_udp_buffer_advisory();

    let network = start_placement_network_runtime(
        bundle.clone(),
        runtime_config.clone(),
        db.clone(),
        hosted_store.as_ref().clone(),
        cancel.clone(),
    )
    .await?;
    let network_abort = network.task.abort_handle();
    let handle = network.handle;
    if config.storage.is_zero_storage(config.network.profile) {
        tracing::info!(
            profile = ?config.network.profile,
            "Pure zero-storage bootstrap/routing mode active (0 GB offered quota; incoming shard placements refused)"
        );
    }
    let host_service = network.host;

    let now_ts = backdit::common::time::unix_timestamp().unwrap_or(0);
    let bandwidth_tracker = Arc::new(
        backdit::bandwidth::TransferVolumeTracker::load_from_db(&db, now_ts)
            .unwrap_or_else(|_| backdit::bandwidth::TransferVolumeTracker::new(now_ts)),
    );
    let bandwidth_manager = Arc::new(backdit::bandwidth::BandwidthManager::new(
        bandwidth_tracker.clone(),
        &runtime_config.active().bandwidth,
        now_ts,
    ));
    if let Some(host_service) = host_service {
        host_service
            .set_bandwidth_tracker(bandwidth_tracker.clone())
            .await;
    }

    {
        let stop = cancel.clone();
        let fatal = fatal.clone();
        tasks.spawn(async move {
            match network.task.await {
                Ok(Ok(())) if stop.is_cancelled() => {}
                result => {
                    *fatal.lock().unwrap_or_else(|e| e.into_inner()) =
                        Some(format!("Network worker exited: {result:?}"));
                    stop.cancel();
                }
            }
        });
    }
    let controller = Arc::new(
        Controller::new(
            handle.clone(),
            db.clone(),
            store.clone(),
            runtime_config.clone(),
            bundle.clone(),
            workers.clone(),
        )
        .with_bandwidth(bandwidth_manager.clone()),
    );

    let api = Arc::new(ApiState {
        db: db.clone(),
        hosted_store: Some(hosted_store.clone()),
        controller: Arc::new(RwLock::new(Some(controller.as_ref().clone()))),
        network: Arc::new(RwLock::new(Some(handle.clone()))),
        config: runtime_config.clone(),
        bandwidth_tracker: Some(bandwidth_tracker.clone()),
        workers: workers.clone(),
        peer_id: Some(bundle.device_keypair().public().to_peer_id().to_string()),
        start_time: std::time::Instant::now(),
        shutdown_token: Some(cancel.clone()),
        summary_cache: Arc::default(),
    });
    {
        let metrics_api = api.clone();
        let stop = cancel.clone();
        tasks.spawn(async move {
            backdit::api::sample_telemetry_gauge(&metrics_api).await;
            while ready_after(&stop, Duration::from_secs(60)).await {
                backdit::api::sample_telemetry_gauge(&metrics_api).await;
            }
        });
    }
    {
        let stop = cancel.clone();
        let fatal = fatal.clone();
        let config_dir = runtime_config
            .path()
            .parent()
            .map(std::path::Path::to_path_buf)
            .unwrap_or_else(|| config.storage.data_dir.clone());
        let web_ui_enabled = config.network.profile != NetworkProfile::Bootstrap
            && resolve_web_ui_source(Some(&config), no_web_ui).is_enabled();
        let should_open = open && web_ui_enabled;
        let tray_for_api = tray;
        tasks.spawn(async move {
            let launch_codes = backdit::api::LaunchCodeStore::new();
            if let Some(ref tray_handle) = tray_for_api {
                tray_handle.update_state(
                    api_port,
                    format!("Running on 127.0.0.1:{api_port}"),
                    Some(launch_codes.clone()),
                    stop.clone(),
                );
            }
            let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
            if web_ui_enabled {
                let launch_codes_ready = launch_codes.clone();
                let open_dir = config_dir.clone();
                tokio::spawn(async move {
                    if ready_rx.await.is_ok() {
                        if should_open {
                            let code = launch_codes_ready.issue();
                            let _ =
                                super::web::open_web_with_launch_code(api_port, &code, &open_dir);
                        } else {
                            super::web::log_web_ui_access_hint(api_port, &open_dir);
                        }
                    }
                });
            }
            let result = backdit::api::start_api_server_with_launch_codes(
                api,
                token,
                launch_codes,
                api_port,
                no_web_ui,
                stop.clone(),
                Some(ready_tx),
            )
            .await;
            if result.is_err() || !stop.is_cancelled() {
                *fatal.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some(format!("API worker exited: {result:?}"));
                stop.cancel();
            }
        });
    }
    let gc = GarbageCollector::new(db.clone(), hosted_store.clone());
    let gc_cancel = cancel.clone();
    tasks.spawn(gc.run_with_cancellation(gc_cancel));

    let sentinel = Sentinel::new(
        db.clone(),
        store.clone(),
        handle.clone(),
        runtime_config.clone(),
    )
    .with_identity_bundle(bundle.clone())
    .with_placement_pool(controller.placement_clients())
    .with_durability_monitor(controller.durability_monitor())
    .with_capsule_publish_lock(controller.capsule_publish_lock())
    .with_bandwidth_manager(bandwidth_manager.clone());
    tasks.spawn(sentinel.run_with_cancellation(cancel.clone()));
    {
        let controller = controller.clone();
        let stop = cancel.clone();
        tasks.spawn(async move {
            controller.run_repair_worker(stop).await;
        });
    }
    {
        let controller = controller.clone();
        let stop = cancel.clone();
        tasks.spawn(async move {
            if !ready_after(&stop, Duration::from_secs(5)).await { return; }
            match controller.list_resumable_uploads() {
                Ok(transfers) => for transfer in transfers {
                    if stop.is_cancelled() { break; }
                    match controller.resume_upload(transfer.id).await {
                        Ok(_) => {}
                        Err(backdit::controller::ControllerError::FileNotFound { path }) => {
                            tracing::info!(
                                transfer_id = %transfer.id,
                                path = %path.display(),
                                "Skipping startup resume for missing local source file"
                            );
                        }
                        Err(error) => {
                            tracing::warn!(%error, transfer_id = %transfer.id, "Upload resume failed");
                        }
                    }
                },
                Err(error) => tracing::warn!(%error, "Could not list resumable uploads"),
            }
        });
    }
    {
        let db = db.clone();
        let handle = handle.clone();
        let bundle = bundle.clone();
        let stop = cancel.clone();
        let marker = config.storage.data_dir.join(".needs_cloud_header_sync");
        let allow_degraded_hosts = config.network.allows_degraded_hosts();
        tasks.spawn(async move {
            let mut backoff = Duration::from_secs(5);
            if !marker.exists() || !ready_after(&stop, Duration::from_secs(3)).await {
                return;
            }
            loop {
                if !marker.exists() || stop.is_cancelled() {
                    return;
                }
                match db.list_files() {
                    Ok(files) if !files.is_empty() => {
                        let _ = std::fs::remove_file(&marker);
                        return;
                    }
                    Err(error) => {
                        tracing::warn!(%error, "Could not check recovery state");
                        return;
                    }
                    _ => {}
                }
                while handle.connected_peer_count().await.unwrap_or(0) == 0 {
                    if !ready_after(&stop, Duration::from_secs(2)).await {
                        return;
                    }
                }
                if !ready_after(&stop, Duration::from_secs(3)).await {
                    return;
                }
                match backdit::recovery::engine::restore_clean_machine(
                    bundle.as_ref(),
                    &db,
                    &handle,
                    None,
                    backdit::recovery::RecoveryRestoreOptions {
                        allow_degraded_hosts,
                        ..backdit::recovery::RecoveryRestoreOptions::default()
                    },
                )
                .await
                {
                    Ok((_header, payload, _summary)) => {
                        let _ = std::fs::remove_file(&marker);
                        tracing::info!(
                            files = payload.files.len(),
                            "Restored account recovery metadata"
                        );
                        return;
                    }
                    Err(error) => {
                        tracing::warn!(
                            %error,
                            retry_secs = backoff.as_secs(),
                            "Recovery metadata unavailable; retaining sync marker for automatic retry"
                        );
                        if !ready_after(&stop, backoff).await {
                            return;
                        }
                        backoff = (backoff.saturating_mul(2)).min(Duration::from_secs(300));
                    }
                }
            }
        });
    }
    {
        let controller = controller.clone();
        let handle = handle.clone();
        let db = db.clone();
        let bundle = bundle.clone();
        let stop = cancel.clone();
        tasks.spawn(async move {
            let peer_bytes = bundle.device_keypair().public().to_peer_id().to_bytes();
            let initial_jitter = 120 + u64::from(peer_bytes.last().copied().unwrap_or(0) % 30);
            if !ready_after(&stop, Duration::from_secs(initial_jitter)).await {
                return;
            }
            // Event-driven publishing (`Controller::mark_capsule_dirty`) plus Sentinel's
            // segment-repair and 24h safety refresh handle steady-state updates; on startup,
            // only flush pending dirty state or an unpublished non-empty catalog once peers connect.
            let dirty = db.is_capsule_dirty().unwrap_or(false);
            let unpublished_catalog = db
                .load_local_recovery_state()
                .ok()
                .is_some_and(|state| state.published_root.is_none())
                && !db.list_files().unwrap_or_default().is_empty();
            if !dirty && !unpublished_catalog {
                return;
            }
            let has_peers = handle
                .get_connected_peers()
                .await
                .map(|peers| !peers.is_empty())
                .unwrap_or(false);
            if has_peers {
                match controller.publish_recovery_capsule().await {
                    Ok(seq) => {
                        tracing::info!(
                            sequence = seq,
                            "Startup Recovery Capsule published to peers"
                        );
                    }
                    Err(error) => {
                        tracing::warn!(%error, "Startup Recovery Capsule publish failed");
                    }
                }
            }
        });
    }
    {
        let db = db.clone();
        let handle = handle.clone();
        let config = runtime_config.clone();
        let stop = cancel.clone();
        tasks.spawn(async move {
            if !ready_after(&stop, Duration::from_millis(250)).await {
                return;
            }
            loop {
                let net_cfg = config.active().network;
                let friends: std::collections::HashSet<libp2p::PeerId> = net_cfg
                    .friends
                    .iter()
                    .filter_map(|id| id.parse().ok())
                    .collect();
                let banned: std::collections::HashSet<libp2p::PeerId> = net_cfg
                    .banned_peers
                    .iter()
                    .filter_map(|id| id.parse().ok())
                    .collect();
                let (sticky_res, cached_res) = tokio::join!(
                    backdit::controller::distribution::dial_sticky_bilateral_partners(
                        db.clone(),
                        &handle,
                        &banned,
                        &friends,
                        net_cfg.mode,
                    ),
                    async {
                        let low_connectivity = handle
                            .get_connected_peers()
                            .await
                            .map(|peers| {
                                peers.len() < backdit::metadata::MAX_STARTUP_CACHED_PEER_DIALS
                            })
                            .unwrap_or(true);
                        if low_connectivity {
                            backdit::controller::distribution::dial_cached_reliable_peers(
                                db.clone(),
                                &handle,
                                &banned,
                                &friends,
                                net_cfg.mode,
                            )
                            .await
                        } else {
                            Ok(0)
                        }
                    }
                );
                match sticky_res {
                    Ok(dialed) if dialed > 0 => {
                        tracing::info!(
                            reconnected_partners = dialed,
                            "Reconnected bilateral storage cohort partners"
                        );
                    }
                    Ok(_) => {}
                    Err(error) => {
                        tracing::debug!(
                            %error,
                            "Periodic bilateral cohort reconciliation deferred"
                        );
                    }
                }
                match cached_res {
                    Ok(dialed) if dialed > 0 => {
                        tracing::info!(
                            reconnected_cached_peers = dialed,
                            "Connected to cached reliable swarm peers"
                        );
                    }
                    Ok(_) => {}
                    Err(error) => {
                        tracing::debug!(%error, "Cached reliable peer dialing deferred");
                    }
                }
                if !ready_after(&stop, Duration::from_secs(60)).await {
                    return;
                }
            }
        });
    }
    tasks.spawn(backdit::security::periodic_self_check(
        backdit::security::DEFAULT_SELF_CHECK_INTERVAL,
        cancel.clone(),
    ));
    {
        let stop = cancel.clone();
        tasks.spawn(async move {
            #[cfg(unix)]
            {
                let mut sigterm =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                        .ok();
                tokio::select! {
                    biased;
                    _ = stop.cancelled() => {},
                    signal = tokio::signal::ctrl_c() => {
                        if let Err(error) = signal { tracing::warn!(%error, "Shutdown signal failed"); }
                        stop.cancel();
                    },
                    _ = async {
                        if let Some(ref mut s) = sigterm {
                            s.recv().await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    } => {
                        stop.cancel();
                    },
                }
            }
            #[cfg(not(unix))]
            tokio::select! {
                biased;
                _ = stop.cancelled() => {},
                signal = tokio::signal::ctrl_c() => {
                    if let Err(error) = signal { tracing::warn!(%error, "Shutdown signal failed"); }
                    stop.cancel();
                },
            }
        });
    }
    tracing::info!(port = config.network.port, "Node started");
    while !cancel.is_cancelled() {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            task = tasks.join_next() => match task {
                Some(Err(error)) => {
                    *fatal.lock().unwrap_or_else(|e| e.into_inner()) = Some(error.to_string());
                    cancel.cancel();
                },
                Some(Ok(())) => {}, // One-shot resume/recovery workers may complete normally.
                None => {
                    *fatal.lock().unwrap_or_else(|e| e.into_inner()) = Some("All node workers exited".into());
                    cancel.cancel();
                },
            },
        }
    }
    tracing::info!("Stopping admission and joining workers");
    let joined = tokio::time::timeout(Duration::from_secs(45), async {
        while let Some(result) = tasks.join_next().await {
            if let Err(error) = result {
                *fatal.lock().unwrap_or_else(|e| e.into_inner()) = Some(error.to_string());
            }
        }
    })
    .await;
    if joined.is_err() {
        network_abort.abort();
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        anyhow::bail!("Worker shutdown deadline exceeded; shutdown was not clean");
    }
    workers.drain(Duration::from_secs(30)).await?;
    let final_db = db.clone();
    let tracker = bandwidth_tracker.clone();
    tokio::task::spawn_blocking(move || {
        let now = backdit::common::time::unix_timestamp().unwrap_or(0);
        let _ = final_db.tick_bilateral_accrual(now);
        let _ = tracker.flush_to_db(&final_db, now);
        final_db.shutdown()
    })
    .await??;
    drop(controller);
    drop(handle);
    drop(store);
    drop(db);
    if let Some(error) = fatal.lock().unwrap_or_else(|e| e.into_inner()).take() {
        anyhow::bail!(error);
    }
    tracing::info!("All workers joined; metadata flushed; shutdown complete");
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
const MIN_RECOMMENDED_LINUX_UDP_BUF_BYTES: u64 = 2_500_000;

#[cfg(any(target_os = "linux", test))]
fn udp_buffer_advisory_message(rmem_max: Option<u64>, wmem_max: Option<u64>) -> Option<String> {
    let low_r = rmem_max.is_some_and(|v| v < MIN_RECOMMENDED_LINUX_UDP_BUF_BYTES);
    let low_w = wmem_max.is_some_and(|v| v < MIN_RECOMMENDED_LINUX_UDP_BUF_BYTES);
    if !low_r && !low_w {
        return None;
    }
    Some(format!(
        "Linux UDP socket buffers are below 2.5 MB (rmem_max={}, wmem_max={}); for optimal QUIC WAN throughput run: sudo sysctl -w net.core.rmem_max=7500000 net.core.wmem_max=7500000",
        rmem_max
            .map(|v| v.to_string())
            .unwrap_or_else(|| "unknown".into()),
        wmem_max
            .map(|v| v.to_string())
            .unwrap_or_else(|| "unknown".into()),
    ))
}

#[cfg(target_os = "linux")]
fn log_linux_udp_buffer_advisory() {
    let read_u64 = |path: &str| {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
    };
    let rmem = read_u64("/proc/sys/net/core/rmem_max");
    let wmem = read_u64("/proc/sys/net/core/wmem_max");
    if let Some(msg) = udp_buffer_advisory_message(rmem, wmem) {
        tracing::info!("{msg}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn real_node_shutdown_cancels_delays_releases_ports_and_reopens_metadata() {
        let temp = tempfile::tempdir().unwrap();
        let config_dir = temp.path().join("config");
        let data = temp.path().join("data");
        let sync = temp.path().join("sync");
        std::fs::create_dir_all(&config_dir).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir_all(&sync).unwrap();
        // Windows can assign a free TCP port that is unavailable to UDP (for
        // example, an excluded UDP range). Reserve a usable pair before launch.
        let (tcp, udp, peer_port) = (0..32)
            .find_map(|_| {
                let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                let port = tcp.local_addr().unwrap().port();
                match std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, port)) {
                    Ok(udp) => Some((tcp, udp, port)),
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::AddrInUse | std::io::ErrorKind::PermissionDenied
                        ) =>
                    {
                        None
                    }
                    Err(error) => panic!("UDP test-port reservation failed: {error}"),
                }
            })
            .expect("Could not reserve a shared TCP/UDP test port in 32 attempts");
        let api = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let api_port = api.local_addr().unwrap().port();
        let mut config = BackditConfig::default();
        config.network.port = peer_port;
        config.network.pow_difficulty = 8;
        config.network.bootnodes.clear();
        config.network.allow_local_peers = Some(true);
        config.network.enable_upnp = Some(false);
        config.storage.data_dir = data.clone();
        config.storage.chunks_dir = data.join("chunks");
        config.metadata.soft_state.flush_interval_ms = 60000;
        let config_path = config_dir.join("config.toml");
        config.save_to(&config_path).unwrap();
        let words = backdit::identity::generate_mnemonic().unwrap();
        let bundle = Arc::new(
            IdentityBundle::from_mnemonic(&words, backdit::common::time::unix_timestamp().unwrap())
                .unwrap(),
        );
        std::fs::write(
            data.join("account.id"),
            bundle.account().account_id().to_string(),
        )
        .unwrap();
        // Exercise recovery delay and sync reconciliation cancellation on startup.
        let marker = data.join(".needs_cloud_header_sync");
        std::fs::write(&marker, []).unwrap();
        let token = ApiToken::load_or_create_at(&config_dir.join("api_token")).unwrap();
        let owner = Arc::new(RuntimeConfig::new(config, &config_path).unwrap());
        // The normal daemon reopens the owner cache without crediting it as hosting.
        let cache_workers = backdit::workers::WorkerSet::new(CancellationToken::new());
        let cached =
            backdit::storage::OwnedShardStore::open(data.join("owned"), cache_workers.clone())
                .await
                .unwrap();
        let cache_input = vec![9; 4097];
        let cache_hash: [u8; 32] = {
            use sha2::Digest;
            sha2::Sha256::digest(&cache_input).into()
        };
        cached.put(&cache_hash, &cache_input).await.unwrap();
        cache_workers.drain(Duration::from_secs(10)).await.unwrap();
        drop(cached);
        drop((tcp, udp, api));
        let cancel = CancellationToken::new();
        let node = tokio::spawn(run_owned_node(
            owner.clone(),
            bundle,
            cancel.clone(),
            api_port,
            true,
            false,
        ));
        async fn exchange(
            port: u16,
            token: &ApiToken,
            method: &str,
            path: &str,
            body: &str,
        ) -> serde_json::Value {
            let mut stream = tokio::time::timeout(Duration::from_secs(45), async {
                loop {
                    if let Ok(stream) =
                        tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)).await
                    {
                        break stream;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .unwrap();
            stream.write_all(format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", token.as_str(), body.len()).as_bytes()).await.unwrap();
            let mut response = String::new();
            tokio::time::timeout(
                Duration::from_secs(15),
                stream.read_to_string(&mut response),
            )
            .await
            .unwrap()
            .unwrap();
            assert!(response.starts_with("HTTP/1.1 200"), "{response}");
            serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap()
        }
        exchange(api_port, &token, "GET", "/api/v1/status", "").await;
        exchange(
            api_port,
            &token,
            "POST",
            "/api/v1/config/quota",
            r#"{"quota_gb":27}"#,
        )
        .await;
        let status = exchange(api_port, &token, "GET", "/api/v1/status", "").await;
        assert_eq!(
            status["storage_quota_bytes"].as_u64(),
            Some(27 * 1024 * 1024 * 1024)
        );
        let offered = status["storage_quota_bytes"].as_u64().unwrap();
        let reserve = status["storage_reserve_bytes"].as_u64().unwrap();
        let usable = status["storage_usable_bytes"].as_u64().unwrap();
        assert_eq!(reserve, offered / 5);
        assert_eq!(usable + reserve, offered);
        assert_eq!(status["storage_available_bytes"].as_u64(), Some(usable));
        assert_eq!(
            status["owned_cache_used_bytes"].as_u64(),
            Some(cache_input.len() as u64)
        );
        assert_eq!(status["shard_storage_used_bytes"].as_u64(), Some(0));
        assert_eq!(status["hosted_objects_count"].as_u64(), Some(0));
        assert!(status["storage_disk_available_bytes"].as_u64().unwrap() > 0);
        assert!(status.get("estimated_upload_capacity_bytes").is_none());
        assert!(status.get("verified_hosted_bytes").is_none());
        let pending_port = if peer_port == 65535 {
            peer_port - 1
        } else {
            peer_port + 1
        };
        let update = exchange(
            api_port,
            &token,
            "POST",
            "/api/v1/config",
            &format!("{{\"port\":{pending_port}}}"),
        )
        .await;
        assert_eq!(update["restart_required"], true);
        let saved = exchange(api_port, &token, "GET", "/api/v1/config", "").await;
        assert_eq!(saved["network"]["port"].as_u64(), Some(pending_port as u64));
        assert_eq!(
            saved["active"]["network"]["port"].as_u64(),
            Some(peer_port as u64)
        );
        assert_eq!(owner.active().storage.max_capacity_gb, 27);
        assert_eq!(owner.active().network.port, peer_port);
        exchange(api_port, &token, "POST", "/api/v1/shutdown", "{}").await;
        tokio::time::timeout(Duration::from_secs(15), node)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let _api = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, api_port)).unwrap();
        let _tcp = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, peer_port)).unwrap();
        // libp2p-quic drops its UDP socket inside a spawned endpoint driver task; allow a brief
        // yield window for the runtime and kernel to release the UDP port on Linux.
        let _udp = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, peer_port)) {
                    Ok(sock) => break sock,
                    Err(err) if err.kind() == std::io::ErrorKind::AddrInUse => {
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                    Err(err) => panic!("unexpected UDP bind error after shutdown: {err}"),
                }
            }
        })
        .await
        .expect("UDP peer port was not released within 2s after shutdown");
        assert!(
            marker.exists(),
            "shutdown must retain unfinished recovery work"
        );
        let db = MetadataDb::open(&data.join("metadata.redb"), &owner.active().metadata).unwrap();
        db.shutdown().unwrap();
        let reopened_workers = backdit::workers::WorkerSet::new(CancellationToken::new());
        let owned =
            backdit::storage::OwnedShardStore::open(data.join("owned"), reopened_workers.clone())
                .await
                .unwrap();
        assert_eq!(owned.get(&cache_hash).await.unwrap(), Some(cache_input));
        let hosted = backdit::storage::HostedObjectStore::open(
            data.join("chunks/hosted"),
            owner,
            reopened_workers.clone(),
        )
        .await
        .unwrap();
        assert_eq!(hosted.usage().await.unwrap().object_count, 0);
        reopened_workers
            .drain(Duration::from_secs(10))
            .await
            .unwrap();
    }

    #[test]
    fn linux_udp_buffer_advisory_triggers_below_threshold_and_stays_silent_above() {
        let low = udp_buffer_advisory_message(Some(212_992), Some(212_992))
            .expect("must advise when buffers are below 2.5 MB");
        assert!(low.contains("net.core.rmem_max=7500000 net.core.wmem_max=7500000"));
        assert!(udp_buffer_advisory_message(Some(7_500_000), Some(212_992)).is_some());
        assert!(udp_buffer_advisory_message(Some(7_500_000), Some(7_500_000)).is_none());
        assert!(udp_buffer_advisory_message(None, None).is_none());
    }
}
