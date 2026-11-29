//! Real loopback transports and the production event loop, with router discovery off.
#[path = "../hedged_retrieval_tests.rs"]
mod hedged_retrieval_tests;
#[path = "../placement_routing_tests.rs"]
mod placement_routing_tests;
#[path = "../retrieval_ownership_tests.rs"]
mod retrieval_ownership_tests;
mod transport_batch_pack;
mod transport_chunked_api;
mod transport_handshake;
mod transport_headroom;
mod transport_ipv6_hygiene;
mod transport_placement_routing;
mod transport_recovery_journal;
mod transport_relay_nat;
mod transport_sentinel_repair;
use super::*;
use crate::{
    config::{BackditConfig, NetworkMode},
    identity::IdentityBundle,
    metadata::{HostedPlacementState, PlacementId},
    network::protocol::{
        HostEndpoint, PlacementClient, RemoteError, Request, RequestOperation, ResponseOperation,
    },
    storage::{
        HostedObjectStore,
        sealing::{ProofRecipientContext, StorageConnection, UnsealedPayload, answer_challenge},
    },
};
use libp2p::{PeerId, multiaddr::Protocol, swarm::SwarmEvent};
use sha2::{Digest, Sha256};
use tokio_util::sync::{CancellationToken, DropGuard};

struct Disk {
    temp: tempfile::TempDir,
    identity: Arc<IdentityBundle>,
    config: Arc<RuntimeConfig>,
    reserved_ports: Option<(std::net::TcpListener, std::net::UdpSocket)>,
    // Moved-route fixtures reserve a distinct loopback endpoint as well.
    reserved_loopback: Option<(std::net::TcpListener, std::net::UdpSocket)>,
}
struct Node {
    disk: Disk,
    db: Arc<MetadataDb>,
    objects: HostedObjectStore,
    host: Arc<HostService>,
    workers: WorkerSet,
    cancel: CancellationToken,
    _guard: DropGuard,
    network: NetworkRuntime,
    address: Multiaddr,
}
impl Disk {
    fn new(entropy: u8) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let now = super::super::protocol::wire::current_time().unwrap();
        let identity = Arc::new(
            IdentityBundle::from_mnemonic(
                &bip39::Mnemonic::from_entropy(&[entropy; 32]).unwrap(),
                now - 1,
            )
            .unwrap(),
        );
        let mut config = BackditConfig::default();
        let reserved_ports = loop {
            let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = tcp.local_addr().unwrap().port();
            if let Ok(udp) = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, port)) {
                config.network.port = port;
                break (tcp, udp);
            }
        };
        config.network.pow_difficulty = 8;
        config.network.allow_local_peers = Some(true);
        config.network.bootnodes.clear();
        config.storage.data_dir = temp.path().join("data");
        config.storage.chunks_dir = temp.path().join("chunks");
        let config =
            Arc::new(RuntimeConfig::new(config, &temp.path().join("config.toml")).unwrap());
        Self {
            temp,
            identity,
            config,
            reserved_ports: Some(reserved_ports),
            reserved_loopback: None,
        }
    }
    fn without_host_encryption(mut self) -> Self {
        let mut cfg = self.config.active();
        cfg.storage.host_store_encryption = false;
        self.config =
            Arc::new(RuntimeConfig::new(cfg, &self.temp.path().join("config.toml")).unwrap());
        self
    }
    async fn launch(self, quic: bool) -> Node {
        self.launch_mode(quic, None).await
    }
    async fn launch_with_watermarks(
        self,
        quic: bool,
        watermarks: crate::network::headroom::Watermarks,
    ) -> Node {
        self.launch_mode(quic, Some(watermarks)).await
    }
    async fn launch_mode(
        mut self,
        quic: bool,
        watermarks: Option<crate::network::headroom::Watermarks>,
    ) -> Node {
        let cancel = CancellationToken::new();
        let guard = cancel.clone().drop_guard();
        let workers = WorkerSet::new(cancel.clone());
        let db = Arc::new(
            MetadataDb::open(&self.temp.path().join("metadata.redb"), &Default::default()).unwrap(),
        );
        let objects = HostedObjectStore::open(
            self.temp.path().join("hosted"),
            self.config.clone(),
            workers.clone(),
        )
        .await
        .unwrap();
        let host = HostService::open(
            self.identity.clone(),
            db.clone(),
            objects.clone(),
            workers.clone(),
        )
        .await
        .unwrap();
        let mut swarm = build_swarm_with_upnp(
            self.identity.device_keypair().clone(),
            &self.config.active().network,
            false,
        )
        .unwrap();
        // Keep this loopback listener separate from the production loop's
        // wildcard listeners. Moved hosts reserve a new endpoint explicitly;
        // ordinary fixtures let the OS choose their loopback port.
        let port = self
            .reserved_loopback
            .as_ref()
            .map(|(tcp, _)| tcp.local_addr().unwrap().port())
            .unwrap_or(0);
        let listen: Multiaddr = if quic {
            format!("/ip4/127.0.0.1/udp/{port}/quic-v1")
        } else {
            format!("/ip4/127.0.0.1/tcp/{port}")
        }
        .parse()
        .unwrap();
        drop(self.reserved_loopback.take());
        let listener = swarm.listen_on(listen).unwrap();
        let address = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let SwarmEvent::NewListenAddr {
                    listener_id,
                    address,
                } = swarm.select_next_some().await
                    && listener_id == listener
                {
                    break address;
                }
            }
        })
        .await
        .unwrap();
        drop(self.reserved_ports.take());
        let (cmd_tx, cmd_rx) = mpsc::channel(256);
        let task = if let Some(watermarks) = watermarks {
            tokio::spawn(run_network_loop_with_options(
                swarm,
                cmd_rx,
                self.config.clone(),
                Some(db.clone()),
                cancel.clone(),
                Some(host.clone()),
                watermarks,
            ))
        } else {
            tokio::spawn(run_network_loop_with_host(
                swarm,
                cmd_rx,
                self.config.clone(),
                Some(db.clone()),
                cancel.clone(),
                Some(host.clone()),
            ))
        };
        Node {
            disk: self,
            db,
            objects,
            host: host.clone(),
            workers,
            cancel,
            _guard: guard,
            network: NetworkRuntime {
                handle: NetworkHandle { cmd_tx },
                host: Some(host),
                task,
            },
            address,
        }
    }
}

impl Node {
    fn peer(&self) -> PeerId {
        self.disk.identity.device_keypair().public().to_peer_id()
    }
    fn endpoint(&self) -> HostEndpoint {
        HostEndpoint {
            account: self.disk.identity.account().account_id(),
            peer: self.peer(),
        }
    }
    async fn client(&self, host: &Node) -> PlacementClient {
        self.network
            .handle
            .dial(host.address.clone().with(Protocol::P2p(host.peer())))
            .await
            .unwrap();
        PlacementClient::new(
            self.disk.identity.clone(),
            self.network.handle.clone(),
            host.endpoint(),
            vec![],
            self.workers.clone(),
        )
        .unwrap()
    }
    async fn stop(self) -> Disk {
        self.cancel.cancel();
        tokio::time::timeout(Duration::from_secs(10), self.network.task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        self.workers.drain(Duration::from_secs(5)).await.unwrap();
        self.db.shutdown().unwrap();
        drop(self.host);
        drop(self.db);
        drop(self.objects);
        self.disk
    }
}
fn scan(root: &std::path::Path, needle: &[u8]) {
    for entry in std::fs::read_dir(root).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_dir() {
            scan(&entry.path(), needle);
        } else {
            assert!(
                !std::fs::read(entry.path())
                    .unwrap()
                    .windows(needle.len())
                    .any(|window| window == needle)
            );
        }
    }
}

fn owner_intent(host: &Node, bytes: &[u8]) -> crate::controller::placements::OwnerPlacementIntent {
    crate::controller::placements::OwnerPlacementIntent {
        file_id: uuid::Uuid::new_v4(),
        file_version_id: uuid::Uuid::new_v4(),
        chunk_index: 7,
        shard_index: 3,
        source_size: bytes.len() as u64,
        source_hash: Sha256::digest(bytes).into(),
        host: crate::metadata::PlacementHost {
            account_id: host.endpoint().account,
            device_peer_id: host.peer().to_bytes(),
            addresses: vec![host.address.to_string()],
        },
        kind: crate::metadata::JournalKind::Upload,
    }
}

fn first_hosted_row(
    owner: &Node,
    host: &Node,
    file: uuid::Uuid,
    version: uuid::Uuid,
) -> crate::metadata::PlacementRecord {
    let rows = owner.db.placements_for_chunk(file, version, 0).unwrap();
    assert_eq!(
        rows.len(),
        14,
        "all retry IDs precede the first remote publication"
    );
    rows.into_iter()
        .map(|(_, row)| row)
        .find(|row| host.db.get_hosted_placement(row.id).unwrap().is_some())
        .expect("publication checkpoint has a durable host intent")
}

async fn owner_pool(
    owner: &Node,
    host: &Node,
) -> Arc<crate::network::protocol::PlacementClientPool> {
    // Warm up using the production coordinator's confirmed connection, avoiding
    // an unrelated generic dial overlapping the later receipt-bound hint dial.
    owner
        .network
        .handle
        .connect_placement_peer(host.peer(), vec![host.address.to_string()])
        .await
        .unwrap();
    Arc::new(crate::network::protocol::PlacementClientPool::new(
        owner.disk.identity.clone(),
        owner.network.handle.clone(),
        owner.workers.clone(),
    ))
}

async fn file_controller(owner: &Node) -> crate::controller::Controller {
    let cache = Arc::new(
        crate::storage::OwnedShardStore::open(
            owner.disk.temp.path().join("owned-cache"),
            owner.workers.clone(),
        )
        .await
        .unwrap(),
    );
    crate::controller::Controller::new(
        owner.network.handle.clone(),
        owner.db.clone(),
        cache,
        owner.disk.config.clone(),
        owner.disk.identity.clone(),
        owner.workers.clone(),
    )
}

fn private_owner_disk(entropy: u8, host: &Node) -> Disk {
    let mut disk = Disk::new(entropy);
    let mut config = disk.config.active();
    config.network.mode = NetworkMode::FriendsOnly;
    config.network.friends = vec![host.peer().to_string()];
    config.network.allow_degraded_backups = true;
    disk.config =
        Arc::new(RuntimeConfig::new(config, &disk.temp.path().join("config.toml")).unwrap());
    disk
}

fn file_api(
    owner: &Node,
    controller: crate::controller::Controller,
) -> (axum::Router, crate::api::ApiToken) {
    let token = crate::api::ApiToken::generate();
    let state = Arc::new(crate::api::ApiState {
        db: owner.db.clone(),
        hosted_store: Some(Arc::new(owner.objects.clone())),
        workers: owner.workers.clone(),
        controller: Arc::new(tokio::sync::RwLock::new(Some(controller))),
        network: Arc::new(tokio::sync::RwLock::new(Some(owner.network.handle.clone()))),
        config: owner.disk.config.clone(),
        bandwidth_tracker: None,
        peer_id: Some(owner.peer().to_string()),
        start_time: std::time::Instant::now(),
        shutdown_token: Some(owner.cancel.clone()),
        summary_cache: Arc::default(),
    });
    (crate::api::create_router(state, token.clone()), token)
}
fn post_auth_request(
    token: &crate::api::ApiToken,
    path: &str,
    body: axum::body::Body,
    content_type: &str,
) -> axum::http::Request<axum::body::Body> {
    axum::http::Request::builder()
        .method("POST")
        .uri(path)
        .header("Authorization", format!("Bearer {}", token.as_str()))
        .header("Content-Type", content_type)
        .body(body)
        .unwrap()
}

async fn file_api_get(
    app: &axum::Router,
    token: &crate::api::ApiToken,
    path: &str,
) -> serde_json::Value {
    use tower::ServiceExt;
    let request = axum::http::Request::builder()
        .uri(path)
        .header("Authorization", format!("Bearer {}", token.as_str()))
        .body(axum::body::Body::empty())
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::OK);
    serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), 128 * 1024)
            .await
            .unwrap(),
    )
    .unwrap()
}

async fn file_api_post(
    app: &axum::Router,
    token: &crate::api::ApiToken,
    path: &str,
) -> serde_json::Value {
    use tower::ServiceExt;
    let request = axum::http::Request::builder()
        .method("POST")
        .uri(path)
        .header("Authorization", format!("Bearer {}", token.as_str()))
        .body(axum::body::Body::empty())
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::OK);
    serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), 128 * 1024)
            .await
            .unwrap(),
    )
    .unwrap()
}

fn template_manifest_for_test(
    template: &crate::metadata::FileManifest,
    file_id: uuid::Uuid,
    idx: usize,
) -> crate::metadata::FileManifest {
    let mut m = template.clone();
    m.id = file_id;
    m.name = format!("scale-file-{idx:03}.bin");
    m
}
