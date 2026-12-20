//! Node initialization and recovery module.
//!
//! Provides shared domain logic for first-time node initialization and
//! mnemonic-based recovery. Used by both the daemon's init server and
//! CLI setup/recovery flows.

use std::path::{Path, PathBuf};

use thiserror::Error;
use tracing::info;

use crate::config::{
    BackditConfig, BuildHashPolicy, DEFAULT_POW_DIFFICULTY, NetworkConfig, NetworkMode,
    StorageConfig,
};
use crate::identity::{self, IdentityBundle, IdentityError};
use fs2::FileExt;
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, Clone)]
struct PreparedLayout {
    data_dir: PathBuf,
    chunks_dir: PathBuf,
}

fn validate_non_empty_path(path: &Path, field_name: &str) -> Result<(), InitError> {
    if path.as_os_str().is_empty() || path.to_str().is_some_and(|s| s.trim().is_empty()) {
        return Err(InitError::Validation(format!(
            "{field_name} path cannot be empty"
        )));
    }
    Ok(())
}

fn absolutize_path(path: PathBuf) -> Result<PathBuf, InitError> {
    if path.is_absolute() {
        return Ok(path);
    }

    let cwd = std::env::current_dir().map_err(|source| InitError::Io {
        path: PathBuf::from("."),
        source,
    })?;
    Ok(cwd.join(path))
}

const EXISTING_DATA_MARKERS: &[&str] = &[
    "metadata.redb",
    "config.toml",
    "identity.key",
    "identity.bundle",
    "host_store.key",
    ".needs_cloud_header_sync",
    "account.id",
];

/// Return true if `data_dir` or its shards directory already contains Backdit state.
pub fn has_existing_backdit_state(data_dir: &Path, chunks_dir: Option<&Path>) -> bool {
    if EXISTING_DATA_MARKERS
        .iter()
        .any(|name| data_dir.join(name).exists())
    {
        return true;
    }
    let effective_chunks = chunks_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(|| data_dir.join("chunks"));
    std::fs::read_dir(effective_chunks)
        .map(|mut entries| entries.next().is_some())
        .unwrap_or(false)
}

/// Check setup storage paths without creating directories or mutating state on disk.
pub fn preflight_storage_paths(
    data_dir: &Path,
    chunks_dir: Option<&Path>,
) -> Result<(bool, bool), InitError> {
    validate_non_empty_path(data_dir, "Node data directory")?;
    if let Some(p) = chunks_dir {
        validate_non_empty_path(p, "Hosted shards directory")?;
    }
    let abs_data = absolutize_path(data_dir.to_path_buf())?;
    let abs_chunks = match chunks_dir {
        Some(p) => absolutize_path(p.to_path_buf())?,
        None => abs_data.join("chunks"),
    };
    let canonical_data = abs_data.canonicalize().unwrap_or(abs_data);
    let canonical_chunks = abs_chunks.canonicalize().unwrap_or(abs_chunks);
    if canonical_data == canonical_chunks || canonical_data.starts_with(&canonical_chunks) {
        return Err(InitError::Validation(
            "Hosted shards folder must not equal or contain the Node Data folder.".into(),
        ));
    }
    let chunks_inside_data = canonical_chunks.starts_with(&canonical_data);
    let fresh = !has_existing_backdit_state(&canonical_data, Some(&canonical_chunks));
    Ok((fresh, chunks_inside_data))
}

async fn prepare_layout(
    data_dir: PathBuf,
    chunks_dir: Option<PathBuf>,
    _config_dir: &Path,
) -> Result<PreparedLayout, InitError> {
    validate_non_empty_path(&data_dir, "Node data directory")?;
    if let Some(ref p) = chunks_dir {
        validate_non_empty_path(p, "Hosted shards directory")?;
    }

    // Issue #64: Strictly normalize paths so config never contains relative paths.
    // We absolutize first, create directories, then canonicalize.
    let data_dir = absolutize_path(data_dir)?;
    let chunks_dir = match chunks_dir {
        Some(p) => absolutize_path(p)?,
        None => data_dir.join("chunks"),
    };

    // Create directories
    tokio::fs::create_dir_all(&data_dir)
        .await
        .map_err(InitError::DirectoryCreation)?;
    tokio::fs::create_dir_all(&chunks_dir)
        .await
        .map_err(InitError::DirectoryCreation)?;

    // Canonicalize after creation so the paths persisted to config are stable.
    // (Also normalizes Windows drive casing / symlinks.)
    let data_dir = std::fs::canonicalize(&data_dir).map_err(|source| InitError::Io {
        path: data_dir.clone(),
        source,
    })?;
    let chunks_dir = std::fs::canonicalize(&chunks_dir).map_err(|source| InitError::Io {
        path: chunks_dir.clone(),
        source,
    })?;

    if data_dir == chunks_dir || data_dir.starts_with(&chunks_dir) {
        return Err(InitError::Validation(
            "Hosted shards folder must not equal or contain the Node Data folder.".into(),
        ));
    }

    Ok(PreparedLayout {
        data_dir,
        chunks_dir,
    })
}

// ============================================================================
// Error Types
// ============================================================================

#[derive(Error, Debug)]
#[non_exhaustive]
pub enum InitError {
    #[error("Validation error: {0}")]
    Validation(String),

    #[error("Failed to create directory: {0}")]
    DirectoryCreation(#[source] std::io::Error),

    #[error("I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("Identity error: {0}")]
    Identity(#[from] IdentityError),

    #[error("Config error: {0}")]
    Config(#[from] crate::config::ConfigError),

    #[error("Node already initialized, partially initialized, or initialization is in progress")]
    AlreadyInitialized,

    #[error("Invalid mnemonic: {0}")]
    InvalidMnemonic(String),
}

// ============================================================================
// Request/Response Types
// ============================================================================

/// Parameters for first-time node initialization.
pub struct InitParams {
    pub data_dir: PathBuf,
    /// Directory where hosted shards (chunks) are stored.
    /// If None, defaults to `{data_dir}/chunks`.
    pub chunks_dir: Option<PathBuf>,
    pub quota_gb: u64,
    pub port: u16,
    pub bootnodes: Vec<String>,
}

/// Result of successful initialization.
pub struct InitResult {
    /// The 24-word mnemonic phrase (user must back this up).
    pub mnemonic: Vec<String>,
    /// Random installation device Peer ID.
    pub peer_id: String,
    pub account_id: String,
}

impl std::fmt::Debug for InitResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InitResult")
            .field("mnemonic", &"[REDACTED]")
            .field("peer_id", &self.peer_id)
            .field("account_id", &self.account_id)
            .finish()
    }
}

impl Drop for InitResult {
    fn drop(&mut self) {
        self.mnemonic.zeroize();
    }
}

/// Parameters for node recovery from mnemonic.
pub struct RecoverParams {
    pub data_dir: PathBuf,
    /// Directory where hosted shards (chunks) are stored.
    /// If None, defaults to `{data_dir}/chunks`.
    pub chunks_dir: Option<PathBuf>,
    pub quota_gb: u64,
    pub port: u16,
    /// The 24-word mnemonic phrase.
    pub mnemonic: Vec<String>,
    pub bootnodes: Vec<String>,
}

impl std::fmt::Debug for RecoverParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoverParams")
            .field("data_dir", &self.data_dir)
            .field("chunks_dir", &self.chunks_dir)
            .field("quota_gb", &self.quota_gb)
            .field("port", &self.port)
            .field("mnemonic", &"[REDACTED]")
            .finish()
    }
}

impl Drop for RecoverParams {
    fn drop(&mut self) {
        self.mnemonic.zeroize();
    }
}

/// Result of successful recovery.
pub struct RecoverResult {
    /// Fresh device Peer ID for the recovered account.
    pub peer_id: String,
    pub account_id: String,
}

// ============================================================================
// Core Logic
// ============================================================================

/// Initialize a fresh account and random authorized device. Existing state is
/// never overwritten implicitly; initialization deliberately starts in a fresh location.
pub async fn initialize_node(params: InitParams) -> Result<InitResult, InitError> {
    let config_dir = crate::paths::try_config_dir().map_err(crate::config::ConfigError::from)?;
    initialize_node_in(params, config_dir).await
}

pub(crate) async fn initialize_node_in(
    params: InitParams,
    config_dir: PathBuf,
) -> Result<InitResult, InitError> {
    let mnemonic = identity::generate_mnemonic()?;
    initialize_with_mnemonic_in(params, &mnemonic, config_dir, false).await
}

/// Shared wizard path after the user has recorded the generated words.
pub async fn initialize_node_with_mnemonic(
    params: InitParams,
    mnemonic: &bip39::Mnemonic,
) -> Result<InitResult, InitError> {
    let config_dir = crate::paths::try_config_dir().map_err(crate::config::ConfigError::from)?;
    initialize_with_mnemonic_in(params, mnemonic, config_dir, false).await
}

async fn initialize_with_mnemonic_in(
    params: InitParams,
    mnemonic: &bip39::Mnemonic,
    config_dir: PathBuf,
    recovered: bool,
) -> Result<InitResult, InitError> {
    let is_bootstrap_env = std::env::var("BACKDIT_NODE_PROFILE")
        .ok()
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("bootstrap"));
    if params.port == 0 || (params.quota_gb == 0 && !is_bootstrap_env) {
        return Err(InitError::Validation(
            "Quota and port must be nonzero".into(),
        ));
    }
    std::fs::create_dir_all(&config_dir).map_err(InitError::DirectoryCreation)?;
    let lock_path = config_dir.join("initialization.lock");
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|source| InitError::Io {
            path: lock_path,
            source,
        })?;
    lock.try_lock_exclusive()
        .map_err(|_| InitError::AlreadyInitialized)?;
    let config_path = config_dir.join("config.toml");
    let bundle_path = config_dir.join("identity.bundle");
    // Reject alpha and interrupted initialization rather than replacing secrets.
    if config_path.exists() || bundle_path.exists() || config_dir.join("identity.key").exists() {
        return Err(InitError::AlreadyInitialized);
    }
    let InitParams {
        data_dir,
        chunks_dir,
        quota_gb,
        port,
        bootnodes,
    } = params;
    let bootnodes = NetworkConfig::normalize_bootnodes(bootnodes).map_err(InitError::Validation)?;
    let layout = prepare_layout(data_dir, chunks_dir, &config_dir).await?;
    let canonical_config_dir =
        std::fs::canonicalize(&config_dir).unwrap_or_else(|_| config_dir.clone());
    let _data_lock = if layout.data_dir != canonical_config_dir {
        let data_lock_path = layout.data_dir.join("initialization.lock");
        let data_lock = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&data_lock_path)
            .map_err(|source| InitError::Io {
                path: data_lock_path,
                source,
            })?;
        data_lock
            .try_lock_exclusive()
            .map_err(|_| InitError::AlreadyInitialized)?;
        Some(data_lock)
    } else {
        None
    };
    if has_existing_backdit_state(&layout.data_dir, Some(&layout.chunks_dir)) {
        return Err(InitError::Validation("Backdit requires fresh storage; choose an empty shard directory and a data directory without existing state".into()));
    }
    let config = BackditConfig {
        schema_version: crate::config::CONFIG_SCHEMA_VERSION,
        network: NetworkConfig {
            profile: if is_bootstrap_env {
                crate::config::NetworkProfile::Bootstrap
            } else {
                crate::config::NetworkProfile::Desktop
            },
            allow_degraded_backups: false,
            mode: NetworkMode::Open,
            port,
            bootnodes,
            external_addresses: Vec::new(),
            friends: Vec::new(),
            banned_peers: Vec::new(),
            pow_difficulty: DEFAULT_POW_DIFFICULTY,
            build_hash_policy: BuildHashPolicy::Off,
            trusted_build_hashes: Vec::new(),
            attestation_quorum: 0,
            attestation_window_secs: 3600,
            ..NetworkConfig::default()
        },
        storage: StorageConfig {
            data_dir: layout.data_dir.clone(),
            chunks_dir: layout.chunks_dir,
            max_capacity_gb: quota_gb,
            offered_storage_gb: (quota_gb == 0).then_some(0),
            host_store_encryption: true,
            host_store_key_path: None,
            ..BackditConfig::default().storage
        },
        metadata: crate::config::MetadataConfig::default(),
        repair: crate::config::RepairConfig::default(),
        bandwidth: crate::config::BandwidthConfig::default(),
        economy: crate::config::EconomyConfig::default(),
        log_level: None,
        web_ui_dir: None,
    };
    config.validate()?;
    let now =
        crate::common::time::unix_timestamp().map_err(|e| InitError::Validation(e.to_string()))?;
    let bundle = IdentityBundle::from_mnemonic(mnemonic, now)?;
    let peer_id = bundle.device_keypair().public().to_peer_id().to_string();
    let account_id = bundle.account().account_id().to_string();
    // Main credential is durable before setup completes. Setup never rotates it;
    // the native proxy switches from the one-use token to this existing value.
    let api_token_path = config_dir.join("api_token");
    crate::api::ApiToken::load_or_create_at(&api_token_path).map_err(|source| InitError::Io {
        path: api_token_path,
        source,
    })?;
    let recovery_marker = layout.data_dir.join(".needs_cloud_header_sync");
    if recovered {
        crate::common::fs::atomic_write(&recovery_marker, b"", None).map_err(|source| {
            InitError::Io {
                path: recovery_marker.clone(),
                source,
            }
        })?;
    }
    let account_marker =
        match write_storage_account_marker(&layout.data_dir, bundle.account().account_id()) {
            Ok(path) => path,
            Err(error) => {
                if recovered {
                    let _ = std::fs::remove_file(&recovery_marker);
                }
                return Err(error);
            }
        };
    let commit = bundle
        .save(&bundle_path)
        .map_err(InitError::from)
        .and_then(|()| config.save_to(&config_path).map_err(InitError::from));
    if let Err(error) = commit {
        let _ = std::fs::remove_file(&bundle_path);
        let _ = std::fs::remove_file(&account_marker);
        if recovered {
            let _ = std::fs::remove_file(&recovery_marker);
        }
        return Err(error);
    }
    info!(peer_id = %peer_id, account_id = %account_id, "Account and device initialized");
    Ok(InitResult {
        mnemonic: mnemonic.words().map(str::to_string).collect(),
        peer_id,
        account_id,
    })
}

pub async fn recover_node(params: RecoverParams) -> Result<RecoverResult, InitError> {
    let config_dir = crate::paths::try_config_dir().map_err(crate::config::ConfigError::from)?;
    recover_node_in(params, config_dir).await
}

pub(crate) async fn recover_node_in(
    mut params: RecoverParams,
    config_dir: PathBuf,
) -> Result<RecoverResult, InitError> {
    if params.mnemonic.len() != 24 {
        params.mnemonic.zeroize();
        return Err(InitError::Validation(
            "Mnemonic must be exactly 24 words".into(),
        ));
    }
    let phrase = Zeroizing::new(params.mnemonic.join(" "));
    params.mnemonic.zeroize();
    let mnemonic = identity::parse_mnemonic(&phrase)?;
    let data_dir = std::mem::take(&mut params.data_dir);
    let chunks_dir = params.chunks_dir.take();
    let quota_gb = params.quota_gb;
    let port = params.port;
    let bootnodes = std::mem::take(&mut params.bootnodes);
    let mut result = initialize_with_mnemonic_in(
        InitParams {
            data_dir,
            chunks_dir,
            quota_gb,
            port,
            bootnodes,
        },
        &mnemonic,
        config_dir,
        true,
    )
    .await?;
    Ok(RecoverResult {
        peer_id: std::mem::take(&mut result.peer_id),
        account_id: std::mem::take(&mut result.account_id),
    })
}

/// Atomically write the 64-byte hex `<data_dir>/account.id` ownership marker.
///
/// Shared by node initialization and `backdit recovery restore` so both produce
/// identical format and permissions.
pub fn write_storage_account_marker(
    data_dir: &Path,
    account_id: crate::account::AccountId,
) -> Result<PathBuf, InitError> {
    let marker = data_dir.join("account.id");
    let account_hex = account_id.to_string();
    crate::common::fs::atomic_write(&marker, account_hex.as_bytes(), None).map_err(|source| {
        InitError::Io {
            path: marker.clone(),
            source,
        }
    })?;
    Ok(marker)
}

/// Refuse to open persisted storage with another account's encryption roots.
pub fn validate_storage_account(
    config: &BackditConfig,
    bundle: &IdentityBundle,
) -> Result<(), InitError> {
    let marker = config.storage.data_dir.join("account.id");
    let metadata = std::fs::metadata(&marker).map_err(|source| InitError::Io {
        path: marker.clone(),
        source,
    })?;
    if metadata.len() != 64 {
        return Err(InitError::Validation(format!(
            "Storage account marker at {} has invalid length {} (expected 64); storage is not initialized cleanly",
            marker.display(),
            metadata.len()
        )));
    }
    let actual = std::fs::read_to_string(&marker).map_err(|source| InitError::Io {
        path: marker.clone(),
        source,
    })?;
    if actual != bundle.account().account_id().to_string() {
        return Err(InitError::Validation(format!(
            "Storage at {} belongs to a different account or is not initialized cleanly",
            marker.display()
        )));
    }
    Ok(())
}

/// Every network entry point validates its owned certificate before using a device.
pub fn validate_runtime_identity(
    config: &BackditConfig,
    bundle: &IdentityBundle,
) -> Result<(), InitError> {
    validate_storage_account(config, bundle)?;
    let now =
        crate::common::time::unix_timestamp().map_err(|e| InitError::Validation(e.to_string()))?;
    bundle.certificate().authorize(
        bundle.account().account_id(),
        bundle.device_keypair().public().to_peer_id(),
        now,
        &[],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[tokio::test]
    async fn test_initialize_node() {
        let temp_dir = TempDir::new().unwrap();
        let data_dir = temp_dir.path().join("data");

        let result = initialize_node_in(
            InitParams {
                data_dir: data_dir.clone(),
                chunks_dir: None,
                quota_gb: 10,
                port: 9010,
                bootnodes: Vec::new(),
            },
            temp_dir.path().join("config"),
        )
        .await
        .unwrap();

        assert_eq!(result.mnemonic.len(), 24);
        assert!(!result.peer_id.is_empty());
        assert!(data_dir.exists());
        assert!(data_dir.join("chunks").exists());
        assert!(temp_dir.path().join("config/identity.bundle").exists());
        let config = BackditConfig::load_from(&temp_dir.path().join("config/config.toml")).unwrap();
        assert_eq!(
            std::fs::canonicalize(&config.storage.data_dir).unwrap(),
            std::fs::canonicalize(data_dir).unwrap()
        );
        let bundle = IdentityBundle::load(&temp_dir.path().join("config/identity.bundle")).unwrap();
        validate_runtime_identity(&config, &bundle).unwrap();

        // Storage ownership must fail before a valid device can open another account's DB.
        let account_marker = config.storage.data_dir.join("account.id");
        std::fs::write(&account_marker, "0".repeat(64)).unwrap();
        assert!(matches!(
            validate_runtime_identity(&config, &bundle),
            Err(InitError::Validation(_))
        ));
        std::fs::write(&account_marker, bundle.account().account_id().to_string()).unwrap();

        // Restoring the same account alone does not authorize an expired device.
        let mnemonic = identity::parse_mnemonic(&result.mnemonic.join(" ")).unwrap();
        let expired = IdentityBundle::from_mnemonic(&mnemonic, 0).unwrap();
        assert!(matches!(
            validate_runtime_identity(&config, &expired),
            Err(InitError::Identity(IdentityError::ExpiredCertificate))
        ));
    }

    #[tokio::test]
    async fn test_initialize_node_zero_quota() {
        let temp_dir = TempDir::new().unwrap();

        let result = initialize_node_in(
            InitParams {
                data_dir: temp_dir.path().to_path_buf(),
                chunks_dir: None,
                quota_gb: 0,
                port: 9010,
                bootnodes: Vec::new(),
            },
            temp_dir.path().join("config"),
        )
        .await;

        assert!(matches!(result, Err(InitError::Validation(_))));
    }

    #[tokio::test]
    async fn test_recover_node_invalid_mnemonic_length() {
        let temp_dir = TempDir::new().unwrap();

        let result = recover_node_in(
            RecoverParams {
                data_dir: temp_dir.path().to_path_buf(),
                chunks_dir: None,
                quota_gb: 10,
                port: 9010,
                mnemonic: vec!["word".to_string(); 12], // Wrong length
                bootnodes: Vec::new(),
            },
            temp_dir.path().join("config"),
        )
        .await;

        assert!(matches!(result, Err(InitError::Validation(_))));
    }

    #[tokio::test]
    async fn fresh_device_recovery_preserves_account_and_cannot_adopt_existing_storage() {
        let temp = TempDir::new().unwrap();
        let make_params = |data: PathBuf| InitParams {
            data_dir: data,
            chunks_dir: None,
            quota_gb: 10,
            port: 9010,
            bootnodes: Vec::new(),
        };
        let first_config = temp.path().join("first-config");
        let first = initialize_node_in(
            make_params(temp.path().join("first-data")),
            first_config.clone(),
        )
        .await
        .unwrap();
        let recovered_config = temp.path().join("restored-config");
        let recovered = recover_node_in(
            RecoverParams {
                data_dir: temp.path().join("restored-data"),
                chunks_dir: None,
                quota_gb: 10,
                port: 9010,
                mnemonic: first.mnemonic.clone(),
                bootnodes: Vec::new(),
            },
            recovered_config.clone(),
        )
        .await
        .unwrap();
        assert_eq!(first.account_id, recovered.account_id);
        assert_ne!(first.peer_id, recovered.peer_id);
        let a = IdentityBundle::load(&first_config.join("identity.bundle")).unwrap();
        let b = IdentityBundle::load(&recovered_config.join("identity.bundle")).unwrap();
        assert_eq!(*a.account().file_root(), *b.account().file_root());
        assert!(
            temp.path()
                .join("restored-data/.needs_cloud_header_sync")
                .exists()
        );
        let previous = std::fs::read(first_config.join("identity.bundle")).unwrap();
        assert!(matches!(
            initialize_node_in(
                make_params(temp.path().join("elsewhere")),
                first_config.clone()
            )
            .await,
            Err(InitError::AlreadyInitialized)
        ));
        assert_eq!(
            std::fs::read(first_config.join("identity.bundle")).unwrap(),
            previous
        );
        let unrelated_config = temp.path().join("another-config");
        assert!(matches!(
            initialize_node_in(
                make_params(temp.path().join("first-data")),
                unrelated_config.clone()
            )
            .await,
            Err(InitError::Validation(_))
        ));
        assert!(!unrelated_config.join("identity.bundle").exists());
        let alpha = temp.path().join("alpha-data");
        std::fs::create_dir_all(&alpha).unwrap();
        std::fs::write(alpha.join("metadata.redb"), b"alpha fixture").unwrap();
        assert!(
            initialize_node_in(make_params(alpha.clone()), temp.path().join("alpha-config"))
                .await
                .is_err()
        );
        assert_eq!(
            std::fs::read(alpha.join("metadata.redb")).unwrap(),
            b"alpha fixture"
        );
    }

    #[tokio::test]
    async fn init_rejects_empty_paths_and_chunks_containing_data() {
        let temp = TempDir::new().unwrap();

        let empty_data = initialize_node_in(
            InitParams {
                data_dir: PathBuf::from(""),
                chunks_dir: None,
                quota_gb: 10,
                port: 9010,
                bootnodes: Vec::new(),
            },
            temp.path().join("cfg-empty"),
        )
        .await;
        assert!(matches!(empty_data, Err(InitError::Validation(_))));

        let shared = temp.path().join("shared-root");
        let same_chunks = initialize_node_in(
            InitParams {
                data_dir: shared.clone(),
                chunks_dir: Some(shared),
                quota_gb: 10,
                port: 9010,
                bootnodes: Vec::new(),
            },
            temp.path().join("cfg-same-chunks"),
        )
        .await;
        assert!(matches!(same_chunks, Err(InitError::Validation(_))));
    }

    #[tokio::test]
    async fn init_and_recover_succeed_when_config_dir_equals_data_dir() {
        let temp = TempDir::new().unwrap();
        let shared_root = temp.path().join("docker-data");
        let init = initialize_node_in(
            InitParams {
                data_dir: shared_root.clone(),
                chunks_dir: Some(shared_root.join("chunks")),
                quota_gb: 10,
                port: 9010,
                bootnodes: Vec::new(),
            },
            shared_root.clone(),
        )
        .await
        .expect("init should succeed when config_dir == data_dir");
        assert!(shared_root.join("config.toml").exists());
        assert!(shared_root.join("identity.bundle").exists());

        let recover_root = temp.path().join("docker-recover");
        recover_node_in(
            RecoverParams {
                data_dir: recover_root.clone(),
                chunks_dir: Some(recover_root.join("chunks")),
                quota_gb: 10,
                port: 9010,
                mnemonic: init.mnemonic.clone(),
                bootnodes: Vec::new(),
            },
            recover_root.clone(),
        )
        .await
        .expect("recover should succeed when config_dir == data_dir");
        assert!(recover_root.join("config.toml").exists());
        assert!(recover_root.join("identity.bundle").exists());
    }

    #[tokio::test]
    async fn validate_storage_account_reports_missing_marker_with_exact_path() {
        let temp = TempDir::new().unwrap();
        let data_dir = temp.path().join("data");
        let config_dir = temp.path().join("config");
        initialize_node_in(
            InitParams {
                data_dir: data_dir.clone(),
                chunks_dir: None,
                quota_gb: 10,
                port: 9010,
                bootnodes: Vec::new(),
            },
            config_dir.clone(),
        )
        .await
        .unwrap();

        let config = BackditConfig::load_from(&config_dir.join("config.toml")).unwrap();
        let bundle = IdentityBundle::load(&config_dir.join("identity.bundle")).unwrap();
        let marker = config.storage.data_dir.join("account.id");
        std::fs::remove_file(&marker).unwrap();

        let err = validate_runtime_identity(&config, &bundle).unwrap_err();
        assert!(
            matches!(&err, InitError::Io { path, source } if *path == marker && source.kind() == std::io::ErrorKind::NotFound),
            "expected InitError::Io with exact account.id path, got: {err:?}"
        );
        let msg = err.to_string();
        assert!(
            msg.contains("account.id") && !msg.contains("Failed to create directory"),
            "error message should name account.id and not misreport DirectoryCreation: {msg}"
        );
    }
}
