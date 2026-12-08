use super::env::normalize_path;
use super::*;

#[test]
fn repair_defaults_partial_controls_and_persisted_roundtrip() {
    let config = BackditConfig::default();
    config.validate().unwrap();
    assert_eq!(config.repair.max_concurrent_jobs, 2);
    assert_eq!(config.repair.max_jobs_per_file, 1);
    assert_eq!(config.repair.bytes_per_second, 2 * 1024 * 1024);
    assert_eq!(
        config.bandwidth.repair_bandwidth_bytes_per_sec,
        config.repair.bytes_per_second
    );
    assert_eq!(
        config.effective_repair_bandwidth_bytes_per_sec(),
        2 * 1024 * 1024
    );
    let mut document = toml::Value::try_from(&config).unwrap();
    document.as_table_mut().unwrap().remove("repair");
    let without_repair: BackditConfig = document.clone().try_into().unwrap();
    assert_eq!(without_repair.repair, RepairConfig::default());
    document
        .as_table_mut()
        .unwrap()
        .insert("repair".into(), toml::from_str("enabled = false").unwrap());
    let paused: BackditConfig = document.try_into().unwrap();
    assert!(!paused.repair.enabled);
    assert_eq!(paused.repair.policy, config.repair.policy);

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    paused.save_to(&path).unwrap();
    let loaded = BackditConfig::load_from(&path).unwrap();
    assert_eq!(loaded.repair, paused.repair);
    assert_eq!(
        toml::from_str::<BackditConfig>(&std::fs::read_to_string(path).unwrap())
            .unwrap()
            .repair,
        paused.repair
    );
}

#[test]
fn repair_rejects_unbounded_controls_and_invalid_hysteresis() {
    let default = RepairConfig::default();
    for value in [0, 9, usize::MAX] {
        let config = RepairConfig {
            max_concurrent_jobs: value,
            ..default.clone()
        };
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("max_concurrent_jobs")
        );
    }
    for value in [0, 2, usize::MAX] {
        let config = RepairConfig {
            max_jobs_per_file: value,
            ..default.clone()
        };
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("max_jobs_per_file")
        );
    }
    for value in [0, 1023, 1024 * 1024 * 1024 + 1, u64::MAX] {
        let config = RepairConfig {
            bytes_per_second: value,
            ..default.clone()
        };
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("bytes_per_second")
        );
    }
    for value in [0, 64 * 1024 - 1, 64 * 1024 * 1024 + 1, u64::MAX] {
        let config = RepairConfig {
            burst_bytes: value,
            ..default.clone()
        };
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("burst_bytes")
        );
    }
    for value in [0, 29, 3601, u64::MAX] {
        let config = RepairConfig {
            lease_secs: value,
            ..default.clone()
        };
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("lease_secs")
        );
    }
    for (jobs, rate, burst, lease) in [
        (1, 1024, 64 * 1024, 30),
        (8, 1024 * 1024 * 1024, 64 * 1024 * 1024, 3600),
    ] {
        RepairConfig {
            max_concurrent_jobs: jobs,
            bytes_per_second: rate,
            burst_bytes: burst,
            lease_secs: lease,
            ..default.clone()
        }
        .validate()
        .unwrap();
    }
    let mut config = BackditConfig::default();
    config.repair.policy.watch_min = 7;
    assert!(
        config
            .validate()
            .unwrap_err()
            .to_string()
            .contains("repair.policy")
    );
    config.repair.policy = RepairPolicy::default();
    config.repair.policy.required_confirmations = 1;
    assert!(config.validate().is_err());
    config.repair.policy = RepairPolicy::default();
    config.repair.policy.confirmation_spacing_secs = config.repair.policy.evidence_fresh_secs;
    assert!(config.validate().is_err());
}

#[test]
fn unknown_repair_and_policy_fields_fail_closed() {
    let config = BackditConfig::default();
    let mut document = toml::Value::try_from(&config).unwrap();
    document["repair"]
        .as_table_mut()
        .unwrap()
        .insert("unlimited".into(), toml::Value::Boolean(true));
    assert!(document.try_into::<BackditConfig>().is_err());
    let mut document = toml::Value::try_from(&config).unwrap();
    document["repair"]["policy"]
        .as_table_mut()
        .unwrap()
        .insert("skip_confirmation".into(), toml::Value::Boolean(true));
    assert!(document.try_into::<BackditConfig>().is_err());
}

#[test]
fn persisted_paths_are_anchored_to_config_and_saved_absolute() {
    let dir = tempfile::tempdir().unwrap();
    let config_dir = dir.path().join("settings");
    std::fs::create_dir(&config_dir).unwrap();
    let path = config_dir.join("config.toml");
    let mut config = BackditConfig::default();
    config.storage.data_dir = "../data/./node".into();
    config.storage.chunks_dir = "../data/node/chunks".into();
    config.storage.host_store_key_path = Some("keys/../host_store.key".into());
    config.save_to(&path).unwrap();
    let saved = BackditConfig::load_from(&path).unwrap();
    let canonical_dir = normalize_path(dir.path(), dir.path()).unwrap();
    let canonical_config_dir = normalize_path(&config_dir, &config_dir).unwrap();
    assert_eq!(saved.storage.data_dir, canonical_dir.join("data/node"));
    assert_eq!(
        saved.storage.chunks_dir,
        canonical_dir.join("data/node/chunks")
    );
    assert_eq!(
        saved.storage.host_store_key_path,
        Some(canonical_config_dir.join("host_store.key"))
    );
    assert_eq!(
        toml::from_str::<BackditConfig>(&std::fs::read_to_string(&path).unwrap()).unwrap(),
        saved
    );
    assert!(BackditConfig::load_from(Path::new("config.toml")).is_err());
}

#[test]
fn legacy_future_and_unknown_config_fields_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let config = BackditConfig::default();
    config.save_to(&path).unwrap();
    let content = std::fs::read_to_string(&path).unwrap();
    std::fs::write(
        &path,
        content.replace("schema_version = 1", "schema_version = 99"),
    )
    .unwrap();
    assert!(matches!(
        BackditConfig::load_from(&path),
        Err(ConfigError::UnsupportedSchema { found: 99 })
    ));
    std::fs::write(&path, content.replace("schema_version = 1", "")).unwrap();
    assert!(matches!(
        BackditConfig::load_from(&path),
        Err(ConfigError::MissingSchema)
    ));
    std::fs::write(&path, format!("unknown_setting = true\n{content}")).unwrap();
    assert!(matches!(
        BackditConfig::load_from(&path),
        Err(ConfigError::ParseError(_))
    ));
}

#[test]
fn test_protocol_constants() {
    assert_eq!(ERASURE_K + ERASURE_M, TOTAL_SHARDS);
    assert_eq!(REPAIR_THRESHOLD, ERASURE_K);
    assert_eq!(CHUNK_SIZE, 1024 * 1024);
}

#[test]
fn test_default_config() {
    let config = BackditConfig::default();
    assert_eq!(config.network.mode, NetworkMode::Open);
    assert_eq!(config.network.port, 9010);
    assert!(config.network.bootnodes.is_empty());
}

#[test]
fn test_pow_difficulty_validation() {
    // Test pow_difficulty too low
    let mut config = BackditConfig::default();
    config.network.pow_difficulty = 5;
    let result = config.validate();
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("pow_difficulty"));

    // Test pow_difficulty too high
    config.network.pow_difficulty = 30;
    let result = config.validate();
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("pow_difficulty"));

    // Test valid pow_difficulty
    config.network.pow_difficulty = 16;
    assert!(config.validate().is_ok());
}

#[test]
fn test_port_validation() {
    // Test privileged port
    let mut config = BackditConfig::default();
    config.network.port = 80;
    let result = config.validate();
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("port"));

    // Test port exactly at boundary
    config.network.port = 1024;
    let result = config.validate();
    assert!(result.is_err());

    // Test valid port
    config.network.port = 9010;
    assert!(config.validate().is_ok());
}

#[test]
fn test_bootstrap_pool_bps_config_and_env_override() {
    let temp = tempfile::tempdir().unwrap();
    let config_path = temp.path().join("config.toml");
    let mut config = BackditConfig::default();
    config.storage.data_dir = temp.path().join("data");
    config.storage.chunks_dir = temp.path().join("chunks");
    assert_eq!(config.storage.bootstrap_pool_basis_points, 500);

    // Configurable up to 5000 bps (50%)
    config.storage.bootstrap_pool_basis_points = 2500;
    let normalized = config.normalized_for(&config_path).unwrap();
    assert_eq!(normalized.storage.bootstrap_pool_basis_points, 2500);

    // Exceeding 5000 bps fails validation
    config.storage.bootstrap_pool_basis_points = 5001;
    assert!(config.normalized_for(&config_path).is_err());
}

#[test]
fn test_environment_variable_overrides() {
    let temp = tempfile::tempdir().unwrap();
    let config_path = temp.path().join("config.toml");
    let mut config = BackditConfig::default();
    config.storage.data_dir = temp.path().join("data");
    config.storage.chunks_dir = temp.path().join("chunks");

    let env_1 = std::collections::HashMap::from([
        ("BACKDIT_P2P_PORT", "19055"),
        (
            "BACKDIT_BOOTSTRAP_PEERS",
            "/ip4/127.0.0.1/tcp/9010/p2p/12D3KooW..., /ip4/127.0.0.1/udp/9010/quic-v1/p2p/12D3KooW...",
        ),
        (
            "BACKDIT_EXTERNAL_ADDRESSES",
            "/ip4/140.238.1.1/tcp/19055, /ip4/140.238.1.1/udp/19055/quic-v1",
        ),
        ("BACKDIT_STORAGE_MAX_BYTES", "12884901888"), // 12 GiB
    ]);

    let normalized = config
        .normalized_for_env(&config_path, |k| env_1.get(k).map(|v| (*v).to_string()))
        .unwrap();
    assert_eq!(normalized.network.port, 19055);
    assert_eq!(normalized.network.bootnodes.len(), 2);
    assert_eq!(
        normalized.network.bootnodes[0],
        "/ip4/127.0.0.1/tcp/9010/p2p/12D3KooW..."
    );
    assert_eq!(
        normalized.network.bootnodes[1],
        "/ip4/127.0.0.1/udp/9010/quic-v1/p2p/12D3KooW..."
    );
    assert_eq!(normalized.network.external_addresses.len(), 2);
    assert_eq!(
        normalized.network.external_addresses[0],
        "/ip4/140.238.1.1/tcp/19055"
    );
    assert_eq!(
        normalized.network.external_addresses[1],
        "/ip4/140.238.1.1/udp/19055/quic-v1"
    );
    assert_eq!(normalized.storage.max_capacity_gb, 12);

    let env_2 = std::collections::HashMap::from([
        ("BACKDIT_DEFAULT_STRIPE_MIB", "32"),
        ("BACKDIT_STORAGE_BOOTSTRAP_RECLAIM_THRESHOLD_BPS", "9000"),
        ("BACKDIT_STORAGE_BOOTSTRAP_RECLAIM_TARGET_BPS", "7500"),
        ("BACKDIT_STORAGE_BOOTSTRAP_RECLAIM_IDLE_DAYS", "21"),
    ]);
    let normalized2 = config
        .normalized_for_env(&config_path, |k| env_2.get(k).map(|v| (*v).to_string()))
        .unwrap();
    assert_eq!(normalized2.storage.default_stripe_mib, 32);
    assert_eq!(normalized2.storage.bootstrap_reclaim_threshold_bps, 9000);
    assert_eq!(normalized2.storage.bootstrap_reclaim_target_bps, 7500);
    assert_eq!(normalized2.storage.bootstrap_reclaim_idle_days, 21);
}

#[test]
fn test_soft_connection_watermarks_for_profiles() {
    let desktop = NetworkConfig::default();
    assert_eq!(desktop.effective_soft_discovery_cap(), 48);
    assert_eq!(desktop.effective_soft_incoming_watermark(), 72);
    assert_eq!(desktop.effective_soft_outgoing_watermark(), 72);
    assert_eq!(desktop.effective_soft_total_watermark(), 144);

    let bootstrap = NetworkConfig {
        profile: NetworkProfile::Bootstrap,
        ..NetworkConfig::default()
    };
    assert_eq!(bootstrap.effective_soft_discovery_cap(), 128);
    assert_eq!(bootstrap.effective_soft_incoming_watermark(), 768);
    assert_eq!(bootstrap.effective_soft_outgoing_watermark(), 192);
    assert_eq!(bootstrap.effective_soft_total_watermark(), 960);
}

#[test]
fn test_ipv6_upnp_relay_profile_defaults_and_env_overrides() {
    let temp = tempfile::tempdir().unwrap();
    let config_path = temp.path().join("config.toml");

    let desktop = NetworkConfig::default();
    assert!(desktop.enable_ipv6);
    assert!(desktop.effective_enable_upnp());
    assert!(!desktop.effective_enable_relay_server());

    let bootstrap = NetworkConfig {
        profile: NetworkProfile::Bootstrap,
        ..NetworkConfig::default()
    };
    assert!(bootstrap.enable_ipv6);
    assert!(!bootstrap.effective_enable_upnp());
    assert!(bootstrap.effective_enable_relay_server());

    let seed = NetworkConfig {
        profile: NetworkProfile::Seed,
        ..NetworkConfig::default()
    };
    assert!(seed.enable_ipv6);
    assert!(!seed.effective_enable_upnp());
    assert!(seed.effective_enable_relay_server());

    // Switching profile to bootstrap via env cleanly flips UPnP off & relay on even if initialized as Desktop.
    let mut base = BackditConfig::default();
    base.storage.data_dir = temp.path().join("data");
    base.storage.chunks_dir = temp.path().join("chunks");
    let env_bootstrap = std::collections::HashMap::from([("BACKDIT_NODE_PROFILE", "bootstrap")]);
    let boot_cfg = base
        .normalized_for_env(&config_path, |k| {
            env_bootstrap.get(k).map(|v| (*v).to_string())
        })
        .unwrap();
    assert!(!boot_cfg.network.effective_enable_upnp());
    assert!(boot_cfg.network.effective_enable_relay_server());

    // Explicit boolean overrides take precedence over profile defaults.
    let env_override = std::collections::HashMap::from([
        ("BACKDIT_NODE_PROFILE", "bootstrap"),
        ("BACKDIT_ENABLE_IPV6", "false"),
        ("BACKDIT_ENABLE_UPNP", "true"),
        ("BACKDIT_ENABLE_RELAY_SERVER", "false"),
        ("BACKDIT_ALLOW_LOCAL_PEERS", "true"),
    ]);
    let overridden = base
        .normalized_for_env(&config_path, |k| {
            env_override.get(k).map(|v| (*v).to_string())
        })
        .unwrap();
    assert!(!overridden.network.enable_ipv6);
    assert!(overridden.network.effective_enable_upnp());
    assert!(!overridden.network.effective_enable_relay_server());
    assert_eq!(overridden.network.allow_local_peers, Some(true));

    let bad_env = std::collections::HashMap::from([("BACKDIT_ENABLE_IPV6", "maybe")]);
    assert!(
        base.normalized_for_env(&config_path, |k| bad_env.get(k).map(|v| (*v).to_string()))
            .is_err()
    );
}

#[test]
fn trusted_accounts_config_validation_is_keyed_by_account_id_and_separate_from_friends() {
    let mut cfg = BackditConfig::default();
    assert!(cfg.economy.trusted_accounts.is_empty());

    let mut seed = [7u8; 32];
    let sk = libp2p::identity::ed25519::SecretKey::try_from_bytes(&mut seed).unwrap();
    let kp = libp2p::identity::ed25519::Keypair::from(sk);
    let acct = crate::account::AccountId::from_public_key(kp.public().to_bytes()).unwrap();

    // Valid trusted account entry passes validation and separates friends (PeerId) from quotas.
    cfg.network
        .friends
        .push(libp2p::PeerId::random().to_string());
    cfg.economy.trusted_accounts.push(TrustedAccountQuota {
        account_id: acct.to_string(),
        label: "Offsite NAS".to_string(),
        max_hosted_gb: 250,
        gc_exempt: true,
    });
    assert!(cfg.validate().is_ok());

    // Invalid hex AccountId fails validation.
    let mut bad_hex = cfg.clone();
    bad_hex.economy.trusted_accounts[0].account_id = "not-a-hex-account-id".to_string();
    assert!(bad_hex.validate().is_err());

    // Zero max_hosted_gb fails validation.
    let mut zero_quota = cfg.clone();
    zero_quota.economy.trusted_accounts[0].max_hosted_gb = 0;
    assert!(zero_quota.validate().is_err());

    // Duplicate canonical AccountId fails validation.
    let mut dup = cfg;
    dup.economy.trusted_accounts.push(TrustedAccountQuota {
        account_id: acct.to_string().to_uppercase(),
        label: "Dup".to_string(),
        max_hosted_gb: 10,
        gc_exempt: false,
    });
    assert!(dup.validate().is_err());
}

#[test]
fn legacy_512mib_bootstrap_triple_migrates_while_custom_overrides_stay_intact() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("config.toml");

    // Exact legacy v0.1.3-v0.1.18 triple migrates to 64 MiB / 50% / 30%.
    let mut legacy = BackditConfig::default();
    legacy.storage.max_bootstrap_debt_bytes = 512 * 1024 * 1024;
    legacy.storage.bootstrap_reclaim_threshold_bps = 8500;
    legacy.storage.bootstrap_reclaim_target_bps = 7000;
    let migrated = legacy.normalized_for_env(&cfg_path, |_| None).unwrap();
    assert_eq!(
        migrated.storage.max_bootstrap_debt_bytes,
        crate::metadata::MAX_BOOTSTRAP_DEBT_BYTES
    );
    assert_eq!(migrated.storage.bootstrap_reclaim_threshold_bps, 5000);
    assert_eq!(migrated.storage.bootstrap_reclaim_target_bps, 3000);

    // Custom operator override (e.g. 512 MiB with custom 90% threshold) is preserved.
    let mut custom = BackditConfig::default();
    custom.storage.max_bootstrap_debt_bytes = 512 * 1024 * 1024;
    custom.storage.bootstrap_reclaim_threshold_bps = 9000;
    custom.storage.bootstrap_reclaim_target_bps = 7000;
    let preserved = custom.normalized_for_env(&cfg_path, |_| None).unwrap();
    assert_eq!(
        preserved.storage.max_bootstrap_debt_bytes,
        512 * 1024 * 1024
    );
    assert_eq!(preserved.storage.bootstrap_reclaim_threshold_bps, 9000);
}

#[test]
fn env_locked_fields_matches_normalized_for_env_overrides() {
    use super::env::env_locked_fields_with;
    let locked_quota = env_locked_fields_with(|k| {
        matches!(
            k,
            "BACKDIT_OFFERED_STORAGE_GB" | "BACKDIT_MONTHLY_TRANSFER_CAP_GIB"
        )
        .then(|| "50".to_string())
    });
    assert!(locked_quota.contains(&"max_capacity_gb".to_string()));
    assert!(locked_quota.contains(&"offered_storage_gb".to_string()));
    assert!(locked_quota.contains(&"max_monthly_transfer_gib".to_string()));

    // Unread env vars must not be reported as locked.
    let unread = env_locked_fields_with(|k| {
        matches!(
            k,
            "BACKDIT_NETWORK_MODE" | "BACKDIT_ALLOW_DEGRADED_BACKUPS" | "BACKDIT_LOG_LEVEL"
        )
        .then(|| "true".to_string())
    });
    assert!(unread.is_empty(), "unexpected env locks: {unread:?}");
}

#[test]
fn empty_whitespace_env_vars_do_not_mask_fallbacks_and_malformed_numbers_fail_validation() {
    let temp = tempfile::tempdir().unwrap();
    let config_path = temp.path().join("config.toml");
    let mut base = BackditConfig::default();
    base.storage.data_dir = temp.path().join("data");
    base.storage.chunks_dir = temp.path().join("chunks");

    // Empty primary vars must fall back cleanly, whitespace optional vars must be treated as unset,
    // and whitespace-padded numeric env vars must parse cleanly.
    let env_ok = std::collections::HashMap::from([
        ("BACKDIT_BOOTSTRAP_PEERS", "   "),
        (
            "BACKDIT_BOOTNODES",
            "/ip4/127.0.0.1/tcp/9010/p2p/12D3KooWabc",
        ),
        ("BACKDIT_STORAGE_MAX_CAPACITY_GB", ""),
        ("BACKDIT_OFFERED_STORAGE_GB", " 42 "),
        ("BACKDIT_API_PORT", " 9123 "),
        ("BACKDIT_NODE_PROFILE", "  "),
        ("BACKDIT_ENABLE_IPV6", ""),
    ]);
    let normalized = base
        .clone()
        .normalized_for_env(&config_path, |k| env_ok.get(k).map(|v| (*v).to_string()))
        .unwrap();
    assert_eq!(
        normalized.network.bootnodes,
        vec!["/ip4/127.0.0.1/tcp/9010/p2p/12D3KooWabc"]
    );
    assert_eq!(normalized.storage.max_capacity_gb, 42);
    assert_eq!(normalized.storage.offered_storage_gb, Some(42));
    assert_eq!(normalized.network.api_port, 9123);

    // Malformed numeric env var must return ConfigError::ValidationError (not silently ignore).
    let env_bad = std::collections::HashMap::from([("BACKDIT_API_PORT", "not-a-port")]);
    let err = base
        .normalized_for_env(&config_path, |k| env_bad.get(k).map(|v| (*v).to_string()))
        .unwrap_err();
    assert!(
        matches!(err, ConfigError::ValidationError(_)),
        "expected ValidationError, got {err:?}"
    );
}
