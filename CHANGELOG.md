# Changelog

All notable changes to Backdit are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and Backdit targets [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.20] - 2026-12-07

### Compatibility
- **No schema or wire breaking changes:** `METADATA_SCHEMA_VERSION = 5`, `/backdit/1.2.0`, `/backdit/placement-stream/1.2.0`, and the `261`-byte `RecoveryCapsuleHeader` are unchanged. Nodes upgrading from `v0.1.19` do **not** need to wipe `metadata.redb`.

### Fixed
- **Overwrite durability & transfer cancellation (`AUD-038`):** Prepared durable `JournalKind::Delete` entries for superseded `V1` placements and purged stale `V1` repair jobs atomically inside `finish_backup_with_pack_returning_superseded` (without marking `file_id` in `TABLE_BACKUP_DELETIONS` so `V2` stays repairable and `reap_pending_deletes` guarantees `V1` cleanup across crashes); cleaned up staged `V2` overwrite intents when cancelling `Failed` transfers and propagated Phase 1 retirement errors; and re-checked `latest.status == Completed` after acquiring `upload_driver` to prevent deleting concurrently completed uploads.
- **Sentinel offline-ban loop, bandwidth concurrency & NAT edge cases (`AUD-042`, `AUD-046`, `AUD-047`):** Skipped permanently non-repairable files (uncommitted uploads, deleting files, non-live packs) in `queue_repairs_for_banned_peer` so `offline_repairs_queued` settles without 10-minute `PeerBanned` incident loops; synchronized `TransferVolumeTracker` rollover/flush snapshots and `TokenBucketRateLimiter::update_rate` burst/rate updates; tracked UPnP mappings in `NatHysteresis` and demoted on `ExpiredExternalAddr` when no direct external addresses remain; and required 2 distinct servers before evicting a confirmed address in `on_v2_probe_failure`.
- **CLI, autostart/service escaping, env-lock parity & Docker hygiene (`AUD-040`, `AUD-041`, `AUD-043`, `AUD-044`, `AUD-049`):** Hardened Linux systemd `ExecStart=`, Freedesktop `.desktop` double-layer escaping, and Windows `CommandLineToArgvW` trailing-backslash/quote escaping while preserving CLI `--config-dir` in autostart entries; fixed chunked HTTP `usize::MAX - 1` overflow, mid-UTF-8 slicing, unbounded reads, and bare `HTTP/1.1 200` status lines by routing CLI clients through `local_client::parse_response`; unconditionally cleared `BACKDIT_MNEMONIC` before `exec backdit daemon` in `docker/entrypoint.sh`; rejected env-locked edits with `409 Conflict` in `POST /api/v1/config` and normalized empty/whitespace/malformed numeric env vars consistently; tightened `open_browser` loopback authority validation against `@` userinfo bypasses and aligned `tray.rs` to `rundll32.exe`.
- **Embedded Web UI & docs sync (`AUD-039`, `AUD-044` UI, `AUD-045`, `AUD-048`):** Mirrored active local transfers in refs in `TransferContext.tsx` so completed/failed history preserves filename, true size, `started_at`, destination, and stage label; disabled and badged env-locked Storage Quota controls in `GeneralSettingsTab.tsx`; rendered successful peer-ban confirmations in a neutral status banner instead of the red error banner in `Nodes.tsx`; and cleared remaining stale schema-version / `v0.1.18` doc references across `backdit/` and `backdit-site/`.

## [0.1.19] - 2026-12-07

### Breaking (Pre-Launch Alpha Schema Update)
- **`METADATA_SCHEMA_VERSION = 5` (`HostedPlacementRecord::evicted_at`):** Added `evicted_at: u64` to `HostedPlacementRecord` so the 90-day `RemoteError::Evicted` tombstone retention window is measured from eviction time rather than original `receipt.stored_at`. Wire protocols (`/backdit/1.2.0`, `/backdit/placement-stream/1.2.0`) and the `261`-byte `RecoveryCapsuleHeader` remain unchanged. Pre-launch test nodes upgrading from `v0.1.18` should stop Backdit and wipe `metadata.redb` (preserving `identity.bundle` and `config.toml`).

### Fixed
- **Post-restore Recovery Capsule protection (`AUD-019`):** `hydrate_recovery_capsule_with_segments` now preserves `published_root: Some(root.clone())`, `cleanup_pending_recovery_retirements_with_pool` refuses to retire segments if `published_root.is_none() && last_published_sequence > 0`, and `publish_recovery_capsule_internal` publishes fresh Base segments whenever `active_segments` is empty — preventing post-restore Sentinel maintenance or a failed publish from deleting live remote Recovery Capsule shards.
- **Bandwidth calendar rollover & cap deadlock (`AUD-020`, `AUD-032`):** Fixed corrupted Hinnant Gregorian constants in `unix_to_utc_year_month` (eliminating late-February `u32` underflow), wired UTC midnight/month rollover into `is_transfer_admissible` / `BandwidthManager` / `ResourceScheduler` (guarded against backward clock steps), reserved concurrent token debt in `TokenBucketRateLimiter::acquire` so parallel shard transfers stay within `1x` configured rate, and refilled elapsed tokens in `update_rate`.
- **Networking, NAT & Sentinel reliability (`AUD-021`, `AUD-022`, `AUD-023`, `AUD-032`):** Excluded `/p2p-circuit` addresses when tagging inbound direct-only placement streams during DCUtR upgrades; switched `BootnodeDialer::run_fallbacks` to `PeerCondition::Disconnected` so 3s TCP fallback can race an in-flight 5s QUIC dial; prevented AutoNAT v2 failures on unconfirmed candidates from demoting confirmed single-family `Public` nodes and wired UPnP promotion into the `PUBLIC` transition hook; triggered `drop_stale_relay_and_failover` on relay disconnect; preserved post-audit `Suspect` schedules on large Tenured hosts and advanced draining-peer schedules; returned actual failure counts in `queue_repairs_for_banned_peer`; and increased vendored `libp2p-stream` inbound channel capacity from `0` to bounded `64`.
- **Overwrite lifecycle, resume integrity, packed repair & capsule quota (`AUD-024`, `AUD-030`, `AUD-031`):** Staged in-progress overwrite intents separately by `(file_id, file_version_id)` so failed/paused/cancelled overwrites leave `V1` intact and successful overwrites retire superseded `V1` placements (rejecting packed targets); detected same-sequence capsule equivocation regardless of `created_at`; checked `modified_unix_nanos` on `resume_upload`; clamped `advance_batch` timestamps against backward NTP steps; resolved packed members via `get_storage_manifest` in `repair_file`/`audit_file`; and checked net quota growth in `HostedObjectStore::store_capsule`.
- **Starter bootstrap debt defaults & quota/env-lock parity (`AUD-025`, `AUD-026`, `AUD-027`):** Derived `init.rs` starter debt settings from canonical `StorageConfig` defaults (`64 MiB` / `50%` / `30%`) with automatic migration of the exact legacy `(512 MiB, 8500, 7000)` triple; updated `POST /api/v1/config/quota` to update/clear `offered_storage_gb` and reject env-locked edits; reconciled `env_locked_fields()` 1-to-1 with `normalized_for_env()`; and supported zero-storage `BACKDIT_NODE_PROFILE=bootstrap` (`--quota-gb 0`) recovery in CLI and Docker.
- **CLI, OS integration, Docker & Release CI (`AUD-028`, `AUD-029`, `AUD-033`, `AUD-034`):** Validated 64-hex launch codes with timeouts and switched Windows browser launch to `rundll32.exe` (removing `cmd /C start`); fixed HTTP error/chunked handling in `backdit status` and `backdit recovery checkpoint`; refused overwrite upfront in `backdit init` wizard; added RAII cleanup guard + unique temp dir for `InitApi` `/api/v1/recover/discover`; added `LimitMEMLOCK=256M` + `--config-dir` to Linux `service install`, XML/XDG escaping + `--config-dir` to `autostart.rs`, dynamic `BACKDIT_API_PORT` `HEALTHCHECK` and `"$@"` passthrough in Docker; and unpinned Bullseye `jq`, restricted `:latest` to stable tags, unified `workflow_dispatch` archive names, and added version-parity + native binary smoke gates to `release.yml`.
- **Embedded Web UI & Documentation (`AUD-025` UI, `AUD-035`, `AUD-036`):** Updated remaining `512 MiB` UI tooltips to `64 MiB`; kept `Lock / Sign Out` visible in Simple Mode and gated Container Mode strictly on `config?.is_container`; added Local Restore overwrite toggle; improved `InitWizard` autostart error surfacing & `StartupDiagnostics` handoff retry budget; fixed `Nodes` account-ID search, expired hard-ban filtering/badges, dead `client` filter, and Ban confirmation; fixed `Dashboard` IPv6-only label, `Metrics` logical bytes label, Light Theme contrast in `NetworkSettingsTab`, invalid-token copy, `<select>` focus ring, and `TransferContext`/`ErrorsProvider` state/StrictMode persistence; synced all docs and `backdit-site` to `v0.1.19`.

## [0.1.18] - 2026-12-07

### Breaking (Pre-Launch Alpha Format Update)
- **`METADATA_SCHEMA_VERSION = 4` & `261`-byte `RecoveryCapsuleHeader`:** Adding `prev_sequence: u64` and `prev_capsule_hash: [u8; 32]` to `RecoveryCapsuleHeader` (`221 -> 261` bytes) and `last_published_capsule_hash` to `LocalRecoveryState` bumps `METADATA_SCHEMA_VERSION` from `3` to `4` so older databases fail fast cleanly. Pre-launch test nodes upgrading from `v0.1.17` should stop Backdit and wipe `metadata.redb` and `chunks/hosted/capsules/*.capsule` (preserving `identity.bundle` and `config.toml`).

### Added
- **Offline IP-to-ASN diversity (`<= 2` shards per ASN) (`src/network/asn.rs`, `scripts/build-ip2asn.py`, `data/ip2asn.bin.zst`, `THIRD_PARTY_NOTICES.txt`, `src/controller/distribution/selection.rs`, `src/controller/repair/execute.rs`):**
  - Embedded a `1.26 MiB` Zstd-compressed binary IPv4+IPv6 prefix-to-ASN table compiled from `iptoasn.com`'s PDDL / public-domain snapshot (`405,962` IPv4 + `94,375` IPv6 ranges; `asn == 0` stripped; zero build-time or runtime network calls; optional `<config_dir>/ip2asn.bin.zst` override).
  - Enforces `MAX_SHARDS_PER_ASN = 2` in strict `Open` mode across both fresh uploads and repairs (with dual-stack multi-ASN tracking and `initial_asn_counts` for surviving shard holders), while acting as a soft diversity preference in `DegradedAlpha` overflow mode so multi-region cloud seed fleets remain fully usable.
- **Cryptographic `prev_sequence` + `prev_capsule_hash` Recovery Capsule chaining (`src/recovery/capsule/mod.rs`, `src/recovery/checkpoint.rs`, `src/recovery/engine/publish.rs`, `src/recovery/engine/restore.rs`, `src/metadata/capsule_ops/hydrate.rs`):**
  - Unified `RecoveryCapsuleHeader::canonical_hash()` (`SHA-256("backdit/recovery-capsule-hash/v1\0" || header.encode())`) across both `prev_capsule_hash` chaining and offline `backdit recovery checkpoint`.
  - Restoring with `--checkpoint` now rejects genesis resets (`seq > checkpoint.sequence && prev_sequence == 0`) and detects single-step forks (`prev_sequence == checkpoint.sequence && prev_capsule_hash != checkpoint.capsule_hash`), and `restore_clean_machine` persists the restored canonical header digest into `LocalRecoveryState` for seamless post-restore chain continuity.

### Changed
- **Adaptive 1-year target LRA audit scheduling (`src/metadata/types/reputation.rs`, `src/sentinel/audits.rs`):**
  - `Tenured` hosts now adaptively scale per-cycle audit intensity (`ceil(active_shards / 730).clamp(3, 24)`, preserving headroom below `PeerRpcRateLimiter`'s `30`-burst limit) and shorten the interval proportionally above `~3.7 TB` down to a `2h` (`7_200s`) floor, wired into both the Sentinel due-check and `set_peer_next_audit_due`.

## [0.1.17] - 2026-12-07

### Added
- **Offline anti-rollback Recovery Checkpoints (`src/recovery/checkpoint.rs`, `src/recovery/engine/restore.rs`, `src/cli/recovery_cmd.rs`, `src/api/file_handlers/mod.rs`):**
  - Added `backdit recovery checkpoint` (supporting `--data-dir`, `--json`, and automatic delegation to `GET /api/v1/recovery/checkpoint` while the daemon is running) outputting `bkdt-ckpt-v1:<account_id_16_hex>:<sequence>:<sha256_root_body_hash>` with zero `metadata.redb` schema change.
  - Added `--checkpoint <STRING>` and `--min-sequence <u64>` to `backdit recovery restore`, validating account prefix upfront and failing closed on rollback (`discovered_seq < effective_floor`) or same-sequence equivocation (`discovered_seq == checkpoint.sequence` with mismatched root-body hash) unless `--allow-stale-capsule` is explicitly passed.
- **Explicit CGNAT vs. IPv6-reachable diagnostics (`src/api/types/mod.rs`, `src/api/misc_handlers/mod.rs`, `src/cli/status_cmd.rs`, `web/src/components/NatStatusBadge.tsx`, `web/src/components/Dashboard.tsx`):**
  - Classifies inbound reachability strictly from confirmed, globally routable, non-`/p2p-circuit` external addresses into `Probing / Detecting` (preventing Day-1 startup false alarms while AutoNAT finishes), `Direct (IPv4 + IPv6)`, `Direct (IPv4)`, `Direct (IPv6-only)`, and `Relayed / CGNAT (Unreachable Inbound)` with explicit `0 MiB` starter-credit remediation guidance.

### Changed
- **Strict `<= 1` public `/24`/`/48` subnet diversity preference on upload & repair (`src/controller/distribution/selection.rs`, `src/controller/repair/execute.rs`):**
  - Upload and repair candidate selection now strictly exhaust unused public `/24` and `/48` subnets (`count == 0`, accounting for surviving shard holders during repair) before overflowing to `MAX_SHARDS_PER_PUBLIC_SUBNET = 2`.
- **Least-Recently-Audited (LRA) + 1 random Sentinel audit sweep (`src/sentinel/audits.rs`, `src/sentinel/mod.rs`):**
  - Replaced pure random-with-replacement reservoir sampling with an in-memory LRA (`intensity - 1` oldest-audited placements, ties broken randomly) + `1` uniformly random placement sweep, pruned each cycle to active committed placements with zero extra disk IOPS, bandwidth, or schema changes.
- **Least-Available-First (LAF) scheduling in `friends_only` mode (`src/controller/distribution/selection.rs`):**
  - Strictly in `NetworkMode::FriendsOnly` (unchanged in `Open`), friends with `>= 14` rolling availability samples are ordered ascending by `rolling_availability` so intermittent online friends receive shards first while high-uptime friends remain available later.
- **Documentation & threat-model accuracy (`docs/THREAT_MODEL.md`, `docs/QUICKSTART.md`, `backdit-site`):**
  - Clarified `identity.bundle` persisted derived-key trust boundary, documented Zero-WAN repair impact of deleting staged archives, documented offline recovery checkpoints, fixed Tenured audit intensity (`3` shards), `/backdit/placement-stream/1.2.0`, and `80%`-uptime elastic taper docs.

## [0.1.16] - 2026-12-07

### Fixed
- **Upstream `libp2p-relay` `Either::on_behaviour_event` panic (`src/network/support_behaviours.rs`):**
  - `GatedRelayServer::on_swarm_event` no longer forwards `/p2p-circuit` `ExternalAddrConfirmed` / `ExternalAddrExpired` events to the inner relay server (preventing a `PRIVATE` node's circuit address from flipping `Status::Disable -> Status::Enable` and violating Circuit Relay v2's no-nested-relay invariant).
  - `GatedRelayServerHandler::on_behaviour_event` now explicitly matches `(inner, event)` `Either` variants and drops mismatched `SetStatus` events sent by upstream `libp2p-relay` 0.22 to relayed connections (`Either::Right(dummy::ConnectionHandler)`), eliminating the `libp2p-swarm-0.48.0/src/handler/either.rs:110` worker panic.
- **Infinite 5-second redundant auxiliary connection prune loop (`src/network/headroom.rs`, `src/network/builder/setup.rs`, `src/network/builder/event_loop.rs`):**
  - `ConnectionHeadroom` now tracks `closing_conns` so once `prune_headroom` calls `swarm.close_connection(conn_id)`, that `ConnectionId` is marked closing immediately (or evicted via `on_closed` if `close_connection` returns `false`) and is never re-pruned every 5 seconds.
  - `select_redundant_connections` now protects direct connections to peers holding an active Circuit Relay v2 reservation (`relay_peers`) from being pruned while still allowing superseded relayed connections to be dropped.
- **Degraded `< 14`-host immediate upload capacity estimate (`src/api/misc_handlers/mod.rs`):**
  - Fixed `compute_immediate_upload_estimate_with` returning `~0 B` whenever `eligible_hosts < 14` on `allow_degraded_open_mesh` / `allow_degraded_backups` networks; degraded meshes now sum available host shard capacities across the wrapping host pool instead of dividing by `14 - k`.
- **Upload wave-barrier stepping on unproven hosts (`src/controller/upload/distribute.rs`):**
  - Replaced the synchronous 4-shard `join_all` wave barrier in `distribute_shards` with a sliding concurrency window (`FuturesUnordered`, max 4 concurrent shards) so new shard uploads start immediately as slots free up rather than stalling behind serialized `UPLOAD_FULL_VERIFY_GATE` read-backs, while preserving batched `redb` placement commits.
- **Steady-state networking log hygiene (`src/network/events/handlers.rs`):**
  - Demoted high-frequency periodic Identify/PoW refreshes, raw provenance JSON, DCUtR ephemeral candidate republishes, and routine AutoNAT inbound/non-dial-back probe messages from `debug!` to `trace!`, keeping high-signal NAT/relay/provenance/audit transitions cleanly visible.

## [0.1.15] - 2026-12-06

### Fixed
- **False `14 → 13` `DegradedAlpha` degradation & infinite diversity-rebalance loop (`src/sentinel/maintenance.rs`, `src/sentinel/audits.rs`, `src/controller/repair/execute.rs`, `src/controller/repair/mod.rs`):**
  - `run_open_mesh_diversity_rebalance` now excludes `zero_storage_peers`, `relayed_only_peers`, and `bootstrap_only_peers` (and checks for at least one connected storage peer not already holding the stripe) so zero-storage bootnodes never trigger endless rebalance jobs on `< 14`-host alpha meshes.
  - `reconcile_verified_file_health_with_db` and `repair_stripe_inner` no longer clamp a verified `14/14` `DegradedAlpha` stripe down to `13/14 Degraded` while an opportunistic diversity-rebalance job is active, and completing an `AlreadyHealthy` repair claim (or manual `POST /api/v1/files/:id/repair` with 0 regenerated shards) immediately invalidates and re-reconciles file durability.
- **Eliminated 10–20s Stripe 0 `0%` upload stall (`src/controller/distribution/selection.rs`):**
  - Probes live connected peers **before** disconnected `on_demand_partners`, fails fast on unreachable partner dials (no longer discarding `connect_placement_peer` errors into a 60s `Hello` probe), applies tight per-probe timeouts (`5s` dial / `6s` Hello), caps supplementary Kademlia walks to `2–3s`, and caps speculative disconnected-partner probing when live hosts are already available.
- **NAT `PRIVATE -> PUBLIC` relay cleanup, `ExternalAddrConfirmed` log dedup, & AutoNAT `DirectDialBackoff` exemption (`src/network/builder/setup.rs`, `src/network/builder/event_loop.rs`, `src/network/events/handlers.rs`, `src/network/events/commands.rs`, `src/network/events/mod.rs`):**
  - Promoting `PRIVATE -> PUBLIC` now actively drops relay client listeners, evicts stale `/p2p-circuit` external addresses, and pushes updated Identify.
  - Deduplicated `swarm.add_external_address` and `ExternalAddrConfirmed` `INFO` logging so unchanged 2-minute AutoNAT probe confirmations log at `debug!` instead of spamming `INFO`.
  - AutoNAT server `InboundProbeEvent::Request` clears existing `DirectDialBackoff` on the requesting peer and its probed addresses, and inbound AutoNAT dial-back errors are exempt from recording `DirectDialBackoff` strikes so re-opening a firewall port re-confirms `PUBLIC` immediately.
- **Deduplicated Windows startup `Logs written to:` banner (`src/main.rs`):** Transient zero-arg Windows launcher processes log the banner at `debug!` instead of emitting a duplicate `INFO` line alongside the detached daemon.

### Changed
- **True single-pass multi-TB streaming uploads & domain-separated stripe root hash (`src/vault/mod.rs`, `src/metadata/placement.rs`, `src/metadata/tables.rs`, `src/metadata/backup_ops.rs`, `src/controller/upload/mod.rs`, `src/controller/download.rs`, `src/packs.rs`):**
  - Removed the upfront `O(file_size)` `hash_source` full-file pre-pass on fresh uploads and `resume_upload`, replacing it with an `O(1)` `SourceFingerprint` (`size` + `modified_unix_nanos` + 128 KiB head/tail `boundary_hash`) so `InProgress` transfers appear immediately on millisecond 1 even for multi-TB files.
  - Replaced the linear full-file SHA-256 with a domain-separated root hash (`backdit/file-stripe-root/v1\0 || file_size || stripe_count || stripe_hashes...`) computed on `PlacementCpu` as each stripe commits (`TABLE_BACKUP_STRIPE_HASHES`), finalized into `BackupIntent`/`TransferProgress`/`FileManifest` on completion, resumed in `O(1)` via direct seek to `chunks_completed`, and verified identically on `backdit get`.
- **Eliminated 4 redundant outbound per-shard SHA-256 passes (`src/controller/placements/mod.rs`, `src/network/protocol/client/mod.rs`, `src/network/protocol/wire/messages.rs`, `src/network/protocol/wire/codec.rs`):** Outbound shards are now hashed once in parallel inside `vault::process_chunk` (with `debug_assert_eq!` checks in debug/test builds), while preserving full inbound receiver-side cryptographic verification untouched.

## [0.1.14] - 2026-12-06

### Added
- **Live sub-stripe streaming upload progress (`src/controller/upload/progress.rs`, `src/network/protocol/wire/codec.rs`, `src/api/transfer_handlers.rs`):** Keeps `metadata.redb` checkpoints strictly per 64 MB stripe while tracking concurrent RS(8+6) shard wire writes (`64 KiB` chunks, throttled at `256 KiB` / `250ms`) in an in-memory `StripeProgressTracker` overlay merged into `/api/v1/transfers`. Scales `1.75x` RS wire bytes back to monotonic plaintext source-file bytes in `[committed_bytes, min(committed_bytes + stripe_plaintext_bytes, file_size)]` so Web UI and CLI `backdit put` progress, speed, and ETA update smoothly from the first second without regressing or inflating across shard failover retries.
- **Per-peer dual-key direct-dial exponential backoff (`DirectDialBackoff` in `src/network/relay_addr.rs`, `src/network/builder/event_loop.rs`, `src/network/builder/setup.rs`):** After 2 consecutive direct dial failures against departed/offline peers, backs off `30s -> 2m -> 10m -> 30m` (+ jitter) across both `PeerId` and normalized direct `Multiaddr` keys (enforced in `PlacementRoutes` and `DialPolicyGuardTransport`). Clearing a peer on connection or new global Identify addresses clears both keys, and configured bootnode peers and literal/resolved direct addresses are permanently exempt.

### Fixed
- **Accurate `dial_fail` telemetry, quieter guard skips, & self-relay filtering (`src/network/events/commands.rs`, `src/network/relay_addr.rs`, `src/network/events/handlers.rs`, `src/network/placement_routes/mod.rs`):** Pure local `TransportError::MultiaddrNotSupported` policy skips and benign `DialError::DialPeerConditionFalse` races no longer increment `dial_fail` and log at `trace!`. Filtered `/p2p/<local_peer_id>/p2p-circuit/...` self-relay circuits out of Kademlia, `PlacementRoutes`, and `DialPolicy::should_block_dial`, and pre-filtered blocked candidate addresses before `swarm.dial` to stop sub-second dial bursts.
- **Stop caching non-advertised / hole-punched NAT UDP endpoints (`src/network/placement_routes/mod.rs`):** `ConnectionEstablished` no longer caches global direct endpoints (`:1056`, `50.64.38.216:9010`, etc.) into `PlacementRoutes` unless the peer explicitly advertised that global direct address in its Identify `listen_addrs`; DCUtR pinholes on `PRIVATE` peers stay ephemeral for the live connection only.
- **Prune dropped direct & relay circuit addresses on Identify updates (`src/network/events/mod.rs`, `src/network/events/handlers.rs`, `src/network/placement_routes/mod.rs`):** Tracks per-peer global direct and `/p2p-circuit` addresses across Identify updates and calls `kademlia.remove_address` plus `PlacementRoutes` pruning whenever a peer drops an old public IP (`PUBLIC -> PRIVATE`) or old relay circuit.
- **`CircuitDialBackoff` escalation & inbound-circuit reset (`src/network/placement_routes/mod.rs`, `src/network/builder/event_loop.rs`):** Relayed connections and non-global LAN/unchanged Identify exchanges no longer reset `CircuitDialBackoff` (`had_new_direct` strictly compares incoming global direct addresses against the peer's previously seen global direct set), and relayed connections that close on the 60s relay limit without a direct upgrade now record a backoff strike so escalation progresses cleanly (`5m -> 15m -> 60m`).

### Changed
- **Pre-alpha documentation sync:** Updated version headers across `Cargo.toml`, `web/package.json`, `CITATION.cff`, `README.md`, `docs/`, and `backdit-site` to `v0.1.14`, documenting live sub-stripe upload progress and early-alpha `allow_degraded_open_mesh` behavior.

## [0.1.13] - 2026-12-06

### Fixed
- **Dynamic `GatedRelayServer` handler on pre-existing connections (`src/network/support_behaviours.rs`, `src/network/builder/event_loop.rs`):** Replaced the static `ToggleConnectionHandler(None)` lock-in with a dynamic `GatedRelayServerHandler` sharing an `Arc<AtomicBool>` flag. Connections established before `PUBLIC` promotion now dynamically negotiate `/libp2p/circuit/relay/0.2.0/hop` without reconnecting (eliminating `Connect(Unsupported)` on pre-existing connections) and trigger an immediate Identify push so connected peers discover `/hop` support.
- **Active community relay failover on `PUBLIC -> PRIVATE` demotion (`src/network/support_behaviours.rs`, `src/network/builder/setup.rs`, `src/network/builder/event_loop.rs`):** When a community relay demotes `PUBLIC -> PRIVATE`, `GatedRelayServer` actively tears down connections holding active client reservations and pushes updated Identify without `/hop`. NAT'd clients immediately remove stale `/p2p-circuit` listeners and external circuit addresses on `ListenerClosed`, `ListenerError`, or an Identify update dropping `/hop`, and immediately call `try_reserve_relay(...)` to acquire a healthy replacement relay within seconds.
- **Circuit relay storm prevention, half-open IP-family re-probing, & `:1024` ephemeral NAT port blocking (`src/network/ip_family.rs`, `src/network/relay_addr.rs`, `src/network/address_hygiene.rs`, `src/network/placement_routes/mod.rs`, `src/metadata/reliable_peers.rs`):**
  - Failed outbound `/p2p-circuit/p2p/<target>` dials (`ResourceLimitExceeded`, `Unsupported`, `ReservationRefused`, `NoReservation`, `ResponseFromBehaviourCanceled`) now engage per-target `CircuitDialBackoff` plus a 60s per-relay cooldown on `ResourceLimitExceeded` enforced in `DialPolicyGuardTransport`.
  - `DialPolicy::is_cross_family_incompatible()` now evaluates live **effective** routable families (`is_effectively_routable`), immediately blocking cross-family `/p2p-circuit` dials when a host dynamically suppresses IPv4 (e.g. IPv6-only hosts with RFC1918 IPv4).
  - Replaced full unsuppression in `IpFamilyGate` with a **half-open single-probe** mechanism (`try_admit_dial`) that admits at most 1 probe dial after the suppression timer expires and re-suppresses immediately on failure (lifting suppression only on direct global success).
  - Blocked global ephemeral NAT UDP ports (`:1024` and `>= 32768`, excluding loopback/private test ports) across `FilteredIdentify`, Kademlia ingestion, `PlacementRoutes`, `RelayDirectory`, and persistent `reliable_peers` caches.
- **AutoNAT v1 server-validated demotion (`src/network/events/handlers.rs`, `src/network/builder/swarm.rs`):** `NatHysteresis` now only counts explicit dial-back failures (`OutboundProbeError::Response(ResponseError::DialError)` in v1 or AutoNAT v2 dial-back failures from confirmed servers) toward `PUBLIC -> PRIVATE` demotion—never `OutboundRequest(Io(UnexpectedEof))`, `UnsupportedProtocols`, `ConnectionClosed`, or `NoServer`. Set `use_connected: false` on AutoNAT v1 and dynamically register only bootnodes and confirmed `PUBLIC` peers advertising `/hop` + `/autonat/1.0.0` so AutoNAT never probes `PRIVATE` NAT'd peers.
- **Hygiene cleanups (`src/network/support_behaviours.rs`, `src/network/events/mod.rs`, `src/network/ip_family.rs`):**
  - Normalized `ToSwarm::ExternalAddrConfirmed` in `FilteredAutoNatV1` and `FilteredAutoNatV2Client` by stripping trailing `/p2p/<local_peer_id>` before Swarm stores it.
  - Filtered and deduplicated `Advertising relay circuit address` logs to 1 canonical literal-IP address per `(relay, locally_routable_family)`, suppressing unroutable families and `/dns/` duplicates.
  - Excluded `TransportError::MultiaddrNotSupported` from `classify_dial_error` and skipped `record_failure` on statically unroutable families so `IpFamilyGate` never logs spurious soft-suppression warnings on unroutable IPv6.

### Changed
- **Documentation sync:** Updated version headers, dynamic community relay handler gating, active relay failover, half-open IP-family re-probing, AutoNAT server-validated demotion, and `backdit-site` sync to `v0.1.13`.

## [0.1.12] - 2026-12-05

### Added
- **Dynamic community Circuit Relay v2 server (`GatedRelayServer` in `src/network/support_behaviours.rs`):** Non-bootnode `Desktop` nodes now start with relay serving disabled while `Unknown`/`PRIVATE`, automatically enable signaling-only Circuit Relay v2 (`60s / 128 KiB`) and advertise `/libp2p/circuit/relay/0.2.0/hop` once AutoNAT confirms `PUBLIC` reachability, and disable relay serving again if demoted to `PRIVATE` — enabling NAT'd nodes to migrate off `boot1`/`boot2` onto public community nodes.
- **Transport-level `DialPolicyGuardTransport` (`src/network/ip_family.rs`, `src/network/relay_addr.rs`):** Enforces shared `DialPolicy` (`CircuitDialBackoff` `5m -> 15m -> 60m` + cross-family incompatibility) at the outer transport boundary across all Swarm dials (closing the Kademlia `ToSwarm::Dial` bypass) while keeping `listen_on` relay reservations untouched.
- **Single-source-of-truth `NetworkConfig::allows_degraded_hosts()` (`src/config/network.rs`):** Consolidates `< 14`-peer degraded-host wrapping parity across uploads, recovery capsule publishing, sentinel republishing, daemon auto-recovery (`src/cli/node.rs`), and CLI `backdit recovery restore`.

### Changed
- **DNS-underneath `IpFamilyGuardTransport` layering (`src/network/builder/swarm.rs`):** Reordered the Swarm transport stack to `DialPolicyGuardTransport(OrTransport(RelayClientTransport, DnsTransport(IpFamilyGuardTransport(OrTransport(QuicTransport, TcpTransport)))))` so dual-stack `/dns/` resolution filters unroutable `A`/`AAAA` records in 0ms before touching OS sockets, eliminating `Os { code: 10051 / 101, NetworkUnreachable }` when dialing dual-stack bootnode DNS names on single-stack hosts.
- **Kademlia circuit-address hygiene (`src/network/events/handlers.rs`):** Updates `DialPolicy` on `Identify::Received` before Kademlia admission and skips adding `/p2p-circuit` addresses into Kademlia for peers in DCUtR backoff or marked cross-family incompatible.
- **Greenfield cleanup:** Collapsed duplicate wrapper overloads (`RecoveryRootBody::validate`, `unseal_root_capsule`, `restore_clean_machine`, `pause_message_for_error`) into single canonical signatures, removed the pass-through `FilteredAutoNatV2Server` wrapper, and made `TransferInfo.has_retained_source` a required `bool` / `boolean` (removing `#[serde(default)]` and optional TypeScript fallback shims).
- **Documentation sync:** Updated version headers, transport composition order, community relay serving on `PUBLIC` desktop nodes, and `backdit-site` sync to `v0.1.12`.

## [0.1.11] - 2026-12-05

### Added
- **Linux UDP socket buffer startup advisory (`src/cli/node.rs`):** On Linux daemon startup, reads `/proc/sys/net/core/rmem_max` and `/proc/sys/net/core/wmem_max` (ignoring read errors) and logs a single concise tuning hint (`sudo sysctl -w net.core.rmem_max=7500000 net.core.wmem_max=7500000`) whenever either buffer is below `2.5 MB`.
- **Proactive bootnode-to-community relay migration (`src/network/builder/setup.rs`, `event_loop.rs`):** Private nodes holding a Circuit Relay v2 reservation on a bootnode now reserve on discovered healthy, publicly reachable non-bootnode relay peers first, and drop the bootnode reservation once `ReservationReqAccepted` confirms the community relay active (keeping bootnodes strictly for bootstrap/fallback).
- **CLI `--allow-degraded-hosts` option on `backdit recovery restore` (`src/cli/recovery_cmd.rs`):** Inherits the active `< 14`-peer switch (`BACKDIT_ALLOW_DEGRADED_OPEN_MESH` / `BACKDIT_ALLOW_DEGRADED_BACKUPS`) automatically on clean machines and can be explicitly overridden (`--allow-degraded-hosts true|false`).

### Changed
- **Central IP-family dial enforcement (`src/network/ip_family.rs`, `src/network/builder/swarm.rs`):** Wrapped the Swarm transport in `IpFamilyGuardTransport` so **every** internal libp2p behaviour (Kademlia, DCUtR, Identify, AutoNAT, cached reconnects, and `recovery restore`) rejects unroutable IP-family dials before touching a socket; also filters unroutable addresses before `PlacementRoutes` caching and reliable-peer persistence.
- **Byte-based transfer progress (`src/metadata/types/transfers.rs`, `web/src/context/TransferContext.tsx`):** `TransferProgress::percent_complete()` and `eta_seconds()` now compute progress from `bytes_transferred / file_size` (clamped `0..=100`, handling 0-byte files cleanly) so multi-stripe transfers report true byte progress (e.g. `64.0 MB / 75.4 MB` = `84.9%` instead of `50.0%`).
- **Documentation sync:** Updated version headers, Linux QUIC UDP buffer tuning (`7500000`), small-swarm vs. full-swarm disaster recovery behavior, bootnode relay migration, and active `PUBLIC -> PRIVATE` AutoNAT re-probing across `README.md`, `CITATION.cff`, `docs/ARCHITECTURE.md`, `docs/BOOTNODE_HOSTING.md`, `docs/QUICKSTART.md`, `docs/TESTING.md`, and `docs/THREAT_MODEL.md` to `v0.1.11`.

### Fixed
- **Disaster Recovery capsule switch parity, atomic DB creation, and duplicate DHT query (`src/recovery/segment/mod.rs`, `engine/publish.rs`, `engine/restore.rs`, `src/cli/recovery_cmd.rs`):**
  - Gated `RecoveryRootBody::validate_with_options` / `unseal_root_capsule_with_options` on the exact same `allow_degraded_hosts` switch as the publisher while preserving strict 14-distinct-`AccountId` enforcement when the switch is OFF.
  - Added round-robin healthy-host failover in `store_segment_erasure_coded_staged` when `allow_degraded_hosts` is enabled so `< 14`-peer recovery publishes no longer fail with `6/14..12/14 hosts` on a single peer rejection.
  - Hydrated `backdit recovery restore` into a temporary staging DB (`metadata.redb.restore-*.tmp`) and atomically moved it into `metadata.redb` only on success, cleaning up temp files on error so failed restores never leave a partial `metadata.redb`.
  - Eliminated the duplicate back-to-back DHT provider query pass in `run_restore`.
- **Direct-only placement race aborting uploads (`vendor/libp2p-stream/src/behaviour.rs`, `src/controller/upload/distribute.rs`, `src/controller/repair/execute.rs`):**
  - Fast-failed `libp2p-stream` outbound opens when a peer holds only a relayed `/p2p-circuit` connection (without interfering with in-flight direct dials).
  - Classified `NetworkError::Protocol(_)` (`Peer does not support placement stream protocol`) and `NetworkError::PeerUnreachable(_)` as per-peer retryable failover errors in upload and repair coordinators, excluding the failed peer for the current stripe and retrying on a replacement host instead of aborting the upload.
- **60-second DCUtR reconnect loop and `boot2` `ResourceLimitExceeded` (`src/network/relay_addr.rs`, `src/network/placement_routes/mod.rs`, `src/network/builder/event_loop.rs`):**
  - Closed non-upgradeable relayed connections promptly on DCUtR failure when no direct connection exists.
  - Added per-peer exponential circuit-dial backoff (`5m -> 15m -> 60m` with jitter, reset on direct connect, new direct addresses, or local NAT/IP-family change) and skipped cross-family `/p2p-circuit` dials (e.g., IPv4-only ↔ IPv6-only).
- **Ephemeral NAT UDP port pollution (`src/network/support_behaviours.rs`, `src/network/events/handlers.rs`):** Scoped `FilteredIdentify` to the configured listen port and bounded `CandidateInjector::push_ephemeral` to the latest 2 recent UDP endpoints (NAT nodes only) so ephemeral NAT ports never pollute Identify external addresses or peer caches.
- **Unresponsive `PUBLIC -> PRIVATE` AutoNAT demotion (`src/network/builder/swarm.rs`, `event_loop.rs`, `src/network/events/mod.rs`, `handlers.rs`):** Lowered AutoNAT v1 `refresh_interval` from 15m to 120s, added 150s periodic `PUBLIC` re-probing of confirmed external addresses, fixed `NatHysteresis` single-family demotion to clear stale `confirmed` entries and evict unreachable direct external addresses from the Swarm, and wired all AutoNAT v1/v2 demotion paths to downgrade Kademlia to `Client` (`partial`) and acquire a relay reservation immediately.
- **Misleading CLI & Web UI pause/failure messages (`src/controller/upload/mod.rs`, `src/api/local_client.rs`, `src/cli/daemon_delegate.rs`, `web/src/components/TransferProgress.tsx`):** Propagated the daemon's real pause reason through `TransferState::Paused { reason }` to CLI `backdit put` and the Web UI transfers panel, preserved underlying error details instead of a generic fallback, and added `has_retained_source` so local-path direct backups never display the contradictory `"resume requires the original source"` message.
- **Duplicate relay circuit logs & confirmed external addresses (`src/network/address_hygiene.rs`, `src/network/events/mod.rs`, `commands.rs`, `handlers.rs`):** Deduplicated `Advertising relay circuit address` info logs per `(relay_peer, ip_family)` across initial reservation and hourly renewals, and stripped trailing `/p2p/<local_peer_id>` from confirmed external addresses before tracking/advertising.

## [0.1.10] - 2026-12-05

### Changed
- **Signaling-only Circuit Relay v2 + Direct-Only Data Enforcement:**
  - Tightened Circuit Relay v2 server caps (`src/config/network.rs`, `src/network/builder/mod.rs`) to strictly signaling-only limits: `RELAY_MAX_CIRCUIT_BYTES = 128 KiB` (down from `64 MiB`) and `RELAY_MAX_CIRCUIT_DURATION_SECS = 60s` (down from `900s`), while keeping `RELAY_RESERVATION_DURATION_SECS = 3600s`.
  - Enforced direct-only data for all Backdit storage protocols (`Store`, `Get`, `Audit`, `StoreCapsule`, `GetCapsule`, `GetCapsuleHeader`) across 4 layers: `libp2p_stream::Behaviour::new_direct_only()` (never selects or accepts `/p2p-circuit` connections), Swarm `NetworkCommand::Placement` dispatch (3s DCUtR upgrade grace window before rejecting relayed-only peers), `HostService` defense-in-depth rejection on `SubnetPrefix::Relayed`, and candidate host selection (`NetworkHandle::relayed_only_peers()`).
  - Updated `try_reserve_relay` (`src/network/builder/setup.rs`) to prefer discovered non-bootnode public hop-capable peers for relay reservations, falling back to bootnodes only for initial signaling.
- **Documentation sync:** Updated version headers, relay caps (`128 KiB` / `60s`), `InsufficientCredit`/`QuotaExceeded` backoff TTL (`2m`), and `/healthz` examples across `README.md`, `CITATION.cff`, `docs/ARCHITECTURE.md`, `docs/BOOTNODE_HOSTING.md`, `docs/QUICKSTART.md`, `docs/TESTING.md`, and `docs/THREAT_MODEL.md` to `v0.1.10`.

### Fixed
- **Circuit address explosion (5x duplicate circuits & relay queue saturation):** Added `relay_peer_id`, `circuit_addr_rank`, and `deduplicate_circuit_addrs` (`src/network/relay_addr.rs`) plus `FilteredIdentify` (`src/network/support_behaviours.rs`) so nodes advertise and dial at most **1 canonical `/p2p-circuit` address per relay** (preferring literal-IP QUIC in a locally reachable IP family), and deduplicated concurrent outbound `/p2p-circuit` dials per target peer (`PeerCondition::DisconnectedAndNotDialing`).
- **False `PUBLIC` / `DHT: full` promotion on NAT'd nodes, hybrid circuit multiaddrs, AutoNAT v2 timeouts, and AutoNAT v1 `UnexpectedEof`:**
  - Added `FilteredIdentify`, `FilteredAutoNatV1` (strictly filtering `/p2p-circuit`, bare `/p2p/<id>`, ephemeral ports, and capping v1 candidates at 6 to stay within `libp2p-autonat`'s 1024-byte `DialRequest` frame limit), `FilteredAutoNatV2Client`, and `FilteredAutoNatV2Server` (disabled on `Desktop` nodes without explicit external addresses).
  - Restricted `CandidateInjector` to direct UDP/QUIC `observed_addr`s only, and hardened `NatHysteresis` so `/p2p-circuit`, ephemeral Cone-NAT ports, and empty-family confirmations never promote to `PUBLIC` and persistent direct failures demote cleanly to `PRIVATE`.
- **`IpFamilyGate` false soft-suppression on dual-stack NAT nodes:** Tracked active direct connections (`note_connection_opened` / `note_connection_closed`) and recent dial success (`15 min` grace) per IP family in `src/network/ip_family.rs`, and deduplicated soft dial errors per family per `OutgoingConnectionError` so timeouts against firewalled NAT peers never suppress a working IP family.
- **Upload peer-eligibility misclassification (`Insufficient peers: need 1, have 0`) & error diagnostics:** Fixed degraded-mode credit checks (`src/controller/upload/distribute.rs`) to compare against `required = 1` rather than `TOTAL_SHARDS` (14), reduced `INSUFFICIENT_CREDIT_TTL_SECS` and `QUOTA_EXCEEDED_TTL_SECS` from `15m` to `2m`, cleared stale peer role/pool/tier flags on disconnect in `BuildHashState::remove_peer`, and added structured rejection breakdown diagnostics (`relayed-only`, `insufficient credit/bootstrap`, `quota/zero-storage`, `cooldown/unidentified`) in logs and Web UI pause messages.
- **Delegated `backdit get` file ownership/permissions:** Updated `DaemonClient::get_file` (`src/api/local_client.rs`) to stream `GET /api/v1/files/{id}/download` directly into `<output>` from the CLI process itself (inheriting the invoking user's UID/GID and normal umask instead of daemon-owned `0600`).

## [0.1.9] - 2026-12-03

### Fixed
- **CLI `Database already open. Cannot acquire lock.` while the daemon runs:** `backdit put`, `get`, `repair`, and `file delete` no longer open the metadata database or start a second network runtime unless `--direct` is passed (now also accepted by `get`, `repair`, and `file delete`). Without it they delegate to the running daemon's local HTTP API (`upload-local`, `download-local`, `repair`, `DELETE files/{id}`) using the API token, and follow the queued transfer to completion. With no reachable daemon they fail with a hint to run `backdit daemon` or use `--direct`; `--direct` and `recovery export` now map the lock error to an actionable message.
- **Circuit Relay v2 client reservations & IPv4/IPv6 family gating:**
  - Fixed Circuit Relay v2 reservation addresses (`src/network/relay_addr.rs`) to include the relay's dialable transport multiaddr (`/ip4|ip6/.../p2p/<relay>/p2p-circuit`) instead of bare `/p2p/<relay>/p2p-circuit` (which `libp2p::relay::client` rejected with `MissingRelayAddr`), and added relay/NAT utility behaviours (`src/network/support_behaviours.rs`) and transport test coverage.
  - Added `IpFamilyGate` (`src/network/ip_family.rs`) to detect local global IPv4/IPv6 routability and dynamically filter unreachable global address families on dial sites, avoiding 5s QUIC/DNS timeouts on IPv4-only or IPv6-only hosts while preserving LAN/RFC1918/ULA and `/p2p-circuit` routes.
- **Linux release binary compatibility (`glibc <= 2.31`) & stripping:**
  - Moved Linux `x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu` release builds in `.github/workflows/release.yml` onto `buildpack-deps:bullseye` (Debian 11, **glibc 2.31**) so prebuilt Linux binaries run on Debian 11/12/13, Ubuntu 20.04/22.04/24.04+, and RHEL/Rocky/Alma 9+ without `GLIBC_2.38`/`2.39` errors.
  - Added `[profile.release] strip = "symbols"` in `Cargo.toml` so release binaries are stripped and smaller while dev/test builds remain unstripped.
  - Added a post-build CI verification gate in `.github/workflows/release.yml` that fails if any `GLIBC_*` requirement exceeds `2.31`, verifies `file` reports `stripped`, and logs uncompressed and `.tar.gz` sizes.
- **CI test reliability (`placement_routing_tests`):** Updated `wait_observed_route` in `src/network/placement_routing_tests.rs` to wait for `Identify` + PoW + Kademlia insertion (`NetworkHandle::is_pow_verified`) in addition to `ConnectionEstablished`, eliminating the stale-hint Kademlia race on loaded CI runners.

### Changed
- **P2P clock-skew tolerance (`60s -> 120s`):** Raised `MAX_FUTURE_SKEW` / `CHALLENGE_MAX_FUTURE_SKEW` / cached discovery challenge tolerance from `60s` to `120s` (symmetric ±2 minutes with `REQUEST_TTL`) across `src/network/protocol/wire/mod.rs`, `src/storage/sealing.rs`, and `src/network/protocol/client/mod.rs`.
- **Documentation sync:** Updated version headers, `/healthz` examples, and Linux `glibc 2.31+` compatibility notes across `README.md`, `CITATION.cff`, `docs/ARCHITECTURE.md`, `docs/BOOTNODE_HOSTING.md`, `docs/QUICKSTART.md`, `docs/TESTING.md`, and `docs/THREAT_MODEL.md` to `v0.1.9`.

## [0.1.8] - 2026-12-02

### Fixed
- **P2P clock-skew resilience (`Placement authentication failed`):** Fixed a zero-skew check in `sealing::answer_challenge` (`expected.now < challenge.issued_at`) and `discovery_challenge_is_fresh` that rejected uploads whenever a remote host's clock was even 1 second ahead of the client, and raised `MAX_FUTURE_SKEW` from `30s` to `60s` across `PacketAuth::verify`, `sealing::answer_challenge`, and cached discovery challenges to tolerate normal desktop NTP drift while preserving nonce and session replay protection.
- **AutoNAT `Public -> Private` demotion & `KeepAliveTimeout` churn:** Added redundant per-peer connection pruning (`ConnectionHeadroom::select_redundant_connections`, `30s` coexistence grace, preferring the oldest direct connection over superseded `/p2p-circuit` relays and skipping peers with active placement flights) so AutoNAT dial-back sockets cannot accumulate toward `max_established_per_peer`. Raised `DEFAULT_MAX_ESTABLISHED_PER_PEER` (`4 -> 8`), set `identify` refresh interval to `240s` (`< 300s` idle timeout) to keep primary peer connections steady without reconnect churn, switched sibling TCP/QUIC reachability verification to `autonat.probe_address`, and promoted `Public`-state AutoNAT probe errors to `WARN`.
- **Placement auth observability:** Added actionable `WARN`-level diagnostics to `PacketAuth::verify`, `Response::verify_for`, `recheck_auth`, `answer_challenge`, and `Request::signed`, and surfaced host `Hello` `RemoteError` rejections directly in `PlacementClientPool` instead of masking them as generic authentication failures.

### Changed
- **Opt-in login autostart default:** `InitWizard` now defaults the first-run login autostart toggle to unchecked (unless already enabled on the system) rather than pre-checking it on supported platforms.
- **Desktop tray & Web UI brand icon polish:** Simplified the Windows system tray icon (`src/tray.rs`) to a high-contrast 2x2 inner shard mosaic on a steel-blue gradient shield for crisp 16x16/32x32 legibility on both light and dark taskbars, and removed the hardcoded dark backing rectangle in `BrandMark.tsx` so light and dark Web UI themes render clean transparent cutouts.
- **Cleaner connection logs:** Auxiliary per-peer socket closes (`num_established > 0`) now log at `DEBUG`, reserving `INFO "Peer disconnected"` for full peer disconnects (`num_established == 0`).
- **Documentation sync:** Updated version headers and `/healthz` examples across `README.md`, `docs/ARCHITECTURE.md`, `docs/BOOTNODE_HOSTING.md`, `docs/QUICKSTART.md`, `docs/TESTING.md`, and `docs/THREAT_MODEL.md` to `v0.1.8`.

## [0.1.7] - 2026-12-01

### Added
- **CLI stale-capsule recovery opt-in (`--allow-stale-capsule`):** Added `--allow-stale-capsule` (default `false`) to `backdit recover restore` for explicit user-confirmed hydration of an older capsule when the newest replicas are permanently unreachable, plus CLI equivocation warnings on discovery.
- **Web UI capsule equivocation warning:** Exposed `equivocation_detected` on `DiscoverRecoveryResponse` (`/api/v1/recovery/discover` and `/api/v1/init/discover-recovery`) and surfaced an explicit warning in `formatDiscoveredCapsuleBanner` when multiple valid signed capsules share the winning `(sequence, created_at)`.

### Changed
- **Dynamic per-host daily draining migration cap:** Replaced the flat `32` shards/day draining migration cap with `draining_migration_daily_cap(active_shards_on_host) = max(32, ceil(0.03 * active_shards_on_host))` so large backups (`> 12.8 GiB` on a single partner) always migrate politely faster than a legitimate host's `2%/day` forced-trim rate while still capping small-shard churn at `32/day`.
- **Documentation sync:** Updated version headers and `/healthz` examples across `docs/ARCHITECTURE.md`, `docs/BOOTNODE_HOSTING.md`, `docs/QUICKSTART.md`, `docs/TESTING.md`, and `docs/THREAT_MODEL.md` to `v0.1.7`.

## [0.1.6] - 2026-12-01

### Breaking (Pre-Launch Alpha Schema, Wire & Crypto Format Bump)
- **`redb` metadata schema bumped (`METADATA_SCHEMA_VERSION = 2 -> 3`):** Added `draining_cooldown_until`, `draining_migrations_today`, and `last_draining_migration_day` to `PeerStats`, plus `source_hash: [u8; 32]` on `SegmentPlacementRef`. Opening an older `v0.1.5` (`schema 2`) database fails fast with an actionable `v0.1.6` alpha-reset error.
- **Wire protocol bumped (`1.1.0 -> 1.2.0`):** Bumped Kademlia/Identify `PROTOCOL_ID` to `"/backdit/1.2.0"`, Identify `AGENT_VERSION_PREFIX` to `"backdit/1.2.0"`, and `PlacementStreams` `STREAM_PROTOCOL` to `"/backdit/placement-stream/1.2.0"`.
- **`RecoveryCapsuleHeader` expanded (`188 -> 221` bytes):** Bound `subtype: u8` (`CAPSULE_SUBTYPE_MONOLITHIC = 0`, `CAPSULE_SUBTYPE_ROOT = 1`) and `locator: [u8; 32]` directly into the fixed binary header, Ed25519 signing transcript, and AEAD AAD.
- **Per-object vault stripe subkeys & explicit AEAD AAD (`StripeContext`):** Replaced raw account-wide `file_root` / empty AAD stripe encryption with per-object/per-version HKDF-SHA256 subkeys (`backdit/vault-stripe-key/v1`) and explicit XChaCha20-Poly1305 AAD (`backdit/vault-stripe-aad/v1\0 || owner_account_id || object_id || version_id || chunk_index`) across normal uploads, `PackData`, full & HTTP `Range` downloads, Zero-WAN local-source repair, and 8-of-14 P2P repair.
- **Canonical binary certificate hashing:** Added `DeviceCertificate::canonical_hash()` (`SHA256(signing_bytes() || signature)`) and replaced `serde_json::to_vec` certificate hashing in `StorageReceipt` and `PacketAuth`.

### Security
- **Eliminated capsule segment store-time poisoning & silent repair corruption amplification:**
  - Pinned unsealed per-shard `source_hash: [u8; 32]` in `SegmentPlacementRef` and enforced `Sha256(unsealed) == expected_source_hash` in `PlacementClient::get_recovered`.
  - Always run full `client.get_verified` (HPKE unseal + `source_hash`) on Recovery Capsule segment shard uploads and repairs.
  - `recover_single_segment` and `repair_degraded_capsule_segments` now discard poisoned shards, penalize the host (`FullFetchFail` + prepaid credit slash), and continue fetching from remaining hosts instead of aborting at the first 8 responses.
  - `repair_degraded_capsule_segments` now authenticates `rs_decode_raw` output via `unseal_segment` (AEAD + `plaintext_blake3`) before re-encoding or republishing.
- **Eliminated silent capsule rollback & hardened discovery:**
  - `restore_clean_machine` now fails closed if all replicas matching the highest verified `(sequence, created_at, ciphertext_hash)` fail `GetCapsule`, and enforces the local `MetadataDb` monotonic sequence floor (`winner.sequence >= local_seq`) unless explicitly overridden via `restore_clean_machine_with_options(..., allow_stale: true)`.
  - `discover.rs` raises the provider cap to `64` (prioritizing `known_hosts`, sticky bilateral partners, reliable cached peers, and subnet-diversified DHT providers), verifies `header.locator` and `CAPSULE_SUBTYPE_ROOT`, deduplicates `confirming_hosts` by `AccountId` per exact `ciphertext_hash`, breaks ties deterministically, and surfaces `equivocation_detected` warnings.
  - `RecoveryRootBody::validate` now asserts `self.timestamp == header.created_at`.
- **Selective upload `get_verified` & elastic `FullFetch` gate:**
  - `distribute_shards` spot-checks 1 random shard per bulk stripe plus shards placed on unproven Interns (`full_fetch_audits_pass < 5`) via serialized `get_verified` (crediting `record_upload_full_verify_pass` without skewing Sentinel's audit schedule).
  - `PeerStats::elastic_multiplier` now requires `full_fetch_audits_pass >= 1` before unlocking multipliers `> 1.0x`.
- **Hardened `draining_deadline` & `ResponseOperation::Stored` receipts:**
  - Validated `draining_deadline` within `[now - 5m, now + 8d]` (`classify_draining_deadline`), suppressed `+1` reputation score rewards on draining audit responses, added a `24h` placement cooldown (`is_draining_cooldown`), and capped client-side draining migrations at `32`/host/day (`record_draining_notice`).
  - `ResponseOperation::Stored` now enforces `receipt.stored_at >= now.saturating_sub(REQUEST_TTL)` and `receipt.host_device_peer_id == actual_peer` (while `ResponseOperation::Found` continues to accept historical receipts across host device rotation).

### Added
- **Dual QUIC + TCP external address advertisement:** Prioritized `/udp/<port>/quic-v1` ahead of `/tcp/<port>` during AutoNAT port-forward probing and added `sibling_transport_addr` so confirming either transport advertises both QUIC and TCP (IPv4 and IPv6), allowing peers to race both in parallel and prefer 1-RTT QUIC automatically.

### Fixed
- **Recovery Capsule publishing under degraded alpha/private modes:** Added `allow_degraded_hosts` to `RecoveryPublishConfig` and enabled it when `allow_degraded_open_mesh` (Open mode) or `allow_degraded_backups` (Friends-Only mode) is active, wrapping recovery segment shards round-robin across `< 14` available hosts instead of failing with `Insufficient storage credit or eligible hosts for recovery metadata (1/14 hosts)`.

## [0.1.5] - 2026-12-01

### Fixed
- **AutoNAT with `/dns/` bootnodes:** Explicitly register routable bootnodes via `autonat.add_server(peer_id, Some(addr))` on startup because `libp2p-autonat`'s `is_global_ip()` rejects `/dns/...` connection endpoints under `use_connected`, which previously prevented AutoNAT from sending dial-back probes when connected only to DNS bootnodes.
- **Immediate external & relay address propagation:** Enabled `.with_push_listen_addr_updates(true)` on `identify::Config` so newly confirmed public external addresses and `/p2p-circuit` relay reservations are pushed to bootnodes and connected peers immediately instead of waiting for Identify's 5-minute periodic refresh.
- **Faster CGNAT/small-swarm convergence:** Tuned `autonat::Config` to `confidence_max: 2` and `throttle_server_period: 30s` (so NATted nodes behind dual bootnodes confirm `private` and reserve a relay in ~10s instead of ~100s+) and capped `KAD_RECOVERY_MAX_BACKOFF` at `300s` (5m instead of 30m) so small alpha swarms discover newly joined peers promptly.

## [0.1.4] - 2026-12-01

### Added
- **Zero-config AutoNAT port-forward probing:** When Identify reports a globally routable `observed_addr` with a randomized router source port (common on OPNsense, pfSense, and similar firewalls without Static Port), Backdit automatically synthesizes `/ip4/<observed_ip>/tcp/<port>` and `/ip4/<observed_ip>/udp/<port>/quic-v1` (or IPv6 equivalents) and submits them to `autonat.probe_address(...)` (immediate from bootnodes/trusted peers, 2-peer quorum from arbitrary open-mesh peers, bounded at 8 candidates) with a faster 5s initial AutoNAT boot delay.
- **Cross-version bootnode update notifications:** Extracts `crate_version` from bootnode Identify provenance (`backdit/*`) before rejecting incompatible wire-protocol prefixes so `v0.1.4+` clients still surface the "new version available" banner when bootnodes upgrade across future breaking protocol bumps.

### Fixed
- **CI test isolation:** Isolated `real_node_shutdown_cancels_delays_releases_ports_and_reopens_metadata` from `DEFAULT_BOOTNODES` and UPnP (`allow_local_peers = Some(true)`, `enable_upnp = Some(false)`) and added a bounded UDP bind check for Quinn async endpoint teardown on Linux.
- **Docker CI smoke test:** Added `--ulimit memlock=-1:-1` and `workflow_dispatch` trigger to `.github/workflows/ci.yml`.

## [0.1.3] - 2026-12-01

### Breaking (Pre-Launch Alpha Schema & Wire Bump)
- **`redb` metadata schema bumped (`METADATA_SCHEMA_VERSION = 1 -> 2`):** Added v0.1.3 availability, eviction cooldown, and graceful draining fields directly to `PeerStats`, `BilateralAccountLedger`, and `HostedPlacementRecord`. Opening an older `v0.1.2` database now fails fast with an actionable alpha-reset error instead of a raw `postcard` decode error. Existing `config.toml` files remain compatible via `#[serde(default)]`.
- **Wire protocol bumped (`1.0.0 -> 1.1.0`):** Bumped Kademlia/Identify `PROTOCOL_ID` to `"/backdit/1.1.0"`, Identify `AGENT_VERSION_PREFIX` to `"backdit/1.1.0"` (adding coarse capacity-tier advertisement `;tier=S|M|L|XL`), and `PlacementStreams` `STREAM_PROTOCOL` to `"/backdit/placement-stream/1.1.0"` (adding `draining_deadline: Option<u64>` to `ResponseOperation::Audit`).

### Added
- **Hardened Bilateral Economy (`P7-FINAL`):**
  - **Reachability-gated `64 MiB` starter pool & strict pool isolation:** Lowered default `max_bootstrap_debt_bytes` from `512 MiB` to `64 MiB` (enforced per account and per public `/24` IPv4 or `/48` IPv6 subnet), gated unbacked starter loans on verified direct reachability, non-zero offered storage, and `!evicted_for_non_recip` (`0 MiB` for relayed-only or zero-storage peers; Recovery Capsules remain exempt within their bounded budget), and isolated `bootstrap_debt_bytes` strictly to `bytes_stored_by_peer == 0` so reciprocating partners never spill into the 5% starter pool when multipliers taper or availability dips.
  - **Audit-linked economy & rolling availability gate:** Added 30-attempt sliding audit availability tracking on `PeerStats` (transient `Unreachable` timeouts lower rolling availability without `-10`/`-25` score penalties), Intern (`< 20` passes) `-25` instant `SoftBan` on cryptographic proof failure, inbound `Store` rejection for cryptographically banned peers, offline GiB-hour prepaid credit accrual freeze, cryptographic-failure prepaid credit slash (`balance_byte_seconds < 0 -> 0`), and `evicted_for_non_recip` post-eviction cooldown until reciprocity resumes.
  - **Uptime-gated elastic surplus multiplier (`40% -> 75%` taper):** Stepped `1.0x / 1.5x / 2.5x / 3.5x` multiplier on `bytes_stored_by_peer` unlocked only when `bytes_stored_by_peer > 0`, `score >= 0`, `failed_audits == 0`, and `availability >= 0.80`, tapering linearly to `1.0x` across `40%-75%` usable host disk.
  - **Two-tier starter GC & two-phase `72h` graceful surplus draining:** Unconditional cryptographic-ban eviction; two-tier zero-reciprocity starter GC (`50% -> 30%` pressure reclaim at `30d` + unconditional `60d` expiry); and two-phase `72h` graceful draining on surplus shards above `1:1 + prepaid` triggered by `85% -> 78%` disk hysteresis OR partner rolling availability `< 0.70` (with `>= 5` probes), rate-limited to `2%/day` (min `1` shard) after `72h` or `>= 90%` disk while strictly protecting `1:1` symmetric shards, net creditors, `gc_exempt` trusted accounts, and Recovery Capsules. Sentinel migrates `Draining` shards cleanly (preferring local source + normal `Delete`) without host audit penalties.
  - **Optimistic seeding & 50/50 capacity-tier sampling:** Added bounded daily optimistic seeding (Open mode, max `2` healthy `14/14` stripes/day, preserving `13` established shards) and 50/50 same/adjacent capacity-tier + random swarm candidate mixing.
  - **Ledger telemetry in API & Web UI:** Enriched `GET /api/v1/ledgers` with `availability`, `availability_samples`, `elastic_multiplier`, `evicted_for_non_recip`, and `draining_shards` and displayed them in the Web UI Ledgers table.
- **Public Mesh Alpha Degraded Mode (`allow_degraded_open_mesh`):** Added live-reloadable `network.allow_degraded_open_mesh` (`BACKDIT_ALLOW_DEGRADED_OPEN_MESH`, default `true`), `BackupPolicy::DegradedAlpha`, round-robin shard placement when `< 14` hosts are reachable in Open mode, background diversity rebalancing (`run_open_mesh_diversity_rebalance`) with automatic promotion to `IndependentHosts` once all stripes reach 14 distinct hosts, and clean amber UI status without false repair alarms.
- **Standalone Windows static CRT & third-party notices:** Added `.cargo/config.toml` with `-C target-feature=+crt-static` for `x86_64-pc-windows-msvc` (zero `vcruntime140.dll` dependency), generated `THIRD_PARTY_NOTICES.txt` bundled into release archives and Docker images, and added `256 MiB` `memlock` ulimit to `docker-compose.yml`.

### Changed
- **Audit-based upload verification (`store_and_verify`):** Replaced 100% full-shard read-back after upload with signed `StorageReceipt` binding verification plus a single random `64 KiB` Merkle block audit challenge, eliminating 2x upload WAN amplification.
- **Bootnode DHT server lock-in & AutoNAT hysteresis:** Locked `NetworkProfile::Bootstrap` permanently to `KadMode::Server` (reporting `dht_mode = "full"` / `nat_status = "public"` with routable external addresses and skipping relay reservations), and added distinct-peer AutoNAT hysteresis (`NatHysteresis`) for Desktop/Seed nodes.
- **Friends-Only bootnode relay exemption:** Exempted explicitly configured `bootnode_peers` from `FriendsOnly` connection drops so NAT'd friends can use Circuit Relay v2 signaling and DCUtR hole punching while keeping placement streams and storage admission strictly restricted to `trusted_peers`.

### Security
- **Resolved `RUSTSEC-2026-0626` (`snow`):** Updated `snow` `0.10.0 -> 0.10.3` (with `curve25519-dalek` `5.1.0`) and `sha2` `0.11.2 -> 0.11.3` (yanked); `cargo deny check` passes with zero advisory ignores.

## [0.1.2] - 2026-11-29

### Added
- **Default public DNS bootnodes (`DEFAULT_BOOTNODES`):** Compiled `boot1.backdit.org` and `boot2.backdit.org` (dual-stack TCP + QUIC v1) into `DEFAULT_BOOTNODES` so open-network nodes connect out of the box without manual bootnode configuration.
- **Bootnode-driven Web UI update banner:** Displays a subtle, dismissible banner in the Web UI when a connected configured bootnode advertises a newer Backdit release version via Identify provenance (zero external phone-home requests), linking directly to the latest GitHub Releases page.
- **Embedded Windows executable icon & metadata:** Embedded a multi-resolution Backdit icon (`assets/backdit.ico`) and Windows file metadata into `backdit.exe` via `build.rs` (`winresource`), and included `assets/backdit.svg` for Linux desktop packaging.

### Changed
- **Docker Compose defaults (`docker-compose.yml`):** Switched the default service configuration to `image: ghcr.io/cfelicio/backdit:latest`, added explicit `mkdir`/`chown 10001:10001` host bind-mount instructions, and noted `9010/tcp` + `9010/udp` port forwarding for best P2P connectivity.

### Fixed
- **Graceful log-directory error handling & Docker preflight (`src/main.rs`, `docker/entrypoint.sh`):** Replaced panicking `tracing_appender::rolling::daily` initialization with `Builder::build`, exiting cleanly with an actionable permission error (including the `chown -R 10001:10001` command for Docker bind mounts) instead of panicking.
- **CI transport test hardening (`placement_routing_tests.rs`, `transport_sentinel_repair.rs`):** Eliminated two CI timing races in placement-routing and bitrot-audit tests.

## [0.1.1] - 2026-11-28

### Fixed
- **Dashboard peer-audit banner no longer sticks on recovered peers:** `Dashboard.tsx` now counts peer audit failures only for peers that are actively degraded (`score < 0`) or banned (`ban_reason` set), so historical lifetime audit failures on recovered peers no longer leave a permanent warning banner once all backups are healthy.

### Documentation
- **Post-wipe disaster recovery guidance (`docs/QUICKSTART.md`):** Documented clean-machine 24-word recovery and what happens to bilateral credit/hosted chunks after a full disk wipe (continuing with the existing account vs. starting a fresh account after verifying restored files).

## [0.1.0] - 2026-11-28

### Added
- **Single self-contained binary (`backdit`) with embedded Web UI:** Built-in React/Vite dashboard (`rust-embed` from `web/dist/`) served on `127.0.0.1:9011`, with `backdit daemon --open`, `backdit web`, `--no-web-ui`, `BACKDIT_DISABLE_WEB_UI`, and native OS autostart/service/tray support.
- **Direct Local-Path backup & restore (`0 B` staging):** Streaming local file and folder uploads (`POST /api/v1/files/upload-local`) and restores (`POST /api/v1/files/{id}/download-local`) with symlink/reparse-point skips, canonical path checks, and protected-directory guards (`403 Forbidden` for Backdit config/data/chunks roots).
- **Local-source zero-WAN-download stripe repair:** Local-only `TABLE_LOCAL_SOURCES` (`redb`, never published in Recovery Capsules) enables hash-verified shard regeneration directly from untouched local files, with automatic fallback to `8`-of-`14` P2P reconstruction.
- **Streaming HTTP `Range` downloads & transfer tracking:** `GET /api/v1/files/{id}/download` supports `Accept-Ranges: bytes`, `206 Partial Content`, and `416 Range Not Satisfiable` with private `0o700`/`0o600` temp staging and early cleanup guards, alongside persisted transfer tracking and resume endpoints (`/api/v1/transfers`).
- **Encrypted erasure-coded offsite storage:** `64 MiB` (configurable `16`/`32`/`64 MiB`) stripes compressed with `Zstd`, encrypted client-side with `XChaCha20-Poly1305`, and erasure-coded with Reed-Solomon `8+6` (`14` shards), plus `64 MiB` small-file packing (`packs.rs`, up to `256` members per pack).
- **Host-side RFC 9180 HPKE sealing & Merkle Proof-of-Storage audits:** Receiver-enforced HPKE sealing in locked RAM (`LockedBuffer`, with a dedicated `64 MiB` inbound payload sub-budget and chunked read idle timeouts) after Proof-of-Possession over `PlacementStreams` (`/backdit/placement-stream/1.0.0`), periodic `64 KiB`-block Merkle audits (`512 KiB/s` default budget), and urgency-scaled repair (`24h` Healthy / `30m` Watch / `5m` Urgent / `60s` Critical, `2 MiB/s` default budget).
- **Bilateral `GiB-hour` accounting & conservative GC:** Non-transferable bilateral storage-time accounting with `512 MiB` per-account bootstrap debt cap, `5%` aggregate bootstrap pool (`85% -> 70%` reclaim for idle zero-reciprocity accounts `>= 30d`), `15m` initial GC tick, `90% -> 80%` disk-pressure-only eviction valve for non-creditor partners unreachable `>= 60d`, and `HostedPlacementState::Evicted` -> `RemoteError::Evicted` neutral audit signaling.
- **Inbound per-subnet Sybil, capsule, dust & RPC rate-limit guards:** PoW and `build_hash_policy` gating on `PlacementStreams` and Kademlia, per-subnet `/24` / `/48` (`512 MiB`) and `/p2p-circuit` (`25%` of pool, `>= 512 MiB`) unbacked starter caps, `4`-account / `1%` (`32-512 MiB`) unbacked `StoreCapsule` caps, `256`-object / `64 KiB` dust ratio caps, `<= 4` per-subnet / `<= 24` relayed inbound connection limits, `<= 2` per-subnet Kademlia bucket diversity, and per-peer `Audit` (`30` burst, `5/s`) / `Get` (`64` burst, `30/s`) rate limiting.
- **Two-tier BIP-39 cold recovery:** Event-driven debounced Recovery Capsules (`24h` idle safety refresh) splitting a `<= 1 MiB` Root Index from `2 MiB` RS `8+6` catalog segments, with two-step header verification (`discover_recovery_capsule`) before clean-machine hydration.
- **Networking, serialization & observability:** `postcard` bounded binary encoding for persisted `redb` records and capsules, `serde_json` (`16 KiB` cap) `PlacementStreams` control frames, dual-stack IPv4 + IPv6 (`QUIC v1` + `TCP/Noise/Yamux`) + address hygiene (`8` hints per peer), signaling-only `libp2p` Circuit Relay v2 (`256 KiB` / `120s`), `64`-entry persistent reliable peer cache, `48` sticky bilateral partners, per-peer bilateral traffic telemetry (`pending_ledger_traffic`), operator tooltips, `/healthz`, and `/metrics/prometheus`.

### Changed
- **Clearer peer status & role labels in the Web UI:** Renamed displayed peer tier labels from `Suspect` / `Intern` / `Tenured` / `Client` to `Degraded` / `New Host` / `Trusted` / `Peer Client` while keeping internal Rust/API enum values compatible with existing persisted databases.

### Fixed
- **Release-readiness security & reliability hardening (`AUD-001` through `AUD-017`):** Stopped interactive `backdit init` from logging recovery words to `tracing` log files; gated `<TransferProvider>` polling behind authenticated initialization; fixed standalone Docker entrypoint paths/exports/secret handling; partitioned `LockedBuffer` inbound vs. local memory budgets with chunked read idle timeouts; gated `PlacementStreams` and Kademlia insertion on PoW and `build_hash_policy`; hardened `HostedObjectStore` against parent-bucket symlinks and version-byte bit-rot; fixed `Settings.tsx` 5-second quota reset, `1000 GB` cap, and missing spinbutton labels; added explicit error states in `Errors.tsx` and `Settings.tsx`; fixed `libp2p-stream` `Shared::senders` leak on connection denial; deferred capsule segment repair retirements until after root publish; fixed capsule `object_count` reconciliation drift; recorded incoming `Store`/`StoreCapsule` byte accounting before moving payloads; and made `InfoTooltip` viewport-safe.

### Architecture Scope (`v0.1.0`)
- Focused strictly on being a reliable, explicit offsite backup storage layer: live folder watching/auto-sync, built-in file versioning/soft-delete, and cross-file deduplication are intentionally omitted.
- `DEFAULT_BOOTNODES` is empty in `v0.1.0`; deployments should run in `friends_only` mode or supply explicit `bootnodes`.
