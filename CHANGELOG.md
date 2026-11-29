# Changelog

All notable changes to Backdit are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and Backdit targets [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
