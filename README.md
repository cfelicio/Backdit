# Backdit

**Encrypted, tokenless peer-to-peer offsite backup storage layer written in Rust.**

[![CI](https://github.com/cfelicio/backdit/actions/workflows/ci.yml/badge.svg)](https://github.com/cfelicio/backdit/actions/workflows/ci.yml)
[![License: AGPL-3.0-only](https://img.shields.io/badge/license-AGPL--3.0--only-blue)](LICENSE)
[![Version: 0.1.0](https://img.shields.io/badge/version-0.1.0-green)](Cargo.toml)
[![Website: backdit.org](https://img.shields.io/badge/website-backdit.org-0ea5e9)](https://backdit.org)

**Website & Documentation:** [backdit.org](https://backdit.org)

Backdit (`v0.1.0`) is delivered as a **single self-contained binary** (`backdit`) with an **embedded React/Vite Web UI** (`http://127.0.0.1:9011`). You contribute disk space to peers and store encrypted, erasure-coded offsite backups in return, accounted bilaterally in `GiB-hours` without tokens, blockchains, or central servers.

> [!CAUTION]
> ## Early Alpha / Unaudited Software (`v0.1.0`)
>
> Backdit is **early alpha, unaudited software**. It has NOT undergone an independent cryptographic or security audit, and real-world WAN soak testing across diverse residential ISPs is still ahead.
>
> - **Do NOT use Backdit as your only backup.** Keep independent local or offsite copies of critical data.
> - **Treat on-disk and wire formats as pre-1.0:** future alpha updates may require re-uploading data.
> - **Extra defense-in-depth:** Backdit pairs naturally with already-encrypted or archive-formatted outputs from tools like Restic, Borg, Kopia, Veeam, or Proxmox `vzdump`.

---

## What Backdit Is / Is Not

### What Backdit Is
- **Encrypted P2P offsite backup storage layer:** Compresses (`Zstd`), encrypts client-side (`XChaCha20-Poly1305`), and splits files into `64 MiB` Reed-Solomon `8+6` stripes (`14` shards; any `8` recover the stripe).
- **Small-file packing:** Batches small files into `64 MiB` immutable containers (`packs.rs`, up to `256` members per pack) so large collections of small files do not overwhelm metadata or peer placement.
- **Zero-staging Direct Local-Path backups & restores:** The Web UI and CLI stream files/folders straight from and to host disk (`POST /api/v1/files/upload-local`, `POST /api/v1/files/{id}/download-local`, `backdit put`, `backdit get`) without copying multi-TB archives into a temporary staging folder, plus streaming HTTP `Range` downloads (`GET /api/v1/files/{id}/download`, `Accept-Ranges: bytes`).
- **Portable Mode & silent Windows desktop ergonomics:** When placed in a writable folder outside system install paths, Backdit automatically keeps `config/`, `logs/`, and `data/` self-contained beside the executable (`backdit.exe` double-click launches silently into the system tray with zero console window).
- **Zero-WAN-download Local-Source stripe repair:** When a backed-up file remains untouched at its original local path (`TABLE_LOCAL_SOURCES`), Backdit re-encodes missing shards locally after verifying stripe hashes, falling back to `8`-of-`14` P2P reconstruction only if the local source is missing or modified.
- **24-word BIP-39 cold recovery:** Two-tier encrypted metadata capsules (`1 MiB` Root Index + `2 MiB` erasure-coded segments) allow restoring file catalogs on a clean machine from a 24-word mnemonic.
- **Friends-only first:** Supports strict `friends_only` allowlists for private NAS circles alongside `open` DHT discovery.

### What Backdit Is Not
- **Not a live folder sync tool:** No filesystem watcher or continuous real-time sync. Backups are explicit point-in-time uploads.
- **Not a versioned deduplicating backup engine:** No built-in snapshot history, soft-delete trash, or cross-file deduplication. Uploading a file with the same ID overwrites; deleting destroys remote shards.
- **Not a raw filesystem archiver:** Backdit stores file payloads and names, NOT POSIX ACLs, extended attributes (`xattrs`), hardlinks, symlinks, or device nodes.
- **Not a snapshotter:** Does not take atomic ZFS, LVM, VSS, or database snapshots.

**Recommended workflow:** Pair Backdit with **Restic, Borg, Kopia, Veeam, or Proxmox `vzdump`**, or point it at read-only filesystem snapshots (`ZFS`, `Btrfs`, `LVM`, `VSS`), and push completed archives offsite via CLI (`backdit put`), `cron`/`systemd` timers, post-backup hooks, or Direct Local-Path Web UI backups.

---

## Quick Start

### 1. Single Binary (`backdit` + Embedded Web UI)

Download a release archive from GitHub Releases or build from source (Node `24+` and Rust `1.100.0`):

```bash
cd web && npm ci && npm run build && cd ..
cargo build --release --locked
```

Initialize and start the daemon with the embedded Web UI:

```bash
# Interactive setup (generates your 24-word BIP-39 recovery phrase)
backdit init

# Start the daemon and open http://127.0.0.1:9011 in your browser
backdit daemon --open

# Or open the browser later / run API-only without the Web UI
backdit web
backdit daemon --no-web-ui
```

> [!IMPORTANT]
> If you skip `backdit init`, `backdit daemon --open` launches the first-run setup wizard in the embedded Web UI using the one-time token in `<config_dir>/init_token`. After setup, your API token lives in `<config_dir>/api_token`.

### 2. CLI Backup & Restore Example

```bash
# Check daemon health, peer count, bilateral credit, and storage runway
backdit status

# Upload a completed backup archive offsite (add --direct / -d when daemon isn't hosting)
backdit put /mnt/backups/proxmox-vzdump-2026-11-25.tar.zst
# -> Prints File ID (UUID), e.g. 550e8400-e29b-41d4-a716-446655440000

# Restore the archive to a target path
backdit get 550e8400-e29b-41d4-a716-446655440000 /mnt/restore/archive.tar.zst

# Trigger manual repair or delete remote shards immediately
backdit repair 550e8400-e29b-41d4-a716-446655440000
backdit file delete 550e8400-e29b-41d4-a716-446655440000
```

*(Note: To list stored File IDs from the terminal, query `GET /api/v1/files` with your Bearer token or use the Web UI Files page; see [QUICKSTART.md](docs/QUICKSTART.md) for `curl` and `cron`/`vzdump` scripts.)*

### 3. Docker Compose

```bash
docker compose up -d
# Retrieve the Web UI / API login token:
docker exec backdit-node cat /data/api_token
```

See [QUICKSTART.md](docs/QUICKSTART.md) to mount a read-only `/sources:ro` volume for zero-staging Local-Path NAS backups, configure `Friends-only` private circles, and size offered quota (`2.2-2.5 TB` offered per `1 TB` backed up).

---

## Friends-Only First

Backdit's default `open` mode requires `14` cryptographically distinct host accounts per `8+6` stripe (`DEFAULT_BOOTNODES` is intentionally empty in `v0.1.0` while public bootnodes are coming online). Supply bootnode multiaddresses via `--bootnodes`, `BACKDIT_BOOTNODES`, `config.toml` (`[network].bootnodes`), or the Web UI Setup Wizard.

For reliable closed-alpha backups today, start with **`friends_only` mode** among trusted NAS nodes or friends:
- Only peers listed in `network.friends` can connect, store shards, or serve restores.
- Optionally enable `allow_degraded_backups = true` in private clusters with fewer than `14` machines (explicitly marked as degraded redundancy rather than independent-host `8+6`).

---

## Proven Locally vs. Still Unproven

Every claim below reflects tests directly present and verified in this repository (`v0.1.0`):

| Area | Proven Locally (Verified in Repo) | Still Unproven / Open Ahead |
| --- | --- | --- |
| **Core Crypto, RS `8+6`, Packing & Bounds** | `464` Rust tests (`423` lib unit, `4` bin, `34` integration, `3` doc-tests) plus `4` unit + `2` doc-tests in `vendor/libp2p-stream`, covering AEAD, RFC 9180 HPKE host sealing, `64 MiB` RS `8+6`, `packs.rs`, `postcard` pre-decode size caps (`tests/protocol_fuzzing_test.rs`), and inbound per-subnet starter/capsule/connection/Kademlia/dust/RPC guards. | Independent third-party cryptographic & code security audit; multi-subnet rented botnets / ASN diversity (`v0.2.0`). |
| **Sentinel Audits, Repair & GC** | Automated unit/transport tests verifying `PlacementStreams` Merkle block audits, `Tenured` (`3` shards) risk sampling, exponential repair backoff (`30s -> 6h`) & failover, immediate durability cache reconciliation, `24h` Healthy / `5m` Urgent repair grace, local-source zero-WAN repair + P2P fallback, and `90% -> 80%` `>= 60d` stale-partner GC eviction. | Long-duration live repair throughput and churn benchmarks on residential WANs. |
| **Two-Tier Cold Recovery** | `tests/disaster_recovery_drill_test.rs` (capsule export/hydration & crash journal reconciliation), `tests/recovery_capsule_test.rs` (stale/offline replica resolution), plus `200`-peer fanout & compaction unit tests (`src/recovery/engine/tests/`). | Multi-month live clean-machine restores across real WAN NAT peers. |
| **Bilateral Accounting & Metadata Scale** | `tests/economics_simulation_test.rs` & `src/metadata/tests/journal.rs` (`GiB-hour` symmetry, age- and overlap-bounded owner-delete severance, and bootstrap debt cap), `tests/resource_scheduling_test.rs` (rate limiters & metered mode), and `tests/scale_simulation_test.rs` (synthetic `5 TiB` metadata catalog scaling). | Real multi-TB payload end-to-end backup & restore over WAN; multi-node `14+` residential ISP / CGNAT soak testing. |
| **Web UI & API** | `44` frontend unit tests (`web/test/`) including two-step delete confirmation, path-picker helpers, settings/error state guards, and integrity alert banners, plus isolated `scripts/web-smoke.mjs` HTTP/SPA smoke test against the compiled binary (`--no-web-ui`, security headers, `/healthz`, `/metrics/prometheus`, auth). | Cross-browser E2E UI automation on large `> 100 GiB` uploads. |

---

## Documentation

- [Quickstart & Backup Workflows](docs/QUICKSTART.md): Single binary, Docker Compose, quota sizing (`2.2-2.5x`), CLI/`cron`/`vzdump` automation, Direct Local-Path transfers, and `Friends-only` setup.
- [Architecture](docs/ARCHITECTURE.md): End-to-end cryptographic pipeline, RFC 9180 HPKE host sealing, `PlacementStreams` Merkle audits, urgency-scaled & local-source repair, bilateral `GiB-hour` accounting, and two-tier cold recovery.
- [Threat Model](docs/THREAT_MODEL.md): Trust boundaries, key hierarchy, RAM-vs-disk sealing, local-path guards, rollback limits, and Threat vs. Protection matrix.
- [Bootnode Hosting](docs/BOOTNODE_HOSTING.md): Running a pure zero-storage `Bootstrap` node (`systemd`, Docker, `iptables`/`ip6tables` `/64` guards, DNS failover, and cloud provider caveats).
- [Testing & Verification](docs/TESTING.md): Exact test inventory, verification commands, and unproven WAN milestones.
- [Security Policy](SECURITY.md): Unaudited-alpha notice and private vulnerability reporting.
- [Changelog](CHANGELOG.md): `0.1.0` closed-alpha summary.

---

## License

Licensed under the **GNU Affero General Public License v3.0 only** (`AGPL-3.0-only`). See [LICENSE](LICENSE).
