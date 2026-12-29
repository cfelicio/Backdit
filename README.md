# Backdit

**Encrypted, tokenless peer-to-peer offsite backup storage layer written in Rust.**

[![CI](https://github.com/cfelicio/backdit/actions/workflows/ci.yml/badge.svg)](https://github.com/cfelicio/backdit/actions/workflows/ci.yml)
[![License: AGPL-3.0-only](https://img.shields.io/badge/license-AGPL--3.0--only-blue)](LICENSE)
[![Version: 0.1.24](https://img.shields.io/badge/version-0.1.24-green)](Cargo.toml)
[![Website: backdit.org](https://img.shields.io/badge/website-backdit.org-0ea5e9)](https://backdit.org)

<img width="3468" height="1174" alt="image" src="https://github.com/user-attachments/assets/7179172b-a745-4996-9efa-09e2eaf0ef6c" />



**Website & Documentation:** [backdit.org](https://backdit.org)

Backdit is delivered as a **single self-contained binary** with an **embedded React/Vite Web UI**. You contribute disk space to peers and store encrypted, erasure-coded offsite backups in return, accounted bilaterally in `GiB-hours` without tokens, blockchains, or central servers.

> [!CAUTION]
> ## Early Alpha / Unaudited Software (`v0.1.24`)
>
> Backdit is **early alpha, unaudited software**. It has NOT undergone an independent cryptographic or security audit, and real-world WAN soak testing across diverse residential ISPs is still ahead. Use at your own risk.
>
> - **Do NOT use Backdit as your only backup.** Keep independent local or offsite copies of your data.
> - **Treat on-disk and wire formats as pre-1.0:** future alpha updates may require re-uploading data.
> - **Extra defense-in-depth:** Backdit pairs naturally with already-encrypted or archive-formatted outputs from tools like Restic, Borg, Kopia, Veeam, etc.

---

## What Backdit Is
- **Encrypted P2P offsite backup storage layer:** Compresses (`Zstd`), encrypts client-side (`XChaCha20-Poly1305`), and splits files into `64 MiB` Reed-Solomon `8+6` stripes (`14` shards; any `8` recover the stripe).
- **Small-file packing:** Batches small files into `64 MiB` immutable containers (`packs.rs`, up to `256` members per pack) so large collections of small files do not overwhelm metadata or peer placement.
- **Zero-staging Direct Local-Path backups & restores:** The Web UI and CLI stream files/folders straight from and to host disk (`POST /api/v1/files/upload-local`, `POST /api/v1/files/{id}/download-local`, `backdit put`, `backdit get`) without copying multi-TB archives into a temporary staging folder, plus streaming HTTP `Range` downloads (`GET /api/v1/files/{id}/download`, `Accept-Ranges: bytes`).
- **Portable Mode & silent Windows desktop ergonomics:** When placed in a writable folder outside system install paths, Backdit automatically keeps `config/`, `logs/`, and `data/` self-contained beside the executable (`backdit.exe` double-click launches silently into the system tray with zero console window).
- **Zero-WAN-download Local-Source stripe repair:** When a backed-up file remains untouched at its original local path (`TABLE_LOCAL_SOURCES`), Backdit re-encodes missing shards locally after verifying stripe hashes, falling back to `8`-of-`14` P2P reconstruction only if the local source is missing or modified.
- **24-word BIP-39 cold recovery:** Two-tier encrypted metadata capsules (`1 MiB` Root Index + `2 MiB` erasure-coded segments) allow restoring file catalogs on a clean machine from a 24-word mnemonic.
- **Friends-only mode:** Supports `friends_only` allowlists for a private mesh alongside `open` DHT discovery (`/backdit/1.3.0` and `/backdit/placement-stream/1.3.0`).
- **Tokenless bilateral GiB-hour economy (`v0.1.3`):** Strict pairwise zero-sum storage-time ledgers with a reachability-gated `64 MiB` per-account/`/24`-subnet starter pool, uptime-gated `1.0x-3.5x` elastic surplus (tapering smoothly across `40%-75%` host disk), two-tier starter GC (`50% -> 30%` at 30d + 60d unconditional expiry), and two-phase `72h` graceful surplus draining (`85% -> 78%` disk hysteresis + `< 70%` flaky-partner drain).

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

# Upload a completed backup archive offsite via the running daemon (add --direct / -d only when no daemon is running)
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

## Friends-Only Mode

Backdit's default `open` mode ships with built-in public bootnodes and `allow_degraded_open_mesh = true` for alpha convenience when fewer than `14` distinct hosts are reachable (maximizing distinct accounts/subnets first and rebalancing in the background as the mesh grows). For private backups among trusted NAS nodes or friends, use **`friends_only` mode**:

- Only peers listed in `network.friends` can connect, store shards, or serve restores.
- Enable `allow_degraded_backups = true` in private clusters with fewer than `14` machines (explicitly marked as degraded redundancy rather than independent-host `8+6`).

---

## Documentation

- [Quickstart & Backup Workflows](docs/QUICKSTART.md): Single binary, Docker Compose, quota sizing (`2.2-2.5x`), CLI/`cron`/`vzdump` automation, Direct Local-Path transfers, and `Friends-only` setup.
- [Architecture](docs/ARCHITECTURE.md): End-to-end cryptographic pipeline, RFC 9180 HPKE host sealing, `PlacementStreams` Merkle audits, urgency-scaled & local-source repair, bilateral `GiB-hour` accounting, and two-tier cold recovery.
- [Threat Model](docs/THREAT_MODEL.md): Trust boundaries, key hierarchy, RAM-vs-disk sealing, local-path guards, rollback limits, and Threat vs. Protection matrix.
- [Bootnode Hosting](docs/BOOTNODE_HOSTING.md): Running a pure zero-storage `Bootstrap` node (`systemd`, Docker, `iptables`/`ip6tables` `/64` guards, DNS failover, and cloud provider caveats).
- [Testing & Verification](docs/TESTING.md): Exact test inventory, verification commands, and unproven WAN milestones.
- [Security Policy](SECURITY.md): Unaudited-alpha notice and private vulnerability reporting.
- [Contributing](CONTRIBUTING.md): Invariants, local verification commands, and pull request guidelines.
- [Changelog](CHANGELOG.md): `0.1.24` release notes and history.

---

## License

Licensed under the **GNU Affero General Public License v3.0 only** (`AGPL-3.0-only`). See [LICENSE](LICENSE).
