# Backdit Quickstart & Backup Workflows (`v0.1.21`)

Backdit is a single self-contained binary with an embedded Web UI.

---

## 1. Install, Build & Run

### Option A: Prebuilt Binary (Windows, Linux, macOS)
Download the release archive for your platform from GitHub Releases and verify its checksum against `SHA256SUMS`. Prebuilt Linux `gnu` binaries (`x86_64`, `aarch64`) target **glibc 2.31+** (Debian 11+, Ubuntu 20.04+, RHEL/Rocky/Alma 9+).

```bash
# 1. Interactive first-time setup (generates your 24-word BIP-39 recovery phrase)
backdit init

# 2. Start the daemon and open the embedded Web UI (http://127.0.0.1:9011)
backdit daemon --open
```

You can also skip `backdit init` and launch `backdit daemon --open` directly (or double-click `backdit.exe` on Windows, which runs silently in the Windows system tray and opens the Web UI automatically); Backdit opens your browser with a one-time `#code=` launch code that exchanges into an in-memory browser session and transitions straight into the Dashboard after setup with zero manual token copy-paste.

- **Portable Mode (all platforms):** When placed in a writable folder outside system install paths (and not inside Docker), Backdit defaults to storing `<exe_dir>/config`, `<exe_dir>/logs`, and `<exe_dir>/data` right beside the binary. Use `--config-dir` or `BACKDIT_CONFIG_DIR` to override.
- **Open Web UI anytime:** `backdit web` (or click/double-click the Windows tray icon, or double-click `backdit.exe` when already running)
- **Portable binary autostart note:** Before enabling login autostart (`backdit autostart enable` or in the Web UI), move `backdit` / `backdit.exe` out of `Downloads`, temporary directories, or macOS `AppTranslocation` into a permanent folder (on macOS, dragging `backdit` out of `~/Downloads` clears quarantine/App Translocation).
- **API-only / headless mode (no Web UI):** `backdit daemon --no-web-ui` or `BACKDIT_DISABLE_WEB_UI=true`
- **Headless / SSH Web UI access:** Forward `ssh -L 9011:127.0.0.1:9011 <user>@<host>`, open `http://127.0.0.1:9011`, and paste the token from `<config_dir>/api_token` (`init_token` prior to setup).
- **Install as OS background service (Linux `systemd` / macOS `launchd`):**
  ```bash
  backdit service install
  backdit service uninstall
  ```
- **Windows desktop autostart (Run-key + silent system tray `--background`) & cross-platform login toggle:** `backdit autostart enable|disable|status` (also available in Web UI Settings; use `autostart enable` instead of `service install` on Windows).

### Option B: Build from Source
Requires **Node.js 24+** and **Rust 1.100.0** (`rust-toolchain.toml`). Always build `web/dist` before compiling Rust so the release binary embeds the full SPA:

```bash
cd web && npm ci && npm run build && cd ..
cargo build --release --locked
```

### Option C: Docker Compose (Recommended for NAS / Linux Servers)

Backdit runs inside Docker as non-root **`uid 10001:gid 10001`** for defense-in-depth container isolation. Before starting with a host bind mount, create and `chown` the host directory:

```bash
sudo mkdir -p ./backdit-data && sudo chown -R 10001:10001 ./backdit-data
docker compose up -d
# Retrieve the Web UI / API Bearer token:
docker exec backdit-node cat /data/api_token
```

To enable zero-staging Direct Local-Path backups inside Docker, uncomment the read-only source mount in `docker-compose.yml`:

```yaml
volumes:
  - ./backdit-data:/data
  - /mnt/backups:/sources:ro
```

Then select `/sources` inside the Web UI Direct Local-Path backup picker.

---

## 2. Quota Sizing Rule of Thumb (`2.2x - 2.5x`)

Backdit uses Reed-Solomon `8+6` erasure coding (`1.75x` raw parity expansion) plus a `20%` reserve buffer on hosted storage (`reserve_basis_points = 2000`) and a `5%` bootstrap pool (`bootstrap_pool_basis_points = 500`).

**Rule of thumb:** To back up **`1 TB`** of archives reliably, offer roughly **`2.2 - 2.5 TB`** of disk quota (`STORAGE_QUOTA_GIB` / `max_capacity_gb`), accounting for:
1. `1.75x` Reed-Solomon `8+6` shard expansion (`1 TB` payload = `1.75 TB` remote shards).
2. Headroom for repair turnover, temporary peer churn, and bilateral `GiB-hour` runway.

---

## 3. Two Ways to Back Up & Restore

Backdit does **not** run a live folder watcher or snapshotter. Use either of these explicit backup paths against completed archives or read-only snapshots:

### Workflow 1: CLI Automation (Best for Scheduled & Multi-TB Backups)

Verified CLI commands (`src/cli/mod.rs`):
- `backdit status`: Show daemon status, peer count, NAT reachability, bilateral `GiB-hour` balance, and runway.
- `backdit put <file>`: Ask the running daemon (local HTTP API, no database access from the CLI) to stream a local file straight into `64 MiB` encrypted `8+6` stripes, then follow the transfer and print its `File ID` (UUID). Use `backdit put --direct <file>` only when no daemon is running; the daemon holds the metadata database lock, so `--direct` fails with `Database already open` while it runs. `get`, `repair`, and `file delete` follow the same rule (`--direct` is optional and offline-only). If no daemon is reachable and `--direct` is not set, the command tells you to run `backdit daemon`.
- `backdit get <file_id> <output>`: Reconstruct and verify a backed-up file to `<output>`.
- `backdit repair <file_id>`: Inspect health and repair degraded stripes (`Local-Source` zero-WAN repair if untouched on disk, else `8`-of-`14` P2P).
- `backdit file delete <file_id>`: Delete a file and destroy remote shards.
- **Listing File IDs from scripts:** Query `GET /api/v1/files` with your `api_token`:
  ```bash
  TOKEN=$(cat ~/.config/backdit/api_token)
  curl -sS -H "Authorization: Bearer $TOKEN" http://127.0.0.1:9011/api/v1/files | jq '.files[] | {id, name, size_bytes, health_status}'
  ```

#### Example A: Linux `cron` or `systemd` Timer + ZFS/LVM Snapshot + `tar.zst`
```bash
#!/usr/bin/env bash
set -euo pipefail
STAMP=$(date +%F)
ARCHIVE="/mnt/staging/nas-home-${STAMP}.tar.zst"

# 1. Create a consistent point-in-time archive from a read-only ZFS snapshot
tar -I 'zstd -T0 -3' -cf "$ARCHIVE" -C /tank/home/.zfs/snapshot/daily "$STAMP"

# 2. Push offsite with Backdit CLI and record the returned File ID
backdit put "$ARCHIVE" | tee -a /var/log/backdit-backups.log
rm -f "$ARCHIVE"
```

> **Note on Zero-WAN repair:** Immediately deleting the staged `$ARCHIVE` disables local-source Zero-WAN repair (`TABLE_LOCAL_SOURCES`), so future stripe repairs must fall back to downloading `8` peer shards over the WAN. Whenever disk space allows, point `backdit put` at retained archives (such as Proxmox `vzdump` files or persistent read-only snapshot archives) instead of ephemeral staging files.

#### Example B: Proxmox VE `vzdump` Hook Script (`/usr/local/bin/vzdump-backdit-hook.sh`)
Configure `script: /usr/local/bin/vzdump-backdit-hook.sh` in `/etc/vzdump.conf` so completed VM/LXC backups upload automatically:

```bash
#!/usr/bin/env bash
set -euo pipefail
PHASE="${1:-}"
# Proxmox exports TARGET (full archive path) during backup-end
if [ "$PHASE" = "backup-end" ] && [ -n "${TARGET:-}" ] && [ -f "$TARGET" ]; then
  /usr/local/bin/backdit put "$TARGET" >> /var/log/vzdump-backdit.log 2>&1
fi
```

#### Example C: Pushing Completed Restic / Borg / Kopia Repositories Offsite
Keep Restic, Borg, or Kopia for deduplication, snapshots, and POSIX ACLs/xattrs, then archive a consistent snapshot of the repository (or `restic`/`borg` export bundle) with `backdit put`:
```bash
# Example: tar a read-only snapshot of a local Borg/Restic repo and push offsite
tar -cf /mnt/staging/restic-repo-$(date +%F).tar /mnt/snapshots/restic-repo
backdit put /mnt/staging/restic-repo-$(date +%F).tar
```

#### Example D: Windows Task Scheduler (PowerShell)
Schedule a daily PowerShell task calling `backdit.exe put`:
```powershell
$archive = "C:\Backups\daily-$(Get-Date -Format 'yyyy-MM-dd').zip"
Compress-Archive -Path "C:\ImportantDocs\*" -DestinationPath $archive -Force
& "C:\Program Files\Backdit\backdit.exe" put $archive
```

### Workflow 2: Web UI Direct Local-Path Upload & Restore (Best for Desktop/NAS Multi-GB/TB)
In the Web UI (`http://127.0.0.1:9011`):
- **Backup:** Use **Direct Local-Path Backup** (`POST /api/v1/files/upload-local`) to pick a file or directory on the host running `backdit`.
  - **Background execution:** Safe to close the browser tab once queued; monitor progress on the Transfers/Dashboard view.
  - **Enables zero-WAN repair:** Records the local path in local-only `TABLE_LOCAL_SOURCES` so future stripe repairs re-encode from disk if the file is untouched.
- **Restore:** Choose **Restore** in the Files view (`POST /api/v1/files/{id}/download-local`) to stream decrypted bytes straight to a chosen local directory without buffering through your browser. Backdit blocks restoring into its own `data_dir`, `chunks_dir`, or config directory (`403 Forbidden`). From **Details**, you can also use **Browser Download** (`GET /api/v1/files/{id}/download` with HTTP `Accept-Ranges: bytes` / `206 Partial Content` support).

---

## 4. Setting Up a `Friends-Only` Private Mesh

A `friends_only` private mesh is ideal when you want strict private backups among machines you and your friends control (explicitly configured `bootnodes` are still allowed for Circuit Relay v2 signaling/hole punching, while shard hosting and placement remain restricted to `friends`). You can supply bootnode multiaddresses at any time via `--bootnodes`, `BACKDIT_BOOTNODES`, `config.toml` (`[network].bootnodes`), or the Web UI Setup Wizard.

1. On each node, run `backdit status` (or check the Web UI Dashboard) to get its `Peer ID` (`12D3KooW...`) and listening multiaddr (`/ip4/<IP>/tcp/9010/p2p/<PeerId>` or `/dns/<host>/udp/9010/quic-v1/p2p/<PeerId>`).
2. Edit `config.toml` on every node in the private mesh (or configure in **Settings -> Network**):
   ```toml
   [network]
   mode = "friends_only"
   # Set to true ONLY if your private mesh has fewer than 14 independent machines:
   allow_degraded_backups = true
   bootnodes = [
     "/dns/friend-a.example.com/tcp/9010/p2p/12D3KooW...",
     "/dns/friend-a.example.com/udp/9010/quic-v1/p2p/12D3KooW...",
   ]
   friends = [
     "12D3KooWPeerA...",
     "12D3KooWPeerB...",
     "12D3KooWPeerC...",
   ]
   ```
3. Restart `backdit daemon` so all nodes pick up the updated `friends_only` allowlist.
   - If you have `14+` distinct machines/accounts, keep `allow_degraded_backups = false` for full independent-host `8+6` durability.
   - With fewer than `14` machines, `allow_degraded_backups = true` permits repeated hosts within the private mesh and reports the resulting lower fault tolerance honestly in the UI.
4. *(Optional)* Grant asymmetric hosting quotas to explicitly trusted family or backup accounts with `[[economy.trusted_accounts]]` (kept strictly separate from `[network].friends` peering allowlists):
   ```toml
   [[economy.trusted_accounts]]
   account_id = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
   label = "Family NAS"
   max_hosted_gb = 250
   gc_exempt = true
   ```
   `max_hosted_gb` sets the per-account hosting cap in GiB, and `gc_exempt = true` prevents Tier 2 GC eviction for that trusted account even if it falls into negative net credit.

---

## 5. Disaster Recovery & After a Full Disk Wipe

If your machine or drive fails completely, you can recover your backed-up files on a clean machine using your **24-word BIP-39 recovery phrase**:

1. Launch Backdit on the replacement machine (`backdit daemon --open` or `backdit init`), choose **Recover Existing Account**, and enter your 24-word phrase (plus your bootnodes if not using defaults).
2. Backdit queries the DHT once for your signed `RecoveryRootCapsule`, verifies its Ed25519 signature across confirming hosts, hydrates a temporary staging database, and atomically moves it into `metadata.redb` only after decode and hydration succeed (failed restores never leave a partial `metadata.redb`).
   - **Small-swarm vs. full-swarm recovery:** In production (`>= 14` hosts / strict mode), both publisher and decoder enforce 14 distinct `AccountId`s per recovery segment. While the early-alpha public mesh bootstraps with fewer than 14 independent nodes, `allow_degraded_open_mesh = true` (or `BACKDIT_ALLOW_DEGRADED_OPEN_MESH=true` / `BACKDIT_ALLOW_DEGRADED_BACKUPS=true`) allows round-robin `DegradedAlpha` placement across available hosts (with automatic background rebalancing once 14+ hosts join), and `backdit recovery restore` automatically honors the same switch (or `--allow-degraded-hosts true|false` to override explicitly).
   - **Offline anti-rollback checkpoints (`v0.1.17`):** Periodically run `backdit recovery checkpoint` (or `--json`) on your healthy node and save the printed `bkdt-ckpt-v1:...` string alongside your 24-word phrase. During clean-machine restore, pass `--checkpoint <STRING>` (and/or `--min-sequence <u64>`) to `backdit recovery restore` so Backdit fails closed if eclipsed DHT providers serve an older or conflicting capsule:
     ```bash
     # On your healthy node:
     backdit recovery checkpoint

     # On a clean replacement machine (writes default config.toml and creates data/chunks dirs for headless boot):
     backdit recovery restore --mnemonic-file ./mnemonic.txt --checkpoint "bkdt-ckpt-v1:<prefix>:<seq>:<hash>"
     # Optional overrides: --quota-gb <GB> --chunks-dir <DIR> --port <PORT>
     ```
   - **Live upload progress:** Both the Web UI Transfers panel and CLI `backdit put` stream live sub-stripe byte progress, speed, and ETA from the first second of an upload while preserving atomic 64 MB stripe checkpoints in `metadata.redb`.
3. Restore your files via the Web UI (**Files -> Restore**) or CLI (`backdit get <file_id> <output>`).

**Linux QUIC WAN tuning:** On Linux hosts, raising UDP socket buffers to 7.5 MB (`sudo sysctl -w net.core.rmem_max=7500000 net.core.wmem_max=7500000`) significantly improves multi-region WAN upload/download throughput; the daemon logs a startup advisory if either sysctl is below `2.5 MB`.

**What happens to your account after losing all hosted peer chunks?**
- Your replacement machine generates a **new device `PeerId`** under the same `AccountId`. Peers whose shards were lost on your old drive will detect the missing shards on audit, repair them onto other hosts, and reduce your `AccountId`'s bilateral `GiB-hour` balance accordingly.
- **Option 1 (Keep your existing account):** You do **not** have to create a new account. Leave your recovered node online with your offered storage quota and peers will store new shards on your replacement drive, gradually rebuilding your reciprocal `GiB-hour` balance.
- **Option 2 (Start a fresh account after restoring):** If you lost a large host drive and your old `AccountId` now sits in a deep bilateral deficit with its old cohort, you can verify all restored files locally, optionally delete the old backups from the network (`backdit file delete <file_id>`) to free peer space, and then initialize a fresh 24-word account. Never discard your old 24-word recovery phrase until every restored file is verified.

---

## 6. Health Checks & Monitoring

- **Liveness probe (unauthenticated, zero secrets):**
  ```bash
  curl -s http://127.0.0.1:9011/healthz
  # {"profile":"desktop","status":"ok","version":"0.1.21"}
  ```
- **Prometheus metrics (Bearer-authenticated by default):**
  ```bash
  TOKEN=$(cat ~/.config/backdit/api_token)
  curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:9011/metrics/prometheus
  ```
  Set `BACKDIT_PUBLIC_PROMETHEUS=true` only if a trusted local Prometheus scraper needs unauthenticated access to `/metrics/prometheus` on loopback/private network.
