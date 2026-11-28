# Bootnode Hosting Guide (`v0.1.0`)

A Backdit **Bootstrap node** (`BACKDIT_NODE_PROFILE=bootstrap`, `BACKDIT_OFFERED_STORAGE_GB=0`) provides Kademlia DHT routing, `Identify`, `AutoNAT` reachability probing, and signaling-only `libp2p` Circuit Relay v2 (`256 KiB` / `120s` per circuit) while **refusing all incoming shard and capsule placements**. Zero user backup data ever touches a pure bootstrap node's disk, and the embedded Web UI is disabled automatically.

---

## 1. Generic Linux Setup (`systemd` + Docker)

### Network & Kernel Prerequisites
- Expose **P2P port `9010` TCP and UDP** publicly (IPv4 and, if available, IPv6).
- **Never** expose port `9011` (`BACKDIT_API_PORT`) to the internet. Keep `BACKDIT_API_BIND=127.0.0.1` and inspect status locally or via SSH tunnel (`ssh -L 9011:127.0.0.1:9011 user@host`).

Tune UDP socket buffers for Quinn QUIC v1 (`/etc/sysctl.d/99-backdit-quic.conf`):
```bash
sudo tee /etc/sysctl.d/99-backdit-quic.conf << 'EOF'
net.core.rmem_max = 2500000
net.core.wmem_max = 2500000
net.core.somaxconn = 4096
net.ipv4.tcp_max_syn_backlog = 4096
net.ipv4.ip_local_port_range = 10240 65535
EOF
sudo sysctl --system
```

### Host Firewall (`ufw` + `iptables` / `ip6tables` `/64` Guards)
Always use **`/64` masks (`--connlimit-mask 64`, `--hashlimit-srcmask 64`)** in `ip6tables` (never `/128`) so clients rotating temporary RFC 8981 SLAAC IPv6 addresses cannot bypass per-subnet connection limits.

Before inserting rules, inspect existing `INPUT` line numbers so `ACCEPT` / guard rules sit before any distro default `REJECT` rule:
```bash
sudo iptables -L INPUT --line-numbers
sudo ip6tables -L INPUT --line-numbers
```

Configure `ufw` and basic flood guards (adjust insertion index `5` based on your `-L INPUT --line-numbers` output):
```bash
sudo apt update && sudo apt install -y ufw curl jq iptables-persistent netfilter-persistent
sudo sed -i 's/^IPV6=.*/IPV6=yes/' /etc/default/ufw
sudo ufw allow 22/tcp comment 'SSH'
sudo ufw allow 9010/tcp comment 'Backdit Bootstrap P2P TCP'
sudo ufw allow 9010/udp comment 'Backdit Bootstrap P2P QUIC'

# IPv4 flood/connection guards
sudo iptables -I INPUT 5 -p tcp --dport 9010 -j ACCEPT
sudo iptables -I INPUT 5 -p udp --dport 9010 -j ACCEPT
sudo iptables -I INPUT 5 -p tcp --dport 9010 -m connlimit --connlimit-above 16 --connlimit-mask 32 -j REJECT --reject-with tcp-reset
sudo iptables -I INPUT 5 -p udp --dport 9010 -m conntrack --ctstate NEW -m hashlimit --hashlimit-above 30/sec --hashlimit-burst 60 --hashlimit-mode srcip --hashlimit-name backdit_boot_quic_new --hashlimit-htable-expire 60000 -j DROP
sudo iptables -I INPUT 5 -p udp --dport 9010 -m hashlimit --hashlimit-above 5000/sec --hashlimit-burst 10000 --hashlimit-mode srcip --hashlimit-name backdit_boot_quic_pps --hashlimit-htable-expire 10000 -j DROP

# IPv6 /64 prefix flood/connection guards
sudo ip6tables -I INPUT 5 -p tcp --dport 9010 -j ACCEPT
sudo ip6tables -I INPUT 5 -p udp --dport 9010 -j ACCEPT
sudo ip6tables -I INPUT 5 -p tcp --dport 9010 -m connlimit --connlimit-above 16 --connlimit-mask 64 -j REJECT --reject-with tcp-reset
sudo ip6tables -I INPUT 5 -p udp --dport 9010 -m conntrack --ctstate NEW -m hashlimit --hashlimit-above 30/sec --hashlimit-burst 60 --hashlimit-mode srcip --hashlimit-srcmask 64 --hashlimit-name backdit_boot6_quic_new --hashlimit-htable-expire 60000 -j DROP
sudo ip6tables -I INPUT 5 -p udp --dport 9010 -m hashlimit --hashlimit-above 5000/sec --hashlimit-burst 10000 --hashlimit-mode srcip --hashlimit-srcmask 64 --hashlimit-name backdit_boot6_quic_pps --hashlimit-htable-expire 10000 -j DROP

sudo netfilter-persistent save
sudo ufw --force enable
```

### Option A: `systemd` Native Binary
1. Place the `backdit` release binary in `/opt/backdit/bin/backdit` (`chmod +x`) and initialize in zero-storage bootstrap mode:
   ```bash
   sudo mkdir -p /opt/backdit/data /opt/backdit/chunks
   export BACKDIT_CONFIG_DIR=/opt/backdit/data
   export BACKDIT_DATA_DIR=/opt/backdit/data
   export BACKDIT_NODE_PROFILE=bootstrap
   export BACKDIT_OFFERED_STORAGE_GB=0

   sudo -E /opt/backdit/bin/backdit init --non-interactive --accept-recovery-words-risk \
     --data-dir /opt/backdit/data \
     --chunks-dir /opt/backdit/chunks \
     --quota-gb 0 \
     --port 9010 \
     --print-mnemonic > /opt/backdit/mnemonic.txt
   sudo chmod 600 /opt/backdit/mnemonic.txt
   ```
2. Create `/etc/systemd/system/backdit-bootstrap.service`:
   ```ini
   [Unit]
   Description=Backdit Pure Zero-Storage Bootstrap Node
   After=network-online.target
   Wants=network-online.target

   [Service]
   Type=simple
   User=root
   WorkingDirectory=/opt/backdit
   Environment="BACKDIT_CONFIG_DIR=/opt/backdit/data"
   Environment="BACKDIT_DATA_DIR=/opt/backdit/data"
   Environment="BACKDIT_CHUNKS_DIR=/opt/backdit/chunks"
   Environment="BACKDIT_API_BIND=127.0.0.1"
   Environment="BACKDIT_API_PORT=9011"
   Environment="BACKDIT_NODE_PROFILE=bootstrap"
   Environment="BACKDIT_OFFERED_STORAGE_GB=0"
   Environment="BACKDIT_ENABLE_IPV6=true"
   Environment="BACKDIT_ENABLE_UPNP=false"
   Environment="BACKDIT_ENABLE_RELAY_SERVER=true"
   Environment="BACKDIT_EXTERNAL_ADDR=/dns/boot1.example.com/tcp/9010,/dns/boot1.example.com/udp/9010/quic-v1"
   # Optional monthly transfer cap in GiB (e.g. 180 for 200 GiB free-tier hosts):
   # Environment="BACKDIT_MONTHLY_TRANSFER_CAP_GIB=180"
   ExecStart=/opt/backdit/bin/backdit daemon
   Restart=always
   RestartSec=5
   LimitNOFILE=65536

   [Install]
   WantedBy=multi-user.target
   ```
3. Start and verify:
   ```bash
   sudo systemctl daemon-reload
   sudo systemctl enable --now backdit-bootstrap
   curl -s http://127.0.0.1:9011/healthz
   curl -s -H "Authorization: Bearer $(cat /opt/backdit/data/api_token)" \
     http://127.0.0.1:9011/api/v1/status | jq '{version, peer_id, connected_peers, dht_mode, nat_reachability}'
   ```
   Look for log confirmation:
   `Pure zero-storage bootstrap/routing mode active (0 GB offered quota; incoming shard placements refused)`

### Option B: Docker
Use `docker-compose.yml` with the pure-bootnode environment overrides (`BACKDIT_NODE_PROFILE=bootstrap`, `BACKDIT_OFFERED_STORAGE_GB=0`, `BACKDIT_EXTERNAL_ADDR`, and optional `BACKDIT_MONTHLY_TRANSFER_CAP_GIB`). Notice that under `NetworkProfile::Bootstrap`, the embedded Web UI is disabled automatically even without `--no-web-ui`, while `GET /healthz` and `GET /metrics/prometheus` remain available on `127.0.0.1:9011`.

---

## 2. Identity Backup & Dual-Stack DNS (`A`/`AAAA`) Migration Runbook

Clients pin bootnodes by `<PeerId>` (for example `/dns/boot1.example.com/tcp/9010/p2p/12D3KooW...`).

1. **Back up identity files immediately after `init`:** Store `/opt/backdit/mnemonic.txt` and `/opt/backdit/data/identity.bundle` (and `config.toml`) offline in encrypted storage. Never commit them to Git.
2. **Publish dual-stack DNS records (`300s` TTL):**
   - `A` record -> `<PUBLIC_IPV4>`
   - `AAAA` record -> `<PUBLIC_IPV6>`
   - Advertise `/dns/boot1.example.com/tcp/9010/p2p/<PEER_ID>` and `/dns/boot1.example.com/udp/9010/quic-v1/p2p/<PEER_ID>` (`libp2p-dns` resolves both IPv4 and IPv6).
3. **Zero-reconfiguration VM migration:**
   - Provision the replacement VM and restore `identity.bundle` + `config.toml` into `BACKDIT_CONFIG_DIR` **before** starting `backdit daemon` so the exact same `<PeerId>` comes online.
   - Update the DNS `A` and `AAAA` records to the new VM's IPs.
   - Existing nodes continue surviving bootnode restarts via Backdit's **64-entry persistent reliable peer cache** (`dial_cached_reliable_peers`) until DNS propagates.

---

## 3. Monitoring

- **Health probe:** `GET http://127.0.0.1:9011/healthz` -> `{"profile":"bootstrap","status":"ok","version":"0.1.0"}`
- **Prometheus:** Scrape `http://127.0.0.1:9011/metrics/prometheus` using the Bearer token in `<config_dir>/api_token` (or opt in to `BACKDIT_PUBLIC_PROMETHEUS=true` on trusted loopback/private networks). Key bootnode metrics include `backdit_up`, `backdit_connected_peers`, `backdit_connections_in`, `backdit_connections_out`, `backdit_peer_upload_bytes_total`, and `backdit_peer_download_bytes_total`.

---

## 4. Provider Notes & Cost Caveats

- **Prepaid dual-stack budget VPS hosts (recommended for simplicity):** Low-cost European/North American VPS providers with native IPv4 + `/64` IPv6 and unmetered or predictable hard-capped bandwidth avoid cloud billing surprises.
- **Oracle Cloud Always Free (`VM.Standard.A1.Flex`):**
  - Up to `4` ARM64 OCPUs, `24 GB` RAM, `200 GB` disk, and `10 TB/mo` free egress with native `/56` IPv6.
  - **Idle reclamation tip:** Oracle reclaims low-CPU Standard Always Free instances. Upgrading your tenancy to **Pay-As-You-Go (PAYG)** while staying strictly inside the Always Free limits (`<= 4` OCPUs / `24 GB` RAM / `200 GB` disk / `10 TB` egress) eliminates idle reclamation at `$0/mo`; set a `$1` OCI billing budget alert.
  - Default Oracle Ubuntu images carry restrictive `iptables` rules; inspect `INPUT --line-numbers` and open `9010` TCP/UDP in both VCN Security Lists and host `iptables`/`ip6tables`.
- **Google Cloud (`e2-micro` Always Free):**
  - Eligible in `us-west1`, `us-central1`, and `us-east1` (`Ubuntu 24.04 LTS x86_64`).
  - **Disk:** Must use `30 GB pd-standard` (Standard Persistent Disk); SSD/Balanced PD incurs charges.
  - **Network Tier & IPv4:** Select **`Standard` Network Tier** (`200 GiB/mo` free egress; `Premium` bills from byte `0`). Reserving a static external IPv4 costs roughly `$3.65/mo`; ephemeral IPv4 + Dynamic DNS (`A`) plus dual-stack IPv6 (`AAAA` in a Custom Mode VPC) is `$0`.
  - **No hard cutoff:** GCP does **not** auto-shutoff at `200 GiB` egress. Set both GCP Billing Budget Alerts (`$1`, `$5`, `$10`) and `BACKDIT_MONTHLY_TRANSFER_CAP_GIB=180` on the bootnode.
- **Bunny.net Magic Containers (lightweight tertiary IPv4 Anycast fallback):**
  - Deploy **1 region, 1 replica** with a persistent volume attached to `/data` (to keep `identity.bundle` / `<PeerId>` stable), `BACKDIT_NODE_PROFILE=bootstrap`, `BACKDIT_OFFERED_STORAGE_GB=0`, Anycast IPv4 enabled, and a prepaid credit cap + `BACKDIT_MONTHLY_TRANSFER_CAP_GIB` so egress cannot exceed budget.
