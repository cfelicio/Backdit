# Backdit Threat Model (`v0.1.22`)

> [!WARNING]
> Backdit `v0.1.22` is **early alpha, unaudited software**. This threat model documents the implemented cryptographic and runtime boundaries in `src/` along with their known limits.

---

## 1. Identity & Key Hierarchy (`src/account.rs`, `src/device.rs`)

Backdit separates long-lived **Account Keys** from replaceable per-machine **Device Keys**:
- **Mnemonic Generation (`src/identity/`):** Uses `bip39` (`WordCount::Words24`, 256 bits of CSPRNG entropy) to generate a 24-word recovery phrase.
- **HKDF-SHA256 Domain Separation (`AccountKeys::from_mnemonic`):** Expands the BIP-39 seed with salt `backdit/key-hierarchy` into five independent 32-byte keys:
  1. `backdit/account-signing`: Ed25519 master account key (`AccountId` = 32-byte Ed25519 public key).
  2. `backdit/file-root`: Symmetric root key used for client-side file/pack encryption (`XChaCha20-Poly1305`).
  3. `backdit/storage-recipient`: X25519 private/public keypair (`storage_recipient_public`) used for RFC 9180 HPKE host sealing and Proof-of-Possession.
  4. `backdit/recovery`: Encryption key root for Recovery Capsules (`CAPSULE_KEY_DOMAIN`) and segment keys (`CAPSULE_SEGMENT_KEY_DOMAIN`).
  5. `backdit/locator`: Deterministic DHT capsule locator derivation key (`LOCATOR_KEY_DOMAIN`).
- **Device Authorization (`DeviceCertificate`) & Local Key Persistence (`identity.bundle`):** Each machine generates an independent Ed25519 device `Keypair` signed by the master account key (`AccountId`) with an explicit expiry (`daemon.rs` renews on startup when expired) and revocation support (`DeviceRevocation`). While the 24-word mnemonic itself is never written to disk, `identity.bundle` (`src/identity.rs`) persists all five derived `AccountKeys` (`account-signing`, `file-root`, `storage-recipient`, `recovery`, `locator`) so the live daemon can encrypt/decrypt archives, renew device certificates, and sign Recovery Capsules without re-prompting. **Candidly:** a root/host compromise of a live NAS with read access to `identity.bundle` is cryptographically equivalent to compromising the derived account keys (able to decrypt backups, issue `Delete` RPCs, mint new device certificates, or publish empty Recovery Capsules) until time-locked storage leases (`v0.2.0`) and split backup-only key bundles (`v0.3.0+`) are implemented.
- **Memory Hygiene:** `AccountKeys` (`Zeroizing<[u8; 160]>`), `ApiToken` (`Zeroizing<String>`), and transient API/CLI mnemonic structs (`InitSuccessResponse`, `RecoverRequest`, `DiscoverRecoveryRequest`, `InitResult`, `RecoverParams`) implement `zeroize::Zeroize` on drop and redact secrets in `Debug`.

---

## 2. Confidentiality & Integrity Boundaries

### 2.1 Client-Side File Encryption & Nonce Uniqueness (`src/vault/mod.rs`)
- Every file receives a fresh 24-byte random base nonce.
- Each stripe XORs its 32-bit `chunk_index` into the base nonce (`derive_chunk_nonce`) before `XChaCha20-Poly1305` AEAD encryption.
- `XChaCha20-Poly1305` authenticates ciphertext and ensures storage hosts never see plaintext file contents, filenames, or pack member tables (`PackIndex` is encrypted separately).
- **Tamper Detection & Single-Pass Root Hash:** On download and local-source repair, per-shard `SHA-256` hashes, `XChaCha20-Poly1305` tags, and the domain-separated file stripe root hash (`backdit/file-stripe-root/v1\0 || file_size || stripe_count || stripe_hashes...`, computed via `vault::compute_stripe_root_hash`) reject corrupted, truncated, reordered, or maliciously altered stripes before committing output to disk. Resumed uploads verify source identity in `O(1)` via `SourceFingerprint` (`size` + 128 KiB head/tail boundary SHA-256) and finalize the exact root hash from persisted per-stripe digests (`TABLE_BACKUP_STRIPE_HASHES`).

### 2.2 Owner-Side HPKE Sealing & Host RAM vs. Disk Boundary (`src/storage/sealing.rs`, `src/storage/hosted/`)
Why does Backdit combine client-side encryption with per-placement RFC 9180 HPKE sealing?
- Client-side `XChaCha20-Poly1305` protects confidentiality against curious or malicious hosts.
- Owner-side per-placement **RFC 9180 HPKE** (`seal_for_owner`) paired with host-side **admission verification** (`HostSealer::admit_sealed`) prevents both unsealed host disk writes and fake-root storage proofs:
  1. The uploader must prove possession of `storage_recipient_secret` via an interactive HPKE `ProofChallenge` bound to `(AccountId, PeerId, session)`.
  2. The owner deterministically seals each placement to its own `storage_recipient_public` before upload (`BKDTSEAL`, keyed by `(storage_recipient_secret, placement_id, Sha256(source))`) and pre-computes the exact `sealed_root` and `64 KiB` Merkle `sealed_audit_root`.
  3. Incoming bytes land inside fail-closed page-locked RAM (`LockedBuffer`), where `HostSealer::admit_sealed` validates `BKDTSEAL` framing, `expected_source_size`, and `expected_sealed_root` before writing `BKDTHOST` to disk (and clients reject any `StorageReceipt` whose roots mismatch their pre-computed values).
  4. Optional `host_store_encryption = true` wraps the already HPKE-sealed object with a host-local disk key (`host_store_key_path`).

### 2.3 Local-Path Privacy & Protected-Directory Guards (`src/api/file_handlers/local_io.rs`)
- **No Remote Leakage of Local Paths:** `TABLE_LOCAL_SOURCES` stores `local_source_path` strictly inside local `metadata.redb`. `export_recovery_payload` (`RecoveryCapsulePayload` / `SegmentPayload`) never serializes or publishes local filesystem paths to peers.
- **No Symlink Traversal & Protected-Root Guard:**
  - `upload-local` directory traversal skips symlinks (`is_symlink()`) and validates canonical paths.
  - `download-local` rejects `..` traversal segments, validates single-segment filenames, refuses overwriting existing files unless `overwrite = true`, and rejects any destination inside Backdit's `data_dir`, `chunks_dir`, or config directory (`403 Forbidden`) so a user or script cannot overwrite `metadata.redb`, `identity.bundle`, or `api_token`.

---

## 3. Network, Sybil & Availability Protections

- **Handshake PoW & Connection Limits:** Peer admission uses Proof-of-Work (`pow_difficulty = 16` default, `8..=24` allowed), strict `connection_limits::Behaviour` caps (`96` in / `96` out on `Desktop`, `1024` in / `256` out on `Bootstrap`/`Seed`), `75%` soft watermarks protecting active bilateral partners (`48` sticky cohort), and an inbound per-subnet connection guard (`<= 4` concurrent inbound connections per public IPv4 `/24` or IPv6 `/48`, `<= 24` combined over `/p2p-circuit` relays, immediately closing excess connections via `swarm.close_connection` while exempting `network.friends`, `bootnodes`, and loopback/private subnets when `allow_local_network = true`).
- **Kademlia Routing Diversity:** `KademliaSubnetGuard` (`4,096`-subnet LRU) enforces `<= 2` distinct peers per public `/24` or `/48` before `kademlia.add_address` (exempting `network.friends`, `bootnodes`, and loopback/private when `allow_local_network = true`).
- **Inbound Host Starter-Pool, Capsule & Dust Guards (`HostService`):**
  - **Per-Subnet Starter-Pool Cap (`InboundSubnetGuard`, `4,096`-subnet LRU):** Caps aggregate unbacked starter debt across all accounts observed from any public `/24` or `/48` (`ConnectedPoint` remote socket address) at `max_bootstrap_debt_bytes` (`64 MiB`), gated on verified inbound reachability (`9010`), non-zero offered storage, and `!evicted_for_non_recip` (with strict starter-pool isolation for `bytes_stored_by_peer == 0`). Caps `/p2p-circuit` relayed unbacked debt at `(bootstrap_pool_cap / 4).max(max_bootstrap_debt_bytes)`, bypassing loopback/private when `allow_local_network = true` and exempting `[[economy.trusted_accounts]]` and `network.friends`.
  - **Unbacked `StoreCapsule` Flood Cap & Cross-Owner Isolation:** Reciprocating partners (`bytes_stored_by_peer > 0` or `balance_byte_seconds < 0`) and `[[economy.trusted_accounts]]` stay admitted up to usable disk; unreciprocated accounts are capped at `4` distinct accounts per public `/24` or `/48` and share a host-wide `1%` of `usable_bytes` (`32 MiB ..= 512 MiB`) unbacked capsule budget (with in-place supersession replacing prior size). Hosted capsules are keyed by `(owner_account_id, locator)` (`capsules/{owner_hex}_{locator_hex}.capsule`), capped at `MAX_CAPSULES_PER_ACCOUNT = 16`, and reject header-only/zero-ciphertext payloads (`ciphertext_len < 16`).
  - **Per-Account Inbound Stream Caps & Pre-Auth Timeout:** `PlacementStreams` enforces `MAX_INBOUND = 64`, `MAX_INBOUND_PER_PEER = 2`, `MAX_INBOUND_PER_ACCOUNT = 8` (`InboundAccountLimiter`), and `PRE_AUTH_READ_TIMEOUT = 10s` before reading an authenticated request header so a single account with many device certificates cannot exhaust all inbound slots.
  - **Tiny-Shard ("Dust") Object-Count Cap:** Preserves exact byte-for-byte `bytes_hosted_for_peer` conservation while capping non-trusted accounts at `MAX_UNBACKED_OBJECTS_PER_ACCOUNT = 256` objects while relying on unbacked debt, and `256.max((bytes_hosted_for_peer + incoming_len) / 65_536)` globally (`64 KiB` average object floor past `256` objects).
  - **Per-Peer RPC Rate Limiting (`PeerRpcRateLimiter`, `2,048`-peer LRU):** Token-bucket throttling before disk/Merkle reads (`Audit`: `30` burst, `5/sec`; `Get`: `64` burst, `30/sec`; `[[economy.trusted_accounts]]` exempted), rejecting excess bursts with `RemoteError::ResourceUnavailable` (which Sentinel treats as `Unreachable` with no `-10` corruption penalty).
- **Bounded Framing & Deserialization:** `PlacementStreams` control frames use strict `serde_json` (`#[serde(deny_unknown_fields)]`) capped at `MAX_CONTROL_BYTES = 16,384` (`16 KiB`) with binary payloads capped at `MAX_SEALED_BYTES = 64 MiB`, while persisted `redb` records and Recovery Capsules use `postcard` with explicit pre-decode `MAX_*` byte limits and trailing-byte checks.
- **Signaling-Only Relays & Direct-Only Data:** `Bootstrap`/`Seed` relays enforce `128 KiB` / `60s` per-circuit limits, and storage streams (`libp2p_stream::Behaviour::new_direct_only()` + `HostService`) unconditionally reject `/p2p-circuit`, blocking bulk storage amplification through relay servers.
- **Active Merkle Proof-of-Storage Audits:** Challenges request random `64 KiB` (`BLOCK_BYTES`) blocks plus `rs_merkle` proofs verified strictly against the owner-computed `sealed_audit_root` bound in `StorageReceipt`, with `300s` replay protection (`MAX_CHALLENGE_AGE_SECS`) and full-fetch spot checks.
- **Anti-Sybil Placement Diversity:** `open` mode enforces `14` distinct `AccountId`s per `8+6` stripe, strictly prefers `<= 1` shard per public IPv4 `/24` or IPv6 `/48` subnet before overflowing to `MAX_SHARDS_PER_PUBLIC_SUBNET = 2`, and enforces offline IP-to-ASN diversity (`<= 2` shards per public ASN via an embedded `iptoasn.com` PDDL snapshot in `data/ip2asn.bin.zst`, acting as a soft preference in `DegradedAlpha` overflow mode) across both fresh uploads and repairs (with dual-stack multi-ASN tracking, dedicated `Relayed` bucketing, and loopback bypass when `allow_local_network = true`), applies soft tenure preference (`successful_audits > 0`), and prefers `;pool=open` hosts on cold start.
- **Local API Hardening:** Binds `127.0.0.1:9011` by default, requires a 256-bit `Bearer` token (`api_token`), enforces strict same-origin CORS + `Content-Security-Policy: default-src 'self'; script-src 'self'`, and keeps unauthenticated `/healthz` free of secrets or PII.

---

## 4. Known Limits & Residual Risks (`v0.1.22`)

1. **Unaudited Cryptography & Codebase:** No external security audit has been performed yet.
2. **Cold-Recovery Rollback & Eclipse Limits:**
   - `discover_recovery_capsule` polls up to `64` DHT providers and selects the highest `(sequence, created_at)` Ed25519-signed capsule header, surfacing `confirming_hosts` for operator inspection.
   - Without an out-of-band floor, if an attacker eclipses **all** reachable DHT providers for a clean machine and withholds the newest capsule while serving an older signed capsule (`seq_old < seq_new`), the clean machine cannot distinguish withholding from propagation lag.
   - **Mitigation (`v0.1.18`):** Every published `RecoveryRootCapsule` header (`261` bytes) is cryptographically chained via `prev_sequence` and `prev_capsule_hash` (canonical SHA-256 of the predecessor signed header). Periodically record an offline checkpoint with `backdit recovery checkpoint` (`bkdt-ckpt-v1:<account_prefix>:<sequence>:<capsule_hash>`) and pass `--checkpoint <STRING>` (and/or `--min-sequence <u64>`) to `backdit recovery restore` to fail closed on rollbacks, genesis resets, or single-step forks, or keep an offline `backdit recovery export` copy.
3. **Bilateral Accounting Clock & Local DB Trust:**
   - Bilateral `GiB-hour` ledgers (`balance_byte_seconds`) are computed locally from `StorageReceipt` timestamps and system wall-clock time (`unix_timestamp()`). There is no global consensus or multi-party clock oracle.
   - Significant system clock skew or local DB loss resets/skews a node's bilateral ledger view (though `RecoveryCapsule` preserves ledger state across clean-machine restores).
4. **No Native Account-Level Sybil Proof Beyond PoW, Subnet, & ASN Diversity:**
   - In `open` mode, single-subnet `/24` and `/48` caps, offline IP-to-ASN `<= 2` caps (`iptoasn.com` PDDL table), starter-pool/capsule/connection/Kademlia caps, and `PeerRpcRateLimiter` limit single-provider and single-block Sybil amplification. However, multi-ASN rented botnets across many independent cloud providers remain out of scope for `v0.1.22` and are deferred to `v0.2.0`.
   - Use `friends_only` mode for a high-trust private mesh.
5. **External Network Exposure:**
   - If you change `BACKDIT_API_BIND` to `0.0.0.0` (e.g. inside Docker), publish port `9011` strictly to `127.0.0.1:9011` or put it behind an authenticated TLS reverse proxy. Never expose raw port `9011` to the internet.

---

## 5. Threat vs. Protection Summary

| Threat | Protection in `v0.1.22` | Residual Limit |
| --- | --- | --- |
| **Curious or malicious storage host reading user files** | Client-side `Zstd` + `XChaCha20-Poly1305` (`file_root`) with unique per-stripe nonces; encrypted `PackIndex`. | Host still sees approximate shard byte size and timing; use Restic/Borg/Kopia for uniform/extra wrapping. |
| **Malicious uploader pushing unencrypted/abusive bytes to host disk** | Proof-of-Possession + owner-side RFC 9180 HPKE sealing validated by `HostSealer::admit_sealed` in `LockedBuffer` RAM before disk write (`BKDTSEAL`); reachability-gated per-subnet `64 MiB` starter cap (`/backdit/1.3.0` & `/backdit/placement-stream/1.3.0`), per-`AccountId` inbound stream cap (`8`), offline IP-to-ASN `<= 2` diversity, Intern `-25` instant SoftBan + prepaid credit slash + unconditional ban eviction, `(owner, locator)`-scoped `4`-account / `1%` (`32-512 MiB`) unbacked capsule cap (`MAX_CAPSULES_PER_ACCOUNT = 16`), `256`-object / `64 KiB` dust cap, and `PeerRpcRateLimiter`. | Multi-ASN rented botnets across many independent cloud providers remain open for `v0.2.0`; use `friends_only` to restrict uploaders completely. |
| **Host silently discarding shards (lazy storage)** | Periodic `PlacementStreams` Merkle Proof-of-Storage (`64 KiB` block bytes + sibling proofs) + bounded full fetches (`-10` penalty + repair). | Transiently offline hosts are given `24h` (`Healthy`) grace before repair. |
| **Local path leakage to P2P swarm** | `TABLE_LOCAL_SOURCES` is strictly local to `redb` and excluded from Recovery Capsules. | Local machine compromise exposes `metadata.redb` unless disk is encrypted (BitLocker/LUKS). |
| **`download-local` overwriting Backdit config/keys** | Canonical prefix check blocks `data_dir`, `chunks_dir`, and config dir (`403 Forbidden`), plus `..` and overwrite guards. | Can still overwrite non-Backdit files if `overwrite = true` is explicitly passed. |
| **Browser XSS / CSRF / DNS rebinding against `:9011`** | `127.0.0.1` bind, 256-bit Bearer token, same-origin CORS, `script-src 'self'` CSP, `X-Frame-Options: DENY`. | Anyone with local filesystem read access to `api_token` can control the daemon. |
| **Relay bandwidth amplification** | Signaling-only Circuit Relay v2 (`128 KiB` / `60s` per circuit, `64` concurrent circuits) + direct-only storage streams. | Relay operators still serve signaling metadata and small handshakes. |
| **Oversized or malformed P2P frames / DB blobs** | `MAX_FRAME_BYTES = 262,144`, `postcard` pre-decode length bounds, trailing-byte rejection, no `.unwrap()`/`.panic!()` in prod. | Software is unaudited alpha; fuzzing coverage is in `tests/protocol_fuzzing_test.rs`. |

## Metadata Visibility

Backdit encrypts file contents, filenames, directory trees, and recovery capsule payloads client-side, but P2P networking and storage accounting expose non-content metadata to different observers:

| Observer | Visible Metadata | Hidden / Protected |
| --- | --- | --- |
| **Storage Hosts** | Owner `AccountId`, device `PeerId`, `PlacementId`, sealed shard byte size, upload/audit/delete timestamps, and IP address. | File contents, filenames, directory paths, and cross-shard correlation beyond the placements they hold. Per-placement owner-side HPKE sealing prevents hosts from deduplicating or outsourcing shards. |
| **Recovery Capsule Hosts** | Owner `AccountId`, deterministic capsule `locator`, sequence number, `created_at` timestamp, and encrypted capsule byte size. | Encrypted file catalog, placement map, filenames, and segment payloads. Hosted capsules are scoped by `(owner_account_id, locator)` so one account cannot squat another account's locator. |
| **Kademlia DHT Peers** | Peer IDs, advertised multiaddrs, and opaque 32-byte capsule `locator` provider announcements (`StartProviding`). | Account-to-locator binding (until a host serves a capsule), file contents, and backup sizes. |
| **Circuit Relay Nodes** | Source and destination `PeerId`s, IP addresses, and signaling/DCUtR connection timing (signaling-only, `128 KiB` / `60s` cap). | All bulk storage transfers (placement streams are direct-only) and encrypted payloads. |
