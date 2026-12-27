# Backdit Architecture (`v0.1.23`)

Backdit is a single-binary encrypted peer-to-peer offsite backup daemon written in Rust with an embedded React/Vite Web UI (`rust-embed`). This document describes the verified `v0.1.23` architecture directly against `src/`.

---

## 1. System Overview

```text
+-------------------------------------------------------------------+
| Backdit Binary (`backdit`)                                        |
|  - Embedded Web UI (`web/dist` via `rust-embed`, HTTP :9011)      |
|  - REST API (`axum`, Bearer auth, `GET /healthz`, Prometheus)     |
|  - CLI (`init`, `daemon`, `web`, `put`, `get`, `repair`, ...)     |
+---------------------------------+---------------------------------+
                                  |
         +------------------------+------------------------+
         v                                                 v
+-----------------------------+               +-----------------------------+
| Client Pipeline (`vault/`)  |               | Host Service (`storage/`)   |
| - 64 MiB stripes / packing  |               | - Proof-of-Possession       |
| - Zstd + XChaCha20-Poly1305 |               | - BKDTSEAL verify in RAM    |
| - RS 8+6 + Owner HPKE seal  |               | - 64 KiB Merkle block tree  |
| - Local-source repair       |               | - Optional disk wrapping    |
+-------------+---------------+               +--------------+--------------+
              |                                              ^
              +----------> `PlacementStreams` <--------------+
                   (`/backdit/placement-stream/1.3.0`,
                    QUIC v1 + TCP/Noise/Yamux, `serde_json` control + binary payload)
```

Backdit separates two independent roles inside every daemon:
- **Client / Owner:** Encrypts, packs, erasure-codes, and owner-seals backup stripes per placement (`RFC 9180 HPKE`) before upload; verifies signed `StorageReceipt` roots strictly against its own pre-computed `sealed_root` / `sealed_audit_root`; runs Sentinel Merkle Proof-of-Storage audits; repairs degraded stripes; and publishes two-tier Recovery Capsules.
- **Host / Provider:** Verifies authorization and Proof-of-Possession, validates incoming `BKDTSEAL` HPKE objects against `expected_source_size` and `expected_sealed_root` inside locked RAM, answers Merkle block challenges, and enforces bilateral `GiB-hour` quotas and garbage collection.

---

## 2. Client Pipeline (`src/vault/`, `src/packs.rs`)

### 2.1 Stripes, Compression, AEAD & Erasure Coding
1. **Striping:** Files are processed in fixed stripes (`default_stripe_mib = 64`, configurable `16`, `32`, or `64 MiB` via `StripeProfile` in `src/metadata/`).
2. **Compression (`Zstd`):** Each stripe is compressed with Zstd (level `3`) before encryption.
3. **Client-side AEAD (`XChaCha20-Poly1305`):** Compressed stripe bytes are encrypted using a per-object/per-version HKDF-SHA256 subkey derived from `file_root` (`VAULT_STRIPE_KEY_SALT = "backdit/vault-stripe-key/v1"`), an explicit AEAD AAD (`VAULT_STRIPE_AAD_DOMAIN = "backdit/vault-stripe-aad/v1\0"` binding `owner_account_id`, `object_id`, `version_id`, and `chunk_index` via `StripeContext`), and a per-stripe 24-byte nonce derived by XORing the little-endian `chunk_index` into the file's random 24-byte base nonce (`derive_chunk_nonce` in `src/vault/mod.rs`).
4. **Reed-Solomon `8+6` (`ERASURE_K = 8`, `ERASURE_M = 6`):** Ciphertext is padded to a multiple of `8` and encoded into `TOTAL_SHARDS = 14` shards (`reed_solomon_erasure::galois_8`). Any `8` of `14` shards reconstruct the stripe (tolerating up to `6` simultaneous host failures). On decode (`reconstruct_chunk_bounded`), AEAD-verified `0..ERASURE_K` trial unpadding removes padding without needing an extra per-chunk length table.
5. **Single-Pass Multi-TB Integrity (`compute_stripe_root_hash` & `SourceFingerprint`):** Fresh uploads and resumes avoid any upfront `O(file_size)` full-file read/hash pass by binding an `O(1)` `SourceFingerprint` (`size` + `modified_unix_nanos` + 128 KiB head/tail boundary SHA-256) on startup so `InProgress` transfers appear immediately. As each 64 MiB stripe commits, its plaintext `SHA-256` digest is persisted in `TABLE_BACKUP_STRIPE_HASHES`; on completion, `vault::compute_stripe_root_hash` finalizes a domain-separated root hash (`backdit/file-stripe-root/v1\0 || file_size || stripe_count || stripe_hashes...`) into `BackupIntent`, `TransferProgress`, and `FileManifest`, verified identically on `backdit get`. Each RS shard is hashed once in parallel inside `vault::process_chunk` and recorded in `PlacementRecord`.

### 2.2 Small-File Packing (`src/packs.rs`)
To avoid per-file `8+6` placement overhead for thousands of small files, batch uploads and local directory backups pack small files into immutable `64 MiB` (`PACK_TARGET`) containers:
- Up to `MAX_PACK_MEMBERS = 256` files per pack (`48`-byte header + contiguous member slices + encrypted `PackIndex`).
- Packs are uploaded as a single physical `FileStorage::PackData` object (`8+6`), while individual files retain logical `FileManifest` entries (`FileStorage::Packed`) referencing their byte range inside the pack.

### 2.3 Explicit Storage Semantics (`v0.1.23`)
Backdit is an explicit offsite object store:
- No filesystem watcher or live background folder sync.
- No built-in snapshot history, soft-delete trash, or cross-file deduplication.
- Deleting a file (`DELETE /api/v1/files/{id}` or `backdit file delete <id>`) schedules immediate remote shard deletion and, for packed members, marks the member deleted in `TABLE_PACKS` so empty packs are reclaimed.

---

## 3. Owner-Side Per-Placement RFC 9180 HPKE Sealing & Host Admission (`src/storage/sealing.rs`, `src/storage/hosted/`)

Even though data is already `XChaCha20-Poly1305` encrypted on the client, Backdit enforces **owner-side per-placement HPKE sealing** (`seal_for_owner`) paired with **host-side admission verification** (`HostSealer::admit_sealed`):
1. **Session & Proof-of-Possession:** During `Hello -> Challenge -> Prove` over `PlacementStreams` (`/backdit/placement-stream/1.3.0`, capped at `MAX_INBOUND_PER_ACCOUNT = 8` concurrent streams per `AccountId` and `PRE_AUTH_READ_TIMEOUT = 10s`), the host issues a one-time HPKE `ProofChallenge` encrypted to the owner's `storage_recipient_public_key` (X25519). The client must decrypt it and sign the response with its authorized device keypair.
2. **Owner-Side Per-Placement HPKE Sealing:** Before upload, the owner seals each shard on `PlacementCpu` using **RFC 9180 HPKE** (`X25519HkdfSha256` / `HkdfSha256` / `ChaCha20Poly1305`, domain `backdit/hosted-object/hpke`, magic `BKDTSEAL`) with a deterministic ephemeral key derived from `(storage_recipient_secret, placement_id, Sha256(source))`. This keeps retries idempotent while preventing hosts from deduplicating or outsourcing shards across peers, and lets the owner pre-compute the exact `sealed_root` and `64 KiB`-block `SealedAuditTree` (`sealed_audit_root`).
3. **RAM-Only Admission Verification (`LockedBuffer`):** Inbound `Store` payloads (carrying `sealed_length` and `sealed_root`) stream into fail-closed OS-locked RAM (`LockedBuffer` in `src/storage/memory.rs`, `MAX_SEALED_BYTES = 64 MiB`), where `HostSealer::admit_sealed` verifies `BKDTSEAL` framing, `expected_source_size`, and `expected_sealed_root`, computes `SealedAuditTree`, and signs a `StorageReceipt`. The client rejects any receipt whose `source_size`, `sealed_size`, `sealed_root`, or `sealed_audit_root` mismatches its own pre-computed values.
4. **Disk Persistence:** Only the verified HPKE-sealed `SealedHostedObject` (`BKDTHOST`) is written to `chunks_dir` (with optional local disk wrapping via `host_store_encryption = true` and `host_store_key_path`). Unsealed incoming bytes are never persisted to disk.

---

## 4. Active Audits & Urgency-Scaled Repair

### 4.1 Sentinel Merkle Proof-of-Storage Audits (`src/sentinel/`)
`Sentinel` wakes every `10` minutes (`DEFAULT_AUDIT_INTERVAL`) and runs `run_risk_based_audits`:
- **Risk Prioritization:** Samples committed placements from `TABLE_PLACEMENT_INDEX` (`10` Suspect, `5` Intern, and adaptive `3-24` Tenured LRA shards per peer with a `2h` interval floor above `~3.7 TB` to maintain a 1-year target sweep) and prioritizes peers by risk tier (`Suspect` -> `Intern` -> `Tenured`, displayed in the Web UI as `Degraded` -> `New Host` -> `Trusted`, alongside `Peer Client` for incoming uploaders), bounded to `MAX_AUDITS_PER_CYCLE = 256` peers at concurrency `4`.
- **Challenge & Verification:** Sends `AuditChallenge` with random `BLOCK_BYTES` (`65,536`-byte) block indices and fresh timestamps (`MAX_CHALLENGE_AGE_SECS = 300s` anti-replay window) over `PlacementStreams`. Hosts return the **actual challenged block bytes** plus `rs_merkle` sibling proofs verified strictly against the owner-computed `sealed_audit_root` bound in `StorageReceipt`, with bounded `FullFetch` possession checks (`MAX_FULL_FETCHES_PER_CYCLE = 10`, `MAX_FULL_FETCHES_PER_PEER_PER_CYCLE = 2`).
- **Bandwidth & Failure Semantics:** Routine audits respect `audit_bandwidth_bytes_per_sec` (`512 KiB/s` default) and pause in `metered_mode`. Transient `PeerUnreachable` timeouts (`backdit_outbound_audits_unreachable_total`) lower the peer's 30-attempt rolling availability window and flag `is_currently_unreachable` (freezing prepaid credit accrual while offline) without applying cryptographic score penalties; `RemoteError::Evicted` and `Draining` notices (`draining_deadline` in `ResponseOperation::Audit`) are neutral and enqueue clean replacement migration without penalizing the host. A host that answers but cannot prove one piece is treated the same way: at once for `RemoteError::Internal` (e.g. a disk read error), or after `3` consecutive busy (`ResourceUnavailable`) replies for that piece. Reachable Merkle/proof failures apply `-25` (immediate `SoftBan`) for Interns (`< 20` passes) or `-10` for Tenured peers (`20+` passes), slash banked prepaid credit to `0`, and enqueue repair.

### 4.2 Urgency-Scaled Repair Hysteresis (`src/metadata/repair_policy.rs`, `src/controller/repair/`)
Stripe repair state (`StripeRepairState`) requires `required_confirmations = 2` spaced by `confirmation_spacing_secs = 30s` before scheduling a repair, preventing transient flaps from triggering churn:

| Surviving Independent Hosts | Condition | Grace Period | Metered Mode |
| --- | --- | --- | --- |
| `12..=13` | `Healthy` | `24h` (`86,400s`) | Paused |
| `10..=11` | `Watch` | `30m` (`1,800s`) | Paused |
| `8..=9` | `Urgent` | `5m` (`300s`) | **Bypasses metered pause** |
| `< 8` | `Critical` | `60s` | **Bypasses metered pause** |

Background repair defaults to `2 MiB/s` (`repair_bandwidth_bytes_per_sec = 2,097,152`, `max_concurrent_jobs = 2`, `1` job per physical file).

### 4.3 Local-Source Zero-WAN-Download Repair (`src/controller/repair/worker.rs`)
Direct Local-Path and CLI uploads record the local filesystem path in `TABLE_LOCAL_SOURCES` (`local_sources` in `redb`), which is strictly local-only and never included in Recovery Capsules:
1. Before pulling `8` shards across the WAN, `try_encode_stripe_from_local_source` checks whether the original file still exists on disk with matching byte length.
2. It reads only the affected stripe, re-runs `vault::process_chunk`, and verifies every resulting shard hash against the recorded `expected_hashes`.
3. On exact match, missing shards are pushed straight to replacement peers with **zero WAN download** (tracked by `backdit_repairs_from_local_source_total`).
4. If the file moved, changed, or fails hash verification, repair seamlessly falls back to `8`-of-`14` P2P shard reconstruction (`backdit_repairs_from_p2p_total`).

---

## 5. Bilateral Economy, Placement Diversity & Garbage Collection

### 5.1 Non-Transferable Bilateral `GiB-hour` Accounting (`src/metadata/bilateral/`)
Backdit uses direct account-to-account ledgers (`BilateralAccountLedger`) integrated in `i128` byte-seconds:
- `delta = (bytes_hosted_for_peer - bytes_stored_by_peer) * dt` (with `dt` capped at `MAX_ACCRUAL_STEP_SECS = 6 hours` (`21,600s`) per tick, clock-rollback rebased so future ticks never freeze, offline prepaid credit accrual frozen while `is_currently_unreachable`, prepaid bank floor `-(bytes_stored_by_peer.max(1 GiB) * 30 days)` without clawback, and `SPEND_HORIZON_SECS = 30 days`).
- **Uptime-Gated Elastic Surplus Multiplier (`40% -> 75%` taper):** Reciprocating partners (`bytes_stored_by_peer > 0`, `score >= 0`, `failed_audits == 0`, rolling `availability >= 0.80`) unlock a stepped `1.0x / 1.5x / 2.5x / 3.5x` multiplier on `bytes_stored_by_peer` (by `successful_audits`: `< 5`, `5..=14`, `15..=24`, `25+`), full up to `40%` usable host disk and linearly tapering to `1.0x` across `40%-75%`. Admission backed capacity is `(bytes_stored_by_peer * elastic_multiplier) + credit_backed_bytes`.
- **Owner-Delete Severance:** Owner-initiated `JournalKind::Delete` on committed shards grants overlap- and age-bounded severance credit (`(min(prev_stored, bytes_hosted_for_peer) - min(next_stored, bytes_hosted_for_peer)) * min(placement_age_secs, 30d)`, respecting the bank floor) so established symmetric partners stay protected when backups are pruned without minting synthetic debt on short-lived or zero-overlap uploads; repair supersessions grant no severance.
- Credits are non-transferable and bilateral (no global token or consensus ledger).
- **Reachability-Gated Starter Pool, Pool Isolation, Subnet Caps & Trusted Quotas:** Unknown/new accounts with `bytes_stored_by_peer == 0`, verified direct reachability, non-zero offered storage, and `!evicted_for_non_recip` receive up to `max_bootstrap_debt_bytes = 64 MiB` of unbacked starter debt per host (relayed-only and zero-storage peers receive `0 MiB`), capped globally at `bootstrap_pool_basis_points = 500` (`5%` of usable capacity, after the `20%` `reserve_basis_points = 2000` headroom reserve). `bootstrap_debt_bytes` strictly tracks `bytes_stored_by_peer == 0` accounts and never increases retroactively for reciprocating partners when multipliers taper or availability drops. `HostService` (`InboundSubnetGuard`, `4,096`-subnet LRU) enforces the `64 MiB` cap per public IPv4 `/24` or IPv6 `/48` (`ConnectedPoint`), rejects cryptographically banned uploaders (`SoftBan`/`HardBan`), enforces an unbacked `StoreCapsule` cap (`4` unreciprocated accounts per public `/24`/`/48`, `1%` of usable capacity clamped to `32..=512 MiB` host-wide), enforces tiny-shard dust protection (`MAX_UNBACKED_OBJECTS_PER_ACCOUNT = 256` and `256.max((bytes_hosted_for_peer + incoming_len) / 65_536)`), and rate-limits `Audit` (`30` burst, `5/s`) and `Get` (`64` burst, `30/s`) RPCs via `PeerRpcRateLimiter` (`2,048`-peer LRU). Optional `[[economy.trusted_accounts]]` (keyed by canonical hex `AccountId`, off by default, strictly separate from `network.friends`) provides explicit asymmetric `max_hosted_gb` quotas and bypasses unbacked/dust/RPC caps.

### 5.2 Host Selection, Subnet Diversity, Tier Sampling & Sticky Partners (`src/controller/distribution/`)
- **Account, Observed Subnet & Offline ASN Diversity:** `open` uploads target `14` distinct `AccountId`s (or round-robin `DegradedAlpha` placement when `allow_degraded_open_mesh = true` and `< 14` hosts are reachable, with background diversity rebalancing and promotion to `IndependentHosts`) and derive IPv4 `/24`, IPv6 `/48`, or `/p2p-circuit` `Relayed` buckets from observed `ConnectedPoint` remote socket endpoints (never self-reported `listen_addrs`). Public WAN selections strictly prefer `<= 1` shard per public `/24`/`/48` before overflowing to a hard cap of `<= 2`, and enforce offline IP-to-ASN `<= 2` diversity via an embedded `iptoasn.com` PDDL table (softening to preference in `DegradedAlpha` overflow mode; cleanly bypassed on loopback/private addresses when `allow_local_network = true`), use Least-Allocated-First (LAF) tie-breaking in `friends_only` mode (`>= 14` samples), mix discovery candidates 50/50 between same/adjacent coarse capacity tiers (`;tier=S|M|L|XL`) and random general-swarm peers, apply soft tenure preference (`successful_audits > 0`), prefer `;pool=open` hosts for cold-start unbacked uploads, and exclude relayed-only peers plus peers in `InsufficientCredit` (`2m` TTL), `QuotaExceeded` (`2m` TTL), `BootstrapOnly` (`6h` TTL), or unreachable-dial (`10m` TTL) backoff caches.
- **Sticky Bilateral Cohort:** Up to `MAX_STICKY_PARTNERS = 48` established partners (ranking accounts currently holding our backups first, followed by positive-credit debtors) are kept protected in `ConnectionHeadroom` and proactively re-dialed at startup/idle using persisted route hints (`PartnerRouteHint`).

### 5.3 Garbage Collection, Graceful Draining & Pressure Valve (`src/gc/`)
`GarbageCollector` starts after `GC_INITIAL_DELAY = 15m` (`900s`) and runs every `24h` (`GC_INTERVAL`):
1. **Uncommitted / Deleted Placements:** Cleans expired `Prepared` reservations (`> 2h`) and completes `DeletePending` owner deletions.
2. **Unconditional Cryptographic-Ban Eviction:** Immediately evicts hosted shards owned by cryptographically banned peers (`SoftBan` / `HardBan`, never transient offline) independent of starter-pool fullness, setting `evicted_for_non_recip = true`.
3. **Two-Tier Starter-Pool Reclaim:** (a) Pressure-gated fast reclaim: when aggregate unbacked starter debt exceeds `50%` (`5000` bps) of the pool, oldest placements from zero-reciprocity accounts (`bytes_stored_by_peer == 0`) with `>= 30 days` of accumulated debt and `!is_trusted_gc_exempt` are reclaimed down to `30%` (`3000` bps); (b) Long-horizon unconditional expiry: unconditionally expires strictly zero-reciprocity starter shards after `60 days` without progress. Both set `evicted_for_non_recip = true`. Owners estimate the expiry from their own side of the ledger and warn in the Web UI (`expiring_hosts` in `GET /api/v1/integrity`) once `<= 30 days` are left.
4. **Two-Phase Graceful Surplus Draining:** Enters disk-draining mode at `>= 85%` usable host disk (exiting `< 78%`), and independently triggers draining for any reciprocating partner whose rolling availability drops `< 0.70` (with `>= 5` probes). Phase 1 marks oldest surplus shards strictly above `1:1 + prepaid` with a `72h` `draining_deadline` advertised in `1.3.0` `Audit` responses (validated by clients within `[now - 5m, now + 8d]` with a `24h` placement cooldown, zero score reward, and a dynamic `max(32, ceil(3% * active_shards))`/host/day migration cap); Phase 2 forcefully trims expired `Draining` surplus shards (or at `>= 90%` disk emergency) at max `2%/day` (min `1` shard) while strictly protecting `1:1` symmetric shards, net creditors (`balance_byte_seconds < 0`), `gc_exempt` trusted accounts, and Recovery Capsules.
5. **Stale-Partner Disk-Pressure Valve:** Fires when committed hosted disk usage exceeds `90%` (`STALE_PARTNER_PRESSURE_THRESHOLD_PCT`) of **usable quota** (reclaiming down to `<= 80%` of usable quota) or when physical free space drops below a conservative floor above `DISK_FLOOR`. Evicts oldest placements belonging to non-creditor (`balance_byte_seconds >= 0`), non-`gc_exempt` partners continuously unreachable/inactive for `>= 60 days` (`STALE_PARTNER_INACTIVE_DAYS`). Recovery Capsules and creditors are never evicted.

---

## 6. Two-Tier Cold Recovery (`src/recovery/`)

Backdit replaces single-blob limits with a two-tier `RecoveryRootCapsule` + segment architecture:
- **Deterministic Locator:** Derived via HKDF (`LOCATOR_KEY_DOMAIN`) from the 24-word BIP-39 mnemonic so a clean machine needs no stored state to find providers in Kademlia DHT.
- **Tier 1 (`RecoveryRootCapsule`, `<= 1 MiB`):** Encrypted with `XChaCha20-Poly1305`, prefixed by a fixed `261`-byte Ed25519-signed header (`BKDTCAP1`, `HEADER_SIZE = 261`) binding `subtype` (`Monolithic`/`Root`), `owner_account_id`, `locator`, `sequence`, `created_at`, `prev_sequence`, `prev_capsule_hash` (chaining each published capsule to its predecessor's canonical SHA-256 header digest), `ciphertext_len`, and `ciphertext_hash` (`BLAKE3`). Holds `host_directory` and signed `CapsuleSegmentRef` pointers (`BKDTRTB1`) including per-shard unsealed `source_hash` commitments.
- **Tier 2 (`2 MiB` RS `8+6` Segments):** Catalog manifests, packs, placements, and bilateral ledgers are partitioned into compressed `2 MiB`-target `Base` and incremental `Delta` segments (`DEFAULT_CAPSULE_DELTA_COMPACTION_COUNT = 16` triggers base compaction), stored erasure-coded (`8+6`) on peers with full upload `get_verified` unseal verification.
- **Event-Driven Publishing:** Capsules publish after metadata mutations (uploads, deletes, pack changes, repairs) with debouncing, plus a `24h` (`RECOVERY_CAPSULE_SAFETY_REFRESH_INTERVAL`) idle safety-net refresh.
- **Two-Step Clean-Machine Restore:** `discover_recovery_capsule` polls up to `64` prioritized, subnet-diversified providers in parallel for `261`-byte headers, verifies Ed25519 signatures, chain invariants (`prev_sequence` / `prev_capsule_hash`), `locator`, and `CAPSULE_SUBTYPE_ROOT`, deduplicates `confirming_hosts` by `AccountId` per exact `ciphertext_hash`, flags `equivocation_detected`, and exposes `capsule_sequence`, `capsule_published_unix`, and `confirming_hosts` before `restore_clean_machine` fails closed on the winning header (enforcing the local monotonic sequence floor and optional offline `--checkpoint` / `--min-sequence` hash-chain verification), verifies each fetched segment shard's `source_hash`, and atomically hydrates `metadata.redb` (persisting the restored canonical header digest for post-restore chain continuity).

---

## 7. Transport, Wire Framing & HTTP Surface

- **Transports & Layered Dial Guards:** `libp2p` `0.57.1` over dual-stack IPv4 + IPv6 (`QUIC v1` UDP + `TCP` with `Noise` + `Yamux`), composed as `DialPolicyGuardTransport(OrTransport(RelayClientTransport, DnsTransport(IpFamilyGuardTransport(OrTransport(Quic, Tcp)))))`. Placing `IpFamilyGuardTransport` underneath `libp2p-dns` drops unroutable resolved `A`/`AAAA` records in 0ms before touching OS sockets and enforces half-open single-probe re-probing (`try_admit_dial`) when a dynamic IP-family suppression window expires, while the outer `DialPolicyGuardTransport` enforces per-peer circuit backoff (`5m -> 15m -> 60m`, including relayed sessions closing without direct upgrade), dual-key (`PeerId` + normalized direct `Multiaddr`) direct-dial exponential backoff (`30s -> 2m -> 10m -> 30m` for offline peers, exempting configured bootnodes), self-relay circuit filtering, per-relay `ResourceLimitExceeded` cooldowns, and live effective-family cross-family circuit skipping across all behaviours (including Kademlia). Intentional 0ms local policy skips (`MultiaddrNotSupported`) and benign condition races (`DialPeerConditionFalse`) do not increment `dial_fail`. `AutoNAT` v1 (`use_connected: false`, `refresh_interval = 120s`, probing only bootnodes and confirmed `PUBLIC` servers) + periodic `150s` `PUBLIC` re-probing detect firewall closures and demote `PUBLIC -> PRIVATE` strictly on explicit dial-back failures (`Response(DialError)` / v2 dial-back errors, never `UnexpectedEof` or `UnsupportedProtocols`), evicting stale external addresses, switching Kademlia to `Client`, disabling community relay serving, and reserving a relay.
- **Address Hygiene (`src/network/address_hygiene.rs`):** Rejects non-routable/private/link-local/ULA/IPv4-mapped addresses in public mode, normalizes confirmed external addresses in `FilteredAutoNatV1`/`FilteredAutoNatV2Client` by stripping trailing `/p2p/<local_peer_id>`, blocks global ephemeral NAT UDP ports (`:1024`, `>= 32768`) and unadvertised DCUtR NAT pinholes from `FilteredIdentify`, Kademlia, `PlacementRoutes`, `RelayDirectory`, and persistent `reliable_peers` caches (caching only global direct addresses explicitly advertised in Identify `listen_addrs`, and pruning dropped direct/circuit addresses from Kademlia and `PlacementRoutes` on Identify updates), and bounds peer route hints to `MAX_PEER_ADDRESS_HINTS = 8`.
- **Live Sub-Stripe Streaming Upload Progress (`src/controller/upload/progress.rs`, `src/api/transfer_handlers.rs`):** Keeps `metadata.redb` checkpoints strictly per 64 MB stripe while overlaying monotonic in-memory plaintext-scaled progress from concurrent RS(8+6) `64 KiB` wire writes (`StripeProgressTracker`) into `/api/v1/transfers` for smooth Web UI and CLI progress, speed, and ETA updates from the first second of an upload.
- **Signaling-Only Circuit Relay v2, Dynamic Community Relays & Active Failover:** `Bootstrap` and `Seed` profiles always run signaling-only Circuit Relay v2 (`RELAY_MAX_CIRCUIT_BYTES = 128 KiB`, `RELAY_MAX_CIRCUIT_DURATION_SECS = 60s`, `RELAY_RESERVATION_DURATION_SECS = 3600s`, `256` reservations, `64` circuits); `Desktop` nodes dynamically enable the same signaling-only relay server via `GatedRelayServer` (`GatedRelayServerHandler` sharing an `Arc<AtomicBool>`) on all connections—including pre-existing ones—once AutoNAT confirms `PUBLIC` reachability (pushing updated Identify), and actively tear down active client reservations + push Identify without `/hop` upon `PUBLIC -> PRIVATE` demotion. Private nodes proactively migrate off bootnodes onto discovered community relays and immediately fail over on `ListenerClosed`, `ListenerError`, or an Identify update dropping `/hop`. Bulk storage streams (`libp2p_stream::Behaviour::new_direct_only()` and `HostService`) strictly refuse `/p2p-circuit` connections so zero shard data traverses relays.
- **Inbound Subnet Connection & Kademlia Guards:** `event_loop.rs` (`InboundConnectionSubnetGuard`) enforces at most `4` concurrent inbound connections per public IPv4 `/24` or IPv6 `/48` and `24` combined over `/p2p-circuit` relays (closing excess connections via `swarm.close_connection`), while `KademliaSubnetGuard` enforces `<= 2` distinct peers per public `/24` or `/48` before `kademlia.add_address`. Both exempt `network.friends`, `bootnodes`, and loopback/private addresses when `allow_local_network = true`.
- **Reliable Peer Cache (`src/metadata/reliable_peers.rs`):** Persists up to `64` non-banned public peers in `redb` (`dial_cached_reliable_peers` dials `16` at startup) so nodes rejoin the swarm even if bootnodes are temporarily offline.
- **Wire & Persistence Serialization:** Persisted `redb` records, Recovery Capsules, and packs use `postcard` with explicit pre-decode size bounds and trailing-byte checks; `PlacementStreams` control frames use `serde_json` (`#[serde(deny_unknown_fields)]`, `MAX_CONTROL_BYTES = 16,384` / `16 KiB`) paired with bounded binary payloads (`MAX_SEALED_BYTES = 64 MiB`).
- **HTTP API & Embedded Web UI (`src/api/`):**
  - Default bind `127.0.0.1:9011`, Bearer token auth (`api_token`, constant-time compare), strict same-origin CORS, CSP (`script-src 'self'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`.
  - Direct Local-Path streaming backups and restores (`POST /api/v1/files/upload-local`, `POST /api/v1/files/{id}/download-local`) with symlink skips and protected-root `403 Forbidden` guards, plus streaming HTTP `Range` downloads (`206`, `416`).
  - Unauthenticated `GET /healthz` (`status`, `version`, `profile`) and Bearer-protected `GET /metrics/prometheus` (optional `BACKDIT_PUBLIC_PROMETHEUS=true` opt-in).
