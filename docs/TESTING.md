# Backdit Testing & Verification (`v0.1.25`)

This document inventories the automated test coverage currently verified in this repository and clearly separates local/simulated coverage from real-world WAN milestones that remain unproven.

---

## 1. Automated Test Suite Summary

Verified test totals (`cargo test --locked -- --test-threads=1`, `vendor/libp2p-stream`, `web/`, and `scripts/web-smoke.mjs`):
- **Rust library unit tests (`src/lib.rs`):** `568` passed on Windows (`571` including `3` Unix-only `#[cfg(unix)]` tests on Linux/macOS), `0` failed, `0` ignored.
- **Rust binary unit tests (`src/main.rs`):** `13` passed, `0` failed, `0` ignored.
- **Rust integration test suites (`tests/*.rs`):** `45` passed across `9` integration binaries (`0` ignored).
- **Rust doc-tests (`src/`):** `3` passed, `0` failed, `0` ignored.
- **Total Rust tests:** `629` passed on Windows (`632` on Linux/macOS), `0` failed, `0` ignored.
- **Vendored `libp2p-stream` tests (`vendor/libp2p-stream`):** `5` unit + `2` doc-tests passed, `0` failed, `0` ignored.
- **Frontend lint & unit tests (`web/`):** Biome `npm run lint` (`0` errors) and `50` unit tests (`web/test/*.test.ts`) passed, `0` failed.
- **Embedded Web UI & API smoke test (`scripts/web-smoke.mjs`):** Automated isolated-CWD end-to-end HTTP verification against the compiled `backdit` binary.

---

## 2. Verified Integration & Unit Coverage

### 2.1 Integration Test Suites (`tests/*.rs`)

1. **`tests/disaster_recovery_drill_test.rs` (`4` tests):**
   - `test_end_to_end_capsule_export_and_clean_machine_hydration_drill`: Exports a sealed `RecoveryCapsule` from an active owner `MetadataDb` and hydrates a clean machine starting solely from a 24-word mnemonic.
   - `test_upload_source_populates_file_manifest_and_placements`: Verifies `BackupIntent`, `prepare_backup_chunk`, committed `14`-shard placements, and `finish_backup_with_pack`.
   - `test_aborted_placement_recovery_and_crash_journal_reconciliation`: Verifies detection and rollback (`Prepared -> RollingBack -> RolledBack`) of unfinished crash-interrupted placement journals.
   - `test_remote_8_of_14_p2p_reconstruction_drill_without_local_source_and_4_offline_hosts`: Deletes the local source file, takes `4` hosting peers offline, and verifies end-to-end remote `8`-of-`14` P2P stripe reconstruction.

2. **`tests/recovery_capsule_test.rs` (`1` test) + `src/recovery/engine/tests/`:**
   - `test_disaster_recovery_end_to_end_with_stale_and_offline_replicas`: Simulates `5` capsule replica hosts (`2` offline, `1` stale sequence `5`, `2` current sequence `10`), hedged `261`-byte header polling, `BLAKE3` verification, atomic `redb` hydration, and `StaleSequence` monotonicity rejection.
   - `src/recovery/engine/tests/tests_publish.rs`: Includes `test_publish_recovery_capsule_bounded_to_24_replicas_with_200_peers` and `test_chunked_capsule_5tb_catalog_and_delta_recovery`.
   - `src/recovery/engine/tests/tests_compact.rs` & `tests_restore.rs`: Covers base compaction, mid-compaction crash cleanup, stale host-directory IP fallback via DHT, delta chain recovery, and Sentinel capsule segment repair.

3. **`tests/scale_simulation_test.rs` (`6` tests):**
   - Synthetic `5 TiB` *metadata* catalog sizing, `redb` batch commit scaling, NTFS-bounded shard directory sharding, Kademlia logarithmic scaling simulation, crypto/RS CPU throughput, and memory-bounded stripe reconstruction.

4. **`tests/economics_simulation_test.rs` (`11` tests):**
   - Symmetric and asymmetric bilateral `GiB-hour` zero-sum conservation, `64 MiB` starter debt cap enforcement and reciprocal repayment, strict starter-pool isolation (`bytes_stored_by_peer > 0`), bootstrap pool exhaustion, `30d` spend/bank horizons, `40% -> 75%` elastic multiplier taper & 80%-uptime/`FullFetch` lock, Intern `-25` SoftBan + inbound `Store` rejection + prepaid credit slash + offline accrual freeze, owner-delete severance credit vs repair supersession, recovery capsule debt-cap bypass, ledger restoration on capsule hydration, fail-fast `METADATA_SCHEMA_VERSION = 5` rejection of older schema databases, and `v0.1.6` cryptographic binding/anti-substitution/anti-rollback regression coverage (`tests/crypto_binding_v016_test.rs`).

5. **`tests/protocol_fuzzing_test.rs` (`5` tests):**
   - Frame header length overflow bounds (`MAX_FRAME_BYTES`), control body fuzzing and tampered payload digests, timestamp window and clock-skew rejection, replay protection, and signature mutation checks.

6. **`tests/resource_scheduling_test.rs` (`10` tests):**
   - Sub-chunked token-bucket rate limiting without deadlock, midnight wrap-around `BackgroundSchedule`, atomic UTC-midnight volume resets, metered-mode behavior (`Urgent`/`Critical` bypass), route-class concurrency isolation, and host critical inbound accounting exemptions.

7. **`tests/integration_test.rs` (`2` tests):**
   - `test_metadata_database` and `test_peer_stats_tracking`.

8. **`tests/cli_hygiene_test.rs` (`1` test):**
   - `cli_version_and_help_do_not_create_logs_or_pollute_stdout`: verifies `backdit --version` and `backdit --help` emit clean stdout without creating `logs/` or `config/` directories.

### 2.2 Key Unit & Transport Suites (`src/`)
- **Sentinel audits, repair & local-source zero-WAN repair (`src/network/transport_tests/transport_sentinel_repair.rs`, `src/sentinel/tests.rs`):**
  - `sentinel_risk_audits_populate_stats_hosts_health_and_audit_coverage`
  - `sentinel_risk_audits_penalize_and_enqueue_repair_on_missing_or_corrupt_shard`
  - `sentinel_detects_on_disk_bitrot_no_flicker_hedged_download_and_heals` & `sentinel_detects_reframed_inner_payload_bitrot_and_heals`
  - `local_source_repair_avoids_wan_fetch_and_falls_back_when_modified`
  - `audit_file_and_healthy_repair_clear_stale_pressure_and_worker_keeps_manual_false`
  - `complete_healthy_repair_claim_abandons_plan_and_clears_job_and_pressure` & `reconcile_healthy_stripe_from_audit_clears_unclaimed_and_preserves_claimed` (`src/metadata/tests/repair_claims.rs`)
  - `healthy_grace_is_24h_while_urgent_stays_5m` (`src/metadata/repair_policy.rs`)
- **Garbage collection & pressure valve (`src/gc/tests/`):**
  - `test_gc_runs_initial_pass_after_startup_delay` (`15m` initial tick)
  - `test_gc_reclaims_abandoned_zero_contribution_debtors_without_touching_credited_peers`
  - `test_gc_retains_stale_partners_below_90_pct_and_never_evicts_recent_peers`
  - `test_gc_reclaims_oldest_stale_partners_down_to_80_percent_under_pressure` (`90% -> 80%` usable quota, `>= 60d` unreachable)
  - `test_gc_physical_disk_floor_and_honest_symmetric_prune_protection` (physical disk emergency floor + creditor/trusted/severance protection)
- **Local-path protected-directory guards & HTTP Range downloads (`src/api/tests/uploads_downloads.rs`):**
  - Verifies `403 Forbidden` when `download-local` targets `data_dir`, `data_dir/owned`, `chunks_dir`, or config directory, plus `206` / `416` HTTP byte-range downloads.
- **Reliable peer cache & address hygiene (`src/metadata/reliable_peers.rs`, `src/controller/distribution/tests/tests_part2.rs`):**
  - Covers `64`-entry LRU cache, `8`-hint cap, non-routable IP filtering, and swarm rejoin when bootnodes are offline.
- **Inbound Sybil, capsule, dust, connection & RPC rate-limiting guards (`src/network/protocol/host_tests/adversarial.rs`, `src/network/headroom.rs`, `src/network/events/mod.rs`, `src/network/transport_tests/transport_headroom.rs`):**
  - Covers `64 MiB` per-public-`/24`/`/48` starter caps (`allow_local_network = true` bypass), `0 MiB` reachability gate denying unbacked `/p2p-circuit` relayed starter loans, `4`-account / `1%` (`32-512 MiB`) unbacked `StoreCapsule` limits, `256`-object / `64 KiB` dust ratio caps with exact `bytes_hosted_for_peer` conservation, `4`-per-subnet / `24`-relayed inbound connection caps (`swarm.close_connection`), `<= 2` per-subnet Kademlia bucket diversity, and `PeerRpcRateLimiter` token buckets (`30`/`5s` `Audit`, `64`/`30s` `Get`).

---

## 3. Running Verification Locally

```bash
# 1. Frontend lint (Biome), unit tests, TypeScript check, Vite build & dependency audit
cd web && npm ci && npm run lint && npm test && npm run build && npm audit --audit-level=high && cd ..

# 2. Rust formatting, strict Clippy lints, license/advisory & unused-dep gates
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo deny check
cargo machete

# 3. Full Rust test suite (629 tests on Windows / 632 on Unix) + vendored libp2p-stream (5 unit + 2 doc-tests)
cargo test --manifest-path vendor/libp2p-stream/Cargo.toml --locked
cargo test --locked -- --test-threads=4

# 4. Release binary + isolated embedded Web UI smoke test
cargo build --release --locked
node scripts/web-smoke.mjs ./target/release/backdit   # or .\target\release\backdit.exe on Windows
```

---

## 4. Unproven Real-World WAN Milestones Ahead

Local unit, simulation, and loopback transport tests do **not** establish production WAN readiness. The following areas remain unproven until real multi-party alpha testing:
- **14+ distinct residential ISPs & home NATs:** Multi-week uptime, IP churn, and port-forwarding diversity across heterogeneous consumer routers.
- **CGNAT & DCUtR hole-punching at scale:** Real-world hole-punch success rates behind carrier-grade NAT and strict symmetric NATs using signaling-only Circuit Relay v2.
- **Real multi-TB WAN backup & restore:** End-to-end streaming of multi-terabyte archives over residential upstream links (as opposed to synthetic `5 TiB` metadata scaling in `tests/scale_simulation_test.rs`).
- **Repair throughput under live peer churn:** Real-world repair completion times and bandwidth behavior when multiple peers drop and rejoin concurrently across WAN latencies.
- **Independent security audit:** Third-party review of cryptography, `PlacementStreams`, and the HTTP/Web UI surface.
