# Contributing to Backdit

Thank you for your interest in contributing to Backdit! Every bug report, test, documentation improvement, and pull request helps make Backdit safer and more reliable.

## Before You Start

- **Bug fixes, regression tests, and focused improvements:** Open a pull request directly. Keep each PR focused on one problem and avoid mixing unrelated refactors or mass reformatting.
- **Protocol, schema, or policy changes:** Open an Issue first to align on design before writing code if your change touches:
  - Wire protocols (`/backdit/1.3.0`, `/backdit/placement-stream/1.3.0`)
  - Persistence or config schemas (`METADATA_SCHEMA_VERSION = 5`, `CONFIG_SCHEMA_VERSION = 1`, `redb` tables, `postcard` record layouts)
  - Recovery capsule format or 24-word BIP-39 clean-machine restore
  - Stored filename/path conventions
  - Bilateral storage economy, eviction, or peer-banning policy

## Key Invariants & Code Rules

Backdit preserves in-place compatibility for active `v0.1.19+` deployments:

- **Persistence & config compatibility:** Keep `METADATA_SCHEMA_VERSION = 5` fail-closed behavior, append-only `postcard` enum variants/layouts, `CONFIG_SCHEMA_VERSION = 1` (`deny_unknown_fields`), and `b"SYMPACK2"` pack headers intact.
- **Crypto, wire & recovery safety:** Preserve bounded frame admission before allocation/deserialization, signed-envelope replay/timestamp checks, Reed-Solomon `8+6` geometry, owner-side HPKE sealing, and clean-machine recovery from the 24-word mnemonic alone.
- **HTTP API security:** Preserve Bearer auth middleware, `init_token`/`api_token` and single-use launch-code semantics, `nosniff`/`no-referrer`/`no-store` API headers, protected-path and Windows reserved-name/ADS refusals on local upload/download, and HTTP Range `206`/`416` behavior.
- **No panics in production Rust code:** Non-test code enforces `deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)`. Handle errors explicitly.
- **Build & dependency pins:** Do not change exact dependency pins (`libp2p-stream = "=0.5.0-alpha"` vendored patch, `ed25519-dalek = "=3.0.0"`) or remove `web/dist/.gitkeep` without discussion.

## Local Development Setup

- **Rust:** `1.100.0` (automatically selected via `rust-toolchain.toml`, including `rustfmt` and `clippy`)
- **Node.js:** `>=24.0.0` (used for the embedded React/Vite Web UI in `web/` and native TypeScript `node:test` suites)

### Running Checks Locally

Run the relevant checks before opening a pull request:

```bash
# 1. Frontend tests, TypeScript check, production build, and dependency audit
cd web
npm ci
npm test
npm run build
npm audit --audit-level=high
cd ..

# 2. Rust formatting, strict Clippy lints, and dependency/license checks
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo deny check

# 3. Vendored libp2p-stream tests and full Rust test suite
cargo test --manifest-path vendor/libp2p-stream/Cargo.toml --locked
cargo test --locked -- --test-threads=1
```

Optional end-to-end release smoke check (build `web/` first so UI assets embed into the binary):

```bash
cargo build --release --locked
node scripts/web-smoke.mjs ./target/release/backdit
# On Windows PowerShell, use npm.cmd for npm and .\target\release\backdit.exe
```

**Notes for running tests:**
- Use `--test-threads=1` for deterministic local P2P transport tests.
- On Linux, if cryptographic memory locking fails during tests, raise the locked-memory limit (for example `ulimit -l 262144`).

## Testing & Cross-Platform Expectations

- Include a regression test that fails before your fix and passes after.
- Backdit targets Linux, Windows, and macOS. Keep production code cross-platform, and gate OS-specific tests with `#[cfg(unix)]` or `#[cfg(windows)]` when a test relies on platform-specific filesystem behavior.
- If you cannot run a check in your local environment, note what ran and what did not in your PR description.

## AI-Assisted Contributions & Git Authorship

- AI coding tools are welcome as long as you personally review, understand, verify, and stand behind every line you submit.
- Check that your local `git config user.name` and `git config user.email` are set to your own GitHub identity (not an AI tool default) so GitHub attributes your commits to you. Optional `Co-Authored-By:` trailers are fine.

## Security & License

- **Security vulnerabilities:** Please report security issues privately using the process in [SECURITY.md](SECURITY.md). Do not disclose vulnerabilities in public issues or pull requests.
- **License:** By contributing to Backdit, you agree that your contributions will be licensed under **`AGPL-3.0-only`** (see [LICENSE](LICENSE)).
