# Security Policy

## Alpha & Unaudited Software Notice

Backdit `v0.1.19` is **early alpha software** and has **not** undergone an independent third-party security or cryptographic audit. Use at your own risk.

- Do not rely on Backdit as your sole backup for irreplaceable or sensitive data. Use it for test data.
- Encrypt archives externally (for example with Restic, Borg, or Kopia) before uploading them to Backdit.
- Keep the local HTTP API and embedded Web UI bound to `127.0.0.1:9011` (the default) and never expose port `9011` directly to the public internet.

## Supported Scope

Security fixes target the current `v0.1.19` codebase on `main`, including:
- Cryptographic key derivation, AEAD framing, RFC 9180 HPKE sealing, and BIP-39 recovery capsules (`src/account.rs`, `src/vault/`, `src/storage/sealing.rs`, `src/recovery/`).
- P2P wire codecs, `PlacementStreams` admission, PoW/Sybil guards, and address hygiene (`src/network/`).
- Local HTTP API authentication, CORS/CSP headers, path-traversal checks, and `download-local` protected-root guards (`src/api/`).
- Single-binary embedded Web UI asset serving (`web/`, `src/api/server.rs`).

## Reporting a Vulnerability

**Please do NOT open public GitHub issues for security vulnerabilities.**

Report vulnerabilities privately through **GitHub Private Vulnerability Reporting**:

1. Open the repository on GitHub: `https://github.com/cfelicio/backdit`
2. Go to **Security** -> **Advisories** -> **Report a vulnerability** (or **Security -> Report a vulnerability**).
3. Include:
   - Affected component, file path, or endpoint
   - Steps or proof-of-concept to reproduce
   - Impact assessment (confidentiality, integrity, availability, or local privilege boundary)

We will acknowledge reports and coordinate remediation before public disclosure.
