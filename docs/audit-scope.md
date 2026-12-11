# Security audit scope and status

This document defines what an independent security assessment of QVault
must cover, what has been reviewed so far, and — honestly — what has
**not** been reviewed. It exists so that no security claim in this
repository can be stronger than the evidence behind it.

## Status

**No independent security audit has been performed.** All review to
date has been internal: CI checks, unit/integration/negative tests,
fuzz smoke runs, dependency audits, and code review during
development. QVault makes no claim of independent assurance, FIPS
validation, or Common Criteria certification. OpenSSL support is not
FIPS-validated; the pure-Rust backend uses RustCrypto crates that
carry their own "never independently audited" upstream warnings.

## Audit scope (proposed)

An assessor should treat the following as in-scope, in priority order:

### 1. Cryptographic correctness

- `qvault-provider` (both `openssl` and `pure` backends): correct use of
  ML-KEM-768, ML-DSA-65, SLH-DSA-SHA2-128s, AES-256-GCM, HKDF-SHA-384,
  Argon2id, SHA-384 — parameters, key handling, zeroization where
  claimed, error paths.
- `qvault-container`: `.qvault` v1 implementation vs
  `docs/qvault-format.md` — AAD construction, nonce derivation,
  chunk ordering, manifest verification, signature envelope coverage
  (SHA-384 of the whole container prefix), truncation/replay/reorder
  resistance.
- `qvault-signatures`: domain separation, algorithm ID handling,
  envelope bounds.
- `qvault-keymanager`: `.qkey` Argon2id parameters, store path
  handling, name validation, passphrase handling.

### 2. Memory and parsing safety

- All `unsafe` code (isolated OpenSSL FFI in `qvault-provider`).
- Parser robustness: `qvault-container` header/record parsing under
  fuzzing (`fuzz/` targets: `inspect`, `decrypt`).
- Allocation limits: every length field must be bounds-checked before
  allocation (see `MAX_*` constants in `qvault-container`).

### 3. API and transport security

- `qvault-api`: bearer-token comparison (constant-time over SHA-256
  digests), forbidden-field rejection, body limits, error responses
  leaking no secret material.
- `qvault-wasm` / `web/`: no secret material leaves the client; WASM
  boundary handling of key/plaintext buffers.

### 4. Supply chain

- Dependency tree (`Cargo.lock`, `sbom` CI artifact), license
  compliance (`cargo deny`), known vulnerabilities (`cargo audit`).
- Reproducibility of release artifacts.

### 5. Specification soundness

- `docs/qvault-format.md` and `docs/qvault-key-format.md` are drafts;
  an audit should review them *before* they are declared stable, since
  format bugs are permanent once files exist in the wild.

## Known limitations to disclose to any auditor

- `.qvault` and `.qkey` formats are **drafts**, not stable specs.
- The RustCrypto pure backend is newer and less reviewed than the
  OpenSSL backend.
- No constant-time guarantees are claimed for the pure-Rust backend
  beyond what the underlying crates provide.
- WASM/browser path verified in Node.js (`wasm-bindgen-test`), not in
  a real browser engine in CI.
- Python SDK is source-build only; JS SDK targets Node.js.

## What internal verification currently covers

| Layer | Evidence |
|---|---|
| Unit/integration tests | `cargo test --workspace` on Linux/macOS/Windows; provider, container (14), keymanager, CLI e2e (9), facade, wasm (9), API router tests |
| Negative tests | Tamper, truncation, wrong-key, downgrade, trailing-garbage, forbidden-field cases |
| Interop | Shared vectors verified by Rust, Python (11 tests), JS (10 tests) |
| Fuzzing | cargo-fuzz smoke runs (60–120s/target) in CI on every push |
| Dependencies | `cargo audit` (0 vulnerabilities), CycloneDX SBOM artifact, `cargo deny` license/bans/sources checks |
| Static analysis | `cargo clippy --workspace --all-targets -D warnings`, `cargo fmt --check`, ESLint, `next build` |

## Requested human actions

1. Commission or perform an independent review per the scope above.
2. Approve or amend `docs/qvault-format.md` and
   `docs/qvault-key-format.md` before any 1.0 release.
3. Record the audit outcome honestly in `CHANGELOG.md` and here.
