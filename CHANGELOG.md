# Changelog

All notable changes to QVault will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html) once a stable release exists.

## [Unreleased]

### Fixed

- `qvault --help` and `qvault --version` now print to stdout and exit 0
  instead of printing an `error:` prefix and exiting 1 (clap help/version
  pseudo-errors are no longer treated as parse failures).
- Environment variables use the correct single-V spelling
  (`QVAULT_PASSPHRASE`, `QVAULT_HOME`, `QVAULT_API_TOKEN`, `QVAULT_API_ADDR`);
  the legacy double-V spellings remain accepted for backward compatibility.

## [0.1.0] - 2026-12-11

First public release. Pre-1.0: the `.qvault` and `.qkey` formats are
approved for this release but may still evolve; the committed test
vectors are the compatibility reference. No independent security audit
has been performed — see `docs/audit-scope.md`.

### Added

- M0 repository foundation.
- Engineering governance documentation.
- Architecture, threat model, security policy, and contribution guidance.
- Rust Cargo workspace scaffold for planned crates.
- GitHub Actions CI foundation.
- GitHub issue and pull request templates.
- M1 provider-neutral cryptographic types in `qvault-core`.
- M1 OpenSSL EVP provider in `qvault-provider` covering ML-KEM-768, ML-DSA-65,
  SLH-DSA-SHA2-128s, AES-256-GCM, HKDF-SHA-384, Argon2id, and SHA-384.
- `.qvault` file format specification draft (`docs/qvault-format.md`).
- `qvault-container`: `.qvault` v1 encryption, decryption, verification, and
  header inspection with strict parsing limits and negative tests.
- `qvault-keymanager`: key generation and raw SPKI/PKCS#8 import/export.
- `qvault-cli`: `keygen`, `encrypt`, `decrypt`, and `info` commands.
- Incremental SHA-384 hasher in the `CryptoProvider` trait for streaming
  signature coverage.
- `qvault-signatures`: signature-algorithm wire IDs, `.qvault` signature
  envelope codec, and domain-separated sign/verify helpers.
- `qvault-keymanager`: `.qkey` Argon2id-protected private-key format
  (`docs/qvault-key-format.md`) and a `~/.qvault/keys` filesystem key store.
- `qvault-cli`: `keys` command, `keygen --name` protected key generation,
  key arguments that accept file paths or key-store names, and passphrase
  support via `QVVAULT_PASSPHRASE` or interactive prompt.
- `qvault-provider`: feature-gated backends — `openssl` (default, native)
  and `pure` (pure-Rust RustCrypto backend: `ml-kem`, `ml-dsa`, `slh-dsa`,
  `aes-gcm`, `hkdf`, `sha2`, `argon2`, portable to `wasm32`).
- `qvault-wasm`: `wasm-bindgen` API exposing key generation, `.qvault`
  encrypt/decrypt/inspect, signing, verification, and fingerprints to
  JavaScript.
- `web/`: Next.js + TypeScript + Tailwind application performing all
  cryptography client-side in the browser via the WASM module.
- `qvault`: high-level Rust SDK facade over the pure-Rust provider.
- `qvault-vectors`: interop vector generator producing shared
  cross-language test vectors (`interop/vectors/`, generated artifact).
- `sdks/python`: PyO3/maturin Python SDK (`pip install` from source).
- `sdks/js`: TypeScript JavaScript SDK wrapping the WASM bindings for
  Node.js.
- `qvault-api`: Axum REST API exposing only public-key operations
  (inspect, verify, fingerprint, health, algorithms); rejects requests
  containing private-key or plaintext fields; optional bearer-token auth
  with constant-time comparison. See `docs/api.md`.
- `qvault-bench`: benchmark harness for key generation, container
  encrypt/decrypt throughput, and signature operations. See
  `docs/benchmarks.md`.
- `fuzz/`: cargo-fuzz targets for `.qvault` container inspection and
  decryption parsers, with CI smoke runs.
- CI: CycloneDX SBOM generation uploaded as a build artifact.
- `docs/audit-scope.md`: proposed independent-audit scope, internal
  verification evidence, and honest statement that no independent audit
  has been performed.
- `docs/release-checklist.md`: pre-release checklist separating agent-
  completable items from required human actions.
- CI: `cargo deny` license/bans/sources checks (`deny.toml`).
- `.qvault` format test vectors per spec §16: golden containers
  (empty/single/multi/metadata/ML-DSA-65/SLH-DSA signed) and nine
  negative vectors committed under `interop/format-vectors/`, generated
  by `qvault-vectors --bin format_vectors` and verified by
  `crates/qvault-vectors/tests/format_vectors.rs`.
- `.gitattributes` marks `.qvault`/`.qkey` artifacts binary; path
  dependencies now carry `version` fields for publishability.

### Security

- Documented initial threat model and security review requirements.
- Established rule that cryptographic operations remain behind provider abstractions.
- Established rule that private keys and plaintext must not be transmitted to application servers.
