# QVault Agent Instructions

These instructions apply to every AI agent, automation, and human contributor working in this repository.

## Mission

QVault is an open-source, accessible, interoperable post-quantum cryptography ecosystem based on established NIST standards. The project prioritizes correctness, interoperability, transparency, and security over implementation speed.

## Non-negotiable rules

- Never invent cryptographic algorithms, mathematical constructions, wire-format encodings, or security claims.
- Never implement cryptographic primitives from scratch.
- Use only approved algorithm families: ML-KEM-768, ML-DSA-65, SLH-DSA-128s, AES-256-GCM, HKDF-SHA-384, Argon2id, and SHA-384.
- Keep cryptographic operations behind the provider abstraction in `qvault-provider`.
- Do not transmit private keys or plaintext files to application servers.
- Do not store plaintext private keys.
- Do not log secrets, plaintext, private keys, passphrases, or sensitive file contents.
- Do not represent OpenSSL support as FIPS validation or certification.
- Do not claim an independent security audit unless one has actually been completed.
- Do not weaken tests, suppress warnings, or mark incomplete work as complete.

## Required reading before each milestone

Before starting any milestone or security-sensitive change:

1. Read `AGENTS.md`.
2. Read `ARCHITECTURE.md`.
3. Read `THREAT_MODEL.md`.
4. Review existing modules and dependencies.
5. Prepare a detailed implementation plan.
6. Define measurable acceptance criteria.
7. Obtain human approval where required.

After implementation:

1. Run formatting.
2. Run static analysis.
3. Run unit tests.
4. Run integration tests.
5. Run negative tests.
6. Run applicable interoperability tests.
7. Run security scans.
8. Update documentation.
9. Provide an implementation report.

## Module boundaries

- `qvault-core`: shared domain types, versioning, errors, and non-provider logic.
- `qvault-provider`: cryptographic provider abstraction and OpenSSL-backed implementations.
- `qvault-container`: `.qvault` serialization, parsing, authenticated chunks, and manifest handling.
- `qvault-keymanager`: key generation, import/export, protection, and fingerprints.
- `qvault-signatures`: ML-DSA and SLH-DSA signature envelopes and verification flows.
- `qvault-cli`: command-line interface.
- `qvault-api`: REST API integration layer.
- `web/`: Next.js frontend, added in M4.

The core library must never depend on the frontend. The frontend must never implement its own cryptographic primitives.

## Branching and review

- Use separate branches for independent work.
- Never allow agents to concurrently edit the same cryptographic module.
- Security-sensitive changes require independent review.
- No agent may independently approve or merge its own security-sensitive changes.
- Human approval is mandatory for cryptographic architecture changes, security-sensitive code, file-format changes, and production releases.

## File format rule

The `.qvault` format is not stable until a separate formal file-format specification is written, reviewed, and approved.

## Current milestone

M0 (repository foundation) and M1 (cryptographic provider integration and Rust core) are complete and verified by CI.

M2 (QVault file format, encryption, decryption, and CLI) is implemented and verified by CI. The `.qvault` format MUST NOT be treated as stable until the specification is approved and the test-vector suite in spec §16 exists.

M3 (key management and digital signatures) is complete and CI-verified: `qvault-signatures` owns signature envelopes, `qvault-keymanager` implements the `.qkey` Argon2id-protected key format (`docs/qvault-key-format.md`, draft) and a filesystem key store, and `qvault-cli` supports named keys. The `.qkey` format is likewise not stable until its specification is approved.

M4 (web application and local-first cryptography) is complete and CI-verified: `qvault-provider` has a feature-gated pure-Rust backend (`pure` feature; `openssl` remains the default native backend), `qvault-wasm` exposes the container API to JavaScript and is covered by `wasm-bindgen-test` end-to-end tests, and `web/` is a Next.js app performing all cryptography client-side. The two provider backends use different key encodings and are not interchangeable.

M5 (Python, JavaScript, and Rust SDKs) is complete and CI-verified: `qvault` is the Rust SDK facade, `sdks/python` provides PyO3 bindings (maturin wheel, 11 tests), `sdks/js` wraps the WASM module for Node.js (10 tests), and `qvault-vectors` generates shared interop vectors passed between CI jobs as artifacts — every SDK verifies the same signatures and decrypts the same Rust-produced container. All SDKs use the pure-Rust provider backend so key encodings are interchangeable.

M6 (REST API, benchmarks, interoperability, and fuzzing) is complete and CI-verified: `qvault-api` exposes only public-key operations (container inspect, signature verify, fingerprint, health, algorithms) and rejects any request carrying private-key or plaintext fields; `qvault-bench` provides the benchmark harness documented in `docs/benchmarks.md`; `fuzz/` adds cargo-fuzz targets for the container parsers with CI smoke runs; CI generates a CycloneDX SBOM artifact.

M7 (independent security assessment and public release) is complete for the agent-actionable scope: `docs/audit-scope.md` defines the proposed audit scope and records honestly that no independent audit has been performed; `docs/release-checklist.md` tracks release readiness; CI runs `cargo deny` license/bans/sources checks. v0.1.0 was released on 2026-12-11 (tag `v0.1.0`). The independent assessment itself remains a pending human action — no audit claim may be made until it exists.
