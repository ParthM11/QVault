# QVault Implementation Roadmap

## M0 — Repository foundation

Status: complete (pending CI verification on the pushed commit).

Scope:

- Repository documentation.
- Engineering governance.
- Cargo workspace scaffold.
- GitHub Actions CI foundation.
- Issue and pull request templates.
- Threat model and security policy.

Acceptance criteria:

- Required documentation files exist.
- Cargo workspace builds and tests in CI.
- Formatting, linting, and unit test checks are enforced.
- No production cryptographic implementation is claimed.
- Human approval is recorded before M1.

## M1 — Cryptographic provider integration and Rust core

Status: in progress.

Binding decision: `rust-openssl` 0.10.82 with `openssl`/`openssl-sys`
0.9.118 and vendored OpenSSL 3.6.x. High-level safe APIs are used where
available (AES-256-GCM, HKDF, Argon2id, SHA-384, ML-DSA/SLH-DSA
sign/verify). Small reviewed `openssl-sys` FFI helpers are used only for
operations without safe bindings yet (PQC key generation,
ML-KEM encapsulate/decapsulate), each marked with `#[expect(unsafe_code)]`
and isolated in `qvault-provider`.

Planned scope:

- Review OpenSSL 3.5+ availability and EVP APIs for ML-KEM, ML-DSA, SLH-DSA, AES-256-GCM, HKDF, and Argon2id support.
- Select and justify the Rust OpenSSL binding strategy.
- Define provider traits in `qvault-core`.
- Implement a reviewed OpenSSL-backed provider in `qvault-provider`.
- Add OS CSPRNG integration.
- Add provider capability detection without silent algorithm downgrade.
- Add unit tests and authoritative test-vector verification where available.

Acceptance criteria:

- Provider abstraction supports approved algorithms only.
- Unsupported algorithms fail explicitly.
- No custom cryptographic primitives are introduced.
- OpenSSL version and provider capabilities are documented.
- Security review is completed before merge.

## M2 — QVault file format, encryption, decryption, and CLI

Planned scope:

- Write and approve the formal `.qvault` file-format specification.
- Implement canonical serialization and strict parsing.
- Implement chunked AES-256-GCM encryption and decryption.
- Implement ML-KEM encapsulation/decapsulation integration.
- Implement HKDF-SHA-384 key derivation.
- Implement authenticated metadata and final manifest.
- Add truncation, reordering, duplication, and mutation negative tests.
- Add CLI commands for key generation, encryption, decryption, and inspection.

Acceptance criteria:

- Format specification is reviewed and versioned.
- Round-trip encryption/decryption tests pass.
- Malformed and hostile containers are rejected safely.
- Resource limits are enforced.
- CLI behavior is documented.

## M3 — Key management and digital signatures

Planned scope:

- Secure private-key import/export.
- Argon2id-based private-key protection.
- Public-key fingerprints.
- ML-DSA-65 signature generation and verification.
- SLH-DSA-128s signature generation and verification.
- Optional signature envelopes in `.qvault` files.

Acceptance criteria:

- Private keys are never stored or transmitted in plaintext.
- Signature verification fails closed.
- Key-management negative tests pass.
- Security review is completed.

## M4 — Web application and local-first cryptography

Planned scope:

- Next.js, React, TypeScript, Tailwind CSS, and shadcn/ui application.
- Browser flow that keeps plaintext and private keys client-side.
- Reviewed browser-compatible provider only.
- Accessibility and responsive UX.
- Clear encryption/decryption/signature states.

Acceptance criteria:

- No private keys or plaintext leave the client.
- Browser cryptography is explicitly reviewed.
- No experimental cryptography is represented as production-ready.
- Accessibility checks pass.

## M5 — Python, JavaScript, and Rust SDKs

Planned scope:

- Rust SDK surface.
- Python SDK via PyO3.
- JavaScript SDK via reviewed native or WASM bindings.
- Consistent error handling and API documentation.

Acceptance criteria:

- SDKs share core behavior and test vectors.
- Packaging and installation documentation are complete.
- Cross-language interoperability tests pass.

## M6 — REST API, benchmarks, interoperability, and fuzzing

Planned scope:

- Axum REST API for approved non-secret operations.
- Authentication and authorization design.
- Benchmark and research tooling.
- Interoperability tests.
- Fuzzing for parsers and container handling.
- SBOM and dependency provenance automation.

Acceptance criteria:

- API cannot process private keys or plaintext files server-side.
- Fuzzing corpus and regression tests are maintained.
- Benchmark methodology is documented.
- Security scans pass.

## M7 — Independent security assessment and public release

Planned scope:

- Independent security review or audit.
- Public release preparation.
- Final documentation and support policy.
- Reproducible release artifacts where feasible.

Acceptance criteria:

- Audit scope and results are documented honestly.
- No unsupported security claims are made.
- Release checklist is complete.
- Human approval is recorded.
