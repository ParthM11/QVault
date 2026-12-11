# QVault Architecture

## Overview

QVault is a modular Rust workspace with a separately developed Next.js frontend. The architecture separates cryptographic operations, container serialization, key management, signatures, user interfaces, and API integration.

## Approved stack

- Rust Cargo workspace.
- OpenSSL 3.5 LTS or newer supported security-patched release through OpenSSL EVP APIs.
- Operating-system cryptographically secure randomness.
- Next.js, React, TypeScript, Tailwind CSS, and shadcn/ui for the web application.
- Axum for the REST API.
- Python via PyO3, JavaScript via reviewed native/WASM bindings, and Rust SDK support.
- Docker and GitHub Actions for infrastructure.

## Workspace crates

| Crate | Responsibility |
| --- | --- |
| `qvault-core` | Shared domain types, constants, version identifiers, errors, and provider-neutral interfaces. |
| `qvault-provider` | Cryptographic provider abstraction and reviewed provider implementations. |
| `qvault-container` | `.qvault` format parsing, canonical serialization, chunk authentication, metadata, and manifest verification. |
| `qvault-keymanager` | Key generation, import/export, passphrase protection, fingerprints, and secure storage boundaries. |
| `qvault-signatures` | ML-DSA-65 and SLH-DSA-128s signature envelope handling. |
| `qvault-cli` | Command-line user interface. |
| `qvault-api` | REST API layer for approved non-secret operations. |

## Dependency direction

Allowed high-level flow:

```text
qvault-cli / qvault-api / future SDKs
        |
        v
qvault-container / qvault-keymanager / qvault-signatures
        |
        v
qvault-core interfaces
        |
        v
qvault-provider implementations
```

Rules:

- `qvault-core` must not depend on provider-specific APIs.
- `qvault-provider` must not depend on container, keymanager, signature, CLI, or API crates.
- `qvault-container` must not perform raw cryptographic primitives directly; it must call provider interfaces.
- `qvault-keymanager` must not store plaintext private keys.
- `qvault-api` must never accept private keys or plaintext files for server-side cryptographic processing.
- The future frontend must call reviewed local/browser cryptography or a local backend; it must not reimplement primitives.

## Cryptographic algorithms

Approved defaults:

- ML-KEM-768 for key establishment.
- AES-256-GCM for authenticated symmetric encryption.
- HKDF-SHA-384 for key derivation.
- ML-DSA-65 for default digital signatures.
- SLH-DSA-128s as the alternative signature algorithm.
- Argon2id for password-based private-key protection.
- SHA-384 for hashing and fingerprints where specified.

OpenSSL EVP is the production provider for native targets. A second, pure-Rust backend (`PureRustProvider`, built on reviewed RustCrypto crates: `ml-kem`, `ml-dsa`, `slh-dsa`, `aes-gcm`, `hkdf`, `sha2`, `argon2`) serves portable targets including `wasm32-unknown-unknown` for the browser application. The two backends are feature-gated (`openssl` default, `pure`) and are not interchangeable: they use different key encodings (PKCS#8/SPKI DER vs. raw key material).

## `.qvault` container direction

The planned container includes:

- Magic identifier.
- Format version.
- Algorithm identifiers.
- Recipient public-key fingerprint.
- ML-KEM encapsulation ciphertext.
- HKDF salt.
- Nonce information.
- Encrypted metadata.
- Authenticated encrypted chunks.
- Authenticated final manifest.
- Optional digital signature envelope.

The formal serialization specification must be written and approved before the format is treated as stable. Parsing must enforce strict bounds and reject malformed lengths, unsupported versions, unknown required algorithms, truncated data, reordered chunks, duplicated chunks, and unauthenticated modifications.

## Security boundaries

- Private keys and plaintext remain client-side.
- Secrets must not be logged.
- Provider selection must not silently downgrade algorithms.
- All parsing and deserialization must enforce strict input-size limits.
- Error messages must not reveal secrets or sensitive plaintext.
- Cryptographic operations must use OS CSPRNGs.

## Current status

M0 contains repository documentation and workspace scaffolding only. No production cryptographic implementation is present yet.
