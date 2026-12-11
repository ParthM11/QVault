# QVault Threat Model

This document describes the initial threat model for QVault. It is a living document and must be updated before each security-sensitive milestone.

## Assets

- Plaintext files selected for encryption.
- Private keys, especially ML-KEM private keys and signing private keys.
- Passphrases used for private-key protection.
- Public keys and recipient fingerprints.
- `.qvault` encrypted containers.
- File metadata, filenames, sizes, chunk counts, and signatures.
- API credentials and authentication tokens for future services.
- Build integrity, dependency provenance, and release artifacts.

## Actors and adversaries

- External network attackers attempting to modify or truncate encrypted files.
- Malicious or compromised recipients attempting to alter files or signatures.
- Local attackers with limited filesystem access.
- Malicious dependency or build-system compromises.
- Future API attackers targeting authentication, authorization, or metadata endpoints.
- Quantum-capable future adversaries motivating PQC adoption.

## Trust boundaries

1. User application to local cryptographic core.
2. Local cryptographic core to OpenSSL/provider backend.
3. Client-side encryption to server-side storage or transport.
4. Public-key distribution to fingerprint verification.
5. Build system to release artifacts.
6. API clients to REST endpoints.

Private keys and plaintext files must not cross the boundary to application servers.

## Threats and required mitigations

| Threat | Required mitigation |
| --- | --- |
| Ciphertext modification | AES-256-GCM authentication and authenticated metadata/manifest. |
| Truncation | Authenticated final manifest with total size and chunk count. |
| Chunk reordering or duplication | Authenticated chunk indexes and manifest validation. |
| Nonce reuse | Unique nonce construction per file encryption key; formal specification required. |
| Algorithm downgrade | Explicit algorithm identifiers and strict rejection of unsupported or downgraded selections. |
| Malformed container parsing | Strict bounds, canonical encoding, version checks, and fuzz testing. |
| Private-key theft | Argon2id protection, OS-backed secure storage where available, no plaintext storage. |
| Passphrase guessing | Argon2id with reviewed parameters and optional hardware-backed protection later. |
| Public-key substitution | Recipient fingerprints and out-of-band verification guidance. |
| Dependency compromise | Dependency review, vulnerability scanning, SBOM, provenance, and pinned/reviewed releases. |
| Secret leakage | Secret scanning, secure logging policy, and no plaintext/private-key logging. |
| Unauthenticated decryption | Decryption must fail unless all required authentication checks pass. |
| Resource exhaustion | Strict input-size limits and bounded allocations. |
| Supply-chain build tampering | Reproducible build checks where feasible and protected release process. |

## Assumptions

- The operating system provides a cryptographically secure random source.
- OpenSSL or another approved provider is correctly configured and patched.
- Users protect private-key files and passphrases appropriately.
- Public-key fingerprints are verified through an appropriate channel before use.
- Browser cryptography, when introduced, must use an explicitly reviewed implementation.

## Out of scope for initial releases

- Multi-party threshold cryptography.
- Homomorphic encryption.
- General-purpose secure messaging.
- Claims of FIPS validation.
- Claims of independent audit before an actual audit is completed.

## Review triggers

Threat model review is required before:

- M1 provider integration.
- M2 file format and container implementation.
- M3 key management and signatures.
- M4 browser cryptography.
- M6 public API exposure.
- M7 release.
