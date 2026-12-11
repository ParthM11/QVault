# QVault File Format Specification

**Status:** v1 — approved by the project owner for the 0.1.0 release. The format may still evolve before a 1.0 stability declaration; the committed test-vector suite (`interop/format-vectors/`) is the compatibility reference.
**Applies to:** `.qvault` files produced and consumed by QVault tooling.
**Stability:** Pre-1.0. Implementations should pin the format version and test against the committed vectors; breaking changes require a format revision.

---

## 1. Scope and goals

This document specifies the binary container format for QVault encrypted files. It defines the exact byte layout, key schedule, authentication bindings, parsing rules, and resource limits required for interoperable implementations.

Design goals, in priority order:

1. **Confidentiality** — file contents and metadata are encrypted with AES-256-GCM under keys derived from an ML-KEM-768 shared secret.
2. **Integrity** — every byte after the header is covered by an AEAD tag; the header is covered indirectly through an authenticated header digest.
3. **Authenticity of structure** — chunk order, chunk count, lengths, algorithm identifiers, and format version are all authenticated. Truncation, reordering, duplication, deletion, and ciphertext modification are detected.
4. **No silent downgrade** — algorithm identifiers live inside the authenticated region; unknown identifiers are rejected, never substituted.
5. **Interoperability** — canonical serialization, big-endian integers, explicit length prefixes, no ambiguity.
6. **Streaming-friendly** — encryption and decryption are single-pass; only the manifest requires the file tail.

This format uses only approved QVault primitives: ML-KEM-768, AES-256-GCM, HKDF-SHA-384, SHA-384, and optionally ML-DSA-65 or SLH-DSA-SHA2-128s for signatures. No custom cryptography is introduced.

## 2. Definitions and notation

- All multi-byte integers are **unsigned big-endian** unless stated otherwise.
- `u8`, `u16`, `u32`, `u64` denote fixed-width unsigned integers.
- `||` denotes concatenation.
- `SHA-384(x)` denotes the 48-byte SHA-384 digest of byte string `x`.
- `HKDF-ExtractAndExpand(salt, ikm, info, L)` denotes HKDF-SHA-384 as specified in RFC 5869.
- "CSPRNG" denotes the operating system's cryptographically secure random number generator.
- A *block* is a self-delimiting AEAD record: `ct_len u32 || nonce 12 || ciphertext || tag 16`, where `ct_len` is the length of `ciphertext` only (the 16-byte tag is not counted). For metadata and manifest blocks the nonce is 12 random bytes from the CSPRNG, stored explicitly.

## 3. Algorithm identifier registry

Algorithm identifiers are `u16` values recorded in the header. Implementations must reject any identifier not listed here. The registry is versioned with the format; new algorithms require a format revision.

| ID | Algorithm | Role |
| --- | --- | --- |
| `0x0001` | ML-KEM-768 | Key encapsulation mechanism |
| `0x0002` | ML-DSA-65 | Digital signature |
| `0x0003` | SLH-DSA-SHA2-128s | Digital signature |
| `0x0010` | AES-256-GCM | Symmetric encryption |
| `0x0011` | HKDF-SHA-384 | Key derivation |
| `0x0013` | SHA-384 | Hashing |

Reserved ranges: `0x0000` and `0xFFF0`–`0xFFFF` are invalid. All other unassigned values must be rejected.

## 4. Container layout

A `.qvault` file is a single sequential byte stream:

```text
┌──────────────────────────────────────────────────────────┐
│ Header            fixed-size, plaintext, self-describing │
├──────────────────────────────────────────────────────────┤
│ Metadata block    AEAD-encrypted file metadata           │
├──────────────────────────────────────────────────────────┤
│ Chunk records     AEAD-encrypted plaintext chunks        │
│   chunk 0 .. chunk N-1   (N = chunk_count)               │
├──────────────────────────────────────────────────────────┤
│ Manifest block    AEAD-encrypted final manifest          │
├──────────────────────────────────────────────────────────┤
│ Signature envelope  optional, plaintext                  │
└──────────────────────────────────────────────────────────┘
```

Parsing is strictly sequential. There MUST be no trailing bytes after the signature envelope (or after the manifest when no signature is present).

## 5. Header

The header is fixed-size and plaintext. Its fields select algorithms and carry the KEM ciphertext, salt, and nonce material.

| Offset | Field | Size | Value / description |
| --- | --- | --- | --- |
| 0 | `magic` | 4 | ASCII `QVLT` (bytes `51 56 4C 54`) |
| 4 | `format_version` | u16 | `1` for this revision |
| 6 | `header_length` | u16 | Total header size in bytes; v1 = `1194` |
| 8 | `flags` | u16 | Reserved; MUST be `0x0000` in v1 — readers MUST reject any nonzero value |
| 10 | `kem_alg` | u16 | `0x0001` (ML-KEM-768) |
| 12 | `cipher_alg` | u16 | `0x0010` (AES-256-GCM) |
| 14 | `kdf_alg` | u16 | `0x0011` (HKDF-SHA-384) |
| 16 | `signature_alg` | u16 | `0` = no signature; `0x0002` = ML-DSA-65; `0x0003` = SLH-DSA-SHA2-128s |
| 18 | `chunk_size` | u32 | Plaintext bytes per chunk; v1 range `[65536, 16777216]`, recommended `1048576` |
| 22 | `chunk_nonce_prefix` | 4 | Random per-file nonce prefix from CSPRNG |
| 26 | `hkdf_salt` | 32 | Random salt from CSPRNG |
| 58 | `recipient_fingerprint` | 48 | `SHA-384(recipient public key SPKI DER)` |
| 106 | `kem_ciphertext` | 1088 | ML-KEM-768 encapsulation ciphertext (fixed size for this algorithm) |
| **Total** | | **1194** | |

Rules:

- `header_length` MUST equal `1194` in v1. The field exists so future format revisions can extend the header without changing the parse model; v1 readers MUST reject any other value.
- `recipient_fingerprint` lets the sender confirm the intended recipient key and lets tooling display a stable key identifier. It is informational; authenticity comes from the AEAD tags and manifest, not from this field alone.
- `kem_ciphertext` size is fixed at 1088 bytes because `kem_alg` is pinned to ML-KEM-768 in v1.
- The header is **not** directly covered by an AEAD tag. It is authenticated indirectly: `SHA-384(header)` is bound into the metadata and manifest AAD and plaintext (§8, §10). Any header modification causes decryption or verification to fail.

## 6. Key schedule

Let `SS` be the 32-byte ML-KEM-768 shared secret (encapsulation on the sender side, decapsulation on the recipient side).

```text
file_key      = HKDF-ExtractAndExpand(hkdf_salt, SS, "QVault/v1/file-key",      32)
metadata_key  = HKDF-ExtractAndExpand(hkdf_salt, SS, "QVault/v1/metadata-key",  32)
manifest_key  = HKDF-ExtractAndExpand(hkdf_salt, SS, "QVault/v1/manifest-key",  32)
```

- `file_key` encrypts chunk records.
- `metadata_key` encrypts exactly one message: the metadata block.
- `manifest_key` encrypts exactly one message: the manifest block.
- Distinct HKDF `info` labels provide domain separation. Each derived key is used for exactly one purpose.
- `SS` MUST be zeroized after key derivation. Derived keys SHOULD be zeroized when no longer needed.

**Nonce-reuse argument:** `SS` is fresh per file because each encryption performs a fresh ML-KEM encapsulation. Therefore `file_key`, `metadata_key`, and `manifest_key` are fresh per file. Within a file, chunk nonces are unique by construction (§7). No AES-GCM key/nonce pair is ever reused.

## 7. Chunk records

Plaintext is split into `chunk_count` records. All chunks except the last contain exactly `chunk_size` plaintext bytes; the last contains `plaintext_len − (chunk_count−1)·chunk_size` bytes, which lies in `[1, chunk_size]` whenever `chunk_count > 0`. When `plaintext_len = 0`, `chunk_count = 0` and no chunk records exist.

For chunk index `i` (`0 ≤ i < chunk_count`):

```text
nonce_i = chunk_nonce_prefix || u64_be(i)          // 4 + 8 = 12 bytes
aad_i   = "QVault-Chunk-v1" || u64_be(i) || u64_be(chunk_pt_len_i)
ct_i    = AES-256-GCM-Encrypt(file_key, nonce_i, aad_i, pt_i) || tag(16)
```

- `chunk_pt_len_i` is `chunk_size` for all chunks except the last, which is `plaintext_len − (chunk_count−1)·chunk_size`.
- The chunk index inside `aad_i` binds each record to its position: reordering or swapping chunks fails tag verification.
- The length inside `aad_i` binds each record's plaintext size: truncation or extension of a chunk fails.
- Chunk records have no per-record header; boundaries are fully determined by `chunk_size`, `chunk_count`, and `plaintext_len` from the authenticated metadata.
- `chunk_count` MUST satisfy `chunk_count = ceil(plaintext_len / chunk_size)` (with `chunk_count = 0` iff `plaintext_len = 0`).

## 8. Metadata block

The metadata block appears immediately after the header and is a §2 *block* encrypted under `metadata_key`.

AAD:

```text
aad_metadata = "QVault-Metadata-v1" || SHA-384(header_bytes)
```

Plaintext layout (canonical, big-endian):

| Field | Size | Description |
| --- | --- | --- |
| `magic` | 4 | ASCII `QVMT` |
| `version` | u16 | `1` |
| `header_hash` | 48 | `SHA-384(header_bytes)` (redundant with AAD; explicit for auditing) |
| `chunk_size` | u32 | Must equal header `chunk_size` |
| `chunk_count` | u64 | Number of chunk records |
| `plaintext_len` | u64 | Total plaintext bytes |
| `filename_len` | u16 | Length of `filename` in bytes; `0` = absent |
| `filename` | var | UTF-8 original filename, no path separators required but permitted as opaque text |
| `comment_len` | u16 | Length of `comment` in bytes; `0` = absent |
| `comment` | var | UTF-8 free-text comment |
| `reserved` | u16 | `0` |

Rules:

- `chunk_size`, `chunk_count`, and `plaintext_len` in metadata MUST agree with the header and with each other per §7.
- `filename` and `comment` are optional display metadata only; they carry no security semantics.
- `header_hash` MUST equal `SHA-384` of the exact header bytes; readers verify this before trusting any metadata field.
- Implementations MUST reject `filename_len`/`comment_len` values that exceed the block's plaintext length or the §12 limits.

## 9. Manifest block

The manifest block appears after the last chunk record and is a §2 *block* encrypted under `manifest_key`.

AAD:

```text
aad_manifest = "QVault-Manifest-v1" || SHA-384(header_bytes) || SHA-384(metadata_plaintext)
```

Plaintext layout:

| Field | Size | Description |
| --- | --- | --- |
| `magic` | 4 | ASCII `QVMF` |
| `version` | u16 | `1` |
| `header_hash` | 48 | `SHA-384(header_bytes)` |
| `metadata_hash` | 48 | `SHA-384(metadata_plaintext)` |
| `chunk_size` | u32 | Must equal header `chunk_size` |
| `chunk_count` | u64 | Must equal metadata `chunk_count` |
| `plaintext_len` | u64 | Must equal metadata `plaintext_len` |
| `reserved` | u16 | `0` |

Rules:

- The manifest is the **completeness anchor**: a file is only valid if the manifest block is present, authenticates, and its fields agree with the header and metadata. A truncated file cannot produce a valid manifest because the manifest itself is missing or its AAD/tag check fails.
- `metadata_hash` binds the manifest to the exact metadata plaintext, preventing metadata substitution.
- Readers MUST verify: `header_hash`, `metadata_hash`, `chunk_size`, `chunk_count`, and `plaintext_len` consistency across header, metadata, and manifest before releasing any plaintext.

## 10. Signature envelope (optional)

Present only when `header.signature_alg != 0`. It is plaintext and self-delimiting, appended after the manifest block.

| Field | Size | Description |
| --- | --- | --- |
| `envelope_length` | u32 | Total bytes of this envelope including this field |
| `sig_alg` | u16 | Must equal `header.signature_alg` |
| `signer_fingerprint` | 48 | `SHA-384(signer public key SPKI DER)` |
| `signer_key_len` | u32 | Length of `signer_key_der` |
| `signer_key_der` | var | Signer public key, DER-encoded SPKI |
| `signature` | var | Signature bytes; `sig_len = envelope_length − 58 − signer_key_len` |

Signature input:

```text
signed_digest = SHA-384( all file bytes from offset 0 through end of manifest block )
signature    = Sign( "QVault-Sign-v1" || signed_digest )
```

- The signature covers the entire container prefix, including the header — closing the gap that the header is not AEAD-covered.
- Verification MUST: check `sig_alg == header.signature_alg`; check `signer_fingerprint == SHA-384(signer_key_der)`; recompute `signed_digest` over the exact byte range; and verify the signature with `signer_key_der`.
- The signature is an *additional* authenticity layer. Confidentiality and structural integrity do not depend on it; a file with `signature_alg = 0` is still fully authenticated by the AEAD layer.

## 11. Parsing and verification algorithm

Encryption (sender):

1. Generate ephemeral ML-KEM-768 key pair for the recipient's public key; encapsulate → `(SS, kem_ciphertext)`.
2. Draw `hkdf_salt`, `chunk_nonce_prefix` from CSPRNG.
3. Derive `file_key`, `metadata_key`, `manifest_key` per §6.
4. Emit header.
5. Emit metadata block (§8) using `metadata_key`.
6. For each chunk `i`: emit chunk record per §7.
7. Emit manifest block (§10) using `manifest_key`.
8. If signing: compute `signed_digest` over bytes `0..end_of_manifest`, append signature envelope (§11).

Decryption/verification (recipient):

1. Read and structurally validate header: magic, `format_version == 1`, `header_length == 1194`, `flags == 0`, all algorithm IDs in the §3 registry, `chunk_size` in range, `kem_ciphertext` length 1088.
2. Decapsulate `kem_ciphertext` with recipient private key → `SS`; derive the three keys per §6.
3. Optionally check `recipient_fingerprint == SHA-384(own SPKI DER)` as an early sanity check (informational only).
4. Read and decrypt the metadata block; verify its AAD, tag, `magic`, `version`, `header_hash`, and internal consistency per §8.
5. Read exactly `chunk_count` chunk records of the sizes implied by `chunk_size`/`plaintext_len`; decrypt and verify each tag. Write plaintext only after each tag verifies (streaming) — or buffer per implementation policy.
6. Read and decrypt the manifest block; verify AAD, tag, `magic`, `version`, `header_hash`, `metadata_hash`, and cross-field consistency per §9.
7. If `signature_alg != 0`: parse and verify the signature envelope per §11; require `envelope_length` to consume exactly the remaining bytes.
8. Reject the file if any step fails. There is no partial-success mode.

## 12. Resource and input-size limits

Implementations MUST enforce these limits before allocating memory:

| Item | Limit |
| --- | --- |
| `chunk_size` | `[65536, 16777216]` bytes |
| `chunk_count` | `≤ 1,048,576` |
| `plaintext_len` | `≤ chunk_size × chunk_count` and `≤ 17592186044416` (16 TiB) |
| Metadata block ciphertext | `≤ 262144` bytes (256 KiB) |
| `filename_len`, `comment_len` | `≤ 65535` each, and within block bounds |
| Manifest block ciphertext | `≤ 65536` bytes (64 KiB) |
| Signature envelope | `≤ 131072` bytes (128 KiB; accommodates SLH-DSA signatures) |
| `signer_key_len` | `≤ 16384` bytes |
| Trailing bytes after final section | `0` — MUST be rejected |

Decompression bombs, oversized length prefixes, and count/length mismatches MUST be rejected before allocation, never after.

## 13. Canonical serialization rules

- All integers big-endian, fixed width, no padding.
- Every variable-length field is preceded by an explicit length prefix.
- No optional fields: presence is determined by fixed fields (`signature_alg`, `filename_len`, `comment_len`).
- No trailing bytes anywhere.
- Strings are UTF-8; invalid UTF-8 in `filename`/`comment` is a parse error.
- Writers MUST emit fields in the order specified; readers MUST reject out-of-order or missing fields.
- Two compliant writers MAY produce different ciphertext (random salt, nonce prefix, KEM encapsulation, AEAD nonces) but MUST produce identical plaintext layouts.

## 14. Security considerations

| Threat | Mechanism |
| --- | --- |
| Ciphertext modification | AES-256-GCM tag on every chunk, metadata, and manifest |
| Truncation | Manifest is the authenticated tail; missing/invalid manifest fails; `plaintext_len`/`chunk_count` cross-checked |
| Reordering | Chunk index in AAD; sequential parse; manifest counts |
| Duplication | Sequential parse + exact `chunk_count`; index in AAD prevents replay at another position |
| Chunk deletion | `chunk_count` and `plaintext_len` consistency across metadata and manifest |
| Header tampering / algorithm downgrade | `SHA-384(header)` bound into metadata+manifest AAD and plaintext; unknown alg IDs rejected; version pinned |
| Metadata tampering | AEAD + `header_hash`/`metadata_hash` binding |
| Nonce reuse | Fresh KEM shared secret per file → fresh `file_key`; per-chunk counter nonces; single-use metadata/manifest keys with random nonces |
| Key compromise scope | Per-file ephemeral keys; no long-term symmetric key material in the container |
| Signing-key confusion | `sig_alg` cross-checked between header and envelope; signer fingerprint verified |

Limitations to document honestly:

- The header is plaintext: algorithm choices, chunk size, salt, nonce prefix, recipient fingerprint, and KEM ciphertext length are visible. This is intentional for interoperability and does not weaken confidentiality.
- Metadata is encrypted but its *size* is visible.
- The format provides no deniability or anonymity properties.
- Security reduces to ML-KEM-768, AES-256-GCM, HKDF-SHA-384, and the signature scheme; QVault adds no new hardness assumptions.
- v1 requires `plaintext_len` and `chunk_count` to be known before encryption begins, because the authenticated metadata precedes the chunk records. Encrypting non-seekable streams (e.g., pipes) therefore requires spooling to temporary storage or a two-pass approach. This is an accepted v1 limitation; the format does not change if a future revision relaxes it.

## 15. Versioning and compatibility

- `format_version` is a `u16`. v1 = `1`. Readers MUST reject versions they do not implement.
- Minor, backward-compatible extensions (e.g., new optional metadata fields) require a new `format_version` and a specification update; they MUST NOT be smuggled into v1 via `flags` or `reserved` fields — nonzero `flags`/`reserved` are rejected in v1.
- Algorithm identifiers are pinned per version through the §3 registry.
- Implementations MUST NOT guess or downgrade: an unknown `kem_alg`, `cipher_alg`, `kdf_alg`, or `signature_alg` is a hard error.

## 16. Test-vector requirements (for M2 acceptance)

Before the format is declared stable, the project MUST publish:

1. A deterministic test-vector generator (fixed entropy injection for KEM/AEAD nonces where the provider permits, otherwise recorded vectors).
2. Golden `.qvault` files covering: empty file, single-chunk file, multi-chunk file, file with filename+comment, signed file (ML-DSA-65 and SLH-DSA-SHA2-128s), and unsigned file.
3. Negative vectors: bit-flipped chunk, swapped chunks, truncated file, duplicated chunk, modified header alg ID, wrong recipient key, wrong signature key, trailing garbage.
4. A cross-implementation round-trip check once a second implementation exists.

## 17. Design decisions (resolved)

The following choices were delegated to the engineering team and are now fixed for v1:

1. **Chunk size:** default `1048576` (1 MiB); permitted range `[65536, 16777216]`. Rationale: large enough for throughput, small enough for bounded memory and reasonable manifest sizes.
2. **Fingerprint:** full 48-byte SHA-384 in the header. Display truncation is a presentation-layer concern, not a format concern.
3. **Signature coverage:** `SHA-384` over the entire container prefix through the end of the manifest block. Strictly stronger than manifest-only coverage at equal implementation cost.
4. **Metadata fields:** `filename` and `comment` only. Timestamps, MIME types, and other fields are deferred — they add leakage and complexity without security value in v1.
5. **Maximum file size:** `17592186044416` bytes (16 TiB), derived from `chunk_count ≤ 1,048,576` × `chunk_size ≤ 16 MiB`.
6. **Per-chunk hashes in manifest:** omitted. Each chunk already carries a GCM tag bound to its index and length; per-chunk hashes would add ~48 bytes per chunk and up to ~50 MB of manifest at the chunk-count limit. Revisit only if a concrete threat model requires it (candidate for a future format revision).
