# QVault Protected Key Format (`.qkey`)

**Status:** v1 — approved by the project owner for the 0.1.0 release. The format may still evolve before a 1.0 stability declaration; the committed test-vector suite (`interop/key-vectors/`) is the compatibility reference.
**Scope:** Password-protected private-key files produced by `qvault keygen --name` and consumed by `qvault decrypt` / `qvault encrypt --sign-*`.

## 1. Purpose

Private keys must never be stored in plaintext. A `.qkey` file wraps a PKCS#8
DER private key in AES-256-GCM under a key derived from a user passphrase with
Argon2id. Only approved QVault primitives are used; no custom cryptography.

## 2. Layout

All integers are unsigned big-endian. The file is a single sequential stream:

```text
Header (60 bytes, plaintext, self-authenticating via AAD)
  || ciphertext || tag(16)
```

| Offset | Field | Size | Value / description |
| --- | --- | --- | --- |
| 0 | `magic` | 4 | ASCII `QVPK` |
| 4 | `format_version` | u16 | `1` |
| 6 | `header_length` | u16 | `60` |
| 8 | `flags` | u16 | `0` (MUST be zero) |
| 10 | `kdf_alg` | u16 | `0x0001` = Argon2id |
| 12 | `cipher_alg` | u16 | `0x0010` = AES-256-GCM |
| 14 | `key_alg` | u16 | Asymmetric algorithm of the wrapped key: `0x0001` ML-KEM-768, `0x0002` ML-DSA-65, `0x0003` SLH-DSA-SHA2-128s |
| 16 | `iterations` | u32 | Argon2id iteration count |
| 20 | `memory_kib` | u32 | Argon2id memory cost in KiB |
| 24 | `parallelism` | u32 | Argon2id lane count |
| 28 | `salt` | 16 | Random salt from CSPRNG |
| 44 | `nonce` | 12 | Random AES-GCM nonce from CSPRNG |
| 56 | `ct_len` | u32 | Length of `ciphertext` (tag not counted) |

Followed by `ciphertext` (`ct_len` bytes) and `tag` (16 bytes).

## 3. Key derivation and encryption

```text
kek    = Argon2id(passphrase_utf8, salt, iterations, memory_kib, parallelism, 32)
ct     = AES-256-GCM-Encrypt(kek, nonce, aad = header[0..60], pkcs8_der)
file   = header || ct || tag(16)
```

- `passphrase` is the UTF-8 encoding of the user's passphrase; implementations
  SHOULD zeroize passphrase buffers after use.
- The entire 60-byte header is the AEAD associated data, so every parameter —
  KDF choice, cipher, algorithm ID, cost factors, salt, nonce, and `ct_len` —
  is authenticated. Any modification fails tag verification.
- `key_alg` selects the `AsymmetricAlgorithm` label for the unwrapped
  `PrivateKey`; it MUST be consistent with the actual PKCS#8 contents (the
  provider detects mismatches at first use).

## 4. Parsing and verification rules

Readers MUST, before allocating:

- Require `magic == "QVPK"`, `format_version == 1`, `header_length == 60`,
  `flags == 0`, `kdf_alg == 0x0001`, `cipher_alg == 0x0010`, and a known
  `key_alg`.
- Bound `iterations` to `[1, 64]`, `memory_kib` to `[8, 4194304]` (4 GiB),
  `parallelism` to `[1, 64]`, and `ct_len` to `<= 65536` bytes.
- Reject trailing bytes after `tag`.
- Derive the KEK, decrypt, and only then construct the private key. A wrong
  passphrase or any tampering produces an AEAD failure — there is no
  partial-success mode.

## 5. Defaults and guidance

- Default Argon2id parameters: `iterations = 2`, `memory_kib = 19456` (19 MiB),
  `parallelism = 1` (OWASP-aligned baseline, same as `Argon2idParams::default`).
- Passphrases SHOULD be high-entropy; Argon2id is the only KDF permitted.
- `.qkey` files are plaintext-header containers: algorithm choice and KDF
  cost are visible, key material is not.
- This format protects keys **at rest**. It does not provide key escrow,
  sharing, or multi-recipient semantics — those belong to future milestones.
