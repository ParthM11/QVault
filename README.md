# QVault

### Quantum-safe security for everyone.

![CI](https://github.com/ParthM11/QVault/actions/workflows/ci.yml/badge.svg)
![Release](https://img.shields.io/github/v/release/ParthM11/QVault)
![License](https://img.shields.io/badge/license-Apache--2.0-blue)

**QVault is a free, open-source toolkit for post-quantum cryptography** — the kind of encryption that will still be safe when quantum computers arrive. It turns NIST-standardized algorithms into files, keys, signatures, apps, and SDKs that anyone can use, inspect, and verify.

> **v0.1.0 is out** — [download the release](https://github.com/ParthM11/QVault/releases/tag/v0.1.0). Pre-1.0 software: formats may still evolve, and **no independent security audit has been performed yet** — see [`docs/audit-scope.md`](docs/audit-scope.md) for exactly what that means.

---

## Why QVault?

Quantum computers won't just break RSA and ECC — they're already being built. NIST answered with new cryptographic standards, but standards alone don't help you: you need working software, documented formats, and tools that don't require a PhD to run.

QVault packages the whole stack:

- 🔐 **Encrypt any file** into a `.qvault` container that only its intended recipient can open
- 🔑 **Manage keys** safely — private keys are always passphrase-protected, never stored in plaintext
- ✍️ **Sign documents** with ML-DSA-65 or SLH-DSA so recipients can prove they came from you
- 🌐 **Run it anywhere** — CLI, browser (all crypto stays on *your* device), Python, JavaScript, Rust, and a REST API

No custom crypto. No black boxes. No key material ever leaves your machine unless *you* send it.

## 60-second quickstart

```bash
# Install the CLI (build from source — see Development below)
cargo install --path crates/qvault-cli

# Create a protected keypair (asks for a passphrase, or set QVAULT_PASSPHRASE)
qvault keygen --algorithm ml-kem-768 --name alice

# Encrypt a file for "alice"
qvault encrypt report.pdf --recipient-key alice --output report.qvault

# Only "alice" can decrypt it
qvault decrypt report.qvault --private-key alice --output report.pdf

qvault info report.qvault   # inspect without decrypting
```

That's it. `report.qvault` is now protected by ML-KEM-768 (post-quantum key establishment) + AES-256-GCM.

## What goes into a `.qvault` file?

Every container gets a **fresh ML-KEM encapsulation**, so each file uses unique encryption keys even for the same recipient. Inside:

```
Header (public metadata) → encrypted filename/comment → chunked AES-256-GCM
payload → authenticated manifest → optional digital signature
```

- **Chunked & streaming** — files of any size, constant memory
- **Tamper-evident** — every chunk is authenticated; truncation, reordering, and bit-flips are detected
- **Downgrade-proof** — algorithm IDs are integrity-protected; unknown algorithms are hard-rejected
- **Optionally signed** — ML-DSA-65 or SLH-DSA signatures cover the *entire* container

The full byte-level spec is in [`docs/qvault-format.md`](docs/qvault-format.md), with committed golden + negative test vectors in `interop/format-vectors/`.

## The cryptography (all NIST standards)

| Job | Algorithm |
| --- | --- |
| Key establishment | ML-KEM-768 (FIPS 203) |
| File encryption | AES-256-GCM |
| Key derivation | HKDF-SHA-384 |
| Signatures | ML-DSA-65 (FIPS 204), SLH-DSA-SHA2-128s (FIPS 205) |
| Password protection | Argon2id |
| Hashing | SHA-384 |

QVault never implements primitives from scratch — everything runs through a provider abstraction (`qvault-provider`), with two backends: **OpenSSL** (default, native) and a **pure-Rust** backend that also compiles to WebAssembly.

## Everything you can build with it

| Piece | What it is |
| --- | --- |
| `qvault-cli` | The command-line tool above |
| `qvault` crate | Ergonomic Rust SDK — same API the other SDKs mirror |
| `web/` | Next.js app — **all crypto runs in your browser tab**; files never upload anywhere |
| `sdks/python` | PyO3/maturin bindings (`pip install` from source) |
| `sdks/js` | TypeScript SDK over the WASM module (Node.js) |
| `qvault-api` | Axum REST API — inspect/verify/fingerprint only; it *structurally cannot* touch private keys or plaintext |
| `qvault-bench` | Benchmark harness ([methodology](docs/benchmarks.md)) |
| `fuzz/` | cargo-fuzz targets for both container parsers, smoke-tested in CI |

All SDKs share one API surface, one key encoding, and one test-vector suite — a signature made in Python verifies in Rust, JavaScript, and the browser.

## Security posture — the honest version

- ✅ Private keys are Argon2id-encrypted at rest (`.qkey` format, [`docs/qvault-key-format.md`](docs/qvault-key-format.md))
- ✅ Private keys and plaintext are never sent to servers — the API rejects requests containing them
- ✅ All parsers fuzz-tested; strict size limits before any allocation
- ✅ Supply chain: `cargo audit`, `cargo deny` (licenses/bans/sources), CycloneDX SBOM in CI
- ✅ Independent functional verification completed — see [`QVault-verification-report.md`](QVault-verification-report.md): full build, CLI round-trips, tamper/wrong-key rejection, Python/JS interop, and browser network-egress analysis. Note this is functional testing, **not** a security audit
- ⚠️ **No independent security audit yet** — [`docs/audit-scope.md`](docs/audit-scope.md) defines what one must cover
- ⚠️ Pre-1.0: `.qvault`/`.qkey` formats are approved for v0.1.0 but may evolve
- ⚠️ OpenSSL backend is **not** FIPS-validated; we never claim otherwise

**Community review and testing is welcome.** If you test QVault, we'd love your results — open an issue or PR with your verification report (see [`QVault-verification-report.md`](QVault-verification-report.md) for the format). Cryptographers and security researchers: the audit scope in [`docs/audit-scope.md`](docs/audit-scope.md) tells you exactly where to look. Found a vulnerability? See [`SECURITY.md`](SECURITY.md) — please don't open public issues for it.

## Repository tour

```text
crates/            Rust workspace (core, provider, container, keys, CLI, API, SDK, bench, vectors)
web/               Next.js browser app — local-first crypto
sdks/              Python + JavaScript SDKs
fuzz/              Fuzz targets for the parsers
interop/           Shared cross-language + format test vectors
docs/              Format specs, API reference, threat model, audit scope, release checklist
.github/           CI: 10 jobs — tests ×3 OSes, WASM, SDKs, fuzz, audit, SBOM, packaging
```

## Documentation

- [Architecture](ARCHITECTURE.md) · [Threat model](THREAT_MODEL.md) · [Security policy](SECURITY.md)
- [`.qvault` format spec](docs/qvault-format.md) · [`.qkey` key format](docs/qvault-key-format.md)
- [REST API](docs/api.md) · [Benchmarks](docs/benchmarks.md) · [Audit scope](docs/audit-scope.md)
- [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md) · [Roadmap](ROADMAP.md)

## Development

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Prerequisites: Rust stable, a C toolchain (MSVC Build Tools on Windows), Node.js for `web/` and `sdks/js`.

## Roadmap

M0–M7 ✅ — foundation, provider, format+CLI, keys+signatures, web app, SDKs, API/bench/fuzz, and this release. Next: independent security assessment, then 1.0.

## License

Apache-2.0 — see [LICENSE](LICENSE).
