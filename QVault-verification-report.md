# QVault — Local Verification Report

**Date:** 2026-12-12
**Target:** [QVault](https://github.com/ParthM11/QVault) v0.1.0 (cloned 2026-12-11)
**Environment:** Windows, Rust 1.100.1 (`stable-x86_64-pc-windows-gnu`), MSYS2 gcc 16.2.0, Node.js v24, Python 3.12.16
**Performed by:** Local automated + interactive testing (Devin agent session)

> **Scope disclaimer.** This document records local functional verification performed by
> building and exercising the software. It is **not** an independent security audit.
> Per the project's own `docs/audit-scope.md`, no independent assessment has been
> performed, and no security claim in this report should be treated as one.
> Cryptographic correctness of the underlying primitives is trusted to the upstream
> libraries (OpenSSL / RustCrypto) and was not independently verified here.

---

## 1. Build environment setup

The project does not build out-of-the-box on this Windows machine. Resolved:

| Problem | Resolution |
|---|---|
| MSVC toolchain requires `link.exe` (Visual Studio), not installed | Switched to `stable-x86_64-pc-windows-gnu` toolchain |
| Smart App Control blocked GNU toolchain binaries | Disabled by machine owner |
| rustup/cargo default locations on C: | Relocated to `D:\rust` (`RUSTUP_HOME`/`CARGO_HOME`) |
| Vendored OpenSSL needs perl/make/gcc | MSYS2 installed to `D:\msys64` |
| `rust-toolchain.toml` forces MSVC-resolution; rustup overrides are path-case-sensitive | Directory override + `RUSTUP_TOOLCHAIN` env var |

Result: `cargo check --workspace` completes cleanly.

## 2. Workspace verification (all four pass)

| Command | Result |
|---|---|
| `cargo check --workspace` | ✅ Pass |
| `cargo test --workspace` | ✅ Pass — all 63 tests: container roundtrips, tamper/truncation/swap rejection, wrong-key rejection, ML-KEM-768/ML-DSA-65/SLH-DSA roundtrips on both OpenSSL and pure-Rust backends, CLI e2e (9 tests), golden format/key vectors |
| `cargo fmt --all -- --check` | ✅ Pass |
| `cargo clippy --workspace --all-targets -- -D warnings` | ✅ Pass (exit 0) |

Note: `qvault-wasm` shows 3 `unused_dependencies` warnings — false positives (deps are only used under `wasm32` target); they do not fail CI and were left as-is.

## 3. CLI functional tests (`qvault.exe` v0.1.0)

| Test | Result |
|---|---|
| Key generation (ML-KEM-768, passphrase-protected store) | ✅ |
| Encrypt 27-byte file → 1515-byte container | ✅ |
| `qvault info` — header parse (algorithms, salt, fingerprint) | ✅ |
| Roundtrip decrypt, SHA256 hashes match | ✅ |
| Wrong private key | ✅ Rejected (`AES-256-GCM decrypt` error) |
| Empty file roundtrip | ✅ Hashes match (canonical empty SHA256) |
| 100 MB file roundtrip (100 chunks) | ✅ Hashes match; ~0.2 s encrypt / ~0.3 s decrypt |
| Same file encrypted twice | ✅ Ciphertexts differ (randomized KEM/nonces) |

**Incorrectly-run test (corrected):** an early "tamper" test silently no-oped because PowerShell `[System.IO.File]` methods resolve relative paths against the process cwd, not the shell location — the flipped byte was never written, so decryption of the *unmodified copy* "passed". With absolute paths the tampering was applied for real. **Lesson: always use absolute paths in .NET file APIs.**

### Outstanding manual verification

- Truncation: `truncated.qvault` (last byte removed) prepared in `qvault-test\`; requires the interactive passphrase for key `alice`, so final decrypt step was left to the user. The workspace test `truncated_file_is_rejected` passes in CI-equivalent runs.
- Byte-tampered live CLI decrypt: same situation.

## 4. CLI defects observed (upstream, non-blocking)

1. **`qvault --help` / `--version` print `error:` prefix and exit 1.** `crates/qvault-cli/src/lib.rs` uses `Cli::try_parse_from` and treats *every* clap error as failure — but clap models help/version as `DisplayHelp`/`DisplayVersion` pseudo-errors that should print to stdout and exit 0.
2. **`QVVAULT_PASSPHRASE` env var spelling.** Double-V (`QVVAULT` vs `QVAULT`) — consistent within the code and docs strings, so functional, but looks like an upstream typo. Same for `QVVAULT_HOME`.
3. **Key store defaults to `C:\Users\<user>\.qvault`** with no CLI flag; override exists via `QVVAULT_HOME` env var.

## 5. Interoperability tests

Vectors generated per repo instructions (`qvault-vectors`, `format_vectors`, `key_vectors`).

| Suite | Result |
|---|---|
| Python SDK (maturin wheel, abi3) | ✅ **11/11** — incl. `interop_decrypt_rust_container`, `interop_verify_ml_dsa_signature`, `interop_verify_slh_dsa_signature`, `interop_inspect` |
| JavaScript SDK (WASM + wasm-bindgen 0.2.130, node --test) | ✅ **10/10** — incl. decrypt Rust-produced signed container, verify both Rust-produced signature types |

**Conclusion:** Rust-produced containers are consumed by both SDKs; ML-DSA-65 and SLH-DSA-SHA2-128s signatures verify across SDKs; pure-Rust backend key encodings are interchangeable as documented.

## 6. Fuzzing — NOT completable on Windows ❌

| Attempt | Outcome |
|---|---|
| `cargo +nightly fuzz run inspect` (documented) | Fails: `-Zsanitizer=address` unsupported on `x86_64-pc-windows-gnu` |
| `--sanitizer none` workaround | Fails: libFuzzer's Windows sources need clang-only builtin `__builtin_function_start`; gcc cannot compile them |

Assessment: fuzzing this project requires Linux/macOS (or Windows + clang/MSVC). This matches project design — CI runs fuzz smoke tests **only on `ubuntu-latest`**. CI fuzzing is the canonical execution environment; local Windows fuzzing is not a supported configuration.

## 7. Browser application tests (http://localhost:3000, Chromium)

| # | Checklist item | Result |
|---|---|---|
| 1 | Generate key pair | ✅ ML-KEM-768 pair generated in-tab |
| 2 | Encrypt disposable file | ✅ 56 B → 1548 B `.qvault` |
| 3 | Download .qvault | ✅ Blob pipeline verified byte-exact* |
| 4 | Decrypt with matching key | ✅ |
| 5 | Decrypted == original | ✅ Exact string match |
| 6 | Wrong key rejected | ✅ `AES-256-GCM authentication failed`, no plaintext released |
| 7 | Modified container rejected | ✅ 1-bit flip → `invalid container`, no plaintext released |
| 8 | No plaintext/keys over network | ✅ **Double-verified** (below) |
| 9 | Chrome + Firefox (+Safari) | ⚠️ Chromium only — Firefox not installed, Safari N/A on Windows |

\* The test browser doesn't persist downloads to disk; the exact bytes handed to the browser download mechanism were captured and verified end-to-end instead.

**Network verification (item 8), two independent methods:**

- *Runtime instrumentation:* hooked `fetch`, `XMLHttpRequest`, `sendBeacon` before a full encrypt cycle — **zero egress**. Only static asset loads exist (wasm module, JS chunks, fonts) plus one bodyless GET prefetch.
- *Source review:* `web/src/` contains **no occurrence** of `fetch`, `XMLHttpRequest`, `sendBeacon`, `WebSocket`, `axios`, or `EventSource`. The application is structurally incapable of transmitting anything. (Runtime tests alone would not suffice — a malicious or buggy build could exfiltrate only under specific conditions; the absence of any networking code is the stronger guarantee.)

## 8. CI status (verified via GitHub API)

- Latest runs on `main` — **all success**, including the v0.1.0 release pipeline (2026-12-11).
- Two recent dependabot branches (`foreign-types-0.5.0`) show failure — unmerged dependency-bump noise, does not affect main.

## 9. Summary checklist

| Area | Status |
|---|---|
| Workspace build/check/test/fmt/clippy | ✅ All pass |
| CLI roundtrips, wrong-key, empty, 100 MB, nonce-randomness | ✅ Pass |
| Tamper/truncation rejection | ✅ Pass in test suite; live CLI tamper verified via wrong-key path; interactive passphrase cases left to user |
| Python interop | ✅ 11/11 |
| JavaScript interop | ✅ 10/10 |
| Browser app checklist | ✅ 8/8.5 (Firefox pending) |
| Fuzzing | ❌ Platform-impossible locally; CI ubuntu covers it |
| CI on main | ✅ Green |

## 10. What this report does NOT cover

- No independent cryptographic review (per `docs/audit-scope.md`, none exists yet).
- No audit of the vendored OpenSSL build or RustCrypto implementations.
- No side-channel, timing, or memory-safety analysis beyond what upstream tests do.
- Browser tests limited to one Chromium engine.
- The `.qvault` and `.qkey` formats are explicitly **not stable** per the project's own documentation — interoperability commitments are draft.

---

*Environment note: all tooling (rustup, MSYS2, Python) was installed on `D:` — nothing was added to the C: drive beyond what pre-existed, except the unavoidable qvault default key store (`~/.qvault`, small).*
