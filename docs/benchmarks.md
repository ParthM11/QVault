# Benchmark methodology

`qvault-bench` measures wall-clock performance of the QVault SDK
operations on a single machine. It is research tooling, not a
controlled benchmark suite — results are indicative, not guarantees.

## Running

```sh
cargo run --release -p qvault-bench
```

Requires a working Rust toolchain with a C compiler (the benchmark uses
the pure-Rust provider through the `qvault` facade, so no OpenSSL is
needed at runtime — but building the workspace resolves the full
dependency graph).

## What is measured

| Measurement | Operation |
|---|---|
| `keygen <alg>` | `QVault::generate_keypair` (single-shot, reported in ms) |
| `encrypt N MiB` | `QVault::encrypt` of N MiB of `0xAB` bytes, mean of 5 iterations |
| `decrypt N MiB` | `QVault::decrypt` of the container produced above |
| `sign ml-dsa-65` / `verify ml-dsa-65` | signature over a 1 KiB message, mean of 5 iterations |

Throughput is reported as MiB/s for container operations and ms for
key/sign operations. Each measurement performs one warmup call before
timing to exclude lazy initialization.

## Parameters

- **Iterations**: 5 timed runs per measurement (`ITERS` constant).
- **Plaintext**: deterministic `0xAB` fill — content does not affect
  AES-256-GCM throughput measurably.
- **Chunking**: format default (1 MiB chunks, ML-KEM-768 per-file
  encapsulation, HKDF-SHA-384 key schedule).
- **Signed variant**: 8 MiB container with an ML-DSA-65 signature
  envelope (whole-container SHA-384 digest).

## Interpreting results

- Numbers are **single-machine, single-run** — do not compare across
  machines or treat small differences as meaningful.
- The pure-Rust provider prioritizes portability and auditability over
  maximum speed; the OpenSSL backend may differ.
- SLH-DSA key generation is intentionally slow (hash-based, large
  signatures) — this is expected, not a defect.
- For reproducible comparisons, record CPU, RAM, OS, Rust version, and
  whether the run used `--release`.

## Fuzzing

Parser robustness is covered separately by the cargo-fuzz targets in
`fuzz/` — see `fuzz/README.md`.
