# QVault fuzz targets

Fuzzing covers the two most exposed parsers in the project: container
inspection and full container decryption. Both must reject malformed
input with `Err` and never panic.

## Targets

| Target | Entry point | Coverage |
|---|---|---|
| `inspect` | `qvault_container::inspect` | Header parse, metadata framing, chunk-record walk |
| `decrypt` | `qvault_container::decrypt` | Full path: header → decapsulation → metadata → chunks → manifest → signature envelope |

The `decrypt` target uses a fixed valid-format ML-KEM-768 private key
(64-byte seed) so the decapsulation path is exercised; the container
bytes themselves are entirely fuzzed.

## Running

Requires [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) and a
nightly toolchain:

```sh
cargo install cargo-fuzz --locked
cd fuzz
cargo +nightly fuzz run inspect
cargo +nightly fuzz run decrypt
```

CI runs a 60–120 second smoke pass on every push. Crashes are written
to `fuzz/artifacts/` — minimize and add a regression test before
merging any fix.

## Corpus

Seed corpora live in `fuzz/corpus/<target>/`. The interop vectors
(`interop/vectors/vectors.json` container field) provide realistic
seed inputs; convert the base64 container to raw bytes when seeding.
