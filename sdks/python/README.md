# qvault (Python SDK)

Python bindings for QVault post-quantum encrypted containers, built with
[PyO3](https://pyo3.rs/) and [maturin](https://www.maturin.rs/).

All cryptography runs locally in the extension module via the pure-Rust
provider backend — private keys and plaintext never leave the process, and
keys produced here are interchangeable with the Rust, JavaScript, and
browser SDKs.

## Requirements

- Python >= 3.11
- Rust >= 1.85 (only needed to build from source)

## Build and install

```sh
pip install maturin
cd sdks/python
maturin build --release        # produces dist/qvault-*.whl
pip install dist/qvault-*.whl
```

Or, for development:

```sh
cd sdks/python
maturin develop                # builds and installs into the active venv
```

## Usage

```python
import qvault

qvault.provider_name()  # 'QVault pure-Rust (RustCrypto)'

# Generate a recipient key pair (ML-KEM-768)
keys = qvault.generate_keypair("ml-kem-768")

# Encrypt
container = qvault.encrypt(
    b"secret data",
    keys["public_key"],
    filename="report.bin",
    comment="classified",
)

# Decrypt
out = qvault.decrypt(container, keys["private_key"])
assert out["plaintext"] == b"secret data"
assert out["signature_verified"] is False

# Sign and verify
signer = qvault.generate_keypair("ml-dsa-65")
sig = qvault.sign(b"message", signer["private_key"], "ml-dsa-65")
assert qvault.verify(b"message", sig, signer["public_key"], "ml-dsa-65")
```

`qvault.encrypt` also accepts `sign_algorithm`, `sign_private_key`, and
`sign_public_key` to embed a signature envelope; `qvault.decrypt` then
reports `signature_verified=True`.

`qvault.inspect(container)` returns header metadata without decrypting.
`qvault.key_fingerprint(public_key)` returns the 48-byte SHA-384 key
fingerprint.

## Tests

```sh
cd sdks/python
python -m pytest tests
```

The interop tests require `interop/vectors/vectors.json`; generate it from
the repository root with `cargo run -p qvault-vectors -- --out
interop/vectors` (CI provides it automatically).
