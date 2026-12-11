# @qvault/sdk (JavaScript)

JavaScript SDK for QVault post-quantum encrypted `.qvault` containers,
wrapping the `qvault-wasm` WebAssembly module (pure-Rust provider
backend). All cryptography runs locally in the JS runtime — private keys
and plaintext never leave the process, and keys are interchangeable with
the Rust, Python, and browser SDKs.

## Requirements

- Node.js >= 18
- Rust >= 1.85 with the `wasm32-unknown-unknown` target (only needed to
  build the WASM package)
- `wasm-bindgen-cli` matching the `wasm-bindgen` crate version
  (`cargo install wasm-bindgen-cli --version 0.2.130 --locked`)

## Build

From the repository root:

```sh
cargo build -p qvault-wasm --target wasm32-unknown-unknown --release
wasm-bindgen --target nodejs \
  --out-dir sdks/js/pkg \
  target/wasm32-unknown-unknown/release/qvault_wasm.wasm
cd sdks/js
npm ci
npm run build
```

`pkg/` is generated and git-ignored. This build targets Node.js; for
browser use, generate the package with `--target web` (or `bundler`) and
load it through a bundler — see `web/` for the reference browser app.

## Usage

```ts
import { QVault } from "@qvault/sdk";

const qv = await QVault.create();

const keys = qv.generateKeypair("ml-kem-768");
const container = qv.encrypt(new TextEncoder().encode("secret"), keys.publicKey, {
  filename: "note.txt",
});
const out = qv.decrypt(container, keys.privateKey);
console.log(new TextDecoder().decode(out.plaintext));

const signer = qv.generateKeypair("ml-dsa-65");
const sig = qv.sign(new TextEncoder().encode("msg"), signer.privateKey, "ml-dsa-65");
console.log(qv.verify(new TextEncoder().encode("msg"), sig, signer.publicKey, "ml-dsa-65"));
```

`qv.inspect(container)` returns header metadata without decrypting;
`qv.keyFingerprint(publicKey)` returns the 48-byte SHA-384 fingerprint.

## Tests

```sh
npm test
```

The interop tests require `interop/vectors/vectors.json`; generate it from
the repository root with `cargo run -p qvault-vectors -- --out
interop/vectors` (CI provides it automatically).
