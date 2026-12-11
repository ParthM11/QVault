# QVault Web

Browser UI for QVault's local-first post-quantum file encryption. All
cryptography executes inside a WebAssembly build of the Rust
`qvault-provider` (pure-Rust backend) and `qvault-container` — no plaintext,
private keys, or files are ever transmitted.

## Requirements

- Node.js 20+
- Rust toolchain with the `wasm32-unknown-unknown` target
- `wasm-bindgen-cli` matching `wasm-bindgen` 0.2.130

## Build the WASM module

From the repository root:

```bash
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.130 --locked
cd web
npm install
npm run wasm   # produces public/pkg/qvault_wasm.{js,wasm,d.ts}
```

## Develop / build

```bash
npm run dev    # http://localhost:3000
npm run lint
npm run build
```

## Security notes

- Private keys exist only in page memory for the session. The UI offers raw
  private-key export at your own risk; prefer the CLI `.qkey` format
  (Argon2id-protected) for at-rest storage.
- The WASM bundle is generated code committed nowhere — CI builds it fresh.
- This UI does not yet implement `.qkey` passphrase protection or an
  encrypted browser key store; that is tracked as follow-up M4 work.
