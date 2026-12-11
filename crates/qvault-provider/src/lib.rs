//! Cryptographic providers for QVault.
//!
//! Two backends are provided, selected by Cargo features:
//!
//! - `openssl` (default): OpenSSL EVP backend for native targets. The only
//!   unsafe code is isolated FFI for PQC operations that do not yet have safe
//!   `rust-openssl` bindings.
//! - `pure`: pure-Rust backend built on reviewed RustCrypto crates
//!   (`ml-kem`, `ml-dsa`, `slh-dsa`, `aes-gcm`, `hkdf`, `sha2`, `argon2`).
//!   This backend is portable, including `wasm32-unknown-unknown`, and is
//!   used by `qvault-wasm` for browser-side cryptography.
//!
//! Key encodings differ between backends: the OpenSSL backend stores keys in
//! PKCS#8/SPKI DER form, while the pure backend stores raw algorithm key
//! material. Keys are not interchangeable between providers.

#[cfg(feature = "openssl")]
mod openssl;
#[cfg(feature = "openssl")]
pub use openssl::OpenSslProvider;

#[cfg(feature = "pure")]
mod pure;
#[cfg(feature = "pure")]
pub use pure::PureRustProvider;
