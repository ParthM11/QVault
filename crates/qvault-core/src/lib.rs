//! Provider-neutral QVault domain types and shared interfaces.
//!
//! This crate must not depend on provider-specific cryptographic APIs.

pub mod algorithm;
pub mod error;
pub mod key;
pub mod provider;

pub use algorithm::{
    Argon2idParams, AsymmetricAlgorithm, HashAlgorithm, KdfAlgorithm, PasswordKdfAlgorithm,
    SymmetricAlgorithm,
};
pub use error::ProviderError;
pub use key::{AesGcmCiphertext, KemEncapsulation, KeyPair, PrivateKey, PublicKey};
pub use provider::CryptoProvider;
