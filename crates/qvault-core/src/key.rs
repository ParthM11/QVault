use std::fmt;

use zeroize::Zeroizing;

use crate::algorithm::AsymmetricAlgorithm;
use crate::error::ProviderError;
use crate::provider::CryptoProvider;

/// A public asymmetric key in provider-neutral DER form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey {
    /// Algorithm identifier.
    pub algorithm: AsymmetricAlgorithm,
    /// DER-encoded public key.
    pub der: Vec<u8>,
}

impl PublicKey {
    /// Computes the key fingerprint: SHA-384 of the DER-encoded public key.
    pub fn fingerprint(&self, provider: &dyn CryptoProvider) -> Result<[u8; 48], ProviderError> {
        provider.sha384(&self.der)
    }
}

/// A private asymmetric key in provider-neutral PKCS#8 DER form.
///
/// The DER bytes are zeroized when the value is dropped.
pub struct PrivateKey {
    /// Algorithm identifier.
    pub algorithm: AsymmetricAlgorithm,
    der: Zeroizing<Vec<u8>>,
}

impl PrivateKey {
    /// Creates a private key from provider-encoded bytes.
    ///
    /// The encoding is provider-specific: the OpenSSL provider uses PKCS#8
    /// DER, while the pure-Rust provider stores raw key material.
    pub fn new(algorithm: AsymmetricAlgorithm, der: Vec<u8>) -> Self {
        Self {
            algorithm,
            der: Zeroizing::new(der),
        }
    }

    /// Creates a private key from PKCS#8 DER bytes.
    pub fn new_pkcs8(algorithm: AsymmetricAlgorithm, der: Vec<u8>) -> Self {
        Self::new(algorithm, der)
    }

    /// Returns the PKCS#8 DER bytes.
    pub fn der(&self) -> &[u8] {
        &self.der
    }
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivateKey")
            .field("algorithm", &self.algorithm)
            .field("der", &"<redacted>")
            .finish()
    }
}

/// An asymmetric key pair.
pub struct KeyPair {
    /// Public key.
    pub public: PublicKey,
    /// Private key.
    pub private: PrivateKey,
}

/// Result of a key-encapsulation operation.
pub struct KemEncapsulation {
    /// Shared secret established with the recipient.
    pub shared_secret: Zeroizing<Vec<u8>>,
    /// Encapsulation ciphertext sent to the recipient.
    pub ciphertext: Vec<u8>,
}

/// AES-256-GCM ciphertext with its authentication tag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AesGcmCiphertext {
    /// Encrypted payload.
    pub ciphertext: Vec<u8>,
    /// 16-byte GCM authentication tag.
    pub tag: [u8; 16],
}
