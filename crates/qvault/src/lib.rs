//! High-level Rust SDK for QVault.
//!
//! [`QVault`] is a thin, ergonomic facade over `qvault-core`,
//! `qvault-container`, and `qvault-provider`. It uses the pure-Rust
//! provider backend so that keys produced here are interchangeable with
//! the Python, JavaScript, and browser SDKs, which share the same raw key
//! encodings.
//!
//! All cryptographic operations run locally; key material and plaintext
//! are never transmitted.

use qvault_container::{self, DecryptSummary, EncryptOptions, SignatureRequest};
use qvault_core::key::{PrivateKey, PublicKey};
use qvault_core::provider::CryptoProvider;
use qvault_provider::PureRustProvider;
use std::fmt;

/// Errors returned by the QVault SDK.
#[derive(Debug)]
pub enum Error {
    /// A cryptographic provider operation failed.
    Provider(qvault_core::error::ProviderError),
    /// A `.qvault` container operation failed.
    Container(qvault_container::ContainerError),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Provider(e) => write!(f, "provider error: {e}"),
            Self::Container(e) => write!(f, "container error: {e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<qvault_core::error::ProviderError> for Error {
    fn from(e: qvault_core::error::ProviderError) -> Self {
        Self::Provider(e)
    }
}

impl From<qvault_container::ContainerError> for Error {
    fn from(e: qvault_container::ContainerError) -> Self {
        Self::Container(e)
    }
}

/// Result type used across the SDK.
pub type Result<T> = std::result::Result<T, Error>;

/// Optional parameters for [`QVault::encrypt`].
#[derive(Debug, Default, Clone)]
pub struct EncryptParams {
    /// Plaintext bytes per chunk; `None` selects the format default.
    pub chunk_size: Option<u32>,
    /// Original filename stored as encrypted metadata.
    pub filename: Option<String>,
    /// Free-text comment stored as encrypted metadata.
    pub comment: Option<String>,
    /// Optional signature request producing a signature envelope.
    pub signer: Option<SignatureParams>,
}

/// Signing material for [`QVault::encrypt`].
#[derive(Debug, Clone)]
pub struct SignatureParams {
    /// Signature algorithm (`MlDsa65` or `SlhDsaSha2_128s`).
    pub algorithm: AsymmetricAlgorithm,
    /// Raw private key bytes in the provider's encoding.
    pub private_key: Vec<u8>,
    /// Raw public key bytes in the provider's encoding.
    pub public_key: Vec<u8>,
}

/// Successful decryption output.
#[derive(Debug)]
pub struct DecryptOutput {
    /// Recovered plaintext.
    pub plaintext: Vec<u8>,
    /// Filename recovered from encrypted metadata, if present.
    pub filename: Option<String>,
    /// Comment recovered from encrypted metadata, if present.
    pub comment: Option<String>,
    /// `true` only when a signature envelope was present and verified.
    pub signature_verified: bool,
}

/// High-level QVault operations backed by the pure-Rust provider.
#[derive(Debug, Default, Clone, Copy)]
pub struct QVault;

impl QVault {
    /// Creates a new SDK instance.
    pub fn new() -> Self {
        Self
    }

    /// Returns the name of the active cryptographic provider.
    pub fn provider_name(&self) -> &'static str {
        PureRustProvider::new().name()
    }

    /// Generates an asymmetric key pair.
    ///
    /// Returns raw provider-encoded public and private key bytes. Private
    /// key bytes MUST be kept client-side and protected before persisting.
    pub fn generate_keypair(
        &self,
        algorithm: AsymmetricAlgorithm,
    ) -> Result<qvault_core::key::KeyPair> {
        PureRustProvider::new()
            .generate_key_pair(algorithm)
            .map_err(Error::from)
    }

    /// Encrypts `plaintext` for `recipient_public_key` into a `.qvault`
    /// container.
    ///
    /// `recipient_public_key` must be raw ML-KEM-768 encapsulation key
    /// bytes as produced by [`QVault::generate_keypair`].
    pub fn encrypt(
        &self,
        plaintext: &[u8],
        recipient_public_key: &[u8],
        params: &EncryptParams,
    ) -> Result<Vec<u8>> {
        let provider = PureRustProvider::new();
        let recipient = PublicKey {
            algorithm: AsymmetricAlgorithm::MlKem768,
            der: recipient_public_key.to_vec(),
        };

        let signer = params.signer.as_ref().map(|s| SignatureRequest {
            algorithm: s.algorithm,
            private_key: PrivateKey::new(s.algorithm, s.private_key.clone()),
            public_key: PublicKey {
                algorithm: s.algorithm,
                der: s.public_key.clone(),
            },
        });

        let mut options = EncryptOptions {
            signer,
            filename: params.filename.clone(),
            comment: params.comment.clone(),
            ..EncryptOptions::default()
        };
        if let Some(chunk_size) = params.chunk_size {
            options.chunk_size = chunk_size;
        }

        let mut output = Vec::new();
        qvault_container::encrypt(
            &provider,
            &recipient,
            plaintext,
            plaintext.len() as u64,
            &options,
            &mut output,
        )?;
        Ok(output)
    }

    /// Decrypts and verifies a `.qvault` container.
    ///
    /// `private_key` must be raw ML-KEM-768 decapsulation-key bytes. Throws
    /// on any authentication or signature failure; plaintext is never
    /// returned for invalid containers.
    pub fn decrypt(&self, container: &[u8], private_key: &[u8]) -> Result<DecryptOutput> {
        let provider = PureRustProvider::new();
        let recipient = PrivateKey::new(AsymmetricAlgorithm::MlKem768, private_key.to_vec());

        let mut output = Vec::new();
        let summary: DecryptSummary =
            qvault_container::decrypt(&provider, &recipient, container, &mut output)?;

        Ok(DecryptOutput {
            plaintext: output,
            filename: summary.filename,
            comment: summary.comment,
            signature_verified: matches!(
                summary.signature,
                qvault_container::SignatureStatus::Verified { .. }
            ),
        })
    }

    /// Inspects a `.qvault` container header without decrypting it.
    pub fn inspect(&self, container: &[u8]) -> Result<ContainerInfo> {
        let mut reader = container;
        qvault_container::inspect(&mut reader).map_err(Error::from)
    }

    /// Computes the SHA-384 fingerprint of an encoded public key.
    pub fn key_fingerprint(&self, public_key: &[u8]) -> Result<[u8; 48]> {
        PureRustProvider::new()
            .sha384(public_key)
            .map_err(Error::from)
    }

    /// Signs `message` with a signature private key.
    ///
    /// `algorithm` must be `MlDsa65` or `SlhDsaSha2_128s`.
    pub fn sign(
        &self,
        message: &[u8],
        private_key: &[u8],
        algorithm: AsymmetricAlgorithm,
    ) -> Result<Vec<u8>> {
        let private_key = PrivateKey::new(algorithm, private_key.to_vec());
        PureRustProvider::new()
            .sign(&private_key, algorithm, message)
            .map_err(Error::from)
    }

    /// Verifies a signature over `message`.
    ///
    /// Returns `true` only if the signature is valid for the given public
    /// key and message.
    pub fn verify(
        &self,
        message: &[u8],
        signature: &[u8],
        public_key: &[u8],
        algorithm: AsymmetricAlgorithm,
    ) -> Result<bool> {
        let public_key = PublicKey {
            algorithm,
            der: public_key.to_vec(),
        };
        PureRustProvider::new()
            .verify(&public_key, algorithm, message, signature)
            .map_err(Error::from)
    }
}

pub use qvault_container::ContainerInfo;
pub use qvault_core::algorithm::AsymmetricAlgorithm;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_decrypt_roundtrip() {
        let qv = QVault::new();
        let pair = qv.generate_keypair(AsymmetricAlgorithm::MlKem768).unwrap();
        let container = qv
            .encrypt(b"sdk payload", &pair.public.der, &EncryptParams::default())
            .unwrap();
        let output = qv.decrypt(&container, pair.private.der()).unwrap();
        assert_eq!(output.plaintext, b"sdk payload");
        assert!(!output.signature_verified);
    }

    #[test]
    fn signed_container_verifies() {
        let qv = QVault::new();
        let recipient = qv.generate_keypair(AsymmetricAlgorithm::MlKem768).unwrap();
        let signer = qv.generate_keypair(AsymmetricAlgorithm::MlDsa65).unwrap();
        let params = EncryptParams {
            signer: Some(SignatureParams {
                algorithm: AsymmetricAlgorithm::MlDsa65,
                private_key: signer.private.der().to_vec(),
                public_key: signer.public.der.clone(),
            }),
            ..EncryptParams::default()
        };
        let container = qv
            .encrypt(b"signed", &recipient.public.der, &params)
            .unwrap();
        let output = qv.decrypt(&container, recipient.private.der()).unwrap();
        assert!(output.signature_verified);
    }

    #[test]
    fn sign_verify_roundtrip() {
        let qv = QVault::new();
        let pair = qv.generate_keypair(AsymmetricAlgorithm::MlDsa65).unwrap();
        let signature = qv
            .sign(b"msg", pair.private.der(), AsymmetricAlgorithm::MlDsa65)
            .unwrap();
        assert!(qv
            .verify(
                b"msg",
                &signature,
                &pair.public.der,
                AsymmetricAlgorithm::MlDsa65,
            )
            .unwrap());
    }

    #[test]
    fn fingerprint_is_48_bytes() {
        let qv = QVault::new();
        let pair = qv.generate_keypair(AsymmetricAlgorithm::MlKem768).unwrap();
        assert_eq!(qv.key_fingerprint(&pair.public.der).unwrap().len(), 48);
    }
}
