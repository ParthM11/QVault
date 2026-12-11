use crate::algorithm::{
    Argon2idParams, AsymmetricAlgorithm, HashAlgorithm, KdfAlgorithm, PasswordKdfAlgorithm,
    SymmetricAlgorithm,
};
use crate::error::ProviderError;
use crate::key::{AesGcmCiphertext, KemEncapsulation, KeyPair, PrivateKey, PublicKey};

/// Incremental SHA-384 hasher.
///
/// Implementations must produce the SHA-384 digest defined by FIPS 180-4.
/// `finish` must be called exactly once; behavior after `finish` is unspecified.
pub trait Sha384Hasher {
    /// Feeds `data` into the digest.
    fn update(&mut self, data: &[u8]) -> Result<(), ProviderError>;
    /// Finalizes the digest and returns the 48-byte SHA-384 output.
    fn finish(&mut self) -> Result<[u8; 48], ProviderError>;
}

/// Provider-neutral cryptographic operations.
///
/// Implementations must use reviewed cryptographic libraries and must not
/// implement primitives from scratch.
pub trait CryptoProvider {
    /// Human-readable provider name.
    fn name(&self) -> &'static str;

    /// Returns whether the provider supports the requested algorithm family.
    fn supports_asymmetric(&self, algorithm: AsymmetricAlgorithm) -> bool;
    /// Returns whether the provider supports the requested symmetric algorithm.
    fn supports_symmetric(&self, algorithm: SymmetricAlgorithm) -> bool;
    /// Returns whether the provider supports the requested KDF.
    fn supports_kdf(&self, algorithm: KdfAlgorithm) -> bool;
    /// Returns whether the provider supports the requested password KDF.
    fn supports_password_kdf(&self, algorithm: PasswordKdfAlgorithm) -> bool;
    /// Returns whether the provider supports the requested hash.
    fn supports_hash(&self, algorithm: HashAlgorithm) -> bool;

    /// Fills `buf` with cryptographically secure random bytes.
    fn random_bytes(&self, buf: &mut [u8]) -> Result<(), ProviderError>;

    /// Computes a SHA-384 digest.
    fn sha384(&self, data: &[u8]) -> Result<[u8; 48], ProviderError>;

    /// Creates an incremental SHA-384 hasher.
    fn sha384_hasher(&self) -> Result<Box<dyn Sha384Hasher>, ProviderError>;

    /// Derives key material with HKDF-SHA-384.
    fn hkdf_sha384(
        &self,
        ikm: &[u8],
        salt: Option<&[u8]>,
        info: Option<&[u8]>,
        out: &mut [u8],
    ) -> Result<(), ProviderError>;

    /// Derives key material with Argon2id.
    fn argon2id(
        &self,
        password: &[u8],
        salt: &[u8],
        params: &Argon2idParams,
        out: &mut [u8],
    ) -> Result<(), ProviderError>;

    /// Encrypts with AES-256-GCM using the supplied 12-byte nonce.
    fn aes256gcm_encrypt(
        &self,
        key: &[u8; 32],
        nonce: &[u8; 12],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<AesGcmCiphertext, ProviderError>;

    /// Decrypts and authenticates AES-256-GCM data.
    fn aes256gcm_decrypt(
        &self,
        key: &[u8; 32],
        nonce: &[u8; 12],
        aad: &[u8],
        ciphertext: &AesGcmCiphertext,
    ) -> Result<Vec<u8>, ProviderError>;

    /// Generates an asymmetric key pair.
    fn generate_key_pair(&self, algorithm: AsymmetricAlgorithm) -> Result<KeyPair, ProviderError>;

    /// Encapsulates a shared secret to a KEM public key.
    fn kem_encapsulate(
        &self,
        public_key: &PublicKey,
        algorithm: AsymmetricAlgorithm,
    ) -> Result<KemEncapsulation, ProviderError>;

    /// Decapsulates a shared secret with a KEM private key.
    fn kem_decapsulate(
        &self,
        private_key: &PrivateKey,
        ciphertext: &[u8],
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, ProviderError>;

    /// Signs a message with a signature private key.
    fn sign(
        &self,
        private_key: &PrivateKey,
        algorithm: AsymmetricAlgorithm,
        message: &[u8],
    ) -> Result<Vec<u8>, ProviderError>;

    /// Verifies a signature with a signature public key.
    fn verify(
        &self,
        public_key: &PublicKey,
        algorithm: AsymmetricAlgorithm,
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, ProviderError>;
}
