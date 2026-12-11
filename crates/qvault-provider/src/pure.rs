//! Pure-Rust cryptographic provider for QVault.
//!
//! Implements [`CryptoProvider`] using reviewed RustCrypto crates. This
//! backend contains no unsafe code and targets any platform supported by
//! those crates, including `wasm32-unknown-unknown`.
//!
//! Unlike the OpenSSL backend, keys are stored as raw algorithm key material
//! rather than PKCS#8/SPKI DER. The private-key encodings are:
//!
//! - ML-KEM-768: the 64-byte decapsulation-key seed.
//! - ML-DSA-65: the 32-byte signing-key seed.
//! - SLH-DSA-SHA2-128s: the serialized signing key.
//!
//! Public keys are the raw encoded public keys. Keys produced by this
//! provider are NOT interchangeable with keys produced by [`OpenSslProvider`].

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit as _, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use ml_dsa::{
    MlDsa65, Signature as MlDsaSignature, SigningKey as MlDsaSigningKey,
    VerifyingKey as MlDsaVerifyingKey,
};
use ml_kem::kem::{Decapsulate, KeyExport, KeyInit, TryKeyInit};
use ml_kem::ml_kem_768::{
    Ciphertext as KemCiphertext, DecapsulationKey as KemDecapsulationKey,
    EncapsulationKey as KemEncapsulationKey,
};
use qvault_core::algorithm::{
    Argon2idParams, AsymmetricAlgorithm, HashAlgorithm, KdfAlgorithm, PasswordKdfAlgorithm,
    SymmetricAlgorithm,
};
use qvault_core::error::ProviderError;
use qvault_core::key::{AesGcmCiphertext, KemEncapsulation, KeyPair, PrivateKey, PublicKey};
use qvault_core::provider::{CryptoProvider, Sha384Hasher};
use rand_core::{TryCryptoRng, TryRng};
use sha2::{Digest, Sha384};
use signature::{Keypair, SignatureEncoding, Signer, Verifier};
use slh_dsa::{
    Sha2_128s, Signature as SlhDsaSignature, SigningKey as SlhDsaSigningKey,
    VerifyingKey as SlhDsaVerifyingKey,
};
use zeroize::Zeroizing;

/// Pure-Rust provider backed by reviewed RustCrypto crates.
#[derive(Debug, Default, Clone, Copy)]
pub struct PureRustProvider;

impl PureRustProvider {
    /// Creates a new pure-Rust provider.
    pub fn new() -> Self {
        Self
    }
}

fn invalid_input(message: &'static str) -> ProviderError {
    ProviderError::InvalidInput(message)
}

fn operation(message: impl Into<String>) -> ProviderError {
    ProviderError::Operation(message.into())
}

/// System CSPRNG backed by `getrandom`, usable as a `rand_core` RNG.
struct SystemRng;

impl TryRng for SystemRng {
    type Error = std::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut bytes = [0u8; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut bytes = [0u8; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        getrandom::fill(dst).expect("system CSPRNG failure");
        Ok(())
    }
}

impl TryCryptoRng for SystemRng {}

struct PureSha384Hasher(Sha384);

impl Sha384Hasher for PureSha384Hasher {
    fn update(&mut self, data: &[u8]) -> Result<(), ProviderError> {
        self.0.update(data);
        Ok(())
    }

    fn finish(&mut self) -> Result<[u8; 48], ProviderError> {
        let hasher = std::mem::replace(&mut self.0, Sha384::new());
        let digest = hasher.finalize();
        digest
            .as_slice()
            .try_into()
            .map_err(|_| ProviderError::Operation("unexpected SHA-384 digest size".to_owned()))
    }
}

impl CryptoProvider for PureRustProvider {
    fn name(&self) -> &'static str {
        "QVault pure-Rust (RustCrypto)"
    }

    fn supports_asymmetric(&self, algorithm: AsymmetricAlgorithm) -> bool {
        matches!(
            algorithm,
            AsymmetricAlgorithm::MlKem768
                | AsymmetricAlgorithm::MlDsa65
                | AsymmetricAlgorithm::SlhDsaSha2_128s
        )
    }

    fn supports_symmetric(&self, algorithm: SymmetricAlgorithm) -> bool {
        matches!(algorithm, SymmetricAlgorithm::Aes256Gcm)
    }

    fn supports_kdf(&self, algorithm: KdfAlgorithm) -> bool {
        matches!(algorithm, KdfAlgorithm::HkdfSha384)
    }

    fn supports_password_kdf(&self, algorithm: PasswordKdfAlgorithm) -> bool {
        matches!(algorithm, PasswordKdfAlgorithm::Argon2id)
    }

    fn supports_hash(&self, algorithm: HashAlgorithm) -> bool {
        matches!(algorithm, HashAlgorithm::Sha384)
    }

    fn random_bytes(&self, buf: &mut [u8]) -> Result<(), ProviderError> {
        getrandom::fill(buf).map_err(|_| ProviderError::Unavailable("system CSPRNG"))
    }

    fn sha384(&self, data: &[u8]) -> Result<[u8; 48], ProviderError> {
        let digest = Sha384::digest(data);
        digest
            .as_slice()
            .try_into()
            .map_err(|_| ProviderError::Operation("unexpected SHA-384 digest size".to_owned()))
    }

    fn sha384_hasher(&self) -> Result<Box<dyn Sha384Hasher>, ProviderError> {
        Ok(Box::new(PureSha384Hasher(Sha384::new())))
    }

    fn hkdf_sha384(
        &self,
        ikm: &[u8],
        salt: Option<&[u8]>,
        info: Option<&[u8]>,
        out: &mut [u8],
    ) -> Result<(), ProviderError> {
        let hkdf = Hkdf::<Sha384>::new(salt, ikm);
        hkdf.expand(info.unwrap_or(&[]), out)
            .map_err(|_| invalid_input("HKDF-SHA-384 output too long"))
    }

    fn argon2id(
        &self,
        password: &[u8],
        salt: &[u8],
        params: &Argon2idParams,
        out: &mut [u8],
    ) -> Result<(), ProviderError> {
        if salt.is_empty() {
            return Err(invalid_input("Argon2id salt must not be empty"));
        }
        if out.is_empty() {
            return Err(invalid_input("Argon2id output must not be empty"));
        }
        let argon2_params = Params::new(
            params.memory_kib,
            params.iterations,
            params.parallelism,
            Some(out.len()),
        )
        .map_err(|_| invalid_input("invalid Argon2id parameters"))?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon2_params);
        argon2
            .hash_password_into(password, salt, out)
            .map_err(|e| operation(format!("Argon2id: {e}")))
    }

    fn aes256gcm_encrypt(
        &self,
        key: &[u8; 32],
        nonce: &[u8; 12],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<AesGcmCiphertext, ProviderError> {
        let cipher =
            Aes256Gcm::new_from_slice(key).map_err(|_| invalid_input("invalid AES-256-GCM key"))?;
        let nonce = Nonce::from_slice(nonce);
        let mut buf = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| operation("AES-256-GCM encryption failed"))?;
        if buf.len() < 16 {
            return Err(operation("AES-256-GCM output too short"));
        }
        let tag: [u8; 16] = buf
            .split_off(buf.len() - 16)
            .as_slice()
            .try_into()
            .map_err(|_| operation("unexpected AES-GCM tag size"))?;
        Ok(AesGcmCiphertext {
            ciphertext: buf,
            tag,
        })
    }

    fn aes256gcm_decrypt(
        &self,
        key: &[u8; 32],
        nonce: &[u8; 12],
        aad: &[u8],
        ciphertext: &AesGcmCiphertext,
    ) -> Result<Vec<u8>, ProviderError> {
        let cipher =
            Aes256Gcm::new_from_slice(key).map_err(|_| invalid_input("invalid AES-256-GCM key"))?;
        let nonce = Nonce::from_slice(nonce);
        let mut buf = ciphertext.ciphertext.clone();
        buf.extend_from_slice(&ciphertext.tag);
        cipher
            .decrypt(nonce, Payload { msg: &buf, aad })
            .map_err(|_| operation("AES-256-GCM authentication failed"))
    }

    fn generate_key_pair(&self, algorithm: AsymmetricAlgorithm) -> Result<KeyPair, ProviderError> {
        match algorithm {
            AsymmetricAlgorithm::MlKem768 => {
                let mut seed = [0u8; 64];
                self.random_bytes(&mut seed)?;
                let dk = KemDecapsulationKey::new_from_slice(&seed)
                    .map_err(|_| operation("ML-KEM-768 key generation failed"))?;
                let ek = dk.encapsulation_key();
                let public_der: Vec<u8> = ek.to_bytes().as_slice().to_vec();
                Ok(KeyPair {
                    public: PublicKey {
                        algorithm,
                        der: public_der,
                    },
                    private: PrivateKey::new(algorithm, seed.to_vec()),
                })
            }
            AsymmetricAlgorithm::MlDsa65 => {
                let mut seed = [0u8; 32];
                self.random_bytes(&mut seed)?;
                let sk = MlDsaSigningKey::<MlDsa65>::new_from_slice(&seed)
                    .map_err(|_| operation("ML-DSA-65 key generation failed"))?;
                let vk = sk.verifying_key();
                let public_der: Vec<u8> = vk.to_bytes().as_slice().to_vec();
                Ok(KeyPair {
                    public: PublicKey {
                        algorithm,
                        der: public_der,
                    },
                    private: PrivateKey::new(algorithm, seed.to_vec()),
                })
            }
            AsymmetricAlgorithm::SlhDsaSha2_128s => {
                let mut rng = SystemRng;
                let sk = SlhDsaSigningKey::<Sha2_128s>::new(&mut rng);
                let vk = sk.verifying_key();
                let public_der: Vec<u8> = vk.to_vec();
                let private_der = sk.to_vec();
                Ok(KeyPair {
                    public: PublicKey {
                        algorithm,
                        der: public_der,
                    },
                    private: PrivateKey::new(algorithm, private_der),
                })
            }
        }
    }

    fn kem_encapsulate(
        &self,
        public_key: &PublicKey,
        algorithm: AsymmetricAlgorithm,
    ) -> Result<KemEncapsulation, ProviderError> {
        if algorithm != AsymmetricAlgorithm::MlKem768 || public_key.algorithm != algorithm {
            return Err(invalid_input(
                "public key algorithm does not match KEM algorithm",
            ));
        }
        let ek = KemEncapsulationKey::new_from_slice(&public_key.der)
            .map_err(|_| invalid_input("invalid ML-KEM-768 encapsulation key"))?;
        let mut m = [0u8; 32];
        self.random_bytes(&mut m)?;
        let m = ml_kem::B32::try_from(m.as_slice())
            .map_err(|_| operation("ML-KEM-768 encapsulation failed"))?;
        let (ciphertext, shared_secret) = ek.encapsulate_deterministic(&m);
        let ct: &[u8] = ciphertext.as_slice();
        let ss: &[u8] = shared_secret.as_slice();
        Ok(KemEncapsulation {
            shared_secret: Zeroizing::new(ss.to_vec()),
            ciphertext: ct.to_vec(),
        })
    }

    fn kem_decapsulate(
        &self,
        private_key: &PrivateKey,
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
        if private_key.algorithm != AsymmetricAlgorithm::MlKem768 {
            return Err(invalid_input("private key is not an ML-KEM-768 key"));
        }
        let ct = KemCiphertext::try_from(ciphertext)
            .map_err(|_| invalid_input("invalid ML-KEM-768 ciphertext"))?;
        let dk = KemDecapsulationKey::new_from_slice(private_key.der())
            .map_err(|_| invalid_input("invalid ML-KEM-768 decapsulation key"))?;
        let shared_secret = dk.decapsulate(&ct);
        let ss: &[u8] = shared_secret.as_slice();
        Ok(Zeroizing::new(ss.to_vec()))
    }

    fn sign(
        &self,
        private_key: &PrivateKey,
        algorithm: AsymmetricAlgorithm,
        message: &[u8],
    ) -> Result<Vec<u8>, ProviderError> {
        if private_key.algorithm != algorithm || !algorithm.is_signature() {
            return Err(invalid_input(
                "private key algorithm does not match signature algorithm",
            ));
        }
        match algorithm {
            AsymmetricAlgorithm::MlDsa65 => {
                let sk = MlDsaSigningKey::<MlDsa65>::new_from_slice(private_key.der())
                    .map_err(|_| invalid_input("invalid ML-DSA-65 signing key"))?;
                let signature = sk.sign(message);
                Ok(signature.to_bytes().as_slice().to_vec())
            }
            AsymmetricAlgorithm::SlhDsaSha2_128s => {
                let sk = SlhDsaSigningKey::<Sha2_128s>::try_from(private_key.der())
                    .map_err(|_| invalid_input("invalid SLH-DSA-SHA2-128s signing key"))?;
                let signature = sk.sign(message);
                Ok(Vec::from(&signature))
            }
            _ => Err(invalid_input("algorithm is not a signature algorithm")),
        }
    }

    fn verify(
        &self,
        public_key: &PublicKey,
        algorithm: AsymmetricAlgorithm,
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, ProviderError> {
        if public_key.algorithm != algorithm || !algorithm.is_signature() {
            return Err(invalid_input(
                "public key algorithm does not match signature algorithm",
            ));
        }
        match algorithm {
            AsymmetricAlgorithm::MlDsa65 => {
                let vk = MlDsaVerifyingKey::<MlDsa65>::new_from_slice(&public_key.der)
                    .map_err(|_| invalid_input("invalid ML-DSA-65 verifying key"))?;
                let signature = MlDsaSignature::<MlDsa65>::try_from(signature)
                    .map_err(|_| invalid_input("invalid ML-DSA-65 signature encoding"))?;
                Ok(vk.verify(message, &signature).is_ok())
            }
            AsymmetricAlgorithm::SlhDsaSha2_128s => {
                let vk = SlhDsaVerifyingKey::<Sha2_128s>::try_from(public_key.der.as_slice())
                    .map_err(|_| invalid_input("invalid SLH-DSA-SHA2-128s verifying key"))?;
                let signature = SlhDsaSignature::<Sha2_128s>::try_from(signature)
                    .map_err(|_| invalid_input("invalid SLH-DSA-SHA2-128s signature"))?;
                Ok(vk.verify(message, &signature).is_ok())
            }
            _ => Err(invalid_input("algorithm is not a signature algorithm")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes256gcm_roundtrip() {
        let provider = PureRustProvider::new();
        let key = [7u8; 32];
        let nonce = [3u8; 12];
        let encrypted = provider
            .aes256gcm_encrypt(&key, &nonce, b"aad", b"secret")
            .unwrap();
        let decrypted = provider
            .aes256gcm_decrypt(&key, &nonce, b"aad", &encrypted)
            .unwrap();
        assert_eq!(decrypted.as_slice(), b"secret".as_slice());
        assert!(provider
            .aes256gcm_decrypt(&key, &nonce, b"wrong", &encrypted)
            .is_err());
    }

    #[test]
    fn hkdf_sha384_derives_expected_length() {
        let provider = PureRustProvider::new();
        let mut out = [0u8; 32];
        provider
            .hkdf_sha384(b"ikm", Some(b"salt"), Some(b"info"), &mut out)
            .unwrap();
        assert_ne!(out, [0u8; 32]);
    }

    #[test]
    fn sha384_known_answer() {
        // FIPS 180-4 example: SHA-384("") = 38b060a751ac9638...
        let provider = PureRustProvider::new();
        let digest = provider.sha384(b"").unwrap();
        assert_eq!(
            &digest[..8],
            &[0x38, 0xb0, 0x60, 0xa7, 0x51, 0xac, 0x96, 0x38]
        );
    }

    #[test]
    fn ml_kem_768_roundtrip() {
        let provider = PureRustProvider::new();
        let key_pair = provider
            .generate_key_pair(AsymmetricAlgorithm::MlKem768)
            .unwrap();
        let encapsulation = provider
            .kem_encapsulate(&key_pair.public, AsymmetricAlgorithm::MlKem768)
            .unwrap();
        let shared_secret = provider
            .kem_decapsulate(&key_pair.private, &encapsulation.ciphertext)
            .unwrap();
        assert_eq!(
            shared_secret.as_slice(),
            encapsulation.shared_secret.as_slice()
        );
    }

    #[test]
    fn ml_dsa_65_sign_verify() {
        let provider = PureRustProvider::new();
        let key_pair = provider
            .generate_key_pair(AsymmetricAlgorithm::MlDsa65)
            .unwrap();
        let signature = provider
            .sign(&key_pair.private, AsymmetricAlgorithm::MlDsa65, b"message")
            .unwrap();
        assert!(provider
            .verify(
                &key_pair.public,
                AsymmetricAlgorithm::MlDsa65,
                b"message",
                &signature,
            )
            .unwrap());
        assert!(!provider
            .verify(
                &key_pair.public,
                AsymmetricAlgorithm::MlDsa65,
                b"wrong",
                &signature,
            )
            .unwrap());
    }

    #[test]
    fn slh_dsa_sha2_128s_sign_verify() {
        let provider = PureRustProvider::new();
        let key_pair = provider
            .generate_key_pair(AsymmetricAlgorithm::SlhDsaSha2_128s)
            .unwrap();
        let signature = provider
            .sign(
                &key_pair.private,
                AsymmetricAlgorithm::SlhDsaSha2_128s,
                b"message",
            )
            .unwrap();
        assert!(provider
            .verify(
                &key_pair.public,
                AsymmetricAlgorithm::SlhDsaSha2_128s,
                b"message",
                &signature,
            )
            .unwrap());
    }

    #[test]
    fn argon2id_roundtrip() {
        let provider = PureRustProvider::new();
        let params = Argon2idParams {
            iterations: 1,
            memory_kib: 1024,
            parallelism: 1,
        };
        let mut out = [0u8; 32];
        provider
            .argon2id(b"password", b"0123456789abcdef", &params, &mut out)
            .unwrap();
        assert_ne!(out, [0u8; 32]);
    }
}
