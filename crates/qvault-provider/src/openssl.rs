//! OpenSSL-backed cryptographic provider for QVault.
//!
//! This provider uses the OpenSSL EVP APIs for approved algorithms. The only
//! unsafe code is isolated FFI for PQC operations that do not yet have safe
//! `rust-openssl` bindings.

use std::ffi::CString;
use std::ptr;

use foreign_types::{ForeignType, ForeignTypeRef};
use openssl::error::ErrorStack;
use openssl::hash::{self, Hasher, MessageDigest};
use openssl::kdf::{self, HkdfMode};
use openssl::md::Md;
use openssl::pkey::{PKey, PKeyRef, Private, Public};
use openssl::rand::rand_bytes;
use openssl::sign::{Signer, Verifier};
use openssl::symm::{decrypt_aead, encrypt_aead, Cipher};
use zeroize::Zeroizing;

use qvault_core::algorithm::{
    Argon2idParams, AsymmetricAlgorithm, HashAlgorithm, KdfAlgorithm, PasswordKdfAlgorithm,
    SymmetricAlgorithm,
};
use qvault_core::error::ProviderError;
use qvault_core::key::{AesGcmCiphertext, KemEncapsulation, KeyPair, PrivateKey, PublicKey};
use qvault_core::provider::{CryptoProvider, Sha384Hasher};

/// OpenSSL EVP provider.
#[derive(Debug, Default, Clone, Copy)]
pub struct OpenSslProvider;

impl OpenSslProvider {
    /// Creates a new OpenSSL provider.
    pub fn new() -> Self {
        Self
    }
}

fn operation_error(context: &str, error: &ErrorStack) -> ProviderError {
    ProviderError::Operation(format!("{context}: {error}"))
}

fn openssl_error(context: &str) -> ProviderError {
    ProviderError::Operation(format!("{context}: {}", ErrorStack::get()))
}

struct OpensslSha384Hasher(Hasher);

impl Sha384Hasher for OpensslSha384Hasher {
    fn update(&mut self, data: &[u8]) -> Result<(), ProviderError> {
        self.0
            .update(data)
            .map_err(|e| operation_error("SHA-384 update", &e))
    }

    fn finish(&mut self) -> Result<[u8; 48], ProviderError> {
        let digest = self
            .0
            .finish()
            .map_err(|e| operation_error("SHA-384 finish", &e))?;
        <[u8; 48]>::try_from(digest.as_ref())
            .map_err(|_| ProviderError::Operation("unexpected SHA-384 digest size".to_owned()))
    }
}

struct EvpPkeyCtxGuard(*mut openssl_sys::EVP_PKEY_CTX);

impl Drop for EvpPkeyCtxGuard {
    #[expect(unsafe_code, reason = "EVP_PKEY_CTX_free is an OpenSSL FFI call")]
    fn drop(&mut self) {
        unsafe {
            openssl_sys::EVP_PKEY_CTX_free(self.0);
        }
    }
}

#[expect(
    unsafe_code,
    reason = "EVP_PKEY_Q_keygen has no safe rust-openssl binding yet"
)]
unsafe fn generate_pqc_key(algorithm_name: &str) -> Result<PKey<Private>, ProviderError> {
    unsafe {
        openssl_sys::init();
        let name = CString::new(algorithm_name)
            .map_err(|_| ProviderError::InvalidInput("algorithm name contains NUL"))?;
        let raw = openssl_sys::EVP_PKEY_Q_keygen(ptr::null_mut(), ptr::null(), name.as_ptr());
        if raw.is_null() {
            return Err(openssl_error("EVP_PKEY_Q_keygen"));
        }
        Ok(PKey::from_ptr(raw))
    }
}

/// Probes OpenSSL for PQC key-generation capability without generating a key.
#[expect(
    unsafe_code,
    reason = "EVP_PKEY_CTX_new_from_name/keygen_init have no safe rust-openssl bindings yet"
)]
fn pkey_keygen_available(algorithm_name: &str) -> bool {
    unsafe {
        openssl_sys::init();
        let Ok(name) = CString::new(algorithm_name) else {
            return false;
        };
        let ctx =
            openssl_sys::EVP_PKEY_CTX_new_from_name(ptr::null_mut(), name.as_ptr(), ptr::null());
        if ctx.is_null() {
            return false;
        }
        let _guard = EvpPkeyCtxGuard(ctx);
        openssl_sys::EVP_PKEY_keygen_init(ctx) == 1
    }
}

#[expect(
    unsafe_code,
    reason = "EVP_PKEY_encapsulate has no safe rust-openssl binding yet"
)]
unsafe fn kem_encapsulate_pkey(pkey: &PKeyRef<Public>) -> Result<KemEncapsulation, ProviderError> {
    unsafe {
        openssl_sys::init();
        let ctx = openssl_sys::EVP_PKEY_CTX_new(pkey.as_ptr(), ptr::null_mut());
        if ctx.is_null() {
            return Err(openssl_error("EVP_PKEY_CTX_new for encapsulation"));
        }
        let _guard = EvpPkeyCtxGuard(ctx);

        if openssl_sys::EVP_PKEY_encapsulate_init(ctx, ptr::null()) != 1 {
            return Err(openssl_error("EVP_PKEY_encapsulate_init"));
        }

        let mut wrapped_len = 0usize;
        let mut secret_len = 0usize;
        if openssl_sys::EVP_PKEY_encapsulate(
            ctx,
            ptr::null_mut(),
            ptr::from_mut(&mut wrapped_len),
            ptr::null_mut(),
            ptr::from_mut(&mut secret_len),
        ) != 1
        {
            return Err(openssl_error("EVP_PKEY_encapsulate size query"));
        }

        if wrapped_len == 0 || wrapped_len > 4096 || secret_len == 0 || secret_len > 128 {
            return Err(ProviderError::Operation(
                "unexpected ML-KEM encapsulation output size".to_owned(),
            ));
        }

        let expected_wrapped = wrapped_len;
        let expected_secret = secret_len;
        let mut wrapped_key = vec![0u8; wrapped_len];
        let mut shared_secret = vec![0u8; secret_len];
        wrapped_len = wrapped_key.len();
        secret_len = shared_secret.len();

        if openssl_sys::EVP_PKEY_encapsulate(
            ctx,
            wrapped_key.as_mut_ptr(),
            ptr::from_mut(&mut wrapped_len),
            shared_secret.as_mut_ptr(),
            ptr::from_mut(&mut secret_len),
        ) != 1
        {
            return Err(openssl_error("EVP_PKEY_encapsulate"));
        }

        if wrapped_len != expected_wrapped || secret_len != expected_secret {
            return Err(ProviderError::Operation(
                "ML-KEM encapsulation output size changed during operation".to_owned(),
            ));
        }

        Ok(KemEncapsulation {
            shared_secret: Zeroizing::new(shared_secret),
            ciphertext: wrapped_key,
        })
    }
}

#[expect(
    unsafe_code,
    reason = "EVP_PKEY_decapsulate has no safe rust-openssl binding yet"
)]
unsafe fn kem_decapsulate_pkey(
    pkey: &PKeyRef<Private>,
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
    unsafe {
        openssl_sys::init();
        let ctx = openssl_sys::EVP_PKEY_CTX_new(pkey.as_ptr(), ptr::null_mut());
        if ctx.is_null() {
            return Err(openssl_error("EVP_PKEY_CTX_new for decapsulation"));
        }
        let _guard = EvpPkeyCtxGuard(ctx);

        if openssl_sys::EVP_PKEY_decapsulate_init(ctx, ptr::null()) != 1 {
            return Err(openssl_error("EVP_PKEY_decapsulate_init"));
        }

        let mut secret_len = 0usize;
        if openssl_sys::EVP_PKEY_decapsulate(
            ctx,
            ptr::null_mut(),
            ptr::from_mut(&mut secret_len),
            ciphertext.as_ptr(),
            ciphertext.len(),
        ) != 1
        {
            return Err(openssl_error("EVP_PKEY_decapsulate size query"));
        }

        if secret_len == 0 || secret_len > 128 {
            return Err(ProviderError::Operation(
                "unexpected ML-KEM decapsulation output size".to_owned(),
            ));
        }

        let expected_secret = secret_len;
        let mut shared_secret = vec![0u8; secret_len];
        secret_len = shared_secret.len();

        if openssl_sys::EVP_PKEY_decapsulate(
            ctx,
            shared_secret.as_mut_ptr(),
            ptr::from_mut(&mut secret_len),
            ciphertext.as_ptr(),
            ciphertext.len(),
        ) != 1
        {
            return Err(openssl_error("EVP_PKEY_decapsulate"));
        }

        if secret_len != expected_secret {
            return Err(ProviderError::Operation(
                "ML-KEM decapsulation output size changed during operation".to_owned(),
            ));
        }

        Ok(Zeroizing::new(shared_secret))
    }
}

impl CryptoProvider for OpenSslProvider {
    fn name(&self) -> &'static str {
        "OpenSSL EVP"
    }

    fn supports_asymmetric(&self, algorithm: AsymmetricAlgorithm) -> bool {
        pkey_keygen_available(algorithm.openssl_name())
    }

    fn supports_symmetric(&self, _algorithm: SymmetricAlgorithm) -> bool {
        true
    }

    fn supports_kdf(&self, _algorithm: KdfAlgorithm) -> bool {
        true
    }

    fn supports_password_kdf(&self, _algorithm: PasswordKdfAlgorithm) -> bool {
        true
    }

    fn supports_hash(&self, _algorithm: HashAlgorithm) -> bool {
        true
    }

    fn random_bytes(&self, buf: &mut [u8]) -> Result<(), ProviderError> {
        rand_bytes(buf).map_err(|e| operation_error("RAND_bytes", &e))
    }

    fn sha384(&self, data: &[u8]) -> Result<[u8; 48], ProviderError> {
        let digest = hash::hash(MessageDigest::sha384(), data)
            .map_err(|e| operation_error("SHA-384", &e))?;
        digest
            .as_ref()
            .try_into()
            .map_err(|_| ProviderError::Operation("unexpected SHA-384 digest size".to_owned()))
    }

    fn sha384_hasher(&self) -> Result<Box<dyn Sha384Hasher>, ProviderError> {
        let hasher = Hasher::new(MessageDigest::sha384())
            .map_err(|e| operation_error("SHA-384 hasher init", &e))?;
        Ok(Box::new(OpensslSha384Hasher(hasher)))
    }

    fn hkdf_sha384(
        &self,
        ikm: &[u8],
        salt: Option<&[u8]>,
        info: Option<&[u8]>,
        out: &mut [u8],
    ) -> Result<(), ProviderError> {
        kdf::hkdf(
            Md::sha384(),
            ikm,
            salt,
            info,
            HkdfMode::ExtractAndExpand,
            None,
            out,
        )
        .map_err(|e| operation_error("HKDF-SHA-384", &e))
    }

    fn argon2id(
        &self,
        password: &[u8],
        salt: &[u8],
        params: &Argon2idParams,
        out: &mut [u8],
    ) -> Result<(), ProviderError> {
        if salt.is_empty() {
            return Err(ProviderError::InvalidInput(
                "Argon2id salt must not be empty",
            ));
        }
        if out.is_empty() {
            return Err(ProviderError::InvalidInput(
                "Argon2id output must not be empty",
            ));
        }
        kdf::argon2id(
            None,
            password,
            salt,
            None,
            None,
            params.iterations,
            params.parallelism,
            params.memory_kib,
            out,
        )
        .map_err(|e| operation_error("Argon2id", &e))
    }

    fn aes256gcm_encrypt(
        &self,
        key: &[u8; 32],
        nonce: &[u8; 12],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<AesGcmCiphertext, ProviderError> {
        let mut tag = [0u8; 16];
        let ciphertext = encrypt_aead(
            Cipher::aes_256_gcm(),
            key,
            Some(&nonce[..]),
            aad,
            plaintext,
            &mut tag,
        )
        .map_err(|e| operation_error("AES-256-GCM encrypt", &e))?;
        Ok(AesGcmCiphertext { ciphertext, tag })
    }

    fn aes256gcm_decrypt(
        &self,
        key: &[u8; 32],
        nonce: &[u8; 12],
        aad: &[u8],
        ciphertext: &AesGcmCiphertext,
    ) -> Result<Vec<u8>, ProviderError> {
        decrypt_aead(
            Cipher::aes_256_gcm(),
            key,
            Some(&nonce[..]),
            aad,
            &ciphertext.ciphertext,
            &ciphertext.tag,
        )
        .map_err(|e| operation_error("AES-256-GCM decrypt", &e))
    }

    #[expect(
        unsafe_code,
        reason = "delegates to reviewed EVP_PKEY_Q_keygen FFI helper"
    )]
    fn generate_key_pair(&self, algorithm: AsymmetricAlgorithm) -> Result<KeyPair, ProviderError> {
        let pkey = unsafe { generate_pqc_key(algorithm.openssl_name()) }?;
        let private_der = pkey
            .private_key_to_pkcs8()
            .map_err(|e| operation_error("private_key_to_pkcs8", &e))?;
        let public_der = pkey
            .public_key_to_der()
            .map_err(|e| operation_error("public_key_to_der", &e))?;
        Ok(KeyPair {
            public: PublicKey {
                algorithm,
                der: public_der,
            },
            private: PrivateKey::new_pkcs8(algorithm, private_der),
        })
    }

    #[expect(
        unsafe_code,
        reason = "delegates to reviewed EVP_PKEY_encapsulate FFI helper"
    )]
    fn kem_encapsulate(
        &self,
        public_key: &PublicKey,
        algorithm: AsymmetricAlgorithm,
    ) -> Result<KemEncapsulation, ProviderError> {
        if !algorithm.is_kem() || public_key.algorithm != algorithm {
            return Err(ProviderError::InvalidInput(
                "public key algorithm does not match KEM algorithm",
            ));
        }
        let pkey = PKey::public_key_from_der(&public_key.der)
            .map_err(|e| operation_error("ML-KEM public key import", &e))?;
        unsafe { kem_encapsulate_pkey(&pkey) }
    }

    #[expect(
        unsafe_code,
        reason = "delegates to reviewed EVP_PKEY_decapsulate FFI helper"
    )]
    fn kem_decapsulate(
        &self,
        private_key: &PrivateKey,
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
        if !private_key.algorithm.is_kem() {
            return Err(ProviderError::InvalidInput("private key is not a KEM key"));
        }
        if ciphertext.is_empty() {
            return Err(ProviderError::InvalidInput("KEM ciphertext is empty"));
        }
        let pkey = PKey::private_key_from_der(private_key.der())
            .map_err(|e| operation_error("ML-KEM private key import", &e))?;
        unsafe { kem_decapsulate_pkey(&pkey, ciphertext) }
    }

    fn sign(
        &self,
        private_key: &PrivateKey,
        algorithm: AsymmetricAlgorithm,
        message: &[u8],
    ) -> Result<Vec<u8>, ProviderError> {
        if !algorithm.is_signature() || private_key.algorithm != algorithm {
            return Err(ProviderError::InvalidInput(
                "private key algorithm does not match signature algorithm",
            ));
        }
        let pkey = PKey::private_key_from_der(private_key.der())
            .map_err(|e| operation_error("signature private key import", &e))?;
        let mut signer =
            Signer::new_without_digest(&pkey).map_err(|e| operation_error("signature init", &e))?;
        signer
            .sign_oneshot_to_vec(message)
            .map_err(|e| operation_error("signature generation", &e))
    }

    fn verify(
        &self,
        public_key: &PublicKey,
        algorithm: AsymmetricAlgorithm,
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, ProviderError> {
        if !algorithm.is_signature() || public_key.algorithm != algorithm {
            return Err(ProviderError::InvalidInput(
                "public key algorithm does not match signature algorithm",
            ));
        }
        let pkey = PKey::public_key_from_der(&public_key.der)
            .map_err(|e| operation_error("signature public key import", &e))?;
        let mut verifier = Verifier::new_without_digest(&pkey)
            .map_err(|e| operation_error("verification init", &e))?;
        verifier
            .verify_oneshot(signature, message)
            .map_err(|e| operation_error("signature verification", &e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qvault_core::algorithm::AsymmetricAlgorithm;

    #[test]
    fn aes256gcm_roundtrip() {
        let provider = OpenSslProvider::new();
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
        let provider = OpenSslProvider::new();
        let mut out = [0u8; 32];
        provider
            .hkdf_sha384(b"ikm", Some(b"salt"), Some(b"info"), &mut out)
            .unwrap();
        assert_ne!(out, [0u8; 32]);
    }

    #[test]
    fn ml_kem_768_roundtrip() {
        let provider = OpenSslProvider::new();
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
        let provider = OpenSslProvider::new();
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
        let provider = OpenSslProvider::new();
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
}
