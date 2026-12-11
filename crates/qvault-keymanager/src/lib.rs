//! QVault key generation, import/export, passphrase protection, and storage.
//!
//! M3 scope: `.qkey` Argon2id-protected private keys ([`protected`]), a
//! filesystem key store ([`store`]), and raw SPKI/PKCS#8 helpers. A managed
//! multi-user key service is out of scope.

mod protected;
mod store;

pub use protected::{
    protect_private_key, protected_key_algorithm, unprotect_private_key, KeyError, MAX_QKEY_CT_LEN,
    QKEY_HEADER_LEN,
};
pub use store::{valid_name, KeyStore, StoreError, StoredKey};

use qvault_core::algorithm::AsymmetricAlgorithm;
use qvault_core::error::ProviderError;
use qvault_core::key::{KeyPair, PrivateKey, PublicKey};
use qvault_core::provider::CryptoProvider;

/// Generates a new asymmetric key pair using the provider.
pub fn generate_key_pair(
    provider: &dyn CryptoProvider,
    algorithm: AsymmetricAlgorithm,
) -> Result<KeyPair, ProviderError> {
    provider.generate_key_pair(algorithm)
}

/// Returns the SPKI DER encoding of a public key.
pub fn export_public_key(public_key: &PublicKey) -> &[u8] {
    &public_key.der
}

/// Wraps SPKI DER bytes as a public key.
///
/// The `algorithm` label must match the key's real algorithm; mismatches are
/// detected when the key is used in a provider operation.
pub fn import_public_key(algorithm: AsymmetricAlgorithm, der: &[u8]) -> PublicKey {
    PublicKey {
        algorithm,
        der: der.to_vec(),
    }
}

/// Returns the unprotected PKCS#8 DER encoding of a private key.
///
/// # Warning
///
/// These bytes are a raw private key. Store them with filesystem permissions
/// `0600` or stricter, and never transmit them. Prefer
/// [`protect_private_key`] for anything at rest.
pub fn export_private_key(private_key: &PrivateKey) -> &[u8] {
    private_key.der()
}

/// Wraps PKCS#8 DER bytes as a private key.
///
/// The `algorithm` label must match the key's real algorithm; mismatches are
/// detected when the key is used in a provider operation.
pub fn import_private_key(algorithm: AsymmetricAlgorithm, der: &[u8]) -> PrivateKey {
    PrivateKey::new_pkcs8(algorithm, der.to_vec())
}

/// Computes the key fingerprint: SHA-384 of the SPKI DER encoding.
pub fn fingerprint(
    provider: &dyn CryptoProvider,
    public_key: &PublicKey,
) -> Result<[u8; 48], ProviderError> {
    public_key.fingerprint(provider)
}

#[cfg(test)]
mod tests {
    use super::*;
    use qvault_core::algorithm::{Argon2idParams, AsymmetricAlgorithm};
    use qvault_provider::OpenSslProvider;

    fn provider() -> OpenSslProvider {
        OpenSslProvider::new()
    }

    #[test]
    fn protected_key_roundtrip() {
        let p = provider();
        let pair = generate_key_pair(&p, AsymmetricAlgorithm::MlKem768).unwrap();
        let pw = b"correct horse battery staple";
        let blob = protect_private_key(&p, &pair.private, pw, &Argon2idParams::default())
            .expect("protect");
        assert_eq!(blob[..4], *b"QVPK");
        assert_eq!(
            protected_key_algorithm(&blob).expect("alg"),
            AsymmetricAlgorithm::MlKem768
        );
        let unwrapped = unprotect_private_key(&p, &blob, pw).expect("unprotect");
        assert_eq!(unwrapped.der(), pair.private.der());
    }

    #[test]
    fn wrong_passphrase_fails() {
        let p = provider();
        let pair = generate_key_pair(&p, AsymmetricAlgorithm::MlDsa65).unwrap();
        let blob = protect_private_key(&p, &pair.private, b"right", &Argon2idParams::default())
            .expect("protect");
        assert!(unprotect_private_key(&p, &blob, b"wrong").is_err());
    }

    #[test]
    fn tampered_protected_key_fails() {
        let p = provider();
        let pair = generate_key_pair(&p, AsymmetricAlgorithm::MlKem768).unwrap();
        let mut blob = protect_private_key(&p, &pair.private, b"pw", &Argon2idParams::default())
            .expect("protect");
        let n = blob.len();
        blob[n - 1] ^= 0x01;
        assert!(unprotect_private_key(&p, &blob, b"pw").is_err());
    }

    #[test]
    fn store_save_load_list() {
        let p = provider();
        let dir = std::env::temp_dir().join(format!(
            "qvault-km-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let store = KeyStore::at(&dir).expect("store");
        let pair = generate_key_pair(&p, AsymmetricAlgorithm::MlKem768).unwrap();
        let protected = protect_private_key(&p, &pair.private, b"pw", &Argon2idParams::default())
            .expect("protect");
        store.save("alice", &pair, &protected).expect("save");
        assert!(store.contains("alice"));

        let entries = store.list();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "alice");
        assert_eq!(entries[0].algorithm, Some(AsymmetricAlgorithm::MlKem768));
        assert!(entries[0].has_public);

        let public = store.load_public("alice").expect("pub");
        assert_eq!(public.der, pair.public.der);
        let (alg, blob) = store.load_protected("alice").expect("priv");
        assert_eq!(alg, AsymmetricAlgorithm::MlKem768);
        let unwrapped = unprotect_private_key(&p, &blob, b"pw").expect("unprotect");
        assert_eq!(unwrapped.der(), pair.private.der());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn invalid_names_rejected() {
        assert!(valid_name("alice"));
        assert!(valid_name("key-1_2.3"));
        assert!(!valid_name(""));
        assert!(!valid_name("../evil"));
        assert!(!valid_name("a/b"));
        assert!(!valid_name(".hidden"));
        assert!(!valid_name(&"x".repeat(65)));
    }
}
