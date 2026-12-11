//! Unit tests for the `.qvault` container using a deterministic mock
//! provider. The mock is NOT cryptographic; it exists to exercise the
//! format logic (framing, AAD binding, limits, tamper detection) locally.
//! Real-provider round-trips are covered by `qvault-cli` integration tests.

use std::cell::Cell;
use std::io::Cursor;

use qvault_core::algorithm::{
    Argon2idParams, AsymmetricAlgorithm, HashAlgorithm, KdfAlgorithm, PasswordKdfAlgorithm,
    SymmetricAlgorithm,
};
use qvault_core::error::ProviderError;
use qvault_core::key::{AesGcmCiphertext, KemEncapsulation, KeyPair, PrivateKey, PublicKey};
use qvault_core::provider::{CryptoProvider, Sha384Hasher};
use zeroize::Zeroizing;

use super::*;

/// Deterministic 48-byte "digest" for mock purposes only.
fn mock_digest(data: &[u8]) -> [u8; 48] {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in data {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let mut x = h ^ 0x9e37_79b9_7f4a_7c15;
    let mut out = [0u8; 48];
    for chunk in out.chunks_exact_mut(8) {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        x = x.wrapping_mul(0x2545_f491_4f6c_dd1d);
        chunk.copy_from_slice(&x.to_le_bytes());
    }
    out
}

/// Expands a seed into `out` deterministically (mock KDF).
fn mock_expand(seed: &[u8], out: &mut [u8]) {
    let mut x = u64::from_le_bytes(seed[..8].try_into().unwrap());
    let mut i = 0;
    while i < out.len() {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        x = x.wrapping_mul(0x2545_f491_4f6c_dd1d);
        let bytes = x.to_le_bytes();
        let n = (out.len() - i).min(8);
        out[i..i + n].copy_from_slice(&bytes[..n]);
        i += n;
    }
}

struct MockHasher {
    data: Vec<u8>,
}

impl Sha384Hasher for MockHasher {
    fn update(&mut self, data: &[u8]) -> Result<(), ProviderError> {
        self.data.extend_from_slice(data);
        Ok(())
    }

    fn finish(&mut self) -> Result<[u8; 48], ProviderError> {
        Ok(mock_digest(&self.data))
    }
}

/// Deterministic, tamper-evident mock provider. NOT cryptographic.
struct MockProvider {
    counter: Cell<u64>,
}

impl MockProvider {
    fn new() -> Self {
        Self {
            counter: Cell::new(0x1234_5678_9abc_def0),
        }
    }

    fn next_random(&self) -> u64 {
        let mut x = self.counter.get();
        self.counter.set(x.wrapping_add(1));
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
}

impl CryptoProvider for MockProvider {
    fn name(&self) -> &'static str {
        "mock"
    }

    fn supports_asymmetric(&self, _: AsymmetricAlgorithm) -> bool {
        true
    }
    fn supports_symmetric(&self, _: SymmetricAlgorithm) -> bool {
        true
    }
    fn supports_kdf(&self, _: KdfAlgorithm) -> bool {
        true
    }
    fn supports_password_kdf(&self, _: PasswordKdfAlgorithm) -> bool {
        true
    }
    fn supports_hash(&self, _: HashAlgorithm) -> bool {
        true
    }

    fn random_bytes(&self, buf: &mut [u8]) -> Result<(), ProviderError> {
        for chunk in buf.chunks_mut(8) {
            let bytes = self.next_random().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        Ok(())
    }

    fn sha384(&self, data: &[u8]) -> Result<[u8; 48], ProviderError> {
        Ok(mock_digest(data))
    }

    fn sha384_hasher(&self) -> Result<Box<dyn Sha384Hasher>, ProviderError> {
        Ok(Box::new(MockHasher { data: Vec::new() }))
    }

    fn hkdf_sha384(
        &self,
        ikm: &[u8],
        salt: Option<&[u8]>,
        info: Option<&[u8]>,
        out: &mut [u8],
    ) -> Result<(), ProviderError> {
        let mut seed = Vec::new();
        seed.extend_from_slice(ikm);
        seed.extend_from_slice(salt.unwrap_or(&[]));
        seed.extend_from_slice(info.unwrap_or(&[]));
        mock_expand(&mock_digest(&seed), out);
        Ok(())
    }

    fn argon2id(
        &self,
        password: &[u8],
        salt: &[u8],
        _params: &Argon2idParams,
        out: &mut [u8],
    ) -> Result<(), ProviderError> {
        let mut seed = Vec::new();
        seed.extend_from_slice(password);
        seed.extend_from_slice(salt);
        mock_expand(&mock_digest(&seed), out);
        Ok(())
    }

    fn aes256gcm_encrypt(
        &self,
        key: &[u8; 32],
        nonce: &[u8; 12],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<AesGcmCiphertext, ProviderError> {
        // Identity "encryption"; the tag authenticates everything.
        let mut tag_input = Vec::new();
        tag_input.extend_from_slice(key);
        tag_input.extend_from_slice(nonce);
        tag_input.extend_from_slice(aad);
        tag_input.extend_from_slice(plaintext);
        let digest = mock_digest(&tag_input);
        Ok(AesGcmCiphertext {
            ciphertext: plaintext.to_vec(),
            tag: digest[..16].try_into().unwrap(),
        })
    }

    fn aes256gcm_decrypt(
        &self,
        key: &[u8; 32],
        nonce: &[u8; 12],
        aad: &[u8],
        ciphertext: &AesGcmCiphertext,
    ) -> Result<Vec<u8>, ProviderError> {
        let expected = self.aes256gcm_encrypt(key, nonce, aad, &ciphertext.ciphertext)?;
        if expected.tag != ciphertext.tag {
            return Err(ProviderError::Operation("GCM tag mismatch".to_owned()));
        }
        Ok(ciphertext.ciphertext.clone())
    }

    fn generate_key_pair(&self, algorithm: AsymmetricAlgorithm) -> Result<KeyPair, ProviderError> {
        let id = self.next_random();
        let alg_byte = match algorithm {
            AsymmetricAlgorithm::MlKem768 => 1u8,
            AsymmetricAlgorithm::MlDsa65 => 2,
            AsymmetricAlgorithm::SlhDsaSha2_128s => 3,
        };
        let mut der = Vec::new();
        der.extend_from_slice(b"MOCK-KEY-");
        der.push(alg_byte);
        der.extend_from_slice(&id.to_le_bytes());
        der.resize(64, 0xA5);
        // Mock private key carries the same bytes; the mock sign/verify and
        // KEM paths only need a stable, distinct-per-key value.
        Ok(KeyPair {
            public: PublicKey {
                algorithm,
                der: der.clone(),
            },
            private: PrivateKey::new_pkcs8(algorithm, der),
        })
    }

    fn kem_encapsulate(
        &self,
        public_key: &PublicKey,
        algorithm: AsymmetricAlgorithm,
    ) -> Result<KemEncapsulation, ProviderError> {
        if !algorithm.is_kem() {
            return Err(ProviderError::Unsupported("not a KEM"));
        }
        // The mock "shared secret" is masked with a key-derived pad so that
        // both ciphertext tampering and wrong-key decapsulation fail, like
        // real ML-KEM. Mock public and private DER bytes are identical.
        let mut seed = Vec::new();
        seed.extend_from_slice(b"KEM");
        seed.extend_from_slice(&public_key.der);
        let ss_digest = mock_digest(&seed);
        let mut mask_seed = Vec::new();
        mask_seed.extend_from_slice(b"KEM-MASK");
        mask_seed.extend_from_slice(&public_key.der);
        let mask = mock_digest(&mask_seed);
        let masked: Vec<u8> = ss_digest[..32]
            .iter()
            .zip(mask[..32].iter())
            .map(|(s, m)| s ^ m)
            .collect();
        let mut ct = vec![0u8; KEM_CIPHERTEXT_LEN];
        ct[..32].copy_from_slice(&masked);
        ct[32..].fill(0x5A);
        Ok(KemEncapsulation {
            shared_secret: Zeroizing::new(ss_digest[..32].to_vec()),
            ciphertext: ct,
        })
    }

    fn kem_decapsulate(
        &self,
        private_key: &PrivateKey,
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
        if ciphertext.len() != KEM_CIPHERTEXT_LEN {
            return Err(ProviderError::InvalidInput("bad KEM ciphertext length"));
        }
        let mut mask_seed = Vec::new();
        mask_seed.extend_from_slice(b"KEM-MASK");
        mask_seed.extend_from_slice(private_key.der());
        let mask = mock_digest(&mask_seed);
        let ss: Vec<u8> = ciphertext[..32]
            .iter()
            .zip(mask[..32].iter())
            .map(|(c, m)| c ^ m)
            .collect();
        Ok(Zeroizing::new(ss))
    }

    fn sign(
        &self,
        private_key: &PrivateKey,
        algorithm: AsymmetricAlgorithm,
        message: &[u8],
    ) -> Result<Vec<u8>, ProviderError> {
        if !algorithm.is_signature() {
            return Err(ProviderError::Unsupported("not a signature algorithm"));
        }
        let mut input = Vec::new();
        input.extend_from_slice(b"SIG");
        input.extend_from_slice(private_key.der());
        input.extend_from_slice(&[match algorithm {
            AsymmetricAlgorithm::MlDsa65 => 2u8,
            AsymmetricAlgorithm::SlhDsaSha2_128s => 3,
            AsymmetricAlgorithm::MlKem768 => 1,
        }]);
        input.extend_from_slice(message);
        Ok(mock_digest(&input).to_vec())
    }

    fn verify(
        &self,
        public_key: &PublicKey,
        algorithm: AsymmetricAlgorithm,
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, ProviderError> {
        let mut input = Vec::new();
        input.extend_from_slice(b"SIG");
        input.extend_from_slice(&public_key.der);
        input.extend_from_slice(&[match algorithm {
            AsymmetricAlgorithm::MlDsa65 => 2u8,
            AsymmetricAlgorithm::SlhDsaSha2_128s => 3,
            AsymmetricAlgorithm::MlKem768 => 1,
        }]);
        input.extend_from_slice(message);
        Ok(mock_digest(&input).as_slice() == signature)
    }
}

fn provider() -> MockProvider {
    MockProvider::new()
}

fn kem_keypair(p: &MockProvider) -> KeyPair {
    p.generate_key_pair(AsymmetricAlgorithm::MlKem768)
        .expect("keygen")
}

fn sign_keypair(p: &MockProvider) -> KeyPair {
    p.generate_key_pair(AsymmetricAlgorithm::MlDsa65)
        .expect("keygen")
}

fn encrypt_bytes(
    p: &MockProvider,
    recipient: &PublicKey,
    data: &[u8],
    options: &EncryptOptions,
) -> Vec<u8> {
    let mut out = Vec::new();
    encrypt(
        p,
        recipient,
        Cursor::new(data),
        data.len() as u64,
        options,
        &mut out,
    )
    .expect("encrypt");
    out
}

fn decrypt_bytes(
    p: &MockProvider,
    key: &PrivateKey,
    data: &[u8],
) -> Result<(Vec<u8>, DecryptSummary), ContainerError> {
    let mut out = Vec::new();
    let summary = decrypt(p, key, Cursor::new(data), &mut out)?;
    Ok((out, summary))
}

/// Offset where chunk records begin: header + metadata block.
fn chunks_offset(container: &[u8]) -> usize {
    let meta_ct_len =
        u32::from_be_bytes(container[HEADER_LEN..HEADER_LEN + 4].try_into().unwrap()) as usize;
    HEADER_LEN + 4 + NONCE_LEN + meta_ct_len + TAG_LEN
}

#[test]
fn roundtrip_empty_file() {
    let p = provider();
    let keys = kem_keypair(&p);
    let container = encrypt_bytes(&p, &keys.public, b"", &EncryptOptions::default());
    assert!(container.len() > HEADER_LEN);
    let (pt, summary) = decrypt_bytes(&p, &keys.private, &container).expect("decrypt");
    assert!(pt.is_empty());
    assert_eq!(summary.chunk_count, 0);
    assert_eq!(summary.signature, SignatureStatus::Unsigned);
}

#[test]
fn roundtrip_single_chunk() {
    let p = provider();
    let keys = kem_keypair(&p);
    let data = vec![0x42u8; 100_000];
    let (pt, summary) = decrypt_bytes(
        &p,
        &keys.private,
        &encrypt_bytes(&p, &keys.public, &data, &EncryptOptions::default()),
    )
    .expect("decrypt");
    assert_eq!(pt, data);
    assert_eq!(summary.chunk_count, 1);
    assert_eq!(summary.plaintext_len, 100_000);
}

#[test]
fn roundtrip_multi_chunk_with_metadata() {
    let p = provider();
    let keys = kem_keypair(&p);
    let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    let options = EncryptOptions {
        chunk_size: CHUNK_SIZE_MIN,
        filename: Some("report.txt".to_owned()),
        comment: Some("quarterly".to_owned()),
        signer: None,
    };
    let container = encrypt_bytes(&p, &keys.public, &data, &options);
    let (pt, summary) = decrypt_bytes(&p, &keys.private, &container).expect("decrypt");
    assert_eq!(pt, data);
    assert_eq!(summary.chunk_count, 4); // 3*65536 + 3392
    assert_eq!(summary.filename.as_deref(), Some("report.txt"));
    assert_eq!(summary.comment.as_deref(), Some("quarterly"));
}

#[test]
fn roundtrip_signed_file() {
    let p = provider();
    let keys = kem_keypair(&p);
    let signer = sign_keypair(&p);
    let data = b"signed payload".to_vec();
    let options = EncryptOptions {
        signer: Some(SignatureRequest {
            algorithm: AsymmetricAlgorithm::MlDsa65,
            private_key: signer.private,
            public_key: signer.public.clone(),
        }),
        ..EncryptOptions::default()
    };
    let container = encrypt_bytes(&p, &keys.public, &data, &options);
    let (pt, summary) = decrypt_bytes(&p, &keys.private, &container).expect("decrypt");
    assert_eq!(pt, data);
    assert_eq!(
        summary.signature,
        SignatureStatus::Verified {
            algorithm: AsymmetricAlgorithm::MlDsa65
        }
    );
}

#[test]
fn tampered_chunk_is_rejected() {
    let p = provider();
    let keys = kem_keypair(&p);
    let data = vec![0x11u8; 150_000];
    let mut container = encrypt_bytes(&p, &keys.public, &data, &EncryptOptions::default());
    // Flip a byte inside the first chunk record.
    let offset = chunks_offset(&container) + 20;
    container[offset] ^= 0xFF;
    assert!(decrypt_bytes(&p, &keys.private, &container).is_err());
}

#[test]
fn swapped_chunks_are_rejected() {
    let p = provider();
    let keys = kem_keypair(&p);
    let data: Vec<u8> = (0..140_000u32).map(|i| i as u8).collect();
    let options = EncryptOptions {
        chunk_size: CHUNK_SIZE_MIN,
        ..EncryptOptions::default()
    };
    let mut container = encrypt_bytes(&p, &keys.public, &data, &options);
    // Swap chunk 0 and chunk 1 records (each is chunk_size + TAG_LEN bytes).
    let start = chunks_offset(&container);
    let rec_len = CHUNK_SIZE_MIN as usize + TAG_LEN;
    let first = container[start..start + rec_len].to_vec();
    let second = container[start + rec_len..start + 2 * rec_len].to_vec();
    container[start..start + rec_len].copy_from_slice(&second);
    container[start + rec_len..start + 2 * rec_len].copy_from_slice(&first);
    assert!(decrypt_bytes(&p, &keys.private, &container).is_err());
}

#[test]
fn truncated_file_is_rejected() {
    let p = provider();
    let keys = kem_keypair(&p);
    let data = vec![0x77u8; 80_000];
    let container = encrypt_bytes(&p, &keys.public, &data, &EncryptOptions::default());
    let truncated = &container[..container.len() - 10];
    assert!(decrypt_bytes(&p, &keys.private, truncated).is_err());
}

#[test]
fn trailing_garbage_is_rejected() {
    let p = provider();
    let keys = kem_keypair(&p);
    let data = vec![0x77u8; 80_000];
    let mut container = encrypt_bytes(&p, &keys.public, &data, &EncryptOptions::default());
    container.extend_from_slice(b"garbage");
    assert!(decrypt_bytes(&p, &keys.private, &container).is_err());
}

#[test]
fn header_algorithm_downgrade_is_rejected() {
    let p = provider();
    let keys = kem_keypair(&p);
    let data = vec![0x01u8; 1_000];
    let mut container = encrypt_bytes(&p, &keys.public, &data, &EncryptOptions::default());
    // Corrupt kem_alg (offset 10) to an unassigned value.
    container[10] = 0xDE;
    container[11] = 0xAD;
    assert!(decrypt_bytes(&p, &keys.private, &container).is_err());
    // Corrupt chunk_size to another in-range value: header hash changes and
    // metadata AAD verification must fail.
    let mut container2 = encrypt_bytes(&p, &keys.public, &data, &EncryptOptions::default());
    container2[18..22].copy_from_slice(&(CHUNK_SIZE_MIN * 2).to_be_bytes());
    assert!(decrypt_bytes(&p, &keys.private, &container2).is_err());
}

#[test]
fn wrong_recipient_key_is_rejected() {
    let p = provider();
    let keys = kem_keypair(&p);
    let other = kem_keypair(&p);
    let data = vec![0x99u8; 5_000];
    let container = encrypt_bytes(&p, &keys.public, &data, &EncryptOptions::default());
    // Decryption with an unrelated private key yields the wrong shared
    // secret, so every AEAD tag fails.
    assert!(decrypt_bytes(&p, &other.private, &container).is_err());
    // Corrupting the KEM ciphertext also changes the recovered secret.
    let mut bad = container;
    bad[HEADER_LEN - 1] ^= 0x01;
    assert!(decrypt_bytes(&p, &keys.private, &bad).is_err());
}

#[test]
fn declared_length_mismatch_is_rejected() {
    let p = provider();
    let keys = kem_keypair(&p);
    let data = vec![0x55u8; 10_000];
    // Declare more than provided.
    let mut out = Vec::new();
    let result = encrypt(
        &p,
        &keys.public,
        Cursor::new(&data),
        data.len() as u64 + 100,
        &EncryptOptions::default(),
        &mut out,
    );
    assert!(result.is_err());
    // Provide extra bytes beyond the declared length.
    let mut longer = data.clone();
    longer.extend_from_slice(b"EXTRA");
    let result2 = encrypt(
        &p,
        &keys.public,
        Cursor::new(&longer),
        data.len() as u64,
        &EncryptOptions::default(),
        &mut Vec::new(),
    );
    assert!(result2.is_err());
}

#[test]
fn invalid_options_are_rejected() {
    let p = provider();
    let keys = kem_keypair(&p);
    let data = vec![0u8; 10];
    for bad_size in [0u32, CHUNK_SIZE_MIN - 1, CHUNK_SIZE_MAX + 1, u32::MAX] {
        let options = EncryptOptions {
            chunk_size: bad_size,
            ..EncryptOptions::default()
        };
        assert!(encrypt_bytes_result(&p, &keys.public, &data, &options).is_err());
    }
    // Non-KEM recipient.
    let sig = sign_keypair(&p);
    let options = EncryptOptions::default();
    assert!(encrypt(
        &p,
        &sig.public,
        Cursor::new(&data),
        data.len() as u64,
        &options,
        &mut Vec::new(),
    )
    .is_err());
}

fn encrypt_bytes_result(
    p: &MockProvider,
    recipient: &PublicKey,
    data: &[u8],
    options: &EncryptOptions,
) -> Result<Vec<u8>, ContainerError> {
    let mut out = Vec::new();
    encrypt(
        p,
        recipient,
        Cursor::new(data),
        data.len() as u64,
        options,
        &mut out,
    )?;
    Ok(out)
}

#[test]
fn inspect_reads_header() {
    let p = provider();
    let keys = kem_keypair(&p);
    let data = vec![0xABu8; 2_000];
    let container = encrypt_bytes(&p, &keys.public, &data, &EncryptOptions::default());
    let mut cursor = Cursor::new(&container);
    let info = inspect(&mut cursor).expect("inspect");
    assert_eq!(info.format_version, 1);
    assert_eq!(info.chunk_size, CHUNK_SIZE_DEFAULT);
    assert_eq!(info.signature_algorithm, None);
    assert_eq!(info.kem_ciphertext_len, KEM_CIPHERTEXT_LEN);
    assert_eq!(info.recipient_fingerprint.len(), 48);
}

#[test]
fn signature_tampering_is_rejected() {
    let p = provider();
    let keys = kem_keypair(&p);
    let signer = sign_keypair(&p);
    let data = b"payload".to_vec();
    let options = EncryptOptions {
        signer: Some(SignatureRequest {
            algorithm: AsymmetricAlgorithm::MlDsa65,
            private_key: signer.private,
            public_key: signer.public,
        }),
        ..EncryptOptions::default()
    };
    let mut container = encrypt_bytes(&p, &keys.public, &data, &options);
    // Flip a byte inside the signature envelope (near the end).
    let n = container.len();
    container[n - 3] ^= 0x01;
    assert!(decrypt_bytes(&p, &keys.private, &container).is_err());
}
