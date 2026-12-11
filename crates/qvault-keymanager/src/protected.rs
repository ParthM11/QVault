//! `.qkey` protected private-key format (`docs/qvault-key-format.md`).
//!
//! Wraps a PKCS#8 DER private key in AES-256-GCM under an Argon2id-derived
//! key-encryption key. All operations go through [`CryptoProvider`].

use std::fmt;

use qvault_core::algorithm::{Argon2idParams, AsymmetricAlgorithm};
use qvault_core::error::ProviderError;
use qvault_core::key::{AesGcmCiphertext, PrivateKey};
use qvault_core::provider::CryptoProvider;
use zeroize::Zeroizing;

/// Total `.qkey` header size in bytes.
pub const QKEY_HEADER_LEN: usize = 60;
/// Maximum wrapped ciphertext size (64 KiB; PQC private keys are a few KiB).
pub const MAX_QKEY_CT_LEN: usize = 65_536;
/// KDF algorithm identifier for Argon2id.
const KDF_ALG_ARGON2ID: u16 = 0x0001;
/// Cipher algorithm identifier for AES-256-GCM.
const CIPHER_ALG_AES_256_GCM: u16 = 0x0010;
const FORMAT_VERSION: u16 = 1;
const KEY_LEN: usize = 32;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;

// Defensive bounds applied to attacker-controlled header fields before use.
const MAX_ITERATIONS: u32 = 64;
const MAX_MEMORY_KIB: u32 = 4_194_304; // 4 GiB
const MAX_PARALLELISM: u32 = 64;

/// Errors produced by `.qkey` protection and unprotection.
#[derive(Debug)]
pub enum KeyError {
    /// The `.qkey` data is malformed or violates format limits.
    Format(String),
    /// A provider operation failed (including wrong passphrase).
    Provider(ProviderError),
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Format(m) => write!(f, "invalid protected key: {m}"),
            Self::Provider(e) => write!(f, "provider error: {e}"),
        }
    }
}

impl std::error::Error for KeyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Format(_) => None,
            Self::Provider(e) => Some(e),
        }
    }
}

impl From<ProviderError> for KeyError {
    fn from(e: ProviderError) -> Self {
        Self::Provider(e)
    }
}

fn format_err(message: impl Into<String>) -> KeyError {
    KeyError::Format(message.into())
}

/// Maps an asymmetric algorithm to its `.qkey` `key_alg` wire value.
fn key_alg_to_u16(algorithm: AsymmetricAlgorithm) -> u16 {
    match algorithm {
        AsymmetricAlgorithm::MlKem768 => 0x0001,
        AsymmetricAlgorithm::MlDsa65 => 0x0002,
        AsymmetricAlgorithm::SlhDsaSha2_128s => 0x0003,
    }
}

/// Maps a `.qkey` `key_alg` wire value to its algorithm.
fn key_alg_from_u16(value: u16) -> Option<AsymmetricAlgorithm> {
    match value {
        0x0001 => Some(AsymmetricAlgorithm::MlKem768),
        0x0002 => Some(AsymmetricAlgorithm::MlDsa65),
        0x0003 => Some(AsymmetricAlgorithm::SlhDsaSha2_128s),
        _ => None,
    }
}

struct ParsedHeader {
    key_algorithm: AsymmetricAlgorithm,
    params: Argon2idParams,
    salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
    ct_len: usize,
}

fn parse_header(bytes: &[u8]) -> Result<ParsedHeader, KeyError> {
    if bytes.len() < QKEY_HEADER_LEN {
        return Err(format_err("file too small for header"));
    }
    let h = &bytes[..QKEY_HEADER_LEN];
    if &h[0..4] != b"QVPK" {
        return Err(format_err("bad magic"));
    }
    let u16_at = |off: usize| u16::from_be_bytes([h[off], h[off + 1]]);
    let u32_at = |off: usize| u32::from_be_bytes([h[off], h[off + 1], h[off + 2], h[off + 3]]);
    if u16_at(4) != FORMAT_VERSION {
        return Err(format_err("unsupported version"));
    }
    if u16_at(6) as usize != QKEY_HEADER_LEN {
        return Err(format_err("unsupported header length"));
    }
    if u16_at(8) != 0 {
        return Err(format_err("nonzero flags"));
    }
    if u16_at(10) != KDF_ALG_ARGON2ID {
        return Err(format_err("unsupported KDF algorithm"));
    }
    if u16_at(12) != CIPHER_ALG_AES_256_GCM {
        return Err(format_err("unsupported cipher algorithm"));
    }
    let key_algorithm =
        key_alg_from_u16(u16_at(14)).ok_or_else(|| format_err("unsupported key algorithm"))?;
    let params = Argon2idParams {
        iterations: u32_at(16),
        memory_kib: u32_at(20),
        parallelism: u32_at(24),
    };
    if params.iterations == 0 || params.iterations > MAX_ITERATIONS {
        return Err(format_err("Argon2id iterations out of bounds"));
    }
    if params.memory_kib < 8 || params.memory_kib > MAX_MEMORY_KIB {
        return Err(format_err("Argon2id memory out of bounds"));
    }
    if params.parallelism == 0 || params.parallelism > MAX_PARALLELISM {
        return Err(format_err("Argon2id parallelism out of bounds"));
    }
    let salt: [u8; SALT_LEN] = h[28..44].try_into().expect("salt slice");
    let nonce: [u8; NONCE_LEN] = h[44..56].try_into().expect("nonce slice");
    let ct_len = u32_at(56) as usize;
    if ct_len > MAX_QKEY_CT_LEN {
        return Err(format_err("ciphertext exceeds limit"));
    }
    if bytes.len() != QKEY_HEADER_LEN + ct_len + 16 {
        return Err(format_err("file size does not match header"));
    }
    Ok(ParsedHeader {
        key_algorithm,
        params,
        salt,
        nonce,
        ct_len,
    })
}

/// Returns the wrapped key's algorithm without needing the passphrase.
///
/// Used by key-store listing; performs header validation only.
pub fn protected_key_algorithm(bytes: &[u8]) -> Result<AsymmetricAlgorithm, KeyError> {
    Ok(parse_header(bytes)?.key_algorithm)
}

/// Encrypts a private key's PKCS#8 DER into `.qkey` format.
///
/// `passphrase` is used as UTF-8 bytes; callers should zeroize their copy.
pub fn protect_private_key(
    provider: &dyn CryptoProvider,
    private_key: &PrivateKey,
    passphrase: &[u8],
    params: &Argon2idParams,
) -> Result<Vec<u8>, KeyError> {
    if passphrase.is_empty() {
        return Err(format_err("passphrase must not be empty"));
    }
    let mut salt = [0u8; SALT_LEN];
    provider.random_bytes(&mut salt)?;
    let mut nonce = [0u8; NONCE_LEN];
    provider.random_bytes(&mut nonce)?;

    let pkcs8 = private_key.der();
    let ct_len = u32::try_from(pkcs8.len()).map_err(|_| format_err("private key too large"))?;

    let mut header = Vec::with_capacity(QKEY_HEADER_LEN);
    header.extend_from_slice(b"QVPK");
    header.extend_from_slice(&FORMAT_VERSION.to_be_bytes());
    header.extend_from_slice(&(QKEY_HEADER_LEN as u16).to_be_bytes());
    header.extend_from_slice(&0u16.to_be_bytes()); // flags
    header.extend_from_slice(&KDF_ALG_ARGON2ID.to_be_bytes());
    header.extend_from_slice(&CIPHER_ALG_AES_256_GCM.to_be_bytes());
    header.extend_from_slice(&key_alg_to_u16(private_key.algorithm).to_be_bytes());
    header.extend_from_slice(&params.iterations.to_be_bytes());
    header.extend_from_slice(&params.memory_kib.to_be_bytes());
    header.extend_from_slice(&params.parallelism.to_be_bytes());
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce);
    header.extend_from_slice(&ct_len.to_be_bytes());
    debug_assert_eq!(header.len(), QKEY_HEADER_LEN);

    let mut kek = Zeroizing::new([0u8; KEY_LEN]);
    provider.argon2id(passphrase, &salt, params, &mut *kek)?;
    let encrypted: AesGcmCiphertext = provider.aes256gcm_encrypt(&kek, &nonce, &header, pkcs8)?;

    let mut out = header;
    out.extend_from_slice(&encrypted.ciphertext);
    out.extend_from_slice(&encrypted.tag);
    Ok(out)
}

/// Decrypts a `.qkey` file back into a private key.
///
/// Returns [`KeyError::Provider`] on wrong passphrase or tampering — the
/// AEAD tag check is the only authentication, so failures are indistinguishable.
pub fn unprotect_private_key(
    provider: &dyn CryptoProvider,
    bytes: &[u8],
    passphrase: &[u8],
) -> Result<PrivateKey, KeyError> {
    if passphrase.is_empty() {
        return Err(format_err("passphrase must not be empty"));
    }
    let header = parse_header(bytes)?;
    let header_bytes = &bytes[..QKEY_HEADER_LEN];
    let body = &bytes[QKEY_HEADER_LEN..];
    let ciphertext = &body[..header.ct_len];
    let tag: [u8; 16] = body[header.ct_len..]
        .try_into()
        .map_err(|_| format_err("short tag"))?;

    let mut kek = Zeroizing::new([0u8; KEY_LEN]);
    provider.argon2id(passphrase, &header.salt, &header.params, &mut *kek)?;
    let pkcs8 = provider.aes256gcm_decrypt(
        &kek,
        &header.nonce,
        header_bytes,
        &AesGcmCiphertext {
            ciphertext: ciphertext.to_vec(),
            tag,
        },
    )?;
    Ok(PrivateKey::new_pkcs8(header.key_algorithm, pkcs8))
}
