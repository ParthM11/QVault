//! Fixed-size plaintext header for the `.qvault` format (spec §5).

use qvault_core::algorithm::AsymmetricAlgorithm;
use qvault_signatures as signatures;

use crate::wire::{Cursor, Writer};
use crate::{ContainerError, FORMAT_VERSION, HEADER_LEN, KEM_CIPHERTEXT_LEN};

/// Magic bytes `QVLT`.
pub(crate) const MAGIC: &[u8; 4] = b"QVLT";

/// `kem_alg` value for ML-KEM-768.
pub(crate) const ALG_KEM_ML_KEM_768: u16 = 0x0001;
/// `cipher_alg` value for AES-256-GCM.
pub(crate) const ALG_CIPHER_AES_256_GCM: u16 = 0x0010;
/// `kdf_alg` value for HKDF-SHA-384.
pub(crate) const ALG_KDF_HKDF_SHA384: u16 = 0x0011;

const NONCE_PREFIX_LEN: usize = 4;
const SALT_LEN: usize = 32;
const FINGERPRINT_LEN: usize = 48;

/// Parsed header fields needed by the container logic.
pub(crate) struct Header {
    /// `signature_alg` header field (`0` = unsigned).
    pub signature_alg: u16,
    /// Plaintext bytes per chunk.
    pub chunk_size: u32,
    /// Random per-file chunk nonce prefix.
    pub nonce_prefix: [u8; NONCE_PREFIX_LEN],
    /// HKDF salt.
    pub salt: [u8; SALT_LEN],
    /// SHA-384 fingerprint of the recipient public key.
    pub recipient_fingerprint: [u8; FINGERPRINT_LEN],
    /// ML-KEM encapsulation ciphertext.
    pub kem_ciphertext: Vec<u8>,
}

/// Serializes the header to its canonical 1194-byte form.
pub(crate) fn encode(header: &Header) -> Vec<u8> {
    let mut w = Writer::with_capacity(HEADER_LEN);
    w.raw(MAGIC);
    w.u16(FORMAT_VERSION);
    w.u16(HEADER_LEN as u16);
    w.u16(0); // flags
    w.u16(ALG_KEM_ML_KEM_768);
    w.u16(ALG_CIPHER_AES_256_GCM);
    w.u16(ALG_KDF_HKDF_SHA384);
    w.u16(header.signature_alg);
    w.u32(header.chunk_size);
    w.raw(&header.nonce_prefix);
    w.raw(&header.salt);
    w.raw(&header.recipient_fingerprint);
    w.raw(&header.kem_ciphertext);
    let bytes = w.finish();
    debug_assert_eq!(bytes.len(), HEADER_LEN);
    bytes
}

/// Parses and validates a 1194-byte header.
pub(crate) fn parse(bytes: &[u8]) -> Result<Header, ContainerError> {
    if bytes.len() != HEADER_LEN {
        return Err(ContainerError::Format(format!(
            "header must be {HEADER_LEN} bytes, got {}",
            bytes.len()
        )));
    }
    let mut c = Cursor::new(bytes);

    if c.take(4)? != MAGIC {
        return Err(ContainerError::Format("bad magic".to_owned()));
    }
    if c.u16()? != FORMAT_VERSION {
        return Err(ContainerError::Format(
            "unsupported format version".to_owned(),
        ));
    }
    if c.u16()? as usize != HEADER_LEN {
        return Err(ContainerError::Format(
            "unsupported header length".to_owned(),
        ));
    }
    if c.u16()? != 0 {
        return Err(ContainerError::Format("nonzero flags".to_owned()));
    }
    if c.u16()? != ALG_KEM_ML_KEM_768 {
        return Err(ContainerError::Format(
            "unsupported KEM algorithm".to_owned(),
        ));
    }
    if c.u16()? != ALG_CIPHER_AES_256_GCM {
        return Err(ContainerError::Format(
            "unsupported cipher algorithm".to_owned(),
        ));
    }
    if c.u16()? != ALG_KDF_HKDF_SHA384 {
        return Err(ContainerError::Format(
            "unsupported KDF algorithm".to_owned(),
        ));
    }
    let signature_alg = c.u16()?;
    if signature_alg != 0 && signatures::alg_from_u16(signature_alg).is_none() {
        return Err(ContainerError::Format(
            "unsupported signature algorithm".to_owned(),
        ));
    }
    let chunk_size = c.u32()?;
    if !(crate::CHUNK_SIZE_MIN..=crate::CHUNK_SIZE_MAX).contains(&chunk_size) {
        return Err(ContainerError::Format("chunk_size out of range".to_owned()));
    }
    let nonce_prefix: [u8; NONCE_PREFIX_LEN] = c
        .take(NONCE_PREFIX_LEN)?
        .try_into()
        .map_err(|_| ContainerError::Format("short nonce prefix".to_owned()))?;
    let salt: [u8; SALT_LEN] = c
        .take(SALT_LEN)?
        .try_into()
        .map_err(|_| ContainerError::Format("short salt".to_owned()))?;
    let recipient_fingerprint: [u8; FINGERPRINT_LEN] = c
        .take(FINGERPRINT_LEN)?
        .try_into()
        .map_err(|_| ContainerError::Format("short fingerprint".to_owned()))?;
    let kem_ciphertext = c.take(KEM_CIPHERTEXT_LEN)?.to_vec();

    Ok(Header {
        signature_alg,
        chunk_size,
        nonce_prefix,
        salt,
        recipient_fingerprint,
        kem_ciphertext,
    })
}

/// Public summary of a container header for inspection tooling.
pub struct ContainerInfo {
    /// Format version (always 1 for v1 files).
    pub format_version: u16,
    /// Signature algorithm, or `None` when unsigned.
    pub signature_algorithm: Option<AsymmetricAlgorithm>,
    /// Plaintext bytes per chunk.
    pub chunk_size: u32,
    /// HKDF salt.
    pub salt: [u8; 32],
    /// Random per-file chunk nonce prefix.
    pub nonce_prefix: [u8; 4],
    /// SHA-384 fingerprint of the recipient public key.
    pub recipient_fingerprint: [u8; 48],
    /// Length of the KEM encapsulation ciphertext.
    pub kem_ciphertext_len: usize,
}

/// Reads and parses only the fixed-size header from the start of a stream.
pub(crate) fn inspect<R: std::io::Read>(reader: &mut R) -> Result<ContainerInfo, ContainerError> {
    let mut buf = vec![0u8; HEADER_LEN];
    crate::wire::read_exact(reader, &mut buf)?;
    let header = parse(&buf)?;
    Ok(ContainerInfo {
        format_version: FORMAT_VERSION,
        signature_algorithm: signatures::alg_from_u16(header.signature_alg),
        chunk_size: header.chunk_size,
        salt: header.salt,
        nonce_prefix: header.nonce_prefix,
        recipient_fingerprint: header.recipient_fingerprint,
        kem_ciphertext_len: header.kem_ciphertext.len(),
    })
}
