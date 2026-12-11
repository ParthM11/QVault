//! QVault `.qvault` container encryption, decryption, and inspection.
//!
//! Implements `docs/qvault-format.md` v1: a plaintext self-describing header,
//! an AEAD-encrypted metadata block, per-chunk AES-256-GCM records keyed by
//! an ML-KEM-768-derived file key, an authenticated manifest, and an optional
//! signature envelope covering the whole container prefix.
//!
//! All cryptographic operations go through [`CryptoProvider`]; this crate
//! contains no primitives of its own.

mod header;
mod records;
mod wire;

use std::fmt;
use std::io::{self, Read, Write};

use qvault_core::algorithm::AsymmetricAlgorithm;
use qvault_core::error::ProviderError;
use qvault_core::key::{AesGcmCiphertext, PrivateKey, PublicKey};
use qvault_core::provider::CryptoProvider;
use qvault_signatures as signatures;
use zeroize::Zeroizing;

pub use header::ContainerInfo;

/// Format version implemented by this crate.
pub const FORMAT_VERSION: u16 = 1;
/// Total header size in bytes.
pub const HEADER_LEN: usize = 1194;
/// ML-KEM-768 encapsulation ciphertext size.
pub const KEM_CIPHERTEXT_LEN: usize = 1088;
/// Recommended/default chunk size (1 MiB).
pub const CHUNK_SIZE_DEFAULT: u32 = 1_048_576;
/// Minimum permitted chunk size (64 KiB).
pub const CHUNK_SIZE_MIN: u32 = 65_536;
/// Maximum permitted chunk size (16 MiB).
pub const CHUNK_SIZE_MAX: u32 = 16_777_216;
/// Maximum number of chunk records.
pub const MAX_CHUNK_COUNT: u64 = 1_048_576;
/// Maximum plaintext size (16 TiB).
pub const MAX_PLAINTEXT_LEN: u64 = 17_592_186_044_416;
/// Maximum metadata block ciphertext size (256 KiB).
pub const MAX_METADATA_CT_LEN: usize = 262_144;
/// Maximum manifest block ciphertext size (64 KiB).
pub const MAX_MANIFEST_CT_LEN: usize = 65_536;
/// Maximum signature envelope size (128 KiB).
pub const MAX_ENVELOPE_LEN: usize = 131_072;

const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const HKDF_SALT_LEN: usize = 32;
const NONCE_PREFIX_LEN: usize = 4;
const FINGERPRINT_LEN: usize = 48;

const INFO_FILE_KEY: &[u8] = b"QVault/v1/file-key";
const INFO_METADATA_KEY: &[u8] = b"QVault/v1/metadata-key";
const INFO_MANIFEST_KEY: &[u8] = b"QVault/v1/manifest-key";

/// Errors produced by container encryption, decryption, and inspection.
#[derive(Debug)]
pub enum ContainerError {
    /// An underlying I/O operation failed.
    Io(io::Error),
    /// A cryptographic provider operation failed.
    Provider(ProviderError),
    /// The container is malformed, unsupported, or violates format limits.
    Format(String),
}

impl fmt::Display for ContainerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Provider(e) => write!(f, "provider error: {e}"),
            Self::Format(m) => write!(f, "invalid container: {m}"),
        }
    }
}

impl std::error::Error for ContainerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Provider(e) => Some(e),
            Self::Format(_) => None,
        }
    }
}

impl From<io::Error> for ContainerError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<ProviderError> for ContainerError {
    fn from(e: ProviderError) -> Self {
        Self::Provider(e)
    }
}

impl From<signatures::SignatureError> for ContainerError {
    fn from(e: signatures::SignatureError) -> Self {
        match e {
            signatures::SignatureError::Format(m) => Self::Format(m),
            signatures::SignatureError::Provider(p) => Self::Provider(p),
        }
    }
}

fn format_err(message: impl Into<String>) -> ContainerError {
    ContainerError::Format(message.into())
}

/// Options controlling container encryption.
#[derive(Debug)]
pub struct EncryptOptions {
    /// Plaintext bytes per chunk; must be in `[CHUNK_SIZE_MIN, CHUNK_SIZE_MAX]`.
    pub chunk_size: u32,
    /// Optional original filename stored as encrypted metadata.
    pub filename: Option<String>,
    /// Optional free-text comment stored as encrypted metadata.
    pub comment: Option<String>,
    /// Optional signature request; produces a signature envelope when set.
    pub signer: Option<SignatureRequest>,
}

impl Default for EncryptOptions {
    fn default() -> Self {
        Self {
            chunk_size: CHUNK_SIZE_DEFAULT,
            filename: None,
            comment: None,
            signer: None,
        }
    }
}

/// Signing material for the optional signature envelope.
#[derive(Debug)]
pub struct SignatureRequest {
    /// Signature algorithm (`MlDsa65` or `SlhDsaSha2_128s`).
    pub algorithm: AsymmetricAlgorithm,
    /// Signer private key.
    pub private_key: PrivateKey,
    /// Signer public key; its DER bytes are embedded in the envelope.
    pub public_key: PublicKey,
}

/// Summary returned after successful encryption.
pub struct EncryptSummary {
    /// Number of chunk records written.
    pub chunk_count: u64,
    /// Total plaintext bytes encrypted.
    pub plaintext_len: u64,
    /// Signature algorithm used, if any.
    pub signature_algorithm: Option<AsymmetricAlgorithm>,
    /// Fingerprint of the recipient key recorded in the header.
    pub recipient_fingerprint: [u8; FINGERPRINT_LEN],
}

/// Signature verification outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureStatus {
    /// The container carries no signature envelope.
    Unsigned,
    /// The signature envelope was present and verified.
    Verified {
        /// Signature algorithm that was verified.
        algorithm: AsymmetricAlgorithm,
    },
}

/// Summary returned after successful decryption and verification.
pub struct DecryptSummary {
    /// Total plaintext bytes written.
    pub plaintext_len: u64,
    /// Number of chunk records processed.
    pub chunk_count: u64,
    /// Filename recovered from encrypted metadata, if present.
    pub filename: Option<String>,
    /// Comment recovered from encrypted metadata, if present.
    pub comment: Option<String>,
    /// Signature verification status.
    pub signature: SignatureStatus,
}

/// The three domain-separated keys derived from the KEM shared secret.
struct DerivedKeys {
    file_key: Zeroizing<[u8; KEY_LEN]>,
    metadata_key: Zeroizing<[u8; KEY_LEN]>,
    manifest_key: Zeroizing<[u8; KEY_LEN]>,
}

fn derive_keys(
    provider: &dyn CryptoProvider,
    shared_secret: &[u8],
    salt: &[u8; HKDF_SALT_LEN],
) -> Result<DerivedKeys, ContainerError> {
    if shared_secret.len() != KEY_LEN {
        return Err(format_err("unexpected KEM shared-secret length"));
    }
    let mut file_key = Zeroizing::new([0u8; KEY_LEN]);
    let mut metadata_key = Zeroizing::new([0u8; KEY_LEN]);
    let mut manifest_key = Zeroizing::new([0u8; KEY_LEN]);
    provider.hkdf_sha384(
        shared_secret,
        Some(salt),
        Some(INFO_FILE_KEY),
        &mut *file_key,
    )?;
    provider.hkdf_sha384(
        shared_secret,
        Some(salt),
        Some(INFO_METADATA_KEY),
        &mut *metadata_key,
    )?;
    provider.hkdf_sha384(
        shared_secret,
        Some(salt),
        Some(INFO_MANIFEST_KEY),
        &mut *manifest_key,
    )?;
    Ok(DerivedKeys {
        file_key,
        metadata_key,
        manifest_key,
    })
}

/// Computes `ceil(plaintext_len / chunk_size)`; `0` iff `plaintext_len == 0`.
pub(crate) fn chunk_count_for(plaintext_len: u64, chunk_size: u32) -> u64 {
    if plaintext_len == 0 {
        0
    } else {
        plaintext_len.div_ceil(u64::from(chunk_size))
    }
}

/// Validates the `(chunk_size, chunk_count, plaintext_len)` geometry.
pub(crate) fn validate_geometry(
    chunk_size: u32,
    chunk_count: u64,
    plaintext_len: u64,
) -> Result<(), ContainerError> {
    if !(CHUNK_SIZE_MIN..=CHUNK_SIZE_MAX).contains(&chunk_size) {
        return Err(format_err("chunk_size out of range"));
    }
    if chunk_count > MAX_CHUNK_COUNT {
        return Err(format_err("chunk_count exceeds limit"));
    }
    if plaintext_len > MAX_PLAINTEXT_LEN {
        return Err(format_err("plaintext_len exceeds limit"));
    }
    if chunk_count != chunk_count_for(plaintext_len, chunk_size) {
        return Err(format_err("chunk_count inconsistent with plaintext_len"));
    }
    Ok(())
}

/// Plaintext length of chunk `index` given the container geometry.
fn chunk_pt_len(index: u64, chunk_count: u64, chunk_size: u32, plaintext_len: u64) -> u64 {
    if index + 1 == chunk_count {
        plaintext_len - (chunk_count - 1) * u64::from(chunk_size)
    } else {
        u64::from(chunk_size)
    }
}

/// Builds the 12-byte nonce for chunk `index`.
fn chunk_nonce(prefix: &[u8; NONCE_PREFIX_LEN], index: u64) -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    nonce[..NONCE_PREFIX_LEN].copy_from_slice(prefix);
    nonce[NONCE_PREFIX_LEN..].copy_from_slice(&index.to_be_bytes());
    nonce
}

/// Writes one §2 block: `ct_len u32 || nonce 12 || ciphertext || tag 16`.
fn write_block<W: Write>(
    out: &mut W,
    provider: &dyn CryptoProvider,
    key: &[u8; KEY_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(), ContainerError> {
    let mut nonce = [0u8; NONCE_LEN];
    provider.random_bytes(&mut nonce)?;
    let encrypted = provider.aes256gcm_encrypt(key, &nonce, aad, plaintext)?;
    let ct_len = u32::try_from(encrypted.ciphertext.len())
        .map_err(|_| format_err("block plaintext too large"))?;
    out.write_all(&ct_len.to_be_bytes())?;
    out.write_all(&nonce)?;
    out.write_all(&encrypted.ciphertext)?;
    out.write_all(&encrypted.tag)?;
    Ok(())
}

/// Reads and decrypts one §2 block, enforcing the ciphertext length limit.
fn read_block<R: Read>(
    input: &mut R,
    provider: &dyn CryptoProvider,
    key: &[u8; KEY_LEN],
    aad: &[u8],
    max_ct_len: usize,
) -> Result<Vec<u8>, ContainerError> {
    let mut len_buf = [0u8; 4];
    wire::read_exact(input, &mut len_buf)?;
    let ct_len = u32::from_be_bytes(len_buf) as usize;
    if ct_len > max_ct_len {
        return Err(format_err("block ciphertext exceeds limit"));
    }
    let mut nonce = [0u8; NONCE_LEN];
    wire::read_exact(input, &mut nonce)?;
    let mut ciphertext = vec![0u8; ct_len];
    wire::read_exact(input, &mut ciphertext)?;
    let mut tag = [0u8; TAG_LEN];
    wire::read_exact(input, &mut tag)?;
    provider
        .aes256gcm_decrypt(key, &nonce, aad, &AesGcmCiphertext { ciphertext, tag })
        .map_err(ContainerError::from)
}

/// Encrypts `plaintext_len` bytes read from `input` into a `.qvault` stream.
///
/// `input` must yield exactly `plaintext_len` bytes; fewer bytes is an error
/// and extra trailing bytes are rejected. The caller is responsible for
/// supplying `plaintext_len` up front (see spec §14: v1 requires the length
/// before encryption because authenticated metadata precedes the chunks).
pub fn encrypt<R: Read, W: Write>(
    provider: &dyn CryptoProvider,
    recipient: &PublicKey,
    mut input: R,
    plaintext_len: u64,
    options: &EncryptOptions,
    output: W,
) -> Result<EncryptSummary, ContainerError> {
    if recipient.algorithm != AsymmetricAlgorithm::MlKem768 {
        return Err(format_err("recipient key must be ML-KEM-768"));
    }
    if !(CHUNK_SIZE_MIN..=CHUNK_SIZE_MAX).contains(&options.chunk_size) {
        return Err(format_err("chunk_size out of range"));
    }
    validate_geometry(
        options.chunk_size,
        chunk_count_for(plaintext_len, options.chunk_size),
        plaintext_len,
    )?;
    if let Some(filename) = &options.filename {
        if filename.len() > u16::MAX as usize {
            return Err(format_err("filename too long"));
        }
    }
    if let Some(comment) = &options.comment {
        if comment.len() > u16::MAX as usize {
            return Err(format_err("comment too long"));
        }
    }
    if let Some(signer) = &options.signer {
        if !signer.algorithm.is_signature() {
            return Err(format_err("signer algorithm must be a signature algorithm"));
        }
        if signer.public_key.algorithm != signer.algorithm {
            return Err(format_err("signer public key algorithm mismatch"));
        }
        if signer.private_key.algorithm != signer.algorithm {
            return Err(format_err("signer private key algorithm mismatch"));
        }
    }

    // 1. Fresh ML-KEM encapsulation for this file.
    let encapsulation = provider.kem_encapsulate(recipient, AsymmetricAlgorithm::MlKem768)?;
    if encapsulation.ciphertext.len() != KEM_CIPHERTEXT_LEN {
        return Err(format_err("unexpected KEM ciphertext length"));
    }
    let shared_secret = encapsulation.shared_secret;

    // 2. Random salt and nonce prefix.
    let mut salt = [0u8; HKDF_SALT_LEN];
    provider.random_bytes(&mut salt)?;
    let mut nonce_prefix = [0u8; NONCE_PREFIX_LEN];
    provider.random_bytes(&mut nonce_prefix)?;

    // 3. Recipient fingerprint for the header.
    let recipient_fingerprint = recipient.fingerprint(provider)?;

    // 4. Header + header hash.
    let signature_alg = options
        .signer
        .as_ref()
        .and_then(|s| signatures::alg_to_u16(s.algorithm))
        .unwrap_or(0);
    let header_bytes = header::encode(&header::Header {
        signature_alg,
        chunk_size: options.chunk_size,
        nonce_prefix,
        salt,
        recipient_fingerprint,
        kem_ciphertext: encapsulation.ciphertext,
    });
    let header_hash = provider.sha384(&header_bytes)?;

    // 5. Key schedule.
    let keys = derive_keys(provider, &shared_secret, &salt)?;
    drop(shared_secret);

    // 6. Stream: everything through the hashing writer so the signature
    //    digest covers the whole container prefix.
    let mut out = wire::HashingWriter::new(output, provider.sha384_hasher()?);
    out.write_all(&header_bytes)?;

    // 7. Metadata block.
    let metadata_plain = records::encode_metadata(
        &header_hash,
        options.chunk_size,
        chunk_count_for(plaintext_len, options.chunk_size),
        plaintext_len,
        options.filename.as_deref(),
        options.comment.as_deref(),
    );
    let metadata_hash = provider.sha384(&metadata_plain)?;
    write_block(
        &mut out,
        provider,
        &keys.metadata_key,
        &records::aad_metadata(&header_hash),
        &metadata_plain,
    )?;

    // 8. Chunk records.
    let chunk_count = chunk_count_for(plaintext_len, options.chunk_size);
    let mut buffer = vec![0u8; options.chunk_size as usize];
    let mut index = 0u64;
    let mut remaining = plaintext_len;
    while remaining > 0 {
        let want = remaining.min(u64::from(options.chunk_size)) as usize;
        wire::read_exact(&mut input, &mut buffer[..want])?;
        let pt_len = want as u64;
        let nonce = chunk_nonce(&nonce_prefix, index);
        let aad = records::aad_chunk(index, pt_len);
        let encrypted =
            provider.aes256gcm_encrypt(&keys.file_key, &nonce, &aad, &buffer[..want])?;
        out.write_all(&encrypted.ciphertext)?;
        out.write_all(&encrypted.tag)?;
        remaining -= pt_len;
        index += 1;
    }
    debug_assert_eq!(index, chunk_count);

    // Reject input longer than the declared plaintext length.
    let mut probe = [0u8; 1];
    match input.read(&mut probe) {
        Ok(0) => {}
        Ok(_) => {
            return Err(format_err(
                "input contains more data than declared plaintext_len",
            ));
        }
        Err(e) => return Err(ContainerError::Io(e)),
    }

    // 9. Manifest block.
    let manifest_plain = records::encode_manifest(
        &header_hash,
        &metadata_hash,
        options.chunk_size,
        chunk_count,
        plaintext_len,
    );
    write_block(
        &mut out,
        provider,
        &keys.manifest_key,
        &records::aad_manifest(&header_hash, &metadata_hash),
        &manifest_plain,
    )?;

    // 10. Optional signature envelope.
    let (digest_result, mut raw_out) = out.finish();
    let signed_digest = digest_result?;
    let mut signature_algorithm = None;
    if let Some(signer) = &options.signer {
        let signature = signatures::sign_digest(
            provider,
            &signer.private_key,
            signer.algorithm,
            &signed_digest,
        )?;
        let signer_fingerprint = signer.public_key.fingerprint(provider)?;
        let envelope = signatures::encode_envelope(
            signer.algorithm,
            &signer_fingerprint,
            &signer.public_key.der,
            &signature,
        )?;
        raw_out.write_all(&envelope)?;
        signature_algorithm = Some(signer.algorithm);
    }
    raw_out.flush()?;

    Ok(EncryptSummary {
        chunk_count,
        plaintext_len,
        signature_algorithm,
        recipient_fingerprint,
    })
}

/// Decrypts and fully verifies a `.qvault` stream, writing plaintext to
/// `output`.
///
/// Verification is all-or-nothing per spec §11: every AEAD tag, the
/// header/metadata/manifest cross-checks, and the optional signature are
/// verified before this function returns `Ok`. Note that plaintext chunks
/// are written incrementally as their tags verify; the manifest check
/// completes last, so callers writing to a file SHOULD write to a temporary
/// path and rename on success.
pub fn decrypt<R: Read, W: Write>(
    provider: &dyn CryptoProvider,
    recipient: &PrivateKey,
    input: R,
    mut output: W,
) -> Result<DecryptSummary, ContainerError> {
    if !recipient.algorithm.is_kem() {
        return Err(format_err("recipient key must be a KEM private key"));
    }

    let mut input = wire::HashingReader::new(input, provider.sha384_hasher()?);

    // 1. Header.
    let mut header_buf = vec![0u8; HEADER_LEN];
    wire::read_exact(&mut input, &mut header_buf)?;
    let header = header::parse(&header_buf)?;
    let header_hash = provider.sha384(&header_buf)?;

    // 2. Decapsulate + key schedule.
    let shared_secret = provider.kem_decapsulate(recipient, &header.kem_ciphertext)?;
    let keys = derive_keys(provider, &shared_secret, &header.salt)?;
    drop(shared_secret);

    // 3. Metadata block.
    let metadata_plain = read_block(
        &mut input,
        provider,
        &keys.metadata_key,
        &records::aad_metadata(&header_hash),
        MAX_METADATA_CT_LEN,
    )?;
    let metadata = records::decode_metadata(&metadata_plain, &header, &header_hash)?;
    let metadata_hash = provider.sha384(&metadata_plain)?;

    // 4. Chunk records.
    let chunk_size = metadata.chunk_size;
    let chunk_count = metadata.chunk_count;
    let plaintext_len = metadata.plaintext_len;
    for index in 0..chunk_count {
        let pt_len = chunk_pt_len(index, chunk_count, chunk_size, plaintext_len);
        let mut record = vec![0u8; pt_len as usize + TAG_LEN];
        wire::read_exact(&mut input, &mut record)?;
        let (ciphertext, tag_bytes) = record.split_at(pt_len as usize);
        let tag: [u8; TAG_LEN] = tag_bytes
            .try_into()
            .map_err(|_| format_err("short chunk tag"))?;
        let nonce = chunk_nonce(&header.nonce_prefix, index);
        let aad = records::aad_chunk(index, pt_len);
        let plaintext = provider.aes256gcm_decrypt(
            &keys.file_key,
            &nonce,
            &aad,
            &AesGcmCiphertext {
                ciphertext: ciphertext.to_vec(),
                tag,
            },
        )?;
        output.write_all(&plaintext)?;
    }

    // 5. Manifest block.
    let manifest_plain = read_block(
        &mut input,
        provider,
        &keys.manifest_key,
        &records::aad_manifest(&header_hash, &metadata_hash),
        MAX_MANIFEST_CT_LEN,
    )?;
    records::decode_manifest(
        &manifest_plain,
        &header,
        &header_hash,
        &metadata_hash,
        &metadata,
    )?;

    // Digest covers exactly header..manifest-end; envelope bytes are read
    // after this point and stay outside the signed region.
    let signed_digest = input.finish_hashing()?;

    // 6. Optional signature envelope.
    let signature = if header.signature_alg == 0 {
        SignatureStatus::Unsigned
    } else {
        let mut len_buf = [0u8; 4];
        wire::read_exact(&mut input, &mut len_buf)?;
        let envelope_length = u32::from_be_bytes(len_buf) as usize;
        if !(58..=MAX_ENVELOPE_LEN).contains(&envelope_length) {
            return Err(format_err("signature envelope length out of bounds"));
        }
        let mut envelope_bytes = len_buf.to_vec();
        envelope_bytes.resize(envelope_length, 0);
        wire::read_exact(&mut input, &mut envelope_bytes[4..])?;
        let envelope = signatures::decode_envelope(&envelope_bytes)?;

        let header_alg = signatures::alg_from_u16(header.signature_alg)
            .ok_or_else(|| format_err("header signature_alg is not a known algorithm"))?;
        if envelope.algorithm != header_alg {
            return Err(format_err("signature algorithm mismatch"));
        }
        let actual_fp = provider.sha384(&envelope.signer_key_der)?;
        if actual_fp != envelope.signer_fingerprint {
            return Err(format_err("signer fingerprint mismatch"));
        }
        let signer_key = PublicKey {
            algorithm: envelope.algorithm,
            der: envelope.signer_key_der,
        };
        let ok = signatures::verify_digest(
            provider,
            &signer_key,
            envelope.algorithm,
            &signed_digest,
            &envelope.signature,
        )?;
        if !ok {
            return Err(format_err("signature verification failed"));
        }
        SignatureStatus::Verified {
            algorithm: envelope.algorithm,
        }
    };

    // 7. No trailing bytes allowed.
    let mut probe = [0u8; 1];
    match input.read(&mut probe) {
        Ok(0) => {}
        Ok(_) => return Err(format_err("trailing bytes after container")),
        Err(e) => return Err(ContainerError::Io(e)),
    }

    output.flush()?;
    Ok(DecryptSummary {
        plaintext_len,
        chunk_count,
        filename: metadata.filename,
        comment: metadata.comment,
        signature,
    })
}

/// Reads and parses only the container header without decrypting.
pub fn inspect<R: Read>(reader: &mut R) -> Result<ContainerInfo, ContainerError> {
    header::inspect(reader)
}

#[cfg(test)]
mod tests;
