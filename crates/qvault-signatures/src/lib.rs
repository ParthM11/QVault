//! QVault digital signature envelopes and verification flows.
//!
//! Owns the signature-algorithm wire IDs, the optional `.qvault` signature
//! envelope codec (format spec §10), and the domain-separated sign/verify
//! message construction. All cryptographic operations go through
//! [`CryptoProvider`].

use std::fmt;

use qvault_core::algorithm::AsymmetricAlgorithm;
use qvault_core::error::ProviderError;
use qvault_core::key::{PrivateKey, PublicKey};
use qvault_core::provider::CryptoProvider;

/// `signature_alg` wire value for ML-DSA-65.
pub const ALG_ML_DSA_65: u16 = 0x0002;
/// `signature_alg` wire value for SLH-DSA-SHA2-128s.
pub const ALG_SLH_DSA: u16 = 0x0003;

/// Domain separator prefix for signature messages.
pub const SIGN_PREFIX: &[u8] = b"QVault-Sign-v1";
/// Maximum signer public-key DER size inside an envelope.
pub const MAX_SIGNER_KEY_LEN: usize = 16_384;

const ENVELOPE_FIXED_LEN: usize = 58; // len(4) + sig_alg(2) + fp(48) + key_len(4)

/// Errors produced by signature envelope handling.
#[derive(Debug)]
pub enum SignatureError {
    /// The envelope or signature data is malformed.
    Format(String),
    /// A provider operation failed.
    Provider(ProviderError),
}

impl fmt::Display for SignatureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Format(m) => write!(f, "invalid signature data: {m}"),
            Self::Provider(e) => write!(f, "provider error: {e}"),
        }
    }
}

impl std::error::Error for SignatureError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Format(_) => None,
            Self::Provider(e) => Some(e),
        }
    }
}

impl From<ProviderError> for SignatureError {
    fn from(e: ProviderError) -> Self {
        Self::Provider(e)
    }
}

fn format_err(message: impl Into<String>) -> SignatureError {
    SignatureError::Format(message.into())
}

/// Maps a `signature_alg` wire value to its algorithm.
pub fn alg_from_u16(value: u16) -> Option<AsymmetricAlgorithm> {
    match value {
        ALG_ML_DSA_65 => Some(AsymmetricAlgorithm::MlDsa65),
        ALG_SLH_DSA => Some(AsymmetricAlgorithm::SlhDsaSha2_128s),
        _ => None,
    }
}

/// Maps a signature algorithm to its `signature_alg` wire value.
pub fn alg_to_u16(algorithm: AsymmetricAlgorithm) -> Option<u16> {
    match algorithm {
        AsymmetricAlgorithm::MlDsa65 => Some(ALG_ML_DSA_65),
        AsymmetricAlgorithm::SlhDsaSha2_128s => Some(ALG_SLH_DSA),
        AsymmetricAlgorithm::MlKem768 => None,
    }
}

/// Builds the domain-separated signature input:
/// `"QVault-Sign-v1" || SHA-384(container prefix)`.
pub fn signed_message(digest: &[u8; 48]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(SIGN_PREFIX.len() + 48);
    msg.extend_from_slice(SIGN_PREFIX);
    msg.extend_from_slice(digest);
    msg
}

/// Decoded signature envelope fields.
pub struct SignatureEnvelope {
    /// Signature algorithm (must match the container header).
    pub algorithm: AsymmetricAlgorithm,
    /// SHA-384 fingerprint of `signer_key_der`.
    pub signer_fingerprint: [u8; 48],
    /// Signer public key in SPKI DER form.
    pub signer_key_der: Vec<u8>,
    /// Raw signature bytes.
    pub signature: Vec<u8>,
}

/// Serializes a signature envelope (spec §10).
pub fn encode_envelope(
    algorithm: AsymmetricAlgorithm,
    signer_fingerprint: &[u8; 48],
    signer_key_der: &[u8],
    signature: &[u8],
) -> Result<Vec<u8>, SignatureError> {
    let sig_alg = alg_to_u16(algorithm)
        .ok_or_else(|| format_err("algorithm is not a signature algorithm"))?;
    let envelope_length = ENVELOPE_FIXED_LEN + signer_key_der.len() + signature.len();
    let mut out = Vec::with_capacity(envelope_length);
    let envelope_length_u32 =
        u32::try_from(envelope_length).map_err(|_| format_err("signature envelope too large"))?;
    let key_len_u32 =
        u32::try_from(signer_key_der.len()).map_err(|_| format_err("signer key too large"))?;
    out.extend_from_slice(&envelope_length_u32.to_be_bytes());
    out.extend_from_slice(&sig_alg.to_be_bytes());
    out.extend_from_slice(signer_fingerprint);
    out.extend_from_slice(&key_len_u32.to_be_bytes());
    out.extend_from_slice(signer_key_der);
    out.extend_from_slice(signature);
    Ok(out)
}

/// Parses a signature envelope. `bytes` must include the `envelope_length`
/// field and be exactly `envelope_length` bytes long.
pub fn decode_envelope(bytes: &[u8]) -> Result<SignatureEnvelope, SignatureError> {
    if bytes.len() < 4 {
        return Err(format_err("signature envelope too small"));
    }
    let envelope_length = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    if envelope_length != bytes.len() {
        return Err(format_err("envelope_length does not match actual size"));
    }
    if envelope_length < ENVELOPE_FIXED_LEN {
        return Err(format_err("signature envelope too small"));
    }
    let sig_alg = u16::from_be_bytes([bytes[4], bytes[5]]);
    let algorithm = alg_from_u16(sig_alg)
        .ok_or_else(|| format_err("unsupported signature algorithm in envelope"))?;
    let signer_fingerprint: [u8; 48] = bytes[6..54]
        .try_into()
        .map_err(|_| format_err("short signer fingerprint"))?;
    let key_len = u32::from_be_bytes([bytes[54], bytes[55], bytes[56], bytes[57]]) as usize;
    if key_len == 0 || key_len > MAX_SIGNER_KEY_LEN {
        return Err(format_err("signer key length out of bounds"));
    }
    let key_end = ENVELOPE_FIXED_LEN + key_len;
    if key_end > bytes.len() {
        return Err(format_err("signer key exceeds envelope"));
    }
    let signer_key_der = bytes[ENVELOPE_FIXED_LEN..key_end].to_vec();
    let sig_len = envelope_length - key_end;
    if sig_len == 0 {
        return Err(format_err("empty signature in envelope"));
    }
    let signature = bytes[key_end..].to_vec();
    Ok(SignatureEnvelope {
        algorithm,
        signer_fingerprint,
        signer_key_der,
        signature,
    })
}

/// Signs a 48-byte container digest with the domain-separated message.
pub fn sign_digest(
    provider: &dyn CryptoProvider,
    private_key: &PrivateKey,
    algorithm: AsymmetricAlgorithm,
    digest: &[u8; 48],
) -> Result<Vec<u8>, SignatureError> {
    let message = signed_message(digest);
    Ok(provider.sign(private_key, algorithm, &message)?)
}

/// Verifies a signature over a 48-byte container digest.
///
/// Does NOT check the signer fingerprint; callers must verify
/// `SHA-384(signer_key_der) == envelope.signer_fingerprint` separately.
pub fn verify_digest(
    provider: &dyn CryptoProvider,
    public_key: &PublicKey,
    algorithm: AsymmetricAlgorithm,
    digest: &[u8; 48],
    signature: &[u8],
) -> Result<bool, SignatureError> {
    let message = signed_message(digest);
    Ok(provider.verify(public_key, algorithm, &message, signature)?)
}
