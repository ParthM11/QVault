//! AEAD-protected metadata/manifest plaintext layouts (spec §8–§9).
//! Signature envelopes are handled by `qvault-signatures` (spec §10).

use crate::header::Header;
use crate::wire::Cursor;
use crate::ContainerError;

const METADATA_MAGIC: &[u8; 4] = b"QVMT";
const MANIFEST_MAGIC: &[u8; 4] = b"QVMF";
const BLOCK_VERSION: u16 = 1;

/// Decoded metadata plaintext.
pub(crate) struct Metadata {
    /// Must equal the header `chunk_size`.
    pub chunk_size: u32,
    /// Number of chunk records.
    pub chunk_count: u64,
    /// Total plaintext bytes.
    pub plaintext_len: u64,
    /// Optional UTF-8 filename.
    pub filename: Option<String>,
    /// Optional UTF-8 comment.
    pub comment: Option<String>,
}

/// AAD for the metadata block: `"QVault-Metadata-v1" || SHA-384(header)`.
pub(crate) fn aad_metadata(header_hash: &[u8; 48]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(18 + 48);
    aad.extend_from_slice(b"QVault-Metadata-v1");
    aad.extend_from_slice(header_hash);
    aad
}

/// AAD for the manifest block:
/// `"QVault-Manifest-v1" || SHA-384(header) || SHA-384(metadata_plaintext)`.
pub(crate) fn aad_manifest(header_hash: &[u8; 48], metadata_hash: &[u8; 48]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(18 + 48 + 48);
    aad.extend_from_slice(b"QVault-Manifest-v1");
    aad.extend_from_slice(header_hash);
    aad.extend_from_slice(metadata_hash);
    aad
}

/// AAD for a chunk record:
/// `"QVault-Chunk-v1" || u64_be(index) || u64_be(chunk_pt_len)`.
pub(crate) fn aad_chunk(index: u64, plaintext_len: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(15 + 8 + 8);
    aad.extend_from_slice(b"QVault-Chunk-v1");
    aad.extend_from_slice(&index.to_be_bytes());
    aad.extend_from_slice(&plaintext_len.to_be_bytes());
    aad
}

/// Builds the metadata plaintext.
pub(crate) fn encode_metadata(
    header_hash: &[u8; 48],
    chunk_size: u32,
    chunk_count: u64,
    plaintext_len: u64,
    filename: Option<&str>,
    comment: Option<&str>,
) -> Vec<u8> {
    let filename = filename.unwrap_or("");
    let comment = comment.unwrap_or("");
    debug_assert!(filename.len() <= u16::MAX as usize);
    debug_assert!(comment.len() <= u16::MAX as usize);
    let mut w = crate::wire::Writer::with_capacity(
        4 + 2 + 48 + 4 + 8 + 8 + 2 + filename.len() + 2 + comment.len() + 2,
    );
    w.raw(METADATA_MAGIC);
    w.u16(BLOCK_VERSION);
    w.raw(header_hash);
    w.u32(chunk_size);
    w.u64(chunk_count);
    w.u64(plaintext_len);
    w.u16(filename.len() as u16);
    w.raw(filename.as_bytes());
    w.u16(comment.len() as u16);
    w.raw(comment.as_bytes());
    w.u16(0); // reserved
    w.finish()
}

/// Parses and validates metadata plaintext against the header.
pub(crate) fn decode_metadata(
    bytes: &[u8],
    header: &Header,
    expected_header_hash: &[u8; 48],
) -> Result<Metadata, ContainerError> {
    let mut c = Cursor::new(bytes);
    if c.take(4)? != METADATA_MAGIC {
        return Err(ContainerError::Format("bad metadata magic".to_owned()));
    }
    if c.u16()? != BLOCK_VERSION {
        return Err(ContainerError::Format(
            "unsupported metadata version".to_owned(),
        ));
    }
    let header_hash: [u8; 48] = c
        .take(48)?
        .try_into()
        .map_err(|_| ContainerError::Format("short header hash".to_owned()))?;
    if header_hash != *expected_header_hash {
        return Err(ContainerError::Format(
            "metadata header_hash mismatch".to_owned(),
        ));
    }
    let chunk_size = c.u32()?;
    if chunk_size != header.chunk_size {
        return Err(ContainerError::Format(
            "metadata chunk_size mismatch".to_owned(),
        ));
    }
    let chunk_count = c.u64()?;
    let plaintext_len = c.u64()?;

    crate::validate_geometry(chunk_size, chunk_count, plaintext_len)?;

    let filename_len = c.u16()? as usize;
    let filename_bytes = c.take(filename_len)?;
    let filename = if filename_bytes.is_empty() {
        None
    } else {
        Some(
            std::str::from_utf8(filename_bytes)
                .map_err(|_| ContainerError::Format("filename is not UTF-8".to_owned()))?
                .to_owned(),
        )
    };
    let comment_len = c.u16()? as usize;
    let comment_bytes = c.take(comment_len)?;
    let comment = if comment_bytes.is_empty() {
        None
    } else {
        Some(
            std::str::from_utf8(comment_bytes)
                .map_err(|_| ContainerError::Format("comment is not UTF-8".to_owned()))?
                .to_owned(),
        )
    };
    if c.u16()? != 0 {
        return Err(ContainerError::Format(
            "nonzero metadata reserved".to_owned(),
        ));
    }
    if !c.is_empty() {
        return Err(ContainerError::Format(
            "trailing bytes in metadata plaintext".to_owned(),
        ));
    }

    Ok(Metadata {
        chunk_size,
        chunk_count,
        plaintext_len,
        filename,
        comment,
    })
}

/// Builds the manifest plaintext.
pub(crate) fn encode_manifest(
    header_hash: &[u8; 48],
    metadata_hash: &[u8; 48],
    chunk_size: u32,
    chunk_count: u64,
    plaintext_len: u64,
) -> Vec<u8> {
    let mut w = crate::wire::Writer::with_capacity(4 + 2 + 48 + 48 + 4 + 8 + 8 + 2);
    w.raw(MANIFEST_MAGIC);
    w.u16(BLOCK_VERSION);
    w.raw(header_hash);
    w.raw(metadata_hash);
    w.u32(chunk_size);
    w.u64(chunk_count);
    w.u64(plaintext_len);
    w.u16(0); // reserved
    w.finish()
}

/// Parses and validates manifest plaintext against header and metadata.
///
/// Returns `Ok(())` only when every cross-check passes; the manifest exists
/// purely as an authentication anchor, so no fields are returned.
pub(crate) fn decode_manifest(
    bytes: &[u8],
    header: &Header,
    expected_header_hash: &[u8; 48],
    expected_metadata_hash: &[u8; 48],
    metadata: &Metadata,
) -> Result<(), ContainerError> {
    let mut c = Cursor::new(bytes);
    if c.take(4)? != MANIFEST_MAGIC {
        return Err(ContainerError::Format("bad manifest magic".to_owned()));
    }
    if c.u16()? != BLOCK_VERSION {
        return Err(ContainerError::Format(
            "unsupported manifest version".to_owned(),
        ));
    }
    let header_hash: [u8; 48] = c
        .take(48)?
        .try_into()
        .map_err(|_| ContainerError::Format("short header hash".to_owned()))?;
    if header_hash != *expected_header_hash {
        return Err(ContainerError::Format(
            "manifest header_hash mismatch".to_owned(),
        ));
    }
    let metadata_hash: [u8; 48] = c
        .take(48)?
        .try_into()
        .map_err(|_| ContainerError::Format("short metadata hash".to_owned()))?;
    if metadata_hash != *expected_metadata_hash {
        return Err(ContainerError::Format(
            "manifest metadata_hash mismatch".to_owned(),
        ));
    }
    let chunk_size = c.u32()?;
    let chunk_count = c.u64()?;
    let plaintext_len = c.u64()?;
    if c.u16()? != 0 {
        return Err(ContainerError::Format(
            "nonzero manifest reserved".to_owned(),
        ));
    }
    if !c.is_empty() {
        return Err(ContainerError::Format(
            "trailing bytes in manifest plaintext".to_owned(),
        ));
    }
    if chunk_size != header.chunk_size
        || chunk_size != metadata.chunk_size
        || chunk_count != metadata.chunk_count
        || plaintext_len != metadata.plaintext_len
    {
        return Err(ContainerError::Format(
            "manifest disagrees with header/metadata".to_owned(),
        ));
    }
    crate::validate_geometry(chunk_size, chunk_count, plaintext_len)?;
    Ok(())
}
