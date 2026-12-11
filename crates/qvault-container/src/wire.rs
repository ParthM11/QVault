//! Big-endian wire helpers and hashing wrappers for the `.qvault` format.

use std::io::{self, Read, Write};

use qvault_core::provider::Sha384Hasher;

use crate::ContainerError;

/// Cursor over an in-memory byte slice for canonical big-endian parsing.
pub(crate) struct Cursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Cursor<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    /// Returns true when every byte has been consumed.
    pub(crate) fn is_empty(&self) -> bool {
        self.offset == self.bytes.len()
    }

    /// Returns the number of bytes not yet consumed.
    pub(crate) fn remaining(&self) -> usize {
        self.bytes.len() - self.offset
    }

    /// Borrows the next `len` bytes, advancing the cursor.
    pub(crate) fn take(&mut self, len: usize) -> Result<&'a [u8], ContainerError> {
        if self.remaining() < len {
            return Err(ContainerError::Format(
                "unexpected end of structured data".to_owned(),
            ));
        }
        let out = &self.bytes[self.offset..self.offset + len];
        self.offset += len;
        Ok(out)
    }

    /// Reads a `u16` in big-endian order.
    pub(crate) fn u16(&mut self) -> Result<u16, ContainerError> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    /// Reads a `u32` in big-endian order.
    pub(crate) fn u32(&mut self) -> Result<u32, ContainerError> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// Reads a `u64` in big-endian order.
    pub(crate) fn u64(&mut self) -> Result<u64, ContainerError> {
        let b = self.take(8)?;
        Ok(u64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }
}

/// Builder for canonical big-endian byte output.
pub(crate) struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    /// Creates a writer with the given capacity hint.
    pub(crate) fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: Vec::with_capacity(capacity),
        }
    }

    /// Appends raw bytes.
    pub(crate) fn raw(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// Appends a `u16` in big-endian order.
    pub(crate) fn u16(&mut self, value: u16) {
        self.buf.extend_from_slice(&value.to_be_bytes());
    }

    /// Appends a `u32` in big-endian order.
    pub(crate) fn u32(&mut self, value: u32) {
        self.buf.extend_from_slice(&value.to_be_bytes());
    }

    /// Appends a `u64` in big-endian order.
    pub(crate) fn u64(&mut self, value: u64) {
        self.buf.extend_from_slice(&value.to_be_bytes());
    }

    /// Consumes the writer and returns the accumulated bytes.
    pub(crate) fn finish(self) -> Vec<u8> {
        self.buf
    }
}

/// Reader wrapper that feeds every consumed byte into a SHA-384 hasher.
///
/// Used to compute the signature coverage digest in a single streaming pass:
/// bytes are hashed exactly up to the point where [`Self::finish_hashing`]
/// is called, and hashing stops afterwards.
pub(crate) struct HashingReader<R> {
    inner: R,
    hasher: Option<Box<dyn Sha384Hasher>>,
}

impl<R: Read> HashingReader<R> {
    /// Wraps `inner`, hashing all bytes read through it.
    pub(crate) fn new(inner: R, hasher: Box<dyn Sha384Hasher>) -> Self {
        Self {
            inner,
            hasher: Some(hasher),
        }
    }

    /// Finalizes the digest over all bytes consumed so far.
    ///
    /// After this call the wrapper stops hashing; further reads pass through
    /// unhashed.
    pub(crate) fn finish_hashing(&mut self) -> Result<[u8; 48], ContainerError> {
        match self.hasher.take() {
            Some(mut hasher) => hasher.finish().map_err(ContainerError::from),
            None => Err(ContainerError::Format(
                "digest has already been finalized".to_owned(),
            )),
        }
    }
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            if let Some(hasher) = self.hasher.as_mut() {
                hasher.update(&buf[..n]).map_err(io::Error::other)?;
            }
        }
        Ok(n)
    }
}

/// Writer wrapper that feeds every written byte into a SHA-384 hasher.
pub(crate) struct HashingWriter<W> {
    inner: W,
    hasher: Box<dyn Sha384Hasher>,
}

impl<W: Write> HashingWriter<W> {
    /// Wraps `inner`, hashing all bytes written through it.
    pub(crate) fn new(inner: W, hasher: Box<dyn Sha384Hasher>) -> Self {
        Self { inner, hasher }
    }

    /// Finalizes the digest and returns the wrapped writer for further use.
    pub(crate) fn finish(self) -> (Result<[u8; 48], ContainerError>, W) {
        let mut hasher = self.hasher;
        (hasher.finish().map_err(ContainerError::from), self.inner)
    }
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        if n > 0 {
            self.hasher.update(&buf[..n]).map_err(io::Error::other)?;
        }
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Reads exactly `buf.len()` bytes, mapping unexpected EOF to a format error.
pub(crate) fn read_exact<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<(), ContainerError> {
    reader.read_exact(buf).map_err(|e| match e.kind() {
        io::ErrorKind::UnexpectedEof => {
            ContainerError::Format("unexpected end of container".to_owned())
        }
        _ => ContainerError::Io(e),
    })
}
