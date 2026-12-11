use std::fmt;

/// Approved asymmetric algorithm identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AsymmetricAlgorithm {
    /// ML-KEM-768 key encapsulation mechanism.
    MlKem768,
    /// ML-DSA-65 digital signature algorithm.
    MlDsa65,
    /// SLH-DSA-SHA2-128s stateless hash-based signature algorithm.
    SlhDsaSha2_128s,
}

impl AsymmetricAlgorithm {
    /// OpenSSL provider algorithm name.
    pub const fn openssl_name(self) -> &'static str {
        match self {
            Self::MlKem768 => "ML-KEM-768",
            Self::MlDsa65 => "ML-DSA-65",
            Self::SlhDsaSha2_128s => "SLH-DSA-SHA2-128s",
        }
    }

    /// Returns true for key-encapsulation algorithms.
    pub const fn is_kem(self) -> bool {
        matches!(self, Self::MlKem768)
    }

    /// Returns true for digital-signature algorithms.
    pub const fn is_signature(self) -> bool {
        matches!(self, Self::MlDsa65 | Self::SlhDsaSha2_128s)
    }
}

impl fmt::Display for AsymmetricAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.openssl_name())
    }
}

/// Approved symmetric encryption algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SymmetricAlgorithm {
    /// AES-256-GCM authenticated encryption.
    Aes256Gcm,
}

impl SymmetricAlgorithm {
    /// OpenSSL cipher name.
    pub const fn openssl_name(self) -> &'static str {
        match self {
            Self::Aes256Gcm => "AES-256-GCM",
        }
    }
}

/// Approved key-derivation algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KdfAlgorithm {
    /// HKDF-SHA-384.
    HkdfSha384,
}

/// Approved password-based key derivation algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PasswordKdfAlgorithm {
    /// Argon2id.
    Argon2id,
}

/// Approved hash algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HashAlgorithm {
    /// SHA-384.
    Sha384,
}

/// Parameters for Argon2id password-based key derivation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2idParams {
    /// Number of iterations.
    pub iterations: u32,
    /// Memory cost in KiB.
    pub memory_kib: u32,
    /// Number of parallel lanes.
    pub parallelism: u32,
}

impl Default for Argon2idParams {
    /// OWASP-aligned Argon2id baseline: 19 MiB, 2 iterations, 1 lane.
    fn default() -> Self {
        Self {
            iterations: 2,
            memory_kib: 19 * 1024,
            parallelism: 1,
        }
    }
}
