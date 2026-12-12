//! Filesystem key store (`<home>/.qvault/keys` by default).
//!
//! Each entry is a pair of files: `<name>.key` (Argon2id-protected `.qkey`
//! private key) and `<name>.pub` (raw SPKI DER public key). The store never
//! writes plaintext private keys.

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use qvault_core::algorithm::AsymmetricAlgorithm;
use qvault_core::key::{KeyPair, PublicKey};

use crate::protected::{self, KeyError};

/// A listed key-store entry.
#[derive(Debug, Clone)]
pub struct StoredKey {
    /// Entry name (file stem).
    pub name: String,
    /// Wrapped key algorithm, when the `.key` file is present and parseable.
    pub algorithm: Option<AsymmetricAlgorithm>,
    /// Whether the `.pub` file exists.
    pub has_public: bool,
}

/// Errors produced by key-store operations.
#[derive(Debug)]
pub enum StoreError {
    /// The requested entry or name is invalid.
    InvalidName(String),
    /// The entry does not exist or is incomplete.
    NotFound(String),
    /// An I/O operation failed.
    Io(std::io::Error),
    /// `.qkey` parsing failed.
    Key(KeyError),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidName(n) => write!(f, "invalid key name: {n}"),
            Self::NotFound(n) => write!(f, "key not found: {n}"),
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Key(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for StoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidName(_) | Self::NotFound(_) => None,
            Self::Io(e) => Some(e),
            Self::Key(e) => Some(e),
        }
    }
}

impl From<std::io::Error> for StoreError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// Validates a key-store entry name: `[A-Za-z0-9._-]`, 1–64 chars, no path
/// separators or leading dot.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// A directory-backed key store.
pub struct KeyStore {
    dir: PathBuf,
}

impl KeyStore {
    /// Opens (creating if needed) the store at `dir`.
    pub fn at(dir: &Path) -> Result<Self, StoreError> {
        fs::create_dir_all(dir)?;
        Ok(Self {
            dir: dir.to_path_buf(),
        })
    }

    /// Opens the default store: `$QVAULT_HOME/keys`, else `~/.qvault/keys`.
    ///
    /// `QVAULT_HOME` overrides the entire `.qvault` directory (useful for
    /// tests and multi-profile setups). The legacy double-V spelling
    /// `QVVAULT_HOME` is still accepted for backward compatibility.
    pub fn open_default() -> Result<Self, StoreError> {
        let base = std::env::var_os("QVAULT_HOME")
            .or_else(|| std::env::var_os("QVVAULT_HOME"))
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(PathBuf::from))
            .or_else(|| std::env::var_os("USERPROFILE").map(PathBuf::from))
            .ok_or_else(|| StoreError::InvalidName("cannot determine home directory".to_owned()))?;
        Self::at(&base.join(".qvault").join("keys"))
    }

    /// Returns the store directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn private_path(&self, name: &str) -> Result<PathBuf, StoreError> {
        if !valid_name(name) {
            return Err(StoreError::InvalidName(name.to_owned()));
        }
        Ok(self.dir.join(format!("{name}.key")))
    }

    fn public_path(&self, name: &str) -> Result<PathBuf, StoreError> {
        if !valid_name(name) {
            return Err(StoreError::InvalidName(name.to_owned()));
        }
        Ok(self.dir.join(format!("{name}.pub")))
    }

    /// Returns true when both entry files exist.
    pub fn contains(&self, name: &str) -> bool {
        valid_name(name)
            && self.private_path(name).is_ok_and(|p| p.exists())
            && self.public_path(name).is_ok_and(|p| p.exists())
    }

    /// Stores a key pair: `.key` holds the protected private key bytes and
    /// `.pub` holds the SPKI DER public key.
    pub fn save(
        &self,
        name: &str,
        key_pair: &KeyPair,
        protected_key: &[u8],
    ) -> Result<(), StoreError> {
        let priv_path = self.private_path(name)?;
        let pub_path = self.public_path(name)?;
        // Write public key first so a partial failure never leaves a
        // protected key without its public half.
        fs::write(&pub_path, &key_pair.public.der)?;
        if let Err(e) = fs::write(&priv_path, protected_key) {
            let _ = fs::remove_file(&pub_path);
            return Err(e.into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&priv_path, fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    }

    /// Reads the protected `.key` bytes and the wrapped algorithm.
    pub fn load_protected(&self, name: &str) -> Result<(AsymmetricAlgorithm, Vec<u8>), StoreError> {
        let path = self.private_path(name)?;
        let bytes = fs::read(&path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                StoreError::NotFound(name.to_owned())
            } else {
                StoreError::Io(e)
            }
        })?;
        let algorithm = protected::protected_key_algorithm(&bytes).map_err(StoreError::Key)?;
        Ok((algorithm, bytes))
    }

    /// Reads the public key for `name`.
    ///
    /// The algorithm is recovered from the sibling `.key` header; entries
    /// without a `.key` file are rejected.
    pub fn load_public(&self, name: &str) -> Result<PublicKey, StoreError> {
        let (algorithm, _) = self.load_protected(name)?;
        let path = self.public_path(name)?;
        let der = fs::read(&path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                StoreError::NotFound(format!("{name} (public half missing)"))
            } else {
                StoreError::Io(e)
            }
        })?;
        Ok(PublicKey { algorithm, der })
    }

    /// Lists all key-store entries.
    pub fn list(&self) -> Vec<StoredKey> {
        let mut entries: Vec<StoredKey> = Vec::new();
        let Ok(read_dir) = fs::read_dir(&self.dir) else {
            return entries;
        };
        let mut names: Vec<String> = Vec::new();
        for entry in read_dir.flatten() {
            let path = entry.path();
            if path.extension().is_some_and(|e| e == "key") {
                if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                    names.push(stem.to_owned());
                }
            }
        }
        names.sort();
        names.dedup();
        for name in names {
            let algorithm = self
                .private_path(&name)
                .ok()
                .and_then(|p| fs::read(p).ok())
                .and_then(|bytes| protected::protected_key_algorithm(&bytes).ok());
            let has_public = self.public_path(&name).is_ok_and(|p| p.exists());
            entries.push(StoredKey {
                name,
                algorithm,
                has_public,
            });
        }
        entries
    }
}
