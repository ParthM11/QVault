use std::fmt;

/// Errors returned by cryptographic providers and provider-neutral interfaces.
#[derive(Debug)]
pub enum ProviderError {
    /// The requested algorithm or capability is not supported.
    Unsupported(&'static str),
    /// The provider is unavailable or not initialized.
    Unavailable(&'static str),
    /// The caller supplied invalid input.
    InvalidInput(&'static str),
    /// A provider operation failed.
    Operation(String),
}

impl fmt::Display for ProviderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported(algorithm) => {
                write!(f, "unsupported algorithm or capability: {algorithm}")
            }
            Self::Unavailable(provider) => write!(f, "provider unavailable: {provider}"),
            Self::InvalidInput(input) => write!(f, "invalid input: {input}"),
            Self::Operation(error) => write!(f, "provider operation failed: {error}"),
        }
    }
}

impl std::error::Error for ProviderError {}
