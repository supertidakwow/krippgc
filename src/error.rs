//! Errors shared by all engine operations.
#[derive(Debug, thiserror::Error)]
/// Failures are grouped to avoid exposing provider-specific diagnostics.
pub enum Error {
    /// The OS could not supply cryptographically secure randomness.
    #[error("secure randomness unavailable")]
    Entropy,
    /// Invalid record type, version, length or encoding.
    #[error("unsupported or malformed KripPGC record")]
    Format,
    /// Wrong recipient, incorrect password or invalid authentication tag.
    #[error("authentication failed")]
    Authentication,
    /// Recovery requires a nonempty password.
    #[error("empty recovery password")]
    Password,
    /// The provider could not derive the requested key.
    #[error("key derivation failed")]
    Kdf,
    /// A read, write or flush failed, including unexpected EOF.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}
/// Result returned by fallible KripPGC operations.
pub type Result<T> = std::result::Result<T, Error>;
