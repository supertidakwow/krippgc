//! Detached envelopes let multiple recipients share one encrypted payload.
mod multi;
pub use multi::{encrypt_for_recipients, wrap_file_key_for_recipients};
mod rewrap;
mod unwrap;
mod wrap;
use crate::Result;
use crate::{Secret, random};
pub use rewrap::rewrap_file_key;
pub use unwrap::unwrap_file_key;
pub use wrap::wrap_file_key;
/// A 256-bit data encryption key, cleared on drop.
pub struct FileKey(pub(crate) Secret);
/// Generate a new independent DEK for each payload.
///
/// # Panics
/// Panics on OS entropy failure. Prefer [try_generate_file_key] in services.
pub fn generate_file_key() -> FileKey {
    try_generate_file_key().expect("secure randomness unavailable")
}
/// Create a zeroizing DEK, propagating OS entropy failures to the caller.
pub fn try_generate_file_key() -> Result<FileKey> {
    Ok(FileKey(random::secret()?))
}
