//! Detached envelopes let multiple recipients share one encrypted payload.
mod rewrap;
mod unwrap;
mod wrap;
use crate::{Secret, random};
pub use rewrap::rewrap_file_key;
pub use unwrap::unwrap_file_key;
pub use wrap::wrap_file_key;
use zeroize::Zeroizing;
/// A 256-bit data encryption key, cleared on drop.
pub struct FileKey(pub(crate) Secret);
/// Generate a new independent DEK for each payload.
pub fn generate_file_key() -> FileKey {
    FileKey(Zeroizing::new(random()))
}
