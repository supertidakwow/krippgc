use super::{unwrap_file_key, wrap_file_key};
use crate::{Identity, PublicKey, Result};
/// Wrap the same DEK for a new recipient without reading the payload.
/// Holders of the original envelope and identity retain their access.
pub fn rewrap_file_key(id: &Identity, envelope: &[u8], recipient: &PublicKey) -> Result<Vec<u8>> {
    wrap_file_key(recipient, &unwrap_file_key(id, envelope)?)
}
