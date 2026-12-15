use super::password_key;
use crate::{
    Error, Identity, Result,
    format::{REC, RECOVERY_HEADER, SEALED_LEN, open},
};
/// Restore an identity only after verifying the backup authentication tag.
pub fn import_encrypted_identity(bytes: &[u8], password: &[u8]) -> Result<Identity> {
    // Reject malformed records before allocating Argon2 memory.
    if bytes.len() != RECOVERY_HEADER + SEALED_LEN || !bytes.starts_with(REC) {
        return Err(Error::Format);
    }
    let key = password_key(password, &bytes[5..21])?;
    let seed = open(&bytes[..RECOVERY_HEADER], &bytes[RECOVERY_HEADER..], &key)?;
    Ok(Identity((*seed).into()))
}
