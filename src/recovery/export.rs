use super::password_key;
use crate::{
    Identity, Result,
    format::{REC, seal},
    random,
};
/// Encrypt the private seed with a fresh salt and nonce. The caller owns
/// the password buffer and should clear it after use.
pub fn export_encrypted_identity(id: &Identity, password: &[u8]) -> Result<Vec<u8>> {
    let salt = random::<16>()?;
    let key = password_key(password, &salt)?;
    seal(
        [REC, &salt, &random::<24>()?].concat(),
        &key,
        id.seed.as_slice(),
    )
}
