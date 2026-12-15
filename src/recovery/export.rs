use super::password_key;
use crate::{
    Identity, Result,
    format::{REC, seal},
    random,
};
use x_wing::KeyExport;
use zeroize::Zeroizing;
/// Encrypt the private seed with a fresh salt and nonce. The caller owns
/// the password buffer and should clear it after use.
pub fn export_encrypted_identity(id: &Identity, password: &[u8]) -> Result<Vec<u8>> {
    let salt = random::<16>();
    let key = password_key(password, &salt)?;
    let seed = Zeroizing::new(id.0.to_bytes().0);
    seal(
        [REC, &salt, &random::<24>()].concat(),
        &key,
        seed.as_slice(),
    )
}
