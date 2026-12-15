//! Password-protected identity backups with a fixed Argon2id v1 profile.
mod export;
mod import;
use crate::{Error, Result, Secret};
use argon2::{Algorithm, Argon2, Params, Version};
pub use export::export_encrypted_identity;
pub use import::import_encrypted_identity;
use zeroize::Zeroizing;
fn password_key(password: &[u8], salt: &[u8]) -> Result<Secret> {
    if password.is_empty() {
        return Err(Error::Password);
    }
    let mut key = Zeroizing::new([0; 32]);
    // KPGR v1 implies 64 MiB, three passes and one lane. Changing these
    // parameters requires a new version to keep old backups readable.
    let params = Params::new(65536, 3, 1, Some(32)).map_err(|_| Error::Kdf)?;
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password, salt, &mut *key)
        .map_err(|_| Error::Kdf)?;
    Ok(key)
}
