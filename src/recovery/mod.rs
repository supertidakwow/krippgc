//! Password-protected identity backups with a fixed Argon2id v1 profile.
mod export;
mod import;
mod key;
use crate::{Error, Result, Secret};
use argon2::{Algorithm, Argon2, Params, Version};
pub use export::export_encrypted_identity;
pub use import::import_encrypted_identity;
pub use key::{
    RecoveryKey, export_identity_with_key, generate_recovery_key, import_identity_with_key,
    rotate_recovery_key,
};
use zeroize::Zeroizing;
fn password_key(password: &[u8], salt: &[u8]) -> Result<Secret> {
    if password.is_empty() {
        return Err(Error::Password);
    }
    let mut key = Zeroizing::new([0; 32]);
    // KPGR v1 implies 64 MiB, three passes and one lane. Changing these
    // parameters requires a new version to keep old backups readable.
    let params = Params::new(65536, 3, 1, Some(32)).map_err(|_| Error::Kdf)?;
    // Own the work area so intermediate password-derived blocks are erased
    // on both success and early return.
    let mut blocks = Zeroizing::new(vec![argon2::Block::default(); params.block_count()]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into_with_memory(password, salt, &mut *key, &mut blocks[..])
        .map_err(|_| Error::Kdf)?;
    Ok(key)
}
