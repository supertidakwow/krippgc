//! Offline recovery uses a random credential with the existing KPGR v1 codec.
use super::{export_encrypted_identity, import_encrypted_identity};
use crate::{Error, Identity, Result, Secret, random};
use zeroize::Zeroizing;

const MAGIC: &[u8; 5] = b"KPGK\x01";

/// Unencrypted 256-bit credential. Store separately from its encrypted backup.
pub struct RecoveryKey(Secret);

/// Generate an independent recovery key using the OS random source.
pub fn generate_recovery_key() -> Result<RecoveryKey> {
    Ok(RecoveryKey(random::secret()?))
}

impl RecoveryKey {
    /// Export the secret KPGK v1 record. Do not print or log these bytes.
    pub fn to_bytes(&self) -> Zeroizing<[u8; 37]> {
        let mut bytes = Zeroizing::new([0; 37]);
        bytes[..5].copy_from_slice(MAGIC);
        bytes[5..].copy_from_slice(&*self.0);
        bytes
    }

    /// Check encoding only. Authentication requires the matching backup.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 37 || !bytes.starts_with(MAGIC) {
            return Err(Error::Format);
        }
        let mut key = Zeroizing::new([0; 32]);
        key.copy_from_slice(&bytes[5..]);
        Ok(Self(key))
    }
}

/// Create a KPGR backup protected by a recovery key instead of a typed password.
pub fn export_identity_with_key(identity: &Identity, key: &RecoveryKey) -> Result<Vec<u8>> {
    export_encrypted_identity(identity, key.0.as_slice())
}

/// Authenticate a KPGR backup with its offline recovery key.
pub fn import_identity_with_key(backup: &[u8], key: &RecoveryKey) -> Result<Identity> {
    import_encrypted_identity(backup, key.0.as_slice())
}

/// Authenticate the original backup and return a new key and backup.
/// The original pair remains valid. The identity and its fingerprint stay unchanged.
pub fn rotate_recovery_key(backup: &[u8], old: &RecoveryKey) -> Result<(RecoveryKey, Vec<u8>)> {
    let identity = import_identity_with_key(backup, old)?;
    let next = generate_recovery_key()?;
    let updated = export_identity_with_key(&identity, &next)?;
    Ok((next, updated))
}
