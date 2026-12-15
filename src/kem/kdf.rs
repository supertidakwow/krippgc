use crate::{Error, Result, Secret};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;
// Bind the wrapping key to this exact recipient, KEM ciphertext and nonce.
// The salt is a protocol domain separator and must remain stable for v1.
pub(crate) fn derive(shared: super::hybrid::Shared, header: &[u8]) -> Result<Secret> {
    let mut key = Zeroizing::new([0; 32]);
    Hkdf::<Sha256>::new(Some(b"KripPGC/v1/envelope"), shared.as_slice())
        .expand(header, &mut *key)
        .map_err(|_| Error::Kdf)?;
    Ok(key)
}
