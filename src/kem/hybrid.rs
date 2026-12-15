//! X-Wing owns the X25519 + ML-KEM-768 combiner and ciphertext encoding.
use crate::{Error, Identity, PublicKey, Result, Secret};
use hkdf::Hkdf;
use sha2::Sha256;
use x_wing::{Encapsulate, TryDecapsulate};
use zeroize::Zeroizing;
pub(crate) fn encapsulate(pk: &PublicKey) -> (x_wing::Ciphertext, Secret) {
    let (ct, ss) = pk.0.encapsulate();
    (ct, Zeroizing::new(ss.0))
}
pub(crate) fn decapsulate(id: &Identity, bytes: &[u8]) -> Result<Secret> {
    let ct = x_wing::Ciphertext::try_from(bytes).map_err(|_| Error::Format)?;
    let ss =
        id.0.try_decapsulate(&ct)
            .map_err(|_| Error::Authentication)?;
    Ok(Zeroizing::new(ss.0))
}
// Bind the wrapping key to this exact recipient, KEM ciphertext and nonce.
// The salt is a protocol domain separator and must remain stable for v1.
pub(crate) fn derive(shared: &[u8], header: &[u8]) -> Result<Secret> {
    let mut key = Zeroizing::new([0; 32]);
    Hkdf::<Sha256>::new(Some(b"KripPGC/v1/envelope"), shared)
        .expand(header, &mut *key)
        .map_err(|_| Error::Kdf)?;
    Ok(key)
}
