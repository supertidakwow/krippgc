use crate::{Error, Result, Secret};
use chacha20poly1305::{
    XChaCha20Poly1305 as Cipher,
    aead::{AeadInPlace, KeyInit},
};
use zeroize::Zeroizing;
// Callers check the exact record length before splitting the fixed-size body.
// A failed authentication drops the temporary plaintext via Zeroizing.
pub(crate) fn open(header: &[u8], body: &[u8], key: &Secret) -> Result<Secret> {
    let mut value = Zeroizing::new([0; 32]);
    value.copy_from_slice(&body[..32]);
    Cipher::new((&**key).into())
        .decrypt_in_place_detached(
            header[header.len() - 24..].into(),
            header,
            &mut *value,
            body[32..].into(),
        )
        .map_err(|_| Error::Authentication)?;
    Ok(value)
}
