use crate::{Error, Result, Secret};
use chacha20poly1305::{
    XChaCha20Poly1305 as Cipher,
    aead::{AeadInPlace, KeyInit},
};
use zeroize::Zeroizing;
// Both KPGE and KPGR end their authenticated header with a 24-byte nonce.
// Append ciphertext and detached tag in that order.
pub(crate) fn seal(mut header: Vec<u8>, key: &Secret, secret: &[u8]) -> Result<Vec<u8>> {
    let mut body = Zeroizing::new(secret.to_vec());
    let tag = Cipher::new((&**key).into())
        .encrypt_in_place_detached(header[header.len() - 24..].into(), &header, &mut body)
        .map_err(|_| Error::Authentication)?;
    header.extend_from_slice(&body);
    header.extend_from_slice(&tag);
    Ok(header)
}
