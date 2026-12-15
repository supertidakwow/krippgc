use crate::format::{CHUNK, FILE, aad, nonce};
use crate::{Error, FileKey, Result};
use chacha20poly1305::{
    XChaCha20Poly1305 as Cipher,
    aead::{AeadInPlace, KeyInit},
};
use std::io::{Read, Write};
use zeroize::Zeroizing;
/// Releases authenticated chunks incrementally. Discard all output on any error.
/// For filesystem use, stage in a private temporary file and rename only on Ok.
pub fn decrypt_file(mut input: impl Read, mut output: impl Write, dek: &FileKey) -> Result<()> {
    let mut magic = [0; 5];
    input.read_exact(&mut magic)?;
    if magic != FILE {
        return Err(Error::Format);
    }
    let cipher = Cipher::new((&*dek.0).into());
    let mut prefix = [0; 16];
    input.read_exact(&mut prefix)?;
    let mut buf = Zeroizing::new(vec![0; CHUNK]);
    for index in 0..=u64::MAX {
        let mut len = [0; 4];
        input.read_exact(&mut len)?;
        let size = u32::from_be_bytes(len);
        // Bound untrusted lengths before reading any ciphertext.
        let chunk = buf.get_mut(..size as usize).ok_or(Error::Format)?;
        input.read_exact(chunk)?;
        let mut tag = [0; 16];
        input.read_exact(&mut tag)?;
        cipher
            .decrypt_in_place_detached(
                (&nonce(&prefix, index)).into(),
                &aad(size),
                chunk,
                (&tag).into(),
            )
            .map_err(|_| Error::Authentication)?;
        // Require EOF after the authenticated terminator to reject appended data.
        if size == 0 {
            if input.read(&mut [0])? != 0 {
                return Err(Error::Format);
            }
            return Ok(output.flush()?);
        }
        output.write_all(chunk)?;
    }
    Err(Error::Format)
}
