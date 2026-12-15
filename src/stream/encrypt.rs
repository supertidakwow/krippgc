use crate::format::{CHUNK, FILE, aad, nonce};
use crate::random;
use crate::{Error, FileKey, Result};
use chacha20poly1305::{
    XChaCha20Poly1305 as Cipher,
    aead::{AeadInPlace, KeyInit},
};
use std::io::{Read, Write};
use zeroize::Zeroizing;
/// Writes authenticated frames and a mandatory authenticated end marker.
pub fn encrypt_file(mut input: impl Read, mut output: impl Write, dek: &FileKey) -> Result<()> {
    let cipher = Cipher::new((&*dek.0).into());
    let prefix = random::<16>()?;
    output.write_all(FILE)?;
    output.write_all(&prefix)?;
    let mut buf = Zeroizing::new(vec![0; CHUNK]);
    let mut eof = false;
    for index in 0..=u64::MAX {
        // Transport fragmentation must not determine the number of AEAD tags.
        let mut n = 0;
        while !eof && n < CHUNK {
            match input.read(&mut buf[n..]) {
                Ok(0) => eof = true,
                Ok(count) => n += count,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            }
        }
        let size = n as u32;
        let tag = cipher
            .encrypt_in_place_detached((&nonce(&prefix, index)).into(), &aad(size), &mut buf[..n])
            .map_err(|_| Error::Authentication)?;
        output.write_all(&size.to_be_bytes())?;
        output.write_all(&buf[..n])?;
        output.write_all(&tag)?;
        if n == 0 {
            return Ok(output.flush()?);
        }
    }
    Err(Error::Format)
}
