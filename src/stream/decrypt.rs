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
            loop {
                match input.read(&mut [0]) {
                    Ok(0) => break,
                    Ok(_) => return Err(Error::Format),
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e.into()),
                }
            }
            return Ok(output.flush()?);
        }
        output.write_all(chunk)?;
    }
    Err(Error::Format)
}

/// Authenticate a complete KPGF stream before atomically replacing the destination.
///
/// Use a trusted directory. Temporary plaintext is written beside the destination
/// and removed on normal errors. A process crash may leave a temporary file.
/// Existing destination permissions are replaced by the temporary file's permissions.
/// This operation does not guarantee directory durability after a power loss.
pub fn decrypt_file_atomic(
    input: impl Read,
    destination: impl AsRef<std::path::Path>,
    dek: &FileKey,
) -> Result<()> {
    let destination = destination.as_ref();
    let parent = destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    decrypt_file(input, tmp.as_file_mut(), dek)?;
    tmp.as_file().sync_all()?;
    tmp.persist(destination).map_err(|err| err.error)?;
    Ok(())
}
