use crate::{
    Error, FileKey, Identity, Result,
    format::{ENV, ENVELOPE_HEADER, SEALED_LEN, open},
    get_key_fingerprint, get_public_key, kem,
};
/// Authenticate the envelope before releasing its DEK. A matching fingerprint
/// selects the recipient but does not independently authenticate the sender.
pub fn unwrap_file_key(id: &Identity, bytes: &[u8]) -> Result<FileKey> {
    if bytes.len() != ENVELOPE_HEADER + SEALED_LEN || !bytes.starts_with(ENV) {
        return Err(Error::Format);
    }
    let (header, body) = bytes.split_at(ENVELOPE_HEADER);
    if header[5..37] != get_key_fingerprint(&get_public_key(id)) {
        return Err(Error::Authentication);
    }
    let shared = kem::decapsulate(id, &header[37..ENVELOPE_HEADER - 24])?;
    Ok(FileKey(open(
        header,
        body,
        &kem::derive(shared.as_slice(), header)?,
    )?))
}
