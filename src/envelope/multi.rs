//! One KPGF stream with independent v1 envelopes in recipient order.
use super::{FileKey, try_generate_file_key, wrap_file_key};
use crate::{Error, PublicKey, Result, encrypt_file, get_key_fingerprint};
use std::{
    collections::HashSet,
    io::{Read, Write},
};

/// Wrap one DEK independently for each verified recipient.
/// Empty lists and repeated fingerprints return [Error::Format].
pub fn wrap_file_key_for_recipients(
    recipients: &[PublicKey],
    key: &FileKey,
) -> Result<Vec<Vec<u8>>> {
    let mut seen = HashSet::new();
    if recipients.is_empty()
        || recipients
            .iter()
            .any(|pk| !seen.insert(get_key_fingerprint(pk)))
    {
        return Err(Error::Format);
    }
    recipients.iter().map(|pk| wrap_file_key(pk, key)).collect()
}

/// Encrypt once under a fresh DEK. Returns one KPGE per recipient in input order.
/// Verify all recipient fingerprints first. Discard partial output on I/O failure.
pub fn encrypt_for_recipients(
    input: impl Read,
    output: impl Write,
    recipients: &[PublicKey],
) -> Result<Vec<Vec<u8>>> {
    let key = try_generate_file_key()?;
    let envelopes = wrap_file_key_for_recipients(recipients, &key)?;
    encrypt_file(input, output, &key)?;
    Ok(envelopes)
}
