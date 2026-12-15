use crate::{
    FileKey, PublicKey, Result,
    format::{ENV, seal},
    get_key_fingerprint, kem, random,
};
/// Wrap a DEK for one verified recipient using fresh encapsulation randomness.
pub fn wrap_file_key(pk: &PublicKey, dek: &FileKey) -> Result<Vec<u8>> {
    let (ct, shared) = kem::encapsulate(pk);
    let header = [
        ENV,
        &get_key_fingerprint(pk),
        ct.as_slice(),
        &random::<24>(),
    ]
    .concat();
    let key = kem::derive(shared.as_slice(), &header)?;
    seal(header, &key, dek.0.as_slice())
}
