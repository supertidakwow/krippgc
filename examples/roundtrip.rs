//! Run with cargo run --example roundtrip.
use krippgc::{Result, envelope, identity, stream};

fn main() -> Result<()> {
    let owner = identity::try_generate_identity()?;
    let recipient = identity::get_public_key(&owner);
    // In a real exchange verify the recipient fingerprint out of band first.
    let dek = envelope::try_generate_file_key()?;
    let envelope = envelope::wrap_file_key(&recipient, &dek)?;
    let mut payload = Vec::new();
    stream::encrypt_file(&b"KripPGC"[..], &mut payload, &dek)?;
    drop(dek);

    let restored = envelope::unwrap_file_key(&owner, &envelope)?;
    let mut plaintext = Vec::new();
    stream::decrypt_file(&payload[..], &mut plaintext, &restored)?;
    assert_eq!(plaintext, b"KripPGC");
    Ok(())
}
