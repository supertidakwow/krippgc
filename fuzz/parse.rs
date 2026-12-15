//! Feed one bounded binary input per process. Parse errors are expected.
//! A panic or crash is a failure. No input is written to disk.
use krippgc::{PublicKey, decrypt_file, generate_file_key, generate_identity, unwrap_file_key};
use std::io::{self, Read};

fn main() -> io::Result<()> {
    let mut input = Vec::new();
    io::stdin().take(1 << 20).read_to_end(&mut input)?;
    let _ = PublicKey::from_bytes(&input);
    let _ = unwrap_file_key(&generate_identity(), &input);
    let _ = decrypt_file(&input[..], io::sink(), &generate_file_key());
    Ok(())
}
