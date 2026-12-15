//! Feed one bounded binary input per process. Parse errors are expected.
//! A panic or crash is a failure. No input is written to disk.
use krippgc::{PublicKey, decrypt_file, generate_file_key, generate_identity, unwrap_file_key};
use std::io::{self, Read};

fn report<T>(label: &str, result: krippgc::Result<T>) {
    match result {
        Ok(_) => println!("{label} diterima"),
        Err(err) => println!("{label} ditolak — {err}"),
    }
}

fn main() -> io::Result<()> {
    let mut input = Vec::new();
    io::stdin().take(1 << 20).read_to_end(&mut input)?;
    println!(
        "Input {} byte (batas 1 MiB). Kunci acak digunakan, sehingga penolakan autentikasi wajar.",
        input.len()
    );
    report("Kunci publik KPGP", PublicKey::from_bytes(&input));
    report(
        "Envelope KPGE",
        unwrap_file_key(&generate_identity(), &input),
    );
    report(
        "Payload KPGF",
        decrypt_file(&input[..], io::sink(), &generate_file_key()),
    );
    Ok(())
}
