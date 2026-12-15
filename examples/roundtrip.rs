//! Run with cargo run --example roundtrip.
use krippgc::{Error, PublicKey, envelope, identity, recovery, stream};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let input = b"KripPGC";
    println!("KripPGC | X-Wing (X25519 + ML-KEM-768) | XChaCha20-Poly1305");

    let start = std::time::Instant::now();
    let owner = identity::try_generate_identity()?;
    let recipient = identity::get_public_key(&owner);
    println!(
        "[1/10] Identitas dibuat. Kunci publik {} byte",
        recipient.to_bytes().len()
    );
    let recipient = PublicKey::from_bytes(&recipient.to_bytes())?;
    // In a real exchange verify the recipient fingerprint out of band first.
    print!("      Fingerprint SHA-256  ");
    for byte in identity::get_key_fingerprint(&recipient) {
        print!("{byte:02x}");
    }
    println!();

    let dek = envelope::try_generate_file_key()?;
    let envelope = envelope::wrap_file_key(&recipient, &dek)?;
    println!(
        "[2/10] DEK 256 bit dibungkus dengan X-Wing dan HKDF-SHA256. Envelope KPGE {} byte",
        envelope.len()
    );

    let mut payload = Vec::new();
    stream::encrypt_file(&input[..], &mut payload, &dek)?;
    drop(dek);
    println!(
        "[3/10] Enkripsi selesai. Data awal {} byte, payload KPGF {} byte",
        input.len(),
        payload.len()
    );

    let restored = envelope::unwrap_file_key(&owner, &envelope)?;
    println!("[4/10] DEK berhasil dipulihkan dari envelope");
    let mut plaintext = Vec::new();
    stream::decrypt_file(&payload[..], &mut plaintext, &restored)?;
    if plaintext != input {
        return Err("Hasil dekripsi berbeda dari data awal".into());
    }
    println!(
        "[5/10] Dekripsi terverifikasi. Seluruh {} byte cocok",
        plaintext.len()
    );

    let other = identity::try_generate_identity()?;
    if !matches!(
        envelope::unwrap_file_key(&other, &envelope),
        Err(Error::Authentication)
    ) {
        return Err("Penerima yang salah seharusnya ditolak saat autentikasi".into());
    }
    println!("[6/10] Envelope asli menolak penerima lain");

    let forwarded =
        envelope::rewrap_file_key(&owner, &envelope, &identity::get_public_key(&other))?;
    let shared = envelope::unwrap_file_key(&other, &forwarded)?;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("hasil");
    stream::decrypt_file_atomic(&payload[..], &path, &shared)?;
    if std::fs::read(&path)? != input {
        return Err("Isi file penerima berbeda".into());
    }
    println!(
        "[7/10] Rewrap berhasil. Penerima baru mendekripsi payload yang sama ke file secara atomik"
    );

    // Demo only. Never hardcode a real backup password.
    let password = b"demo-only";
    let backup = recovery::export_encrypted_identity(&owner, password)?;
    drop(owner);
    println!(
        "[8/10] Cadangan identitas KPGR {} byte dibuat dengan Argon2id",
        backup.len()
    );
    let recovered = recovery::import_encrypted_identity(&backup, password)?;
    if identity::get_key_fingerprint(&identity::get_public_key(&recovered))
        != identity::get_key_fingerprint(&recipient)
    {
        return Err("Fingerprint hasil pemulihan berbeda".into());
    }
    envelope::unwrap_file_key(&recovered, &envelope)?;
    println!("[9/10] Fingerprint cocok dan identitas hasil pemulihan dapat membuka envelope asli");

    // Flip one bit in the final authentication tag.
    *payload.last_mut().ok_or("Payload kosong")? ^= 1;
    match stream::decrypt_file(&payload[..], std::io::sink(), &restored) {
        Err(Error::Authentication) => {
            println!("[10/10] Autentikasi menolak payload yang diubah 1 bit")
        }
        Err(err) => return Err(err.into()),
        Ok(_) => return Err("Payload yang diubah lolos autentikasi".into()),
    }
    println!(
        "LULUS — data pulih utuh dan perubahan terdeteksi ({:.1?})",
        start.elapsed()
    );
    Ok(())
}
