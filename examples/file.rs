//! Encrypt and verify individual files with detached envelopes in trusted directories.
use krippgc::*;
use std::{
    env,
    fs::File,
    io::{Read, Write},
    path::Path,
};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

type Outcome<T> = std::result::Result<T, Box<dyn std::error::Error>>;

// All v1 key records fit in 2 KiB. Never load the payload into memory.
fn record(path: &Path) -> Outcome<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?.take(2049).read_to_end(&mut bytes)?;
    if bytes.len() > 2048 {
        return Err("Record kunci terlalu besar".into());
    }
    Ok(bytes)
}

fn stage(path: &Path) -> Outcome<NamedTempFile> {
    if path.try_exists()? {
        return Err(format!("Tujuan sudah ada — {}", path.display()).into());
    }
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    Ok(NamedTempFile::new_in(dir)?)
}

fn publish(tmp: NamedTempFile, path: &Path) -> Outcome<()> {
    tmp.as_file().sync_all()?;
    let file = tmp.persist_noclobber(path)?;
    println!(
        "Tersimpan {} ({} byte)",
        path.display(),
        file.metadata()?.len()
    );
    Ok(())
}

fn fingerprint(pk: &PublicKey) {
    print!("Fingerprint SHA-256  ");
    for byte in get_key_fingerprint(pk) {
        print!("{byte:02x}");
    }
    println!();
}

fn run() -> Outcome<()> {
    let mut args = env::args_os().skip(1);
    let command = args
        .next()
        .and_then(|s| s.into_string().ok())
        .unwrap_or_default();
    let args: Vec<_> = args.collect();
    let paths: Vec<_> = args.iter().map(Path::new).collect();
    match (command.as_str(), paths.as_slice()) {
        ("keygen", &[public, backup]) => {
            if public == backup { return Err("Gunakan dua nama file berbeda".into()); }
            let mut pk = stage(public)?;
            let mut secret = stage(backup)?;
            let password = Zeroizing::new(rpassword::prompt_password("Kata sandi baru: ")?);
            let confirm = Zeroizing::new(rpassword::prompt_password("Ulangi kata sandi: ")?);
            if password != confirm { return Err("Kata sandi berbeda".into()); }
            let id = try_generate_identity()?;
            let key = get_public_key(&id);
            secret.write_all(&export_encrypted_identity(&id, password.as_bytes())?)?;
            pk.write_all(&key.to_bytes())?;
            publish(secret, backup)?;
            publish(pk, public)?;
            fingerprint(&key);
        }
        ("encrypt", &[public, source, payload, envelope]) => {
            if payload == envelope { return Err("Gunakan dua nama file berbeda".into()); }
            let pk = PublicKey::from_bytes(&record(public)?)?;
            fingerprint(&pk);
            let mut data = stage(payload)?;
            let mut wrapped = stage(envelope)?;
            let key = try_generate_file_key()?;
            wrapped.write_all(&wrap_file_key(&pk, &key)?)?;
            println!("Enkripsi KPGF v1 | XChaCha20-Poly1305 | frame hingga 64 KiB");
            encrypt_file(File::open(source)?, &mut data, &key)?;
            publish(wrapped, envelope)?;
            publish(data, payload)?;
        }
        ("verify", &[backup, payload, envelope]) => {
            let key = unlock(backup, envelope)?;
            verify_file(File::open(payload)?, &key)?;
            println!("Integritas terverifikasi hingga akhir file");
        }
        ("decrypt", &[backup, payload, envelope, output]) => {
            let mut tmp = stage(output)?;
            let key = unlock(backup, envelope)?;
            decrypt_file(File::open(payload)?, &mut tmp, &key)?;
            println!("Integritas terverifikasi hingga akhir file");
            publish(tmp, output)?;
        }
        _ => return Err("Pemakaian file\n  keygen public.kpgp identitas.kpgr\n  encrypt public.kpgp sumber data.kpgf key.kpge\n  verify identitas.kpgr data.kpgf key.kpge\n  decrypt identitas.kpgr data.kpgf key.kpge hasil".into()),
    }
    Ok(())
}

fn unlock(backup: &Path, envelope: &Path) -> Outcome<FileKey> {
    let password = Zeroizing::new(rpassword::prompt_password("Kata sandi identitas: ")?);
    let id = import_encrypted_identity(&record(backup)?, password.as_bytes())?;
    Ok(unwrap_file_key(&id, &record(envelope)?)?)
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("Gagal — {err}");
            std::process::ExitCode::FAILURE
        }
    }
}
