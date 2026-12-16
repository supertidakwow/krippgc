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

fn cli() -> clap::Command {
    use clap::{Arg, Command};
    let path = |name: &'static str, help: &'static str| {
        Arg::new(name)
            .long(name)
            .value_name("PATH")
            .required(true)
            .help(help)
            .value_parser(clap::builder::PathBufValueParser::new())
    };
    let read = |name: &'static str, about: &'static str| {
        Command::new(name)
            .about(about)
            .arg(path(
                "identity",
                "Baca identitas pribadi terenkripsi (.kpgr)",
            ))
            .arg(path("payload", "Baca isi file terenkripsi (.kpgf)"))
            .arg(path(
                "envelope",
                "Baca kunci file terbungkus yang sesuai (.kpge)",
            ))
    };
    Command::new("file").subcommand_required(true).arg_required_else_help(true)
        .about("KripPGC | Enkripsi dan verifikasi file")
        .after_help("Gunakan file <perintah> --help untuk melihat parameter. Kata sandi diminta di terminal. Tujuan harus berupa file baru.")
        .subcommand(Command::new("keygen").about("Buat identitas penerima dengan kata sandi")
            .arg(path("public-key", "Tulis kunci publik (.kpgp)"))
            .arg(path("identity", "Tulis identitas pribadi terenkripsi (.kpgr)")))
        .subcommand(Command::new("encrypt").about("Enkripsi satu file untuk penerima")
            .arg(path("public-key", "Baca kunci publik penerima (.kpgp)"))
            .arg(path("input", "Baca file asli"))
            .arg(path("payload", "Tulis isi file terenkripsi (.kpgf)"))
            .arg(path("envelope", "Tulis kunci file terbungkus (.kpge)")))
        .subcommand(read("verify","Periksa integritas tanpa menyimpan isi file"))
        .subcommand(read("decrypt","Verifikasi dan pulihkan file")
            .arg(path("output","Tulis file hasil dekripsi setelah verifikasi")))
}

fn run() -> Outcome<()> {
    let app = cli();
    let mut args: Vec<_> = env::args_os().collect();
    // Preserve the original positional syntax when no flags are present.
    if let Some(sub) = args
        .get(1)
        .and_then(|s| s.to_str())
        .and_then(|s| app.find_subcommand(s))
        && args.len() == sub.get_arguments().count() + 2
        && args[2..]
            .iter()
            .all(|s| !s.as_encoded_bytes().starts_with(b"-"))
    {
        let values = args.split_off(2);
        for (arg, value) in sub.get_arguments().zip(values) {
            args.push(format!("--{}", arg.get_id()).into());
            args.push(value);
        }
    }
    let matches = app.get_matches_from(args);
    let (command, options) = matches.subcommand().expect("required subcommand");
    let path = |name: &str| {
        Path::new(
            options
                .get_one::<std::path::PathBuf>(name)
                .expect("required path"),
        )
    };
    match command {
        "keygen" => {
            let public = path("public-key");
            let backup = path("identity");
            if public == backup {
                return Err("Gunakan dua nama file berbeda".into());
            }
            let mut pk = stage(public)?;
            let mut secret = stage(backup)?;
            let password = Zeroizing::new(rpassword::prompt_password("Kata sandi baru: ")?);
            let confirm = Zeroizing::new(rpassword::prompt_password("Ulangi kata sandi: ")?);
            if password != confirm {
                return Err("Kata sandi berbeda".into());
            }
            let id = try_generate_identity()?;
            let key = get_public_key(&id);
            secret.write_all(&export_encrypted_identity(&id, password.as_bytes())?)?;
            pk.write_all(&key.to_bytes())?;
            publish(secret, backup)?;
            publish(pk, public)?;
            fingerprint(&key);
        }
        "encrypt" => {
            let public = path("public-key");
            let source = path("input");
            let payload = path("payload");
            let envelope = path("envelope");
            if payload == envelope {
                return Err("Gunakan dua nama file berbeda".into());
            }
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
        "verify" => {
            let backup = path("identity");
            let payload = path("payload");
            let envelope = path("envelope");
            let key = unlock(backup, envelope)?;
            verify_file(File::open(payload)?, &key)?;
            println!("Integritas terverifikasi hingga akhir file");
        }
        "decrypt" => {
            let backup = path("identity");
            let payload = path("payload");
            let envelope = path("envelope");
            let output = path("output");
            let mut tmp = stage(output)?;
            let key = unlock(backup, envelope)?;
            decrypt_file(File::open(payload)?, &mut tmp, &key)?;
            println!("Integritas terverifikasi hingga akhir file");
            publish(tmp, output)?;
        }
        _ => unreachable!(),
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
