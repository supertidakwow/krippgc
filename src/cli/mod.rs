//! Enkripsi dan verifikasi file di direktori pribadi.
mod backup;
mod guide;
mod progress;
mod publication;
use publication::publish_group;
mod sharing;
use krippgc::*;
use progress::Progress;
use std::{
    env,
    fs::File,
    io::{IsTerminal, Read, Write},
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
        return Err(format!("Tujuan sudah ada. Pilih nama baru untuk {}", path.display()).into());
    }
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    Ok(NamedTempFile::new_in(dir).map_err(|e| {
        format!(
            "Periksa folder tujuan dan izin tulis {} — {e}",
            dir.display()
        )
    })?)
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
    let recovery = |name: &'static str, about: &'static str| {
        Command::new(name)
            .about(about)
            .arg(path("backup", "Baca cadangan hasil ekspor (.kpgr)"))
            .arg(path("recovery-key", "Baca kunci pemulihan rahasia (.kpgk)"))
    };
    Command::new("krippgc").subcommand_required(true).arg_required_else_help(true)
        .about("KripPGC | Enkripsi, periksa, dan buka file")
        .after_help(format!("{}\n\nMulai dari folder krippgc\n  cargo run --release                      Buka menu di terminal\n  cargo run --release --example roundtrip  Coba data sementara\n  cargo run --release -- encrypt --help    Lihat parameter enkripsi\n\nGunakan nama baru untuk setiap file hasil.", guide::EXTENSIONS))
        .subcommand(Command::new("recovery-key").about("Buat kunci pemulihan 256 bit tanpa enkripsi. Pilih penyimpanan pribadi")
            .arg(path("new-key","Tulis kunci rahasia, misalnya pemulihan.kpgk")))
        .subcommand(Command::new("export").about("Cadangkan identitas sebelum lupa kata sandi")
            .arg(path("identity","Baca identitas berkata sandi (.kpgr)"))
            .arg(path("recovery-key","Baca kunci pemulihan (.kpgk)"))
            .arg(path("new-backup","Tulis cadangan di lokasi terpisah dari kunci (.kpgr)")))
        .subcommand(recovery("import","Pulihkan identitas dengan kata sandi baru")
            .arg(path("new-identity","Tulis identitas hasil pemulihan (.kpgr)")))
        .subcommand(recovery("rotate","Ganti kunci pemulihan dan cadangan. Pasangan lama tetap berlaku")
            .arg(path("new-key","Tulis kunci baru di tempat aman, misalnya baru.kpgk"))
            .arg(path("new-backup","Tulis cadangan baru terpisah dari kunci (.kpgr)")))
        .subcommand(Command::new("keygen").about("Buat kunci publik dan identitas pribadi")
            .after_help("Contoh: krippgc keygen --public-key publik.kpgp --identity pribadi.kpgr\nBagikan hanya publik.kpgp. Simpan pribadi.kpgr dan kata sandinya.")
            .arg(path("public-key", "Tulis kunci publik (.kpgp)"))
            .arg(path("identity", "Tulis identitas pribadi terenkripsi (.kpgr)")))
        .subcommand(Command::new("encrypt").about("Enkripsi satu file untuk satu penerima")
            .after_help("Contoh: krippgc encrypt --public-key publik.kpgp --input laporan.pdf --payload laporan.kpgf --envelope laporan.kpge\nPeriksa fingerprint penerima sebelum mengirim laporan.kpgf dan laporan.kpge.")
            .arg(path("public-key", "Baca kunci publik penerima (.kpgp)"))
            .arg(path("input", "Baca file asli"))
            .arg(path("payload", "Tulis isi file terenkripsi (.kpgf)"))
            .arg(path("envelope", "Tulis kunci file terbungkus (.kpge)")))
        .subcommand(Command::new("multi").about("Enkripsi sekali untuk beberapa penerima")
            .arg(path("input","Baca file asli"))
            .arg(path("payload","Tulis satu file terenkripsi (.kpgf)"))
            .arg(path("recipient","Baca kunci publik (.kpgp), ulangi --recipient untuk setiap penerima").action(clap::ArgAction::Append))
            .after_help("Envelope otomatis diberi akhiran .1.kpge, .2.kpge sesuai urutan penerima. Sertakan kunci publik sendiri jika ingin ikut membuka file."))
        .subcommand(read("rewrap","Tambahkan akses dengan memeriksa file dan membungkus ulang kuncinya")
            .arg(path("public-key","Baca kunci publik penerima baru (.kpgp)"))
            .arg(path("new-envelope","Tulis envelope baru (.kpge)")))
        .subcommand(read("verify","Periksa integritas tanpa menyimpan isi file")
            .after_help("Contoh: krippgc verify --identity pribadi.kpgr --payload laporan.kpgf --envelope laporan.kpge\nMasukkan kata sandi identitas saat diminta."))
        .subcommand(read("decrypt","Verifikasi dan pulihkan file")
            .after_help("Contoh: krippgc decrypt --identity pribadi.kpgr --payload laporan.kpgf --envelope laporan.kpge --output hasil.pdf\nGunakan pasangan .kpgf dan .kpge dari enkripsi yang sama. Pilih nama hasil baru.")
            .arg(path("output","Tulis file hasil dekripsi setelah verifikasi")))
}

fn run() -> Outcome<()> {
    let app = cli();
    let mut args: Vec<_> = env::args_os().collect();
    if args.len() == 1 && std::io::stdin().is_terminal() {
        return guide::menu();
    }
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
    execute(&matches, false)
}

fn is_output(command: &str, name: &str) -> bool {
    command == "keygen"
        || matches!(
            name,
            "output" | "new-envelope" | "new-key" | "new-backup" | "new-identity"
        )
        || (command == "multi" && name == "payload")
        || (command == "encrypt" && matches!(name, "payload" | "envelope"))
}

fn execute(matches: &clap::ArgMatches, guided: bool) -> Outcome<()> {
    let (command, options) = matches.subcommand().expect("required subcommand");
    let path = |name: &str| {
        Path::new(
            options
                .get_one::<std::path::PathBuf>(name)
                .expect("required path"),
        )
    };
    let app = cli();
    let sub = app.find_subcommand(command).unwrap();
    println!(
        "\n{}  |  {}",
        sub.get_about().unwrap(),
        env::current_dir()?.display()
    );
    let mut destinations = std::collections::HashSet::new();
    for arg in sub.get_arguments() {
        let name = arg.get_id().as_str();
        if name == "recipient" {
            continue;
        }
        let file = path(name);
        let label = arg.get_help().unwrap();
        if is_output(command, name) {
            if !destinations.insert(publication::destination(file)?) {
                return Err("Gunakan tujuan yang berbeda untuk setiap hasil.".into());
            }
            println!("  HASIL    {label}  →  {}", file.display());
        } else {
            let meta = file
                .metadata()
                .map_err(|e| format!("Periksa --{name} {} — {e}", file.display()))?;
            if !meta.is_file() {
                return Err(format!("--{name} harus menunjuk ke file, bukan folder.").into());
            }
            println!(
                "  MASUKAN  {label}  ←  {} ({} byte)",
                file.display(),
                meta.len()
            );
        }
    }
    if matches!(command, "verify" | "decrypt" | "rewrap" | "export") {
        println!("Ketik kata sandi lalu tekan Enter. Karakter tidak tampil di layar.");
    }
    let start = std::time::Instant::now();
    match command {
        "recovery-key" => backup::generate(path("new-key"))?,
        "export" => backup::export(path("identity"), path("recovery-key"), path("new-backup"))?,
        "import" => backup::restore(path("backup"), path("recovery-key"), path("new-identity"))?,
        "rotate" => backup::rotate(
            path("backup"),
            path("recovery-key"),
            path("new-key"),
            path("new-backup"),
        )?,
        "keygen" => {
            let public = path("public-key");
            let backup = path("identity");
            if public == backup {
                return Err("Gunakan dua nama file berbeda".into());
            }
            let mut pk = stage(public)?;
            let mut secret = stage(backup)?;
            let password = backup::new_password()?;
            let id = try_generate_identity()?;
            let key = get_public_key(&id);
            secret.write_all(&export_encrypted_identity(&id, password.as_bytes())?)?;
            pk.write_all(&key.to_bytes())?;
            publish_group(vec![(secret, backup.into()), (pk, public.into())])?;
            fingerprint(&key);
            println!(
                "Bagikan hanya kunci publik .kpgp. Simpan .kpgr secara pribadi. Pilih 8 lalu 9 untuk menyiapkan pemulihan atau 2 untuk enkripsi."
            );
        }
        "encrypt" => {
            let public = path("public-key");
            let source = path("input");
            let payload = path("payload");
            let envelope = path("envelope");
            if payload == envelope {
                return Err("Gunakan dua nama file berbeda".into());
            }
            let pk = PublicKey::from_bytes(&record(public)?)
                .map_err(|_| "Kunci publik tidak valid. Pilih file .kpgp milik penerima.")?;
            fingerprint(&pk);
            if guided
                && !guide::confirm(
                    "Sudah cocok dengan fingerprint penerima di kanal tepercaya? [y/N]",
                )?
            {
                println!("Dibatalkan. Tidak ada file yang dibuat.");
                return Ok(());
            }
            let mut data = stage(payload)?;
            let mut wrapped = stage(envelope)?;
            let key = try_generate_file_key()?;
            wrapped.write_all(&wrap_file_key(&pk, &key)?)?;
            println!("Enkripsi KPGF v1 | XChaCha20-Poly1305 | frame hingga 64 KiB");
            encrypt_file(Progress::open(source)?, &mut data, &key)?;
            publish_group(vec![(wrapped, envelope.into()), (data, payload.into())])?;
            println!(
                "Kirim .kpgf dan .kpge bersama. File asli tetap ada. Penerima dapat memilih 3 untuk cek atau 4 untuk membuka."
            );
        }
        "multi" => sharing::multi(options, guided)?,
        "rewrap" => {
            let recipient = sharing::recipient(path("public-key"))?;
            let output = path("new-envelope");
            let mut tmp = stage(output)?;
            if guided
                && !guide::confirm(
                    "Fingerprint penerima baru sudah cocok? Akses lama tetap berlaku. [y/N]",
                )?
            {
                println!("Dibatalkan tanpa menyimpan hasil.");
                return Ok(());
            }
            let key = unlock(path("identity"), path("envelope"))?;
            println!("Memeriksa kecocokan envelope dengan file terenkripsi...");
            verify_file(Progress::open(path("payload"))?, &key).map_err(payload_error)?;
            tmp.write_all(&wrap_file_key(&recipient, &key)?)?;
            publish(tmp, output)?;
            println!("Kirim .kpge baru bersama .kpgf lama. Akses lama tetap berlaku.");
        }
        "verify" => {
            let backup = path("identity");
            let payload = path("payload");
            let envelope = path("envelope");
            let key = unlock(backup, envelope)?;
            println!("Memeriksa seluruh file tanpa menyimpan isinya...");
            verify_file(Progress::open(payload)?, &key).map_err(payload_error)?;
            println!("Integritas terverifikasi hingga akhir file");
        }
        "decrypt" => {
            let backup = path("identity");
            let payload = path("payload");
            let envelope = path("envelope");
            let output = path("output");
            let mut tmp = stage(output)?;
            let key = unlock(backup, envelope)?;
            println!("Memulihkan dan memeriksa seluruh file...");
            decrypt_file(Progress::open(payload)?, &mut tmp, &key).map_err(payload_error)?;
            println!("Integritas terverifikasi hingga akhir file");
            publish(tmp, output)?;
            println!("File hasil dapat dibuka langsung. Lindungi isinya karena sudah didekripsi.");
        }
        _ => unreachable!(),
    }
    println!("Selesai dalam {:.2} detik", start.elapsed().as_secs_f64());
    Ok(())
}

fn payload_error(err: Error) -> String {
    format!(
        "Periksa pasangan .kpgf dan .kpge serta kelengkapan file dan ruang disk. Proses gagal — {err}"
    )
}

fn unlock(backup: &Path, envelope: &Path) -> Outcome<FileKey> {
    let backup = record(backup)?;
    let envelope = record(envelope)?;
    if !backup.starts_with(b"KPGR") || !envelope.starts_with(b"KPGE") {
        return Err("Periksa input. Identitas harus .kpgr dan kunci file harus .kpge.".into());
    }
    let password = Zeroizing::new(rpassword::prompt_password("Kata sandi identitas: ")?);
    let id = import_encrypted_identity(&backup, password.as_bytes())
        .map_err(|e| format!("Gagal membuka identitas. Periksa kata sandi dan file .kpgr — {e}"))?;
    Ok(unwrap_file_key(&id, &envelope).map_err(|e| {
        format!("Gagal membuka kunci file. Pastikan .kpge ditujukan untuk identitas ini — {e}")
    })?)
}

pub fn start() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("Gagal — {err}");
            std::process::ExitCode::FAILURE
        }
    }
}
