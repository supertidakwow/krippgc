//! Use the same argument descriptions and validation as the scripted CLI.
use super::{Outcome, Write, cli};
use std::{ffi::OsString, io, path::Path};

pub(super) const EXTENSIONS: &str = "Panduan ekstensi KripPGC
  .kpgp  Kunci publik penerima. Bagikan kepada pengirim untuk enkripsi.
  .kpgr  Identitas terenkripsi dengan kata sandi atau cadangan dengan kunci.
  .kpgk  Kunci pemulihan tanpa enkripsi. Simpan terpisah dari cadangan.
  .kpgf  Isi file terenkripsi. Kirim bersama .kpge dari enkripsi yang sama.
  .kpge  Kunci file yang dibungkus untuk penerima. Simpan bersama .kpgf.

Contoh pengiriman
  laporan.pdf → laporan.pdf.kpgf + laporan.pdf.kpge
Untuk memeriksa atau membuka, penerima perlu kedua file tersebut,
identitas .kpgr miliknya dan kata sandi. Jangan kirim .kpgr atau kata sandi.
Mengganti ekstensi saja tidak mengenkripsi atau membuka file.";

fn ask(label: &str) -> Outcome<String> {
    print!("{label} > ");
    io::stdout().flush()?;
    let mut line = String::new();
    if io::stdin().read_line(&mut line)? == 0 {
        return Err("Input berakhir. Jalankan kembali dari terminal interaktif.".into());
    }
    Ok(line.trim().trim_matches(['"', '\'']).to_owned())
}

pub(super) fn confirm(label: &str) -> Outcome<bool> {
    Ok(matches!(
        ask(label)?.to_ascii_lowercase().as_str(),
        "y" | "ya"
    ))
}

pub(super) fn menu() -> Outcome<()> {
    println!(
        "\nKripPGC  |  Enkripsi file\nFolder kerja  {}\n\nPertama kali? Pilih 1 untuk membuat identitas sendiri.\nSudah punya kunci publik penerima? Langsung pilih 2.\nMasukkan lokasi file atau tekan Enter untuk memakai saran dalam [ ].",
        std::env::current_dir()?.display()
    );
    loop {
        println!(
            "\n  1  Buat identitas    → kunci publik dan identitas pribadi\n  2  Enkripsi file     → dua file untuk dikirim bersama\n  3  Cek integritas    → periksa tanpa menyimpan hasil\n  4  Dekripsi file     → pulihkan ke file baru\n  5  Arti ekstensi     → .kpgp, .kpgr, .kpgf, .kpge, .kpgk\n  6  Banyak penerima   → satu .kpgf dan satu .kpge per penerima\n  7  Tambah penerima   → buat .kpge baru untuk .kpgf lama\n  8  Buat kunci pemulihan    → rahasia .kpgk\n  9  Ekspor identitas        → cadangan untuk pemulihan\n 10  Impor cadangan          → identitas dengan kata sandi baru\n 11  Rotasi kunci pemulihan  → pasangan kunci dan cadangan baru\n  0  Keluar"
        );
        let command = match ask("Pilih 0–11")?.as_str() {
            "1" => "keygen",
            "2" => "encrypt",
            "3" => "verify",
            "4" => "decrypt",
            "5" => {
                println!("\n{EXTENSIONS}");
                continue;
            }
            "6" => "multi",
            "7" => "rewrap",
            "8" => "recovery-key",
            "9" => "export",
            "10" => "import",
            "11" => "rotate",
            "0" => return Ok(()),
            _ => {
                println!("Masukkan angka 0 sampai 11.");
                continue;
            }
        };
        if let Some(args) = collect(command)? {
            let matches = cli().try_get_matches_from(args)?;
            if let Err(err) = super::execute(&matches, true) {
                eprintln!("Gagal — {err}\nPilih kembali langkah yang ingin dicoba.");
            }
        }
    }
}

fn suggestion(command: &str, name: &str, base: &str) -> String {
    match name {
        "new-backup" if command == "rotate" => "cadangan-baru.kpgr".into(),
        "new-backup" | "backup" => "cadangan.kpgr".into(),
        "new-identity" => "pulih.kpgr".into(),
        "identity" => "pribadi.kpgr".into(),
        "public-key" if command != "rewrap" => "publik.kpgp".into(),
        "new-envelope" => format!("{base}.baru.kpge"),
        "payload" if matches!(command, "encrypt" | "multi") => format!("{base}.kpgf"),
        "envelope" => format!("{base}.kpge"),
        "output" => {
            let path = Path::new(base);
            path.with_file_name(format!(
                "hasil-{}",
                path.file_name().unwrap_or_default().to_string_lossy()
            ))
            .display()
            .to_string()
        }
        _ => String::new(),
    }
}

fn collect(command: &str) -> Outcome<Option<Vec<OsString>>> {
    let app = cli();
    let sub = app.find_subcommand(command).unwrap();
    println!(
        "\n{}  |  Ketik /batal untuk kembali",
        sub.get_about().unwrap()
    );
    let mut args = vec!["krippgc".into(), command.into()];
    let mut base = String::new();
    for arg in sub.get_arguments() {
        let name = arg.get_id().as_str();
        if name == "recipient" {
            println!(
                "Sertakan kunci publik sendiri jika ingin ikut membuka file. Tekan Enter setelah penerima terakhir."
            );
            let mut count = 0;
            loop {
                let value = ask(&format!("Kunci publik penerima {} (.kpgp)", count + 1))?;
                if value == "/batal" {
                    return Ok(None);
                }
                if value.is_empty() && count > 0 {
                    break;
                }
                if !Path::new(&value).is_file() {
                    println!("Pilih file .kpgp yang tersedia.");
                    continue;
                }
                args.push("--recipient".into());
                args.push(value.into());
                count += 1;
            }
            continue;
        }
        let default = suggestion(command, name, &base);
        let mut label = arg.get_help().unwrap().to_string();
        if !default.is_empty() {
            label.push_str(&format!(" [{default}]"));
        }
        loop {
            let mut value = ask(&label)?;
            if value == "/batal" {
                return Ok(None);
            }
            if value.is_empty() {
                value.clone_from(&default);
            }
            let path = Path::new(&value);
            if value.is_empty() {
                println!("Masukkan lokasi lengkap sebuah file.");
                continue;
            }
            if super::is_output(command, name) {
                if path.exists() {
                    println!("Nama sudah dipakai. Pilih nama baru agar file lama tetap utuh.");
                    continue;
                }
            } else if !path.is_file() {
                println!("File tidak ditemukan. Periksa lokasi dan ekstensi file.");
                continue;
            }
            if name == "input" {
                base.clone_from(&value);
            }
            if name == "payload" && !matches!(command, "encrypt" | "multi") {
                base = value.strip_suffix(".kpgf").unwrap_or(&value).to_owned();
            }
            args.push(format!("--{name}").into());
            args.push(value.into());
            break;
        }
    }
    Ok(Some(args))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suggested_paths_preserve_extensions_and_spaces() {
        let base = "laporan akhir.pdf";
        assert_eq!(
            suggestion("encrypt", "payload", base),
            "laporan akhir.pdf.kpgf"
        );
        assert_eq!(
            suggestion("verify", "envelope", base),
            "laporan akhir.pdf.kpge"
        );
        assert_eq!(
            suggestion("decrypt", "output", base),
            "hasil-laporan akhir.pdf"
        );
    }

    #[test]
    fn commands_have_consistent_input_and_output_roles() {
        cli().debug_assert();
        for (command, expected) in [("keygen", 2), ("encrypt", 2), ("verify", 0), ("decrypt", 1)] {
            let app = cli();
            let args = app.find_subcommand(command).unwrap().get_arguments();
            assert_eq!(
                args.filter(|arg| super::super::is_output(command, arg.get_id().as_str()))
                    .count(),
                expected
            );
        }
    }
}
