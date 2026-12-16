use super::{Outcome, Progress, fingerprint, guide, publish, record, stage};
use krippgc::{PublicKey, encrypt_for_recipients, get_key_fingerprint};
use std::{
    io::Write,
    path::{Path, PathBuf},
};

pub(super) fn recipient(path: &Path) -> Outcome<PublicKey> {
    let pk = PublicKey::from_bytes(&record(path)?)
        .map_err(|_| format!("Kunci publik tidak valid. Periksa {}", path.display()))?;
    println!("Penerima  {}", path.display());
    fingerprint(&pk);
    Ok(pk)
}

pub(super) fn multi(options: &clap::ArgMatches, guided: bool) -> Outcome<()> {
    let input = options.get_one::<PathBuf>("input").unwrap();
    let payload = options.get_one::<PathBuf>("payload").unwrap();
    let mut keys = Vec::new();
    let mut outputs = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for (index, path) in options
        .get_many::<PathBuf>("recipient")
        .unwrap()
        .enumerate()
    {
        let pk = recipient(path)?;
        if !seen.insert(get_key_fingerprint(&pk)) {
            return Err(
                format!("Penerima berulang. Hapus kunci duplikat {}", path.display()).into(),
            );
        }
        let mut name = payload.as_os_str().to_owned();
        name.push(format!(".{}.kpge", index + 1));
        let destination = PathBuf::from(name);
        println!("  Envelope untuk penerima ini → {}", destination.display());
        outputs.push((stage(&destination)?, destination));
        keys.push(pk);
    }
    if guided
        && !guide::confirm("Semua fingerprint sudah cocok dengan penerima masing-masing? [y/N]")?
    {
        println!("Dibatalkan tanpa menyimpan hasil.");
        return Ok(());
    }
    let mut tmp = stage(payload)?;
    println!("Mengenkripsi sekali untuk {} penerima...", keys.len());
    let envelopes = encrypt_for_recipients(Progress::open(input)?, &mut tmp, &keys)?;
    for ((file, _), bytes) in outputs.iter_mut().zip(envelopes) {
        file.write_all(&bytes)?;
    }
    for (file, path) in outputs {
        publish(file, &path)?;
    }
    publish(tmp, payload)?;
    println!("Kirim .kpgf yang sama dan hanya .kpge milik masing-masing penerima.");
    Ok(())
}
