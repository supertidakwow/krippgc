//! Recovery workflows never send credential bytes to stdout or command arguments.
use super::{Outcome, fingerprint, publish, record, stage};
use krippgc::*;
use std::{
    fs::File,
    io::{Read, Write},
    path::Path,
};
use zeroize::Zeroizing;

pub(super) fn new_password() -> Outcome<Zeroizing<String>> {
    println!("Gunakan kata sandi kuat. Karakter tidak tampil saat diketik.");
    let password = Zeroizing::new(rpassword::prompt_password("Kata sandi baru: ")?);
    if password.is_empty() {
        return Err("Kata sandi wajib diisi.".into());
    }
    let confirm = Zeroizing::new(rpassword::prompt_password("Ulangi kata sandi: ")?);
    if password != confirm {
        return Err("Kata sandi berbeda. Ulangi dengan kata sandi yang sama.".into());
    }
    Ok(password)
}

fn load(path: &Path) -> Outcome<RecoveryKey> {
    // One extra byte detects trailing data without growing a secret buffer.
    let mut buf = Zeroizing::new([0u8; 38]);
    let mut reader = File::open(path)?;
    reader
        .read_exact(&mut buf[..37])
        .map_err(|e| format!("Gagal membaca kunci .kpgk — {e}"))?;
    if reader.read(&mut buf[37..])? != 0 {
        return Err("Ukuran file .kpgk tidak valid.".into());
    }
    Ok(RecoveryKey::from_bytes(&buf[..37])
        .map_err(|_| "Pilih file kunci pemulihan .kpgk yang valid.")?)
}

fn stage_key(key: &RecoveryKey, path: &Path) -> Outcome<tempfile::NamedTempFile> {
    if path.extension().is_none_or(|ext| ext != "kpgk") {
        return Err("Gunakan ekstensi .kpgk untuk kunci rahasia.".into());
    }
    let mut file = stage(path)?;
    file.write_all(key.to_bytes().as_slice())?;
    Ok(file)
}

fn warn_key() {
    println!(
        "RAHASIA — .kpgk tidak terenkripsi. Simpan terpisah dari cadangan dan jangan bagikan."
    );
}

pub(super) fn generate(path: &Path) -> Outcome<()> {
    publish(stage_key(&generate_recovery_key()?, path)?, path)?;
    warn_key();
    println!("Lanjutkan ke menu 9. Kunci ini baru berguna setelah ekspor cadangan.");
    Ok(())
}

pub(super) fn export(identity: &Path, key: &Path, out: &Path) -> Outcome<()> {
    let mut file = stage(out)?;
    let key = load(key)?;
    let bytes = record(identity)?;
    let password = Zeroizing::new(rpassword::prompt_password(
        "Kata sandi identitas saat ini: ",
    )?);
    let id = import_encrypted_identity(&bytes, password.as_bytes())
        .map_err(|_| "Periksa identitas .kpgr dan kata sandi saat ini.")?;
    let backup = export_identity_with_key(&id, &key)?;
    file.write_all(&backup)?;
    publish(file, out)?;
    fingerprint(&get_public_key(&id));
    println!("Uji menu 10 sebelum mengandalkan cadangan ini. Identitas asli tetap tersedia.");
    Ok(())
}

pub(super) fn restore(backup: &Path, key: &Path, out: &Path) -> Outcome<()> {
    let mut file = stage(out)?;
    let id = import_identity_with_key(&record(backup)?, &load(key)?)
        .map_err(|_| "Cadangan tidak dapat dibuka. Periksa pasangan .kpgr dan .kpgk.")?;
    fingerprint(&get_public_key(&id));
    let password = new_password()?;
    file.write_all(&export_encrypted_identity(&id, password.as_bytes())?)?;
    publish(file, out)?;
    println!(
        "Cocokkan fingerprint dengan catatan lama. Gunakan identitas hasil impor pada menu 3 atau 4."
    );
    Ok(())
}

pub(super) fn rotate(backup: &Path, key: &Path, new_key: &Path, out: &Path) -> Outcome<()> {
    if new_key == out {
        return Err("Pilih dua tujuan berbeda.".into());
    }
    let mut file = stage(out)?;
    let (next, bytes) = rotate_recovery_key(&record(backup)?, &load(key)?)
        .map_err(|e| format!("Rotasi gagal. Periksa pasangan cadangan lama — {e}"))?;
    let check = import_identity_with_key(&bytes, &next)?;
    fingerprint(&get_public_key(&check));
    file.write_all(&bytes)?;
    let secret = stage_key(&next, new_key)?;
    super::publish_group(vec![(secret, new_key.into()), (file, out.into())])?;
    warn_key();
    println!(
        "Pasangan baru terverifikasi. Pasangan lama tetap berlaku. Simpan keduanya sampai pemulihan baru berhasil diuji."
    );
    Ok(())
}
