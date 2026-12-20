//! Enkripsi file lokal. Kunci file tetap di Rust.
use krippgc::{Error, Identity, PublicKey, RecoveryKey};
use std::{fs::File, path::Path};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error)]
pub enum BridgeError {
    #[error("Unsupported or malformed record")]
    Format,
    #[error("Authentication failed")]
    Authentication,
    #[error("Password must not be empty")]
    EmptyPassword,
    #[error("Operating system randomness unavailable")]
    Entropy,
    #[error("Key derivation failed")]
    KeyDerivation,
    #[error("Destination already exists")]
    DestinationExists,
    #[error("File operation failed")]
    Io,
}

impl From<Error> for BridgeError {
    fn from(err: Error) -> Self {
        match err {
            Error::Format => Self::Format,
            Error::Authentication => Self::Authentication,
            Error::Password => Self::EmptyPassword,
            Error::Entropy => Self::Entropy,
            Error::Kdf => Self::KeyDerivation,
            Error::Io(err) => err.into(),
        }
    }
}

impl From<std::io::Error> for BridgeError {
    fn from(err: std::io::Error) -> Self {
        if err.kind() == std::io::ErrorKind::AlreadyExists {
            Self::DestinationExists
        } else {
            Self::Io
        }
    }
}

/// Identitas lokal dan data publik untuk berbagi.
pub struct IdentityBundle {
    /// Kunci publik KPGP untuk pengirim.
    pub public_key: Vec<u8>,
    /// Cocokkan dengan pemilik kunci melalui kanal tepercaya.
    pub fingerprint: Vec<u8>,
    /// Identitas pribadi KPGR yang dilindungi kata sandi.
    pub encrypted_identity: Vec<u8>,
}

/// Dua berkas yang diperlukan untuk pemulihan.
pub struct RecoveryBundle {
    /// Kunci KPGK tanpa enkripsi. Jangan kirim ke server.
    pub recovery_key: Vec<u8>,
    /// Cadangan KPGR yang dibuka dengan KPGK pasangannya.
    pub encrypted_backup: Vec<u8>,
}

fn bundle(id: &Identity, password: &[u8]) -> Result<IdentityBundle, BridgeError> {
    let public = krippgc::get_public_key(id);
    Ok(IdentityBundle {
        public_key: public.to_bytes(),
        fingerprint: krippgc::get_key_fingerprint(&public).to_vec(),
        encrypted_identity: krippgc::export_encrypted_identity(id, password)?,
    })
}

fn stage(path: &Path) -> Result<NamedTempFile, BridgeError> {
    if path.try_exists()? {
        return Err(BridgeError::DestinationExists);
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    Ok(NamedTempFile::new_in(parent)?)
}

fn publish(tmp: NamedTempFile, path: &Path) -> Result<(), BridgeError> {
    tmp.as_file().sync_all()?;
    tmp.persist_noclobber(path).map_err(|err| err.error)?;
    Ok(())
}

/// Buat identitas. Kata sandi harus berisi setidaknya satu byte.
pub fn create_identity(password: Vec<u8>) -> Result<IdentityBundle, BridgeError> {
    let password = Zeroizing::new(password);
    bundle(&krippgc::try_generate_identity()?, &password)
}

/// Periksa kunci publik KPGP dan hitung fingerprint SHA-256 (32 byte).
pub fn fingerprint(public_key: Vec<u8>) -> Result<Vec<u8>, BridgeError> {
    Ok(krippgc::get_key_fingerprint(&PublicKey::from_bytes(&public_key)?).to_vec())
}

/// Buka identitas dengan kata sandi untuk mengambil kunci publiknya.
pub fn identity_public_key(
    encrypted_identity: Vec<u8>,
    password: Vec<u8>,
) -> Result<Vec<u8>, BridgeError> {
    let password = Zeroizing::new(password);
    let id = krippgc::import_encrypted_identity(&encrypted_identity, &password)?;
    Ok(krippgc::get_public_key(&id).to_bytes())
}

/// Tulis satu KPGF baru dan kembalikan satu KPGE per penerima sesuai urutan.
/// Cocokkan fingerprint sebelum enkripsi. Simpan setiap KPGE untuk penerimanya.
pub fn encrypt(
    input_path: String,
    payload_path: String,
    recipients: Vec<Vec<u8>>,
) -> Result<Vec<Vec<u8>>, BridgeError> {
    let keys = recipients
        .iter()
        .map(|bytes| PublicKey::from_bytes(bytes))
        .collect::<krippgc::Result<Vec<_>>>()?;
    let path = Path::new(&payload_path);
    let input = File::open(input_path)?;
    let mut tmp = stage(path)?;
    let envelopes = krippgc::encrypt_for_recipients(input, &mut tmp, &keys)?;
    publish(tmp, path)?;
    Ok(envelopes)
}

/// Periksa seluruh file tanpa menyimpan hasil dekripsi.
pub fn verify(
    payload_path: String,
    envelope: Vec<u8>,
    encrypted_identity: Vec<u8>,
    password: Vec<u8>,
) -> Result<(), BridgeError> {
    let password = Zeroizing::new(password);
    let id = krippgc::import_encrypted_identity(&encrypted_identity, &password)?;
    let key = krippgc::unwrap_file_key(&id, &envelope)?;
    Ok(krippgc::verify_file(File::open(payload_path)?, &key)?)
}

/// Simpan hasil ke file baru setelah seluruh isi lolos autentikasi.
pub fn decrypt(
    payload_path: String,
    output_path: String,
    envelope: Vec<u8>,
    encrypted_identity: Vec<u8>,
    password: Vec<u8>,
) -> Result<(), BridgeError> {
    let password = Zeroizing::new(password);
    let path = Path::new(&output_path);
    let mut tmp = stage(path)?;
    let id = krippgc::import_encrypted_identity(&encrypted_identity, &password)?;
    let key = krippgc::unwrap_file_key(&id, &envelope)?;
    krippgc::decrypt_file(File::open(payload_path)?, &mut tmp, &key)?;
    publish(tmp, path)
}

/// Periksa file lalu buat KPGE untuk penerima baru. Akses lama tetap berlaku.
pub fn rewrap(
    payload_path: String,
    envelope: Vec<u8>,
    encrypted_identity: Vec<u8>,
    password: Vec<u8>,
    recipient: Vec<u8>,
) -> Result<Vec<u8>, BridgeError> {
    let password = Zeroizing::new(password);
    let id = krippgc::import_encrypted_identity(&encrypted_identity, &password)?;
    let key = krippgc::unwrap_file_key(&id, &envelope)?;
    let recipient = PublicKey::from_bytes(&recipient)?;
    krippgc::verify_file(File::open(payload_path)?, &key)?;
    Ok(krippgc::wrap_file_key(&recipient, &key)?)
}

/// Buat cadangan KPGR dan kunci KPGK. Simpan keduanya terpisah.
pub fn export_recovery(
    encrypted_identity: Vec<u8>,
    password: Vec<u8>,
) -> Result<RecoveryBundle, BridgeError> {
    let password = Zeroizing::new(password);
    let id = krippgc::import_encrypted_identity(&encrypted_identity, &password)?;
    let key = krippgc::generate_recovery_key()?;
    Ok(RecoveryBundle {
        encrypted_backup: krippgc::export_identity_with_key(&id, &key)?,
        recovery_key: key.to_bytes().to_vec(),
    })
}

/// Pulihkan identitas dari cadangan dan KPGK dengan kata sandi baru.
pub fn restore_recovery(
    encrypted_backup: Vec<u8>,
    recovery_key: Vec<u8>,
    new_password: Vec<u8>,
) -> Result<IdentityBundle, BridgeError> {
    let recovery_key = Zeroizing::new(recovery_key);
    let password = Zeroizing::new(new_password);
    let key = RecoveryKey::from_bytes(&recovery_key)?;
    bundle(
        &krippgc::import_identity_with_key(&encrypted_backup, &key)?,
        &password,
    )
}

/// Buat pasangan kunci dan cadangan baru. Pasangan lama tetap berlaku.
pub fn rotate_recovery(
    encrypted_backup: Vec<u8>,
    recovery_key: Vec<u8>,
) -> Result<RecoveryBundle, BridgeError> {
    let recovery_key = Zeroizing::new(recovery_key);
    let key = RecoveryKey::from_bytes(&recovery_key)?;
    let (next, encrypted_backup) = krippgc::rotate_recovery_key(&encrypted_backup, &key)?;
    Ok(RecoveryBundle {
        encrypted_backup,
        recovery_key: next.to_bytes().to_vec(),
    })
}
