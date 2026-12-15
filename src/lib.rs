#![doc = include_str!("../README.md")]
//! Hybrid file encryption with detached, rewrappable envelopes.
//! Authenticate recipient fingerprints out of band. See README for the v1 format.
#![forbid(unsafe_code)]
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    XChaCha20Poly1305 as Cipher,
    aead::{AeadInPlace, KeyInit},
};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use x_wing::{Decapsulator, Encapsulate, KeyExport, TryDecapsulate, TryKeyInit};
use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("unsupported or malformed KripPGC record")]
    Format,
    #[error("authentication failed")]
    Authentication,
    #[error("empty recovery password")]
    Password,
    #[error("key derivation failed")]
    Kdf,
    #[error(transparent)]
    Io(#[from] std::io::Error),
}
pub type Result<T> = std::result::Result<T, Error>;
type Secret = Zeroizing<[u8; 32]>;
pub struct Identity(x_wing::DecapsulationKeyRejectNonContrib);
#[derive(Clone)]
pub struct PublicKey(x_wing::EncapsulationKey);
pub struct FileKey(Secret);
const PK: &[u8] = b"KPGP\x01";
const ENV: &[u8] = b"KPGE\x01";
const REC: &[u8] = b"KPGR\x01";
const FILE: &[u8] = b"KPGF\x01";
const CHUNK: usize = 65536;
const HEADER: usize = 5 + 32 + 1120 + 24;
fn random<const N: usize>() -> [u8; N] {
    let mut v = [0; N];
    OsRng.fill_bytes(&mut v);
    v
}
pub fn generate_identity() -> Identity {
    Identity(random::<32>().into())
}
pub fn generate_file_key() -> FileKey {
    FileKey(Zeroizing::new(random()))
}
pub fn get_public_key(id: &Identity) -> PublicKey {
    PublicKey(id.0.encapsulation_key().clone())
}
pub fn get_key_fingerprint(pk: &PublicKey) -> [u8; 32] {
    Sha256::digest(pk.to_bytes()).into()
}
impl PublicKey {
    pub fn to_bytes(&self) -> Vec<u8> {
        [PK, self.0.to_bytes().as_slice()].concat()
    }
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let raw = bytes.strip_prefix(PK).ok_or(Error::Format)?;
        // A fixed clamped scalar suffices for a public low-order point check.
        let x: [u8; 32] = raw
            .get(1184..)
            .ok_or(Error::Format)?
            .try_into()
            .map_err(|_| Error::Format)?;
        if x25519_dalek::x25519([42; 32], x) == [0; 32] {
            return Err(Error::Format);
        }
        let key = x_wing::EncapsulationKey::new_from_slice(raw).map_err(|_| Error::Format)?;
        Ok(Self(key))
    }
}
fn derive(shared: &[u8], header: &[u8]) -> Result<Secret> {
    let mut key = Zeroizing::new([0; 32]);
    Hkdf::<Sha256>::new(Some(b"KripPGC/v1/envelope"), shared)
        .expand(header, &mut *key)
        .map_err(|_| Error::Kdf)?;
    Ok(key)
}
fn seal(mut header: Vec<u8>, key: &Secret, secret: &[u8]) -> Result<Vec<u8>> {
    let mut body = Zeroizing::new(secret.to_vec());
    let tag = Cipher::new((&**key).into())
        .encrypt_in_place_detached(header[header.len() - 24..].into(), &header, &mut body)
        .map_err(|_| Error::Authentication)?;
    header.extend_from_slice(&body);
    header.extend_from_slice(&tag);
    Ok(header)
}
fn open(header: &[u8], body: &[u8], key: &Secret) -> Result<Secret> {
    let mut value = Zeroizing::new([0; 32]);
    value.copy_from_slice(&body[..32]);
    Cipher::new((&**key).into())
        .decrypt_in_place_detached(
            header[header.len() - 24..].into(),
            header,
            &mut *value,
            body[32..].into(),
        )
        .map_err(|_| Error::Authentication)?;
    Ok(value)
}
pub fn wrap_file_key(pk: &PublicKey, dek: &FileKey) -> Result<Vec<u8>> {
    let (ct, ss) = pk.0.encapsulate();
    let shared = Zeroizing::new(ss.0);
    let header = [
        ENV,
        &get_key_fingerprint(pk),
        ct.as_slice(),
        &random::<24>(),
    ]
    .concat();
    let key = derive(shared.as_slice(), &header)?;
    seal(header, &key, dek.0.as_slice())
}
pub fn unwrap_file_key(id: &Identity, bytes: &[u8]) -> Result<FileKey> {
    if bytes.len() != HEADER + 48 || !bytes.starts_with(ENV) {
        return Err(Error::Format);
    }
    let (header, body) = bytes.split_at(HEADER);
    if header[5..37] != get_key_fingerprint(&get_public_key(id)) {
        return Err(Error::Authentication);
    }
    let ct = x_wing::Ciphertext::try_from(&header[37..HEADER - 24]).map_err(|_| Error::Format)?;
    let shared = Zeroizing::new(
        id.0.try_decapsulate(&ct)
            .map_err(|_| Error::Authentication)?
            .0,
    );
    Ok(FileKey(open(
        header,
        body,
        &derive(shared.as_slice(), header)?,
    )?))
}
pub fn rewrap_file_key(id: &Identity, envelope: &[u8], recipient: &PublicKey) -> Result<Vec<u8>> {
    wrap_file_key(recipient, &unwrap_file_key(id, envelope)?)
}
fn password_key(password: &[u8], salt: &[u8]) -> Result<Secret> {
    if password.is_empty() {
        return Err(Error::Password);
    }
    let mut key = Zeroizing::new([0; 32]);
    let params = Params::new(65536, 3, 1, Some(32)).map_err(|_| Error::Kdf)?;
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password, salt, &mut *key)
        .map_err(|_| Error::Kdf)?;
    Ok(key)
}
pub fn export_encrypted_identity(id: &Identity, password: &[u8]) -> Result<Vec<u8>> {
    let salt = random::<16>();
    let key = password_key(password, &salt)?;
    let seed = Zeroizing::new(id.0.to_bytes().0);
    seal(
        [REC, &salt, &random::<24>()].concat(),
        &key,
        seed.as_slice(),
    )
}
pub fn import_encrypted_identity(bytes: &[u8], password: &[u8]) -> Result<Identity> {
    if bytes.len() != 93 || !bytes.starts_with(REC) {
        return Err(Error::Format);
    }
    let key = password_key(password, &bytes[5..21])?;
    let seed = open(&bytes[..45], &bytes[45..], &key)?;
    Ok(Identity((*seed).into()))
}

fn nonce(prefix: &[u8; 16], index: u64) -> [u8; 24] {
    let mut n = [0; 24];
    n[..16].copy_from_slice(prefix);
    n[16..].copy_from_slice(&index.to_be_bytes());
    n
}
fn aad(len: u32) -> [u8; 9] {
    let mut a = [0; 9];
    a[..5].copy_from_slice(FILE);
    a[5..].copy_from_slice(&len.to_be_bytes());
    a
}
/// Writes authenticated frames and a mandatory authenticated end marker.
pub fn encrypt_file(mut input: impl Read, mut output: impl Write, dek: &FileKey) -> Result<()> {
    let cipher = Cipher::new((&*dek.0).into());
    let prefix = random::<16>();
    output.write_all(FILE)?;
    output.write_all(&prefix)?;
    let mut buf = Zeroizing::new(vec![0; CHUNK]);
    for index in 0..=u64::MAX {
        let n = loop {
            match input.read(&mut buf) {
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                r => break r?,
            }
        };
        let size = n as u32;
        let tag = cipher
            .encrypt_in_place_detached((&nonce(&prefix, index)).into(), &aad(size), &mut buf[..n])
            .map_err(|_| Error::Authentication)?;
        output.write_all(&size.to_be_bytes())?;
        output.write_all(&buf[..n])?;
        output.write_all(&tag)?;
        if n == 0 {
            return Ok(output.flush()?);
        }
    }
    Err(Error::Format)
}
/// Releases authenticated chunks incrementally. Discard all output on any error.
/// For filesystem use, stage in a private temporary file and rename only on Ok.
pub fn decrypt_file(mut input: impl Read, mut output: impl Write, dek: &FileKey) -> Result<()> {
    let mut magic = [0; 5];
    input.read_exact(&mut magic)?;
    if magic != FILE {
        return Err(Error::Format);
    }
    let cipher = Cipher::new((&*dek.0).into());
    let mut prefix = [0; 16];
    input.read_exact(&mut prefix)?;
    let mut buf = Zeroizing::new(vec![0; CHUNK]);
    for index in 0..=u64::MAX {
        let mut len = [0; 4];
        input.read_exact(&mut len)?;
        let size = u32::from_be_bytes(len);
        let chunk = buf.get_mut(..size as usize).ok_or(Error::Format)?;
        input.read_exact(chunk)?;
        let mut tag = [0; 16];
        input.read_exact(&mut tag)?;
        cipher
            .decrypt_in_place_detached(
                (&nonce(&prefix, index)).into(),
                &aad(size),
                chunk,
                (&tag).into(),
            )
            .map_err(|_| Error::Authentication)?;
        if size == 0 {
            if input.read(&mut [0])? != 0 {
                return Err(Error::Format);
            }
            return Ok(output.flush()?);
        }
        output.write_all(chunk)?;
    }
    Err(Error::Format)
}
