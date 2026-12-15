//! Decode emitted records using documented offsets, independently of KripPGC's readers.
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305,
    aead::{Aead, Payload},
};
use hkdf::Hkdf;
use krippgc::*;
use sha2::{Digest, Sha256};
use x_wing::{Decapsulator, KeyExport, TryDecapsulate};

fn open(key: &[u8], nonce: &[u8], aad: &[u8], msg: &[u8]) -> Vec<u8> {
    XChaCha20Poly1305::new_from_slice(key)
        .unwrap()
        .decrypt(nonce.into(), Payload { msg, aad })
        .unwrap()
}

#[test]
fn wire_v1() {
    let id = generate_identity();
    let pk = get_public_key(&id);
    let p = pk.to_bytes();
    assert_eq!(p.len(), 1221);
    assert_eq!(&p[..5], b"KPGP\x01");
    let r = export_encrypted_identity(&id, b"fixture").unwrap();
    assert_eq!(r.len(), 93);
    assert_eq!(&r[..5], b"KPGR\x01");
    let mut backup_key = [0; 32];
    Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(65536, 3, 1, Some(32)).unwrap(),
    )
    .hash_password_into(b"fixture", &r[5..21], &mut backup_key)
    .unwrap();
    let seed: [u8; 32] = open(&backup_key, &r[21..45], &r[..45], &r[45..])
        .try_into()
        .unwrap();
    let sk = x_wing::DecapsulationKeyRejectNonContrib::from(seed);
    assert_eq!(sk.encapsulation_key().to_bytes().as_slice(), &p[5..]);
    let key = generate_file_key();
    let e = wrap_file_key(&pk, &key).unwrap();
    assert_eq!(e.len(), 1229);
    assert_eq!(&e[..5], b"KPGE\x01");
    assert_eq!(&e[5..37], &Sha256::digest(&p)[..]);
    let ss = sk
        .try_decapsulate(&x_wing::Ciphertext::try_from(&e[37..1157]).unwrap())
        .unwrap();
    let mut kek = [0; 32];
    Hkdf::<Sha256>::new(Some(b"KripPGC/v1/envelope"), &ss)
        .expand(&e[..1181], &mut kek)
        .unwrap();
    let dek = open(&kek, &e[1157..1181], &e[..1181], &e[1181..]);
    let mut f = Vec::new();
    encrypt_file(&b"abc"[..], &mut f, &key).unwrap();
    assert_eq!(f.len(), 64);
    assert_eq!(&f[..5], b"KPGF\x01");
    for (i, offset, end, expected) in [(0u64, 21, 44, &b"abc"[..]), (1, 44, 64, &b""[..])] {
        let n = [&f[5..21], &i.to_be_bytes()].concat();
        let length = &f[offset..offset + 4];
        assert_eq!(length, (expected.len() as u32).to_be_bytes());
        let aad = [&f[..5], length].concat();
        assert_eq!(open(&dek, &n, &aad, &f[offset + 4..end]), expected);
    }
}
