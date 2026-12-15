use krippgc::*;
#[test]
fn rotate_recipient() {
    let a = generate_identity();
    let b = generate_identity();
    let pk = get_public_key(&a);
    let parsed = PublicKey::from_bytes(&pk.to_bytes()).unwrap();
    assert_eq!(get_key_fingerprint(&pk), get_key_fingerprint(&parsed));
    let dek = generate_file_key();
    let env = wrap_file_key(&parsed, &dek).unwrap();
    let mut file = vec![];
    encrypt_file(&b"data"[..], &mut file, &dek).unwrap();
    assert!(unwrap_file_key(&b, &env).is_err());
    let rotated = rewrap_file_key(&a, &env, &get_public_key(&b)).unwrap();
    assert!(unwrap_file_key(&a, &rotated).is_err());
    let mut out = vec![];
    decrypt_file(&file[..], &mut out, &unwrap_file_key(&b, &rotated).unwrap()).unwrap();
    assert_eq!(out, b"data");
    for i in [0, 4, 5, 37, 1125, 1157, env.len() - 1] {
        let mut bad = env.clone();
        bad[i] ^= 1;
        assert!(unwrap_file_key(&a, &bad).is_err());
    }
    for n in 0..env.len() {
        assert!(unwrap_file_key(&a, &env[..n]).is_err())
    }
}
#[test]
fn recovery() {
    let a = generate_identity();
    let pw = b"test passphrase";
    let mut bytes = export_encrypted_identity(&a, pw).unwrap();
    assert!(import_encrypted_identity(&bytes, b"wrong").is_err());
    let b = import_encrypted_identity(&bytes, pw).unwrap();
    assert_eq!(get_public_key(&a).to_bytes(), get_public_key(&b).to_bytes());
    bytes[45] ^= 1;
    assert!(import_encrypted_identity(&bytes, pw).is_err());
}
#[test]
fn framing() {
    let dek = generate_file_key();
    for n in [0, 1, 65535, 65536, 65537, 3 * 65536 + 13] {
        let data = vec![7; n];
        let mut file = vec![];
        encrypt_file(&data[..], &mut file, &dek).unwrap();
        let mut out = vec![];
        decrypt_file(&file[..], &mut out, &dek).unwrap();
        assert_eq!(data, out);
        let reject = |f: &[u8]| assert!(decrypt_file(f, std::io::sink(), &dek).is_err());
        reject(&file[..file.len() - 20]);
        reject(&file[..file.len() - 1]);
        for i in [4, 5, 21, 25, file.len() - 1] {
            let mut bad = file.clone();
            bad[i] ^= 1;
            reject(&bad)
        }
        if n > 2 * 65536 {
            let mut bad = file.clone();
            let frame = 65536 + 20;
            bad[21..21 + 2 * frame].rotate_left(frame);
            reject(&bad);
        }
        file.push(1);
        reject(&file);
    }
}
#[test]
fn rejects_non_contributing_public_keys() {
    let mut bytes = get_public_key(&generate_identity()).to_bytes();
    bytes[5 + 1184..].fill(0);
    assert!(PublicKey::from_bytes(&bytes).is_err());
    bytes[5 + 1184] = 1;
    assert!(PublicKey::from_bytes(&bytes).is_err());
}
