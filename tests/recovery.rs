use krippgc::*;

#[test]
fn recovery_rotation_preserves_archive_and_rejects_crossed_pairs() {
    let id = try_generate_identity().unwrap();
    let public = get_public_key(&id);
    let dek = try_generate_file_key().unwrap();
    let envelope = wrap_file_key(&public, &dek).unwrap();
    let mut payload = Vec::new();
    encrypt_file(&b"archive"[..], &mut payload, &dek).unwrap();
    let key = generate_recovery_key().unwrap();
    let backup = export_identity_with_key(&id, &key).unwrap();
    drop(id);
    let old = RecoveryKey::from_bytes(key.to_bytes().as_slice()).unwrap();
    let (new, updated) = rotate_recovery_key(&backup, &old).unwrap();
    assert!(matches!(
        import_identity_with_key(&backup, &new),
        Err(Error::Authentication)
    ));
    assert!(matches!(
        import_identity_with_key(&updated, &old),
        Err(Error::Authentication)
    ));
    for (record, key) in [(&updated, &new), (&backup, &old)] {
        let restored = import_identity_with_key(record, key).unwrap();
        assert_eq!(get_public_key(&restored).to_bytes(), public.to_bytes());
        let recovered = unwrap_file_key(&restored, &envelope).unwrap();
        verify_file(&payload[..], &recovered).unwrap();
    }
    let mut damaged = updated;
    damaged[92] ^= 1;
    assert!(matches!(
        rotate_recovery_key(&damaged, &new),
        Err(Error::Authentication)
    ));
}

#[test]
fn strict_recovery_key_record() {
    let mut key = generate_recovery_key().unwrap().to_bytes();
    assert!(RecoveryKey::from_bytes(&key[..36]).is_err());
    assert!(RecoveryKey::from_bytes(&[0; 38]).is_err());
    key[4] ^= 1;
    assert!(RecoveryKey::from_bytes(key.as_slice()).is_err());
}
