use krippgc::*;

#[test]
fn independent_envelopes_open_one_payload_and_preserve_previous_access() {
    let ids = [
        generate_identity(),
        generate_identity(),
        generate_identity(),
    ];
    let recipients = ids.each_ref().map(get_public_key);
    let source = vec![17; 131073];
    let mut data = Vec::new();
    let envelopes = encrypt_for_recipients(&source[..], &mut data, &recipients[..2]).unwrap();
    assert_eq!(envelopes.len(), 2);
    for (i, env) in envelopes.iter().enumerate() {
        assert_eq!(env.len(), 1229);
        assert!(matches!(
            unwrap_file_key(&ids[1 - i], env),
            Err(Error::Authentication)
        ));
        assert!(unwrap_file_key(&ids[2], env).is_err());
        assert!(rewrap_file_key(&ids[2], env, &recipients[2]).is_err());
    }
    let mut bad = envelopes[0].clone();
    *bad.last_mut().unwrap() ^= 1;
    assert!(rewrap_file_key(&ids[0], &bad, &recipients[2]).is_err());
    let third = rewrap_file_key(&ids[0], &envelopes[0], &recipients[2]).unwrap();
    for (id, env) in ids.iter().zip(envelopes.iter().chain([&third])) {
        let key = unwrap_file_key(id, env).unwrap();
        let mut restored = Vec::new();
        decrypt_file(&data[..], &mut restored, &key).unwrap();
        assert!(restored == source);
    }
}

#[test]
fn reject_missing_or_duplicate_recipients_before_writing() {
    let pk = get_public_key(&generate_identity());
    let mut data = Vec::new();
    for keys in [vec![], vec![pk.clone(), pk]] {
        assert!(matches!(
            encrypt_for_recipients(&b"test"[..], &mut data, &keys),
            Err(Error::Format)
        ));
        assert!(data.is_empty());
    }
}
