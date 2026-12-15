#![no_main]
use krippgc::{FileKey, decrypt_file, import_encrypted_identity, unwrap_file_key};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

// Fixed, publicly known test key. Pay the Argon2 cost once per process.
static KEY: OnceLock<FileKey> = OnceLock::new();
fuzz_target!(|data: &[u8]| {
    let key = KEY.get_or_init(|| {
        let id = import_encrypted_identity(
            include_bytes!("../../tests/vectors/backup.kpgr"),
            b"public-fixture-only",
        )
        .unwrap();
        unwrap_file_key(&id, include_bytes!("../../tests/vectors/key.kpge")).unwrap()
    });
    let mut out = Vec::new();
    let result = decrypt_file(data, &mut out, key);
    if data == include_bytes!("../../tests/vectors/data.kpgf") {
        result.unwrap();
        assert_eq!(out, b"firstsecond");
    }
});
