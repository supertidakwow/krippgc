#[path = "../audit/zeroization.rs"]
mod probe;

use krippgc::{Error, decrypt_file, encrypt_file, generate_file_key};
use std::io::{self, Read, Write};

const SIZE: usize = 64 * 1024;

struct FailedRead;

impl Read for FailedRead {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        assert_eq!(buf.len(), SIZE);
        buf.fill(0xa5);
        // SAFETY: encrypt_file owns a fully initialized fixed-size byte vector.
        unsafe { probe::watch(buf) };
        Err(io::Error::other("simulated read failure"))
    }
}

struct Plaintext;

impl Write for Plaintext {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        assert_eq!(buf.len(), SIZE);
        // SAFETY: this single full frame spans decrypt_file's entire byte vector.
        unsafe { probe::watch(buf) };
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn zeroization_before_free() {
    let data = vec![0xa5; SIZE];
    // SAFETY: fully initialized control vector, dropped immediately.
    unsafe { probe::watch(&data) };
    drop(data);
    probe::check("Kontrol tanpa zeroization", SIZE);

    let key = generate_file_key();
    assert!(matches!(
        encrypt_file(FailedRead, io::sink(), &key),
        Err(Error::Io(_))
    ));
    probe::check("Enkripsi gagal baca", 0);

    let mut payload = Vec::new();
    encrypt_file(&vec![0xa5; SIZE][..], &mut payload, &key).unwrap();
    decrypt_file(&payload[..], Plaintext, &key).unwrap();
    probe::check("Dekripsi berhasil", 0);

    // Corrupt only the final tag, after the plaintext frame has been delivered.
    *payload.last_mut().unwrap() ^= 1;
    assert!(matches!(
        decrypt_file(&payload[..], Plaintext, &key),
        Err(Error::Authentication)
    ));
    probe::check("Dekripsi gagal autentikasi akhir", 0);
    if let Some(path) = std::env::var_os("KRIPPGC_TEST_FILE") {
        check_file(path);
    }
}

// Compare the authenticated bytes directly without writing another plaintext file.
struct Compare<'a> {
    remaining: &'a [u8],
    frames: usize,
}

impl Write for Compare<'_> {
    fn write(&mut self, frame: &[u8]) -> io::Result<usize> {
        assert!(self.remaining.starts_with(frame), "Isi file berbeda");
        if self.frames == 0 {
            // SAFETY: decrypt_file uses an initialized SIZE-byte Vec for all
            // frames, including a short first frame. Check the entire allocation.
            unsafe { probe::watch_prefix(frame, SIZE) };
        }
        self.frames += 1;
        self.remaining = &self.remaining[frame.len()..];
        Ok(frame.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn check_file(path: std::ffi::OsString) {
    use krippgc::{generate_identity, get_public_key, unwrap_file_key, wrap_file_key};
    use zeroize::Zeroizing;

    let original = Zeroizing::new(std::fs::read(path).expect("Gagal membaca file uji"));
    assert!(!original.is_empty(), "File uji kosong");
    let bob = generate_identity();
    let key = generate_file_key();
    let envelope = wrap_file_key(&get_public_key(&bob), &key).unwrap();
    let mut payload = Vec::new();
    encrypt_file(original.as_slice(), &mut payload, &key).unwrap();
    drop(key);
    let recovered = unwrap_file_key(&bob, &envelope).unwrap();
    println!(
        "Asli {} byte | KPGF {} byte | KPGE {} byte",
        original.len(),
        payload.len(),
        envelope.len()
    );

    for tampered in [false, true] {
        if tampered {
            *payload.last_mut().unwrap() ^= 1;
        }
        let mut output = Compare {
            remaining: &original,
            frames: 0,
        };
        let result = decrypt_file(&payload[..], &mut output, &recovered);
        assert!(output.remaining.is_empty(), "File terpotong");
        if tampered {
            assert!(matches!(result, Err(Error::Authentication)));
            probe::check("Tag akhir rusak ditolak", 0);
        } else {
            result.unwrap();
            println!("Hasil identik byte demi byte dalam {} frame", output.frames);
            probe::check("Buffer dekripsi file", 0);
        }
    }
}
