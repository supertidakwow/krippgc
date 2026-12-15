use krippgc::*;
use std::fs;
use std::io::{self, Read};

struct Fragmented<'a> {
    bytes: &'a [u8],
    interrupt_eof: bool,
}
impl Read for Fragmented<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.bytes.is_empty() && self.interrupt_eof {
            self.interrupt_eof = false;
            return Err(io::ErrorKind::Interrupted.into());
        }
        let n = buf.len().min(1);
        self.bytes.read(&mut buf[..n])
    }
}

#[test]
fn short_reads_use_full_frames_and_retry_interrupted_eof() -> Result<()> {
    let key = try_generate_file_key()?;
    for n in [0usize, 10_000, 65_536, 65_537] {
        let data = vec![17; n];
        let mut file = vec![];
        encrypt_file(
            Fragmented {
                bytes: &data,
                interrupt_eof: true,
            },
            &mut file,
            &key,
        )?;
        assert_eq!(file.len(), 41 + n + 20 * n.div_ceil(65536));
        let mut out = vec![];
        decrypt_file(
            Fragmented {
                bytes: &file,
                interrupt_eof: true,
            },
            &mut out,
            &key,
        )?;
        assert_eq!(data, out);
    }
    Ok(())
}

#[test]
fn late_errors_preserve_destination_and_remove_staging_file() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let dest = dir.path().join("result");
    let key = try_generate_file_key()?;
    let data = vec![42; 4 * 65536];
    let mut file = vec![];
    encrypt_file(&data[..], &mut file, &key)?;
    let truncated = &file[..file.len() - 20];
    assert!(decrypt_file_atomic(truncated, &dest, &key).is_err());
    assert!(!dest.exists());
    fs::write(&dest, b"previous")?;
    let mut corrupt = file.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    let mut appended = file.clone();
    appended.push(1);
    for bad in [truncated, &corrupt, &appended] {
        assert!(decrypt_file_atomic(bad, &dest, &key).is_err());
        assert_eq!(fs::read(&dest)?, b"previous");
        assert_eq!(fs::read_dir(dir.path())?.count(), 1);
    }
    decrypt_file_atomic(&file[..], &dest, &key)?;
    assert_eq!(fs::read(dest)?, data);
    Ok(())
}

// Frozen outputs of the 503db18 encoder, including two short data frames.
#[test]
fn v1_known_answer() -> Result<()> {
    let id = import_encrypted_identity(
        include_bytes!("vectors/backup.kpgr"),
        b"public-fixture-only",
    )?;
    assert_eq!(
        get_public_key(&id).to_bytes(),
        include_bytes!("vectors/public.kpgp")
    );
    let key = unwrap_file_key(&id, include_bytes!("vectors/key.kpge"))?;
    let mut plaintext = vec![];
    decrypt_file(
        &include_bytes!("vectors/data.kpgf")[..],
        &mut plaintext,
        &key,
    )?;
    assert_eq!(plaintext, b"firstsecond");
    Ok(())
}

#[test]
fn verify_disk_stream_rejects_wrong_key_and_damaged_records() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("data.kpgf");
    let key = try_generate_file_key().unwrap();
    for n in [0, 65536, 131073] {
        encrypt_file(
            io::repeat(42).take(n),
            fs::File::create(&path).unwrap(),
            &key,
        )
        .unwrap();
        verify_file(fs::File::open(&path).unwrap(), &key).unwrap();
        let mut data = fs::read(&path).unwrap();
        assert_eq!(&data[..5], b"KPGF\x01");
        assert!(verify_file(&data[..], &generate_file_key()).is_err());
        for i in [0, 4, 5, 25, data.len() - 1] {
            data[i] ^= 1;
            assert!(verify_file(&data[..], &key).is_err());
            data[i] ^= 1;
        }
        assert!(verify_file(&data[..data.len() - 20], &key).is_err());
        data.push(0);
        assert!(verify_file(&data[..], &key).is_err());
    }
}
