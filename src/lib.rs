#![doc = include_str!("../README.md")]
//! Hybrid file encryption with detached, rewrappable envelopes.
//! Authenticate recipient fingerprints out of band. See README for the v1 format.
#![forbid(unsafe_code)]
#![deny(missing_docs)]
pub mod envelope;
pub mod error;
mod format;
pub mod identity;
mod kem;
pub mod recovery;
pub mod stream;

// Preserve the original crate-level API for downstream applications.
pub use envelope::{
    FileKey, encrypt_for_recipients, generate_file_key, rewrap_file_key, try_generate_file_key,
    unwrap_file_key, wrap_file_key, wrap_file_key_for_recipients,
};
pub use error::{Error, Result};
pub use identity::{
    Identity, PublicKey, generate_identity, get_key_fingerprint, get_public_key,
    try_generate_identity,
};
mod random;
use random::random;
pub use recovery::*;
pub use stream::{decrypt_file, decrypt_file_atomic, encrypt_file, verify_file};
use zeroize::Zeroizing;
type Secret = Zeroizing<[u8; 32]>;

#[test]
fn zeroization_inline_secrets() {
    use zeroize::{Zeroize, ZeroizeOnDrop};

    // Inspect live storage only. Also require the automatic wipe marker.
    fn verify<const N: usize>(label: &str, bytes: &mut Zeroizing<[u8; N]>) {
        fn requires_drop_wipe<T: ZeroizeOnDrop>(_: &T) {}
        requires_drop_wipe(bytes);
        assert!(bytes.iter().any(|&b| b != 0));
        bytes.zeroize();
        assert!(std::hint::black_box(bytes).iter().all(|&b| b == 0));
        println!("{label} | {N}/{N} byte nol setelah zeroize()");
    }

    let mut id = generate_identity();
    let (ct, mut shared) = kem::encapsulate(&id.public).unwrap();
    let received = kem::decapsulate(&id, &ct).unwrap();
    let mut wrapping = kem::derive(received, b"test").unwrap();
    verify("Seed identitas", &mut id.seed);
    verify("Kunci privat X-Wing", &mut id.private);
    verify("Shared secret", &mut shared);
    verify("Kunci pembungkus", &mut wrapping);
    verify("DEK", &mut generate_file_key().0);
    verify(
        "Ekspor KPGK",
        &mut generate_recovery_key().unwrap().to_bytes(),
    );
}
