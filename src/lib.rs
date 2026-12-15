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
pub use envelope::{FileKey, generate_file_key, rewrap_file_key, unwrap_file_key, wrap_file_key};
pub use error::{Error, Result};
pub use identity::{Identity, PublicKey, generate_identity, get_key_fingerprint, get_public_key};
use rand_core::{OsRng, RngCore};
pub use recovery::{export_encrypted_identity, import_encrypted_identity};
pub use stream::{decrypt_file, encrypt_file};
use zeroize::Zeroizing;
type Secret = Zeroizing<[u8; 32]>;
fn random<const N: usize>() -> [u8; N] {
    let mut v = [0; N];
    OsRng.fill_bytes(&mut v);
    v
}
