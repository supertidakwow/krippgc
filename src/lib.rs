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
pub use recovery::{export_encrypted_identity, import_encrypted_identity};
pub use stream::{decrypt_file, decrypt_file_atomic, encrypt_file, verify_file};
use zeroize::Zeroizing;
type Secret = Zeroizing<[u8; 32]>;
