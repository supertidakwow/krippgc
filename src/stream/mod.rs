//! Bounded-memory authenticated file streams.
mod decrypt;
mod encrypt;
pub use decrypt::{decrypt_file, decrypt_file_atomic};
pub use encrypt::encrypt_file;
