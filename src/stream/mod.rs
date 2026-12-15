//! Bounded-memory authenticated file streams.
mod decrypt;
mod encrypt;
pub use decrypt::{decrypt_file, decrypt_file_atomic};
pub use encrypt::encrypt_file;

/// Authenticate every KPGF frame and the end marker without writing plaintext.
/// This checks integrity under the supplied key, not the sender's identity.
pub fn verify_file(input: impl std::io::Read, dek: &crate::FileKey) -> crate::Result<()> {
    decrypt_file(input, std::io::sink(), dek)
}
