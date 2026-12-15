use super::PublicKey;
use sha2::{Digest, Sha256};
/// Hash the complete KPGP record including its version. Compare the digest
/// over an independently authenticated channel before wrapping a file key.
pub fn get_key_fingerprint(pk: &PublicKey) -> [u8; 32] {
    Sha256::digest(pk.to_bytes()).into()
}
