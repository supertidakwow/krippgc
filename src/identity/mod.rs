//! Identity creation, public key interchange and recipient verification.
mod fingerprint;
mod keypair;
pub use fingerprint::get_key_fingerprint;
pub use keypair::{Identity, PublicKey, generate_identity, get_public_key, try_generate_identity};
