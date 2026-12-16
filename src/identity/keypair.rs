use crate::{Error, Result, format::PK, random};
use libcrux_ml_kem::mlkem768;
/// Private X-Wing identity. Use encrypted recovery for persistent backups.
pub struct Identity {
    pub(crate) seed: crate::Secret,
    pub(crate) private: zeroize::Zeroizing<[u8; 2432]>,
    pub(crate) public: PublicKey,
}
/// Public X-Wing key. Verify its fingerprint before trusting a new recipient.
#[derive(Clone)]
pub struct PublicKey(pub(crate) [u8; 1216]);
/// Generate a fresh identity from a 32-byte OS seed.
///
/// # Panics
/// Panics on OS entropy failure. Prefer [try_generate_identity] in services.
pub fn generate_identity() -> Identity {
    try_generate_identity().expect("secure randomness unavailable")
}
/// Generate an X-Wing identity or return [Error::Entropy] without a fallback.
pub fn try_generate_identity() -> Result<Identity> {
    let seed = random::secret()?;
    crate::kem::keypair(seed)
}
/// Extract the public half without exposing the private seed.
pub fn get_public_key(id: &Identity) -> PublicKey {
    id.public.clone()
}
impl PublicKey {
    /// Encode a versioned KPGP record including both hybrid components.
    pub fn to_bytes(&self) -> Vec<u8> {
        [PK, self.0.as_slice()].concat()
    }
    /// Validate the v1 record and reject non-contributory X25519 points.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let raw = bytes.strip_prefix(PK).ok_or(Error::Format)?;
        let key: [u8; 1216] = raw.try_into().map_err(|_| Error::Format)?;
        let ml = mlkem768::MlKem768PublicKey::try_from(&key[..1184]).map_err(|_| Error::Format)?;
        if !mlkem768::validate_public_key(&ml) || !crate::kem::contributory(&key[1184..]) {
            return Err(Error::Format);
        }
        Ok(Self(key))
    }
}
