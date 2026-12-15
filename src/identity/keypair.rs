use crate::{Error, Result, format::PK, random};
use x_wing::{Decapsulator, KeyExport, TryKeyInit};
/// Private X-Wing identity. Use encrypted recovery for persistent backups.
pub struct Identity(pub(crate) x_wing::DecapsulationKeyRejectNonContrib);
/// Public X-Wing key. Verify its fingerprint before trusting a new recipient.
#[derive(Clone)]
pub struct PublicKey(pub(crate) x_wing::EncapsulationKey);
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
    Ok(Identity((*seed).into()))
}
/// Extract the public half without exposing the private seed.
pub fn get_public_key(id: &Identity) -> PublicKey {
    PublicKey(id.0.encapsulation_key().clone())
}
impl PublicKey {
    /// Encode a versioned KPGP record including both hybrid components.
    pub fn to_bytes(&self) -> Vec<u8> {
        [PK, self.0.to_bytes().as_slice()].concat()
    }
    /// Validate the v1 record and reject non-contributory X25519 points.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let raw = bytes.strip_prefix(PK).ok_or(Error::Format)?;
        // A fixed clamped scalar suffices for a public low-order point check.
        let x: [u8; 32] = raw
            .get(1184..)
            .ok_or(Error::Format)?
            .try_into()
            .map_err(|_| Error::Format)?;
        if x25519_dalek::x25519([42; 32], x) == [0; 32] {
            return Err(Error::Format);
        }
        let key = x_wing::EncapsulationKey::new_from_slice(raw).map_err(|_| Error::Format)?;
        Ok(Self(key))
    }
}
