//! X-Wing owns the X25519 + ML-KEM-768 combiner and ciphertext encoding.
use crate::{Error, Identity, PublicKey, Result};

use x_wing::TryDecapsulate;
use zeroize::Zeroizing;
pub(super) type Shared = Zeroizing<x_wing::SharedKey>;

// X-Wing requires 64 fresh uniform bytes per encapsulation. Supplying them
// internally lets RNG failure propagate before a ciphertext is produced.
pub(crate) fn encapsulate(pk: &PublicKey) -> Result<(x_wing::Ciphertext, Shared)> {
    let mut coins = Zeroizing::new([0u8; 64]);
    crate::random::fill(coins.as_mut_slice())?;
    let (ct, ss) = pk.0.encapsulate_deterministic((&*coins).into());
    Ok((ct, Zeroizing::new(ss)))
}

pub(crate) fn decapsulate(id: &Identity, bytes: &[u8]) -> Result<Shared> {
    let ct = x_wing::Ciphertext::try_from(bytes).map_err(|_| Error::Format)?;
    let ss =
        id.0.try_decapsulate(&ct)
            .map_err(|_| Error::Authentication)?;
    Ok(Zeroizing::new(ss))
}
