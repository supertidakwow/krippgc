//! X-Wing draft 06. Keep the combiner and seed expansion inside libcrux.
use crate::{Error, Identity, PublicKey, Result, Secret};
use libcrux_kem::XWing;
use libcrux_traits::kem::arrayref::Kem;
use zeroize::Zeroizing;

pub(super) type Shared = Secret;

// The expanded key is provider-private. Only the original seed goes into KPGR.
pub(crate) fn keypair(seed: Secret) -> Result<Identity> {
    let mut public = [0; 1216];
    let mut private = Zeroizing::new([0; 2432]);
    XWing::keygen(&mut public, &mut private, &seed).map_err(|_| Error::Kdf)?;
    Ok(Identity {
        seed,
        private,
        public: PublicKey(public),
    })
}

// Reject low-order inputs independently of provider-specific rejection behavior.
pub(crate) fn contributory(point: &[u8]) -> bool {
    point
        .try_into()
        .is_ok_and(|x| x25519_dalek::x25519([42; 32], x) != [0; 32])
}

pub(crate) fn encapsulate(pk: &PublicKey) -> Result<([u8; 1120], Shared)> {
    let mut coins = Zeroizing::new([0u8; 64]);
    crate::random::fill(coins.as_mut_slice())?;
    let mut ct = [0; 1120];
    let mut ss = Zeroizing::new([0; 32]);
    XWing::encaps(&mut ct, &mut ss, &pk.0, &coins).map_err(|_| Error::Format)?;
    Ok((ct, ss))
}

pub(crate) fn decapsulate(id: &Identity, bytes: &[u8]) -> Result<Shared> {
    let ct: &[u8; 1120] = bytes.try_into().map_err(|_| Error::Format)?;
    if !contributory(&ct[1088..]) {
        return Err(Error::Authentication);
    }
    let mut ss = Zeroizing::new([0; 32]);
    XWing::decaps(&mut ss, ct, &id.private).map_err(|_| Error::Authentication)?;
    Ok(ss)
}

#[cfg(test)]
mod tests {
    use super::*;
    use x_wing::{Decapsulator, KeyExport, TryDecapsulate};

    #[test]
    fn rustcrypto_and_libcrux_agree_in_both_directions() {
        for byte in [0, 1, 255] {
            let seed = [byte; 32];
            let old = x_wing::DecapsulationKeyRejectNonContrib::from(seed);
            let id = keypair(Zeroizing::new(seed)).unwrap();
            let pk = old.encapsulation_key();
            assert_eq!(pk.to_bytes().as_slice(), id.public.0);
            let coins = [byte; 64];
            let (legacy, expected) = pk.encapsulate_deterministic((&coins).into());
            let received = decapsulate(&id, &legacy).unwrap();
            assert!(received.as_slice() == expected.as_slice());
            let (ct, shared) = encapsulate(&id.public).unwrap();
            let decoded = old.try_decapsulate((&ct).into()).unwrap();
            assert!(decoded.as_slice() == shared.as_slice());
        }
    }

    #[test]
    fn reject_noncanonical_ml_kem_coefficients() {
        let mut record = crate::get_public_key(&crate::generate_identity()).to_bytes();
        record[5..8].fill(0xff);
        assert!(matches!(PublicKey::from_bytes(&record), Err(Error::Format)));
    }
}
