//! Keep raw shared secrets internal to the encryption engine.
mod hybrid;
mod kdf;
pub(crate) use hybrid::{contributory, decapsulate, encapsulate, keypair};
pub(crate) use kdf::derive;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Error, get_public_key, try_generate_identity};

    #[test]
    fn hybrid_agreement_and_fresh_encapsulation() {
        let id = try_generate_identity().unwrap();
        let pk = get_public_key(&id);
        let (ct, sender) = encapsulate(&pk).unwrap();
        let receiver = decapsulate(&id, &ct).unwrap();
        assert!(sender.as_slice() == receiver.as_slice());
        let (next, other) = encapsulate(&pk).unwrap();
        assert_ne!(ct, next);
        assert!(sender.as_slice() != other.as_slice());
        let a = derive(sender, b"context-a").unwrap();
        let b = derive(receiver, b"context-b").unwrap();
        assert!(a.as_slice() != b.as_slice());
    }

    #[test]
    fn malformed_and_noncontributory_ciphertexts_fail() {
        let id = try_generate_identity().unwrap();
        let (mut ct, _) = encapsulate(&get_public_key(&id)).unwrap();
        assert!(matches!(decapsulate(&id, &ct[..1119]), Err(Error::Format)));
        // X-Wing encodes the ephemeral X25519 point after ML-KEM-768.
        ct[1088..].fill(0);
        assert!(matches!(decapsulate(&id, &ct), Err(Error::Authentication)));
    }

    #[test]
    fn ml_kem_implicit_rejection_cannot_open_envelope() {
        let id = try_generate_identity().unwrap();
        let dek = crate::try_generate_file_key().unwrap();
        let mut envelope = crate::wrap_file_key(&get_public_key(&id), &dek).unwrap();
        envelope[37] ^= 1;
        // Decapsulation may yield a substitute secret. Only AEAD success
        // permits returning the DEK to the caller.
        assert!(matches!(
            crate::unwrap_file_key(&id, &envelope),
            Err(Error::Authentication)
        ));
    }
}
