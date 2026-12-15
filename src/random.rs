//! One fallible OS entropy source for keys, salts, nonces and encapsulation.
use crate::{Error, Result, Secret};
use zeroize::Zeroizing;

/// Fill the whole destination or fail closed and wipe partial output.
pub(crate) fn fill(out: &mut [u8]) -> Result<()> {
    fill_with(out, getrandom::fill)
}

fn fill_with<E>(
    out: &mut [u8],
    source: impl FnOnce(&mut [u8]) -> std::result::Result<(), E>,
) -> Result<()> {
    use zeroize::Zeroize;
    source(out).map_err(|_| {
        out.zeroize();
        Error::Entropy
    })
}

/// Non-secret random values stored in record headers.
pub(crate) fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    fill(&mut bytes)?;
    Ok(bytes)
}

/// Initialize the wiping guard before the first secret byte is written.
pub(crate) fn secret() -> Result<Secret> {
    let mut bytes = Zeroizing::new([0; 32]);
    fill(&mut *bytes)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn failed_entropy_wipes_partial_output() {
        let mut bytes = [0xff; 32];
        let result = fill_with(&mut bytes, |out| {
            out[..8].fill(42);
            Err(())
        });
        assert!(matches!(result, Err(Error::Entropy)));
        assert_eq!(bytes, [0; 32]);
    }
}
