//! Randomness straight from the operating system.
//!
//! We deliberately avoid a userspace RNG: every secret in agentlock is either
//! drawn here or derived from something drawn here.

use zeroize::Zeroizing;

use crate::Error;

/// Fill a fresh `N`-byte array from the OS CSPRNG.
pub(crate) fn bytes<const N: usize>() -> Result<[u8; N], Error> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(|_| Error::Rng)?;
    Ok(out)
}

/// Fill a caller-owned (typically `Zeroizing`) buffer from the OS CSPRNG.
pub(crate) fn fill(buf: &mut [u8]) -> Result<(), Error> {
    getrandom::fill(buf).map_err(|_| Error::Rng)
}

/// Same as [`bytes`] but wiped from memory on drop. Use for key material.
pub(crate) fn secret<const N: usize>() -> Result<Zeroizing<[u8; N]>, Error> {
    let mut out = Zeroizing::new([0u8; N]);
    getrandom::fill(out.as_mut()).map_err(|_| Error::Rng)?;
    Ok(out)
}
