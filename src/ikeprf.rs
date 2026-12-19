//! IKEv2 `prf+` (RFC 7296 section 2.13), over any [`Prf`].
//!
//! `prf+ (K, S) = T1 | T2 | T3 | ...` with `T1 = prf (K, S | 0x01)` and `Tn = prf (K, T(n-1) | S | n)`, the counter a
//! single octet, and the function "not defined beyond 255 times the size of the prf function output". The key `K` is
//! the one the [`Prf`] was keyed with. Which PRF IKEv2 takes (`PRF_HMAC_SHA2_256` is [`crate::prf::HmacPrf`] over
//! SHA-256; `PRF_AES128_CMAC` when CMAC implements [`Prf`]) is the caller's choice. The IKEv1 PRF and the use of `prf+`
//! to make `SKEYSEED` and the keys of an IKE SA are the protocol's. Refused in the FIPS mode (no self-test yet).

#![allow(
    clippy::doc_markdown,
    reason = "algorithm and standard names (BLAKE2b, KMAC128, prf+, PBKDF2) are prose, not code"
)]

use crate::error::Error;
use crate::prf::{Prf, block};

/// `prf+ (K, S)` into `out`.
///
/// # Errors
///
/// [`Error::TooLong`] when `out` is longer than 255 times the PRF output; [`Error::Fips`] in the FIPS mode.
///
/// # Panics
///
/// When the PRF reports an output length of 0 or over 64 octets.
pub fn prf_plus(prf: &impl Prf, seed: &[u8], out: &mut [u8]) -> Result<(), Error> {
    #[cfg(feature = "fips-mode")]
    crate::fips::restrict(
        false,
        "FIPS mode: IKEv2 prf+ has no self-test in this crate yet",
    )?;
    let h = prf.output_len();
    assert!(
        h > 0 && h <= crate::hash::MAX_OUTPUT_LEN,
        "a PRF output of 1 to 64 octets"
    );
    if out.len().div_ceil(h) > 255 {
        return Err(Error::TooLong("prf+ is not defined beyond 255 blocks"));
    }
    let mut t = block();
    let mut next = block();
    for (n, chunk) in (1u8..=255).zip(out.chunks_mut(h)) {
        if n == 1 {
            prf.compute(&[seed, &[1]], &mut next[..h]);
        } else {
            prf.compute(&[&t[..h], seed, &[n]], &mut next[..h]);
        }
        t[..h].copy_from_slice(&next[..h]);
        chunk.copy_from_slice(&t[..chunk.len()]);
    }
    Ok(())
}

/// [`prf_plus`] after the rules of `policy`: [`crate::policy::Alg::Kbkdf`] allowed.
///
/// # Errors
///
/// [`Error::Policy`] for a refusal; otherwise as [`prf_plus`].
pub fn prf_plus_under_policy(
    prf: &impl Prf,
    seed: &[u8],
    out: &mut [u8],
    policy: &crate::policy::Policy,
) -> Result<(), Error> {
    policy.check_alg(crate::policy::Alg::Kbkdf)?;
    prf_plus(prf, seed, out)
}

#[cfg(all(test, feature = "sha2"))]
mod tests {
    use super::*;
    use crate::ct;
    use crate::prf::HmacPrf;
    use crate::sha2::Sha256;

    /// `T(n-1)` and the block being made are both in wiped guards.
    #[test]
    fn the_blocks_are_in_wiped_guards() {
        let prf = HmacPrf::<Sha256>::new(b"SKEYSEED");
        let before = ct::observe::nonzero_drops();
        prf_plus(&prf, b"Ni|Nr|SPIi|SPIr", &mut [0u8; 70]).unwrap();
        assert_eq!(ct::observe::nonzero_drops() - before, 2);
    }
}
