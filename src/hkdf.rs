//! HKDF (RFC 5869): extract and expand. Protocol labels built on it stay with the protocol.

use crate::error::Error;
use crate::hash::{Digest, Hash};
use crate::hmac::Hmac;

/// HKDF-Extract (RFC 5869, section 2.2): `PRK = HMAC-Hash(salt, IKM)`.
///
/// An empty salt is the same as a salt of `Hash::OUTPUT_LEN` zero octets, because HMAC zero-pads
/// its key; this is the behaviour RFC 5869 asks for when no salt is provided.
#[must_use]
pub fn extract<H: Hash>(salt: &[u8], ikm: &[u8]) -> Digest {
    #[cfg(feature = "fips-mode")]
    match H::MODULE_HASH {
        Some(hash) => crate::fips::assert(hash.0),
        None => crate::fips::forbid("FIPS mode: HKDF needs an approved hash of this crate"),
    }
    #[cfg(feature = "fips-mode")]
    crate::fips::forbid_unless(
        ikm.len() >= 14,
        "FIPS mode: HKDF input keying material is at least 112 bits",
    );
    #[cfg(feature = "fips-mode")]
    crate::fips::assert(crate::fips::needs::HKDF);
    extract_unchecked::<H>(salt, ikm)
}

/// [`extract`] without the gate of the FIPS mode: for that mode's own self-tests and checks.
pub(crate) fn extract_unchecked<H: Hash>(salt: &[u8], ikm: &[u8]) -> Digest {
    let mut hmac = Hmac::<H>::new_unchecked(salt);
    hmac.update(ikm);
    hmac.finalize_wiping_unchecked()
}

/// HKDF-Expand (RFC 5869, section 2.3): fill `okm` with output keying material.
///
/// # Errors
///
/// [`Error::Invalid`] when `prk` is shorter than the hash output, and [`Error::TooLong`] when `okm`
/// is longer than 255 times the hash output.
pub fn expand<H: Hash>(prk: &[u8], info: &[u8], okm: &mut [u8]) -> Result<(), Error> {
    #[cfg(feature = "fips-mode")]
    crate::fips::restrict(
        H::MODULE_HASH.is_some(),
        "FIPS mode: HKDF needs an approved hash of this crate",
    )?;
    #[cfg(feature = "fips-mode")]
    crate::fips::require(H::MODULE_HASH.map_or(&[], |hash| hash.0))?;
    #[cfg(feature = "fips-mode")]
    crate::fips::require(crate::fips::needs::HKDF)?;
    expand_unchecked::<H>(prk, info, okm)
}

/// [`expand`] after the rules of `policy`: [`crate::policy::Alg::Hkdf`] allowed and the hash in `mac_hashes`.
///
/// # Errors
///
/// [`Error::Policy`] for a refusal; otherwise as [`expand`].
pub fn expand_under_policy<H: Hash>(
    prk: &[u8],
    info: &[u8],
    okm: &mut [u8],
    policy: &crate::policy::Policy,
) -> Result<(), Error> {
    policy.check_alg(crate::policy::Alg::Hkdf)?;
    policy.check_mac_hash_type::<H>()?;
    expand::<H>(prk, info, okm)
}

/// [`extract`] after the rules of `policy`: [`crate::policy::Alg::Hkdf`] allowed and the hash in `mac_hashes`.
///
/// # Errors
///
/// [`Error::Policy`] for a refusal.
pub fn extract_under_policy<H: Hash>(
    salt: &[u8],
    ikm: &[u8],
    policy: &crate::policy::Policy,
) -> Result<Digest, Error> {
    policy.check_alg(crate::policy::Alg::Hkdf)?;
    policy.check_mac_hash_type::<H>()?;
    Ok(extract::<H>(salt, ikm))
}

/// [`expand`] without the gate of the FIPS mode: for that mode's own self-tests and checks.
pub(crate) fn expand_unchecked<H: Hash>(
    prk: &[u8],
    info: &[u8],
    okm: &mut [u8],
) -> Result<(), Error> {
    if prk.len() < H::OUTPUT_LEN {
        return Err(Error::Invalid("HKDF PRK shorter than the hash output"));
    }
    if okm.len() > 255 * H::OUTPUT_LEN {
        return Err(Error::TooLong("HKDF output exceeds 255 hash blocks"));
    }
    let keyed = Hmac::<H>::new_unchecked(prk);
    let mut prev: Option<Digest> = None;
    for (counter, chunk) in (1u8..=255).zip(okm.chunks_mut(H::OUTPUT_LEN)) {
        let mut m = keyed.clone();
        if let Some(t) = &prev {
            m.update(t.as_bytes());
        }
        m.update(info);
        m.update(&[counter]);
        let t = m.finalize_wiping_unchecked();
        chunk.copy_from_slice(&t.as_bytes()[..chunk.len()]);
        prev = Some(t);
    }
    Ok(())
}
