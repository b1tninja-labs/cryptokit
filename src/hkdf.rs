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
    Hmac::<H>::mac(salt, ikm)
}

/// HKDF-Expand (RFC 5869, section 2.3): fill `okm` with output keying material.
///
/// # Errors
///
/// [`Error::Invalid`] when `prk` is shorter than the hash output, and [`Error::TooLong`] when `okm`
/// is longer than 255 times the hash output.
pub fn expand<H: Hash>(prk: &[u8], info: &[u8], okm: &mut [u8]) -> Result<(), Error> {
    if prk.len() < H::OUTPUT_LEN {
        return Err(Error::Invalid("HKDF PRK shorter than the hash output"));
    }
    if okm.len() > 255 * H::OUTPUT_LEN {
        return Err(Error::TooLong("HKDF output exceeds 255 hash blocks"));
    }
    let keyed = Hmac::<H>::new(prk);
    let mut prev: Option<Digest> = None;
    for (counter, chunk) in (1u8..=255).zip(okm.chunks_mut(H::OUTPUT_LEN)) {
        let mut m = keyed.clone();
        if let Some(t) = &prev {
            m.update(t.as_bytes());
        }
        m.update(info);
        m.update(&[counter]);
        let t = m.finalize();
        chunk.copy_from_slice(&t.as_bytes()[..chunk.len()]);
        prev = Some(t);
    }
    Ok(())
}
