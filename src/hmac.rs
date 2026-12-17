//! HMAC (RFC 2104), generic over [`Hash`].
//!
//! The keyed inner and outer states are computed once in [`Hmac::new`], so a keyed value can be
//! cloned cheaply for each message (HKDF-Expand and the TLS 1.2 PRF do this). Key-derived state is
//! overwritten on drop, best effort (see [`crate::ct`]).

use crate::ct;
use crate::hash::{Digest, Hash, MAX_BLOCK_LEN};

/// A keyed HMAC state.
#[derive(Clone)]
pub struct Hmac<H: Hash> {
    inner: H,
    outer: H,
    /// Keyed by [`Hmac::new`] with under 112 bits: the mode refuses to finish it, also when it was keyed before.
    #[cfg(feature = "fips-mode")]
    short_key: bool,
}

impl<H: Hash> Hmac<H> {
    /// Key an HMAC. Keys longer than the block size are hashed first; shorter keys are zero-padded
    /// (RFC 2104, section 2). Any key length is accepted, including none.
    #[must_use]
    pub fn new(key: &[u8]) -> Self {
        #[cfg(feature = "fips-mode")]
        match H::MODULE_HASH {
            Some(hash) => crate::fips::assert(hash.0),
            None => crate::fips::forbid("FIPS mode: HMAC needs an approved hash of this crate"),
        }
        #[cfg(feature = "fips-mode")]
        crate::fips::forbid_unless(
            key.len() >= 14,
            "FIPS mode: an HMAC key is at least 112 bits",
        );
        #[cfg(feature = "fips-mode")]
        crate::fips::assert(crate::fips::needs::HMAC);
        #[cfg(feature = "fips-mode")]
        return Self {
            short_key: key.len() < 14,
            ..Self::new_unchecked(key)
        };
        #[cfg(not(feature = "fips-mode"))]
        Self::new_unchecked(key)
    }

    /// [`new`] without the gate of the FIPS mode: for that mode's own self-tests and checks.
    pub(crate) fn new_unchecked(key: &[u8]) -> Self {
        let block_len = H::BLOCK_LEN;
        let mut pad = [0u8; MAX_BLOCK_LEN];
        if key.len() > block_len {
            let mut h = H::new();
            h.update(key);
            let d = h.finalize_reset();
            pad[..d.len()].copy_from_slice(d.as_bytes());
        } else {
            pad[..key.len()].copy_from_slice(key);
        }
        for b in &mut pad[..block_len] {
            *b ^= 0x36;
        }
        let mut inner = H::new();
        inner.update(&pad[..block_len]);
        // Turn the ipad into the opad: (k ^ 0x36) ^ (0x36 ^ 0x5c) = k ^ 0x5c.
        for b in &mut pad[..block_len] {
            *b ^= 0x36 ^ 0x5c;
        }
        let mut outer = H::new();
        outer.update(&pad[..block_len]);
        ct::zeroize(&mut pad);
        Self {
            inner,
            outer,
            #[cfg(feature = "fips-mode")]
            short_key: false,
        }
    }

    /// Absorb message data.
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// Finish and return the tag.
    #[must_use]
    pub fn finalize(mut self) -> Digest {
        self.finalize_wiping()
    }

    /// Finish where the value is and return the tag, without moving the keyed state, and wipe that state.
    ///
    /// [`Hmac::finalize`] takes `self` by value, and a by-value argument may be copied by the compiler: the place it was
    /// moved from then keeps the keyed block and the absorbed message. This does not move anything. Afterwards both
    /// hash states are fresh and unkeyed: the value holds no key material and must not be used for another tag (it
    /// would compute a plain hash of what is absorbed next); key a new one with [`Hmac::new`], or clone a keyed value
    /// first.
    #[must_use]
    pub fn finalize_wiping(&mut self) -> Digest {
        #[cfg(feature = "fips-mode")]
        crate::fips::assert(crate::fips::needs::HMAC);
        // a value keyed before the mode was entered did not pass the checks of `new`
        #[cfg(feature = "fips-mode")]
        crate::fips::forbid_unless(
            !self.short_key,
            "FIPS mode: an HMAC key is at least 112 bits",
        );
        #[cfg(feature = "fips-mode")]
        crate::fips::forbid_unless(
            H::MODULE_HASH.is_some(),
            "FIPS mode: HMAC needs an approved hash of this crate",
        );
        self.finalize_wiping_unchecked()
    }

    /// [`finalize`] without the gate of the FIPS mode: for that mode's own self-tests and checks.
    pub(crate) fn finalize_unchecked(mut self) -> Digest {
        self.finalize_wiping_unchecked()
    }

    /// [`finalize_wiping`] without the gate of the FIPS mode.
    pub(crate) fn finalize_wiping_unchecked(&mut self) -> Digest {
        let inner_digest = self.inner.finalize_reset();
        self.outer.update(inner_digest.as_bytes());
        self.outer.finalize_reset()
    }

    /// Finish and compare against `expected` in constant time. A wrong length is simply false.
    #[must_use]
    pub fn verify(mut self, expected: &[u8]) -> bool {
        ct::eq(self.finalize_wiping().as_bytes(), expected)
    }

    /// One-shot MAC.
    #[must_use]
    pub fn mac(key: &[u8], data: &[u8]) -> Digest {
        let mut h = Self::new(key);
        h.update(data);
        h.finalize_wiping()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(all(feature = "sha1", feature = "sha2"))]
    use crate::sha1::Sha1;
    #[cfg(all(feature = "sha1", feature = "sha2"))]
    use crate::sha2::{Sha256, Sha512};

    /// After `finalize_wiping` neither hash state holds anything derived from the key or the message: each finishes to
    /// the hash of the empty string, which a keyed state would not. A key longer than the block exercises the
    /// hash-then-pad branch too.
    #[cfg(all(feature = "sha1", feature = "sha2"))]
    fn spent<H: Hash>() {
        for key_len in [0usize, 7, H::BLOCK_LEN, H::BLOCK_LEN + 1, 3 * H::BLOCK_LEN] {
            let key = alloc::vec![0x42u8; key_len];
            let mut m = Hmac::<H>::new_unchecked(&key);
            m.update(b"a message that is long enough to leave a partial block behind");
            let by_value = {
                let mut c = m.clone();
                c.update(b"!");
                c.finalize_unchecked()
            };
            m.update(b"!");
            let tag = m.finalize_wiping_unchecked();
            assert_eq!(tag, by_value, "key of {key_len} octets");
            assert_eq!(
                m.inner.clone().finalize(),
                H::digest(b""),
                "inner, key of {key_len} octets"
            );
            assert_eq!(
                m.outer.clone().finalize(),
                H::digest(b""),
                "outer, key of {key_len} octets"
            );
        }
    }

    #[cfg(all(feature = "sha1", feature = "sha2"))]
    #[test]
    fn finalize_wiping_leaves_no_keyed_state() {
        spent::<Sha1>();
        spent::<Sha256>();
        spent::<Sha512>();
    }

    /// RFC 4231 test case 2 through the in-place and the by-value finishers.
    #[cfg(all(feature = "sha1", feature = "sha2"))]
    #[test]
    fn the_finishers_agree_on_a_known_tag() {
        let want: [u8; 32] = [
            0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95,
            0x75, 0xc7, 0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9,
            0x64, 0xec, 0x38, 0x43,
        ];
        let mut m = Hmac::<Sha256>::new_unchecked(b"Jefe");
        m.update(b"what do ya want for nothing?");
        assert_eq!(m.clone().finalize_unchecked().as_bytes(), want);
        assert_eq!(m.finalize_wiping_unchecked().as_bytes(), want);
    }
}
