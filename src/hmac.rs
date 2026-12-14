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
            let d = H::digest(key);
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
    pub fn finalize(self) -> Digest {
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
        self.finalize_unchecked()
    }

    /// [`finalize`] without the gate of the FIPS mode: for that mode's own self-tests and checks.
    pub(crate) fn finalize_unchecked(self) -> Digest {
        let Self {
            inner, mut outer, ..
        } = self;
        let inner_digest = inner.finalize();
        outer.update(inner_digest.as_bytes());
        outer.finalize()
    }

    /// Finish and compare against `expected` in constant time. A wrong length is simply false.
    #[must_use]
    pub fn verify(self, expected: &[u8]) -> bool {
        ct::eq(self.finalize().as_bytes(), expected)
    }

    /// One-shot MAC.
    #[must_use]
    pub fn mac(key: &[u8], data: &[u8]) -> Digest {
        let mut h = Self::new(key);
        h.update(data);
        h.finalize()
    }
}
