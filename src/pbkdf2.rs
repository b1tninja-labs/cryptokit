//! PBKDF2 (RFC 8018 section 5.2, SP 800-132 section 5.3) over HMAC with any [`Hash`] of the crate, and PBKDF1
//! (RFC 8018 section 5.1) over any hash (MD2, MD5 and SHA-1 are what the RFC names).
//!
//! `DK = T_1 || T_2 || ...`, `T_i = U_1 xor ... xor U_c`, `U_1 = PRF (P, S || INT (i))`, `U_j = PRF (P, U_(j-1))`, with
//! `INT (i)` four octets, most significant first. The derived key may be up to `(2^32 - 1) * hLen` octets; an
//! iteration count is any positive 64-bit integer: **this module sets no floor and no cap on the iteration count, the
//! salt or the key length**, which are a deployment's choice ([`pbkdf2_under_policy`] applies a
//! [`crate::policy::Policy`]; SP 800-132 asks for 1000 iterations "recommended", a 128-bit salt and a key of at least
//! 112 bits). An empty password, an empty salt and an empty `out` are accepted (the last derives nothing).
//!
//! The password goes into one HMAC keying (hashed first when longer than the block) and the intermediate values `U_j` and
//! `T_i` are held in guards that are wiped, as is every hash state (`hmac`). The time depends on the iteration
//! count, the lengths and nothing else. In the FIPS mode PBKDF2 and PBKDF1 are refused: this crate has no self-test
//! for them yet (SP 800-132 approves PBKDF2 over an approved hash).

#![allow(
    clippy::doc_markdown,
    reason = "algorithm and standard names (BLAKE2b, KMAC128, prf+, PBKDF2) are prose, not code"
)]

use crate::ct;
use crate::error::Error;
use crate::hash::{Hash, MAX_OUTPUT_LEN};
use crate::hmac::Hmac;

/// PBKDF2 with HMAC over `H`: fills `out` with `DK` for `password`, `salt` and `iterations`.
///
/// # Errors
///
/// [`Error::Invalid`] for 0 iterations, [`Error::TooLong`] when `out` is longer than `(2^32 - 1)` hash outputs,
/// [`Error::Fips`] in the FIPS mode.
pub fn pbkdf2<H: Hash>(
    password: &[u8],
    salt: &[u8],
    iterations: u64,
    out: &mut [u8],
) -> Result<(), Error> {
    #[cfg(feature = "fips-mode")]
    crate::fips::restrict(
        false,
        "FIPS mode: PBKDF2 has no self-test in this crate yet",
    )?;
    if iterations == 0 {
        return Err(Error::Invalid("PBKDF2 needs at least one iteration"));
    }
    let h = H::OUTPUT_LEN;
    if (out.len().div_ceil(h) as u64) > u64::from(u32::MAX) {
        return Err(Error::TooLong("PBKDF2 derived key too long"));
    }
    let keyed = Hmac::<H>::new_unchecked(password);
    for (i, chunk) in (1u32..).zip(out.chunks_mut(h)) {
        let mut m = keyed.clone();
        m.update(salt);
        m.update(&i.to_be_bytes());
        let mut u = m.finalize_wiping_unchecked();
        let mut t = ct::Secret::new([0u8; MAX_OUTPUT_LEN]);
        t[..h].copy_from_slice(u.as_bytes());
        for _ in 1..iterations {
            let mut m = keyed.clone();
            m.update(u.as_bytes());
            u = m.finalize_wiping_unchecked();
            for (a, b) in t[..h].iter_mut().zip(u.as_bytes()) {
                *a ^= b;
            }
        }
        chunk.copy_from_slice(&t[..chunk.len()]);
    }
    Ok(())
}

/// [`pbkdf2`] after the rules of `policy`: [`crate::policy::Alg::Pbkdf2`] allowed, `H` in `mac_hashes`, and the salt, the
/// iteration count and the key length at or over the policy's minima.
///
/// # Errors
///
/// [`Error::Policy`] for a refusal; otherwise as [`pbkdf2`].
pub fn pbkdf2_under_policy<H: Hash>(
    password: &[u8],
    salt: &[u8],
    iterations: u64,
    out: &mut [u8],
    policy: &crate::policy::Policy,
) -> Result<(), Error> {
    policy.check_kdf(
        crate::policy::Alg::Pbkdf2,
        salt.len(),
        iterations,
        out.len(),
    )?;
    policy.check_mac_hash_type::<H>()?;
    pbkdf2::<H>(password, salt, iterations, out)
}

/// PBKDF1 (RFC 8018 section 5.1): `T_1 = Hash (P || S)`, `T_j = Hash (T_(j-1))`, `DK` the first `out.len()` octets of
/// `T_c`. `H` is MD2, MD5 or SHA-1 in the RFC; any hash of the crate works.
///
/// # Errors
///
/// [`Error::Invalid`] for 0 iterations, [`Error::TooLong`] when `out` is longer than the hash output,
/// [`Error::Fips`] in the FIPS mode.
pub fn pbkdf1<H: Hash>(
    password: &[u8],
    salt: &[u8],
    iterations: u64,
    out: &mut [u8],
) -> Result<(), Error> {
    #[cfg(feature = "fips-mode")]
    crate::fips::restrict(false, "FIPS mode: PBKDF1 is not an approved function")?;
    if iterations == 0 {
        return Err(Error::Invalid("PBKDF1 needs at least one iteration"));
    }
    if out.len() > H::OUTPUT_LEN {
        return Err(Error::TooLong("PBKDF1 derived key longer than the hash"));
    }
    let mut hash = H::new();
    hash.update(password);
    hash.update(salt);
    let mut t = hash.finalize_reset();
    for _ in 1..iterations {
        hash.update(t.as_bytes());
        t = hash.finalize_reset();
    }
    out.copy_from_slice(&t.as_bytes()[..out.len()]);
    Ok(())
}

#[cfg(all(test, feature = "sha2"))]
mod tests {
    use super::*;
    use crate::sha2::Sha256;

    /// The accumulator `T_i` of each block is a guard that holds a non-zero value when it is wiped: three blocks, three
    /// guards. (Removing the guard from `pbkdf2` makes this fail: 0 instead of 3.)
    #[test]
    fn the_accumulator_of_each_block_is_wiped() {
        let before = ct::observe::nonzero_drops();
        let mut out = [0u8; 70];
        pbkdf2::<Sha256>(b"password", b"salt", 2, &mut out).unwrap();
        assert_eq!(ct::observe::nonzero_drops() - before, 3);
    }

    /// An error path wipes nothing and holds nothing.
    #[test]
    fn a_refused_call_holds_no_secret() {
        let before = ct::observe::drops();
        assert!(pbkdf2::<Sha256>(b"p", b"s", 0, &mut [0u8; 4]).is_err());
        assert_eq!(ct::observe::drops() - before, 0);
    }
}
