//! RSA key generation: random probable primes by FIPS 186-5 appendix A.1.3 with the Miller-Rabin test of appendix B.3.1.
//!
//! The crate has no randomness of its own: every random octet comes from the caller's [`crate::random::Random`], for
//! the candidates and for the Miller-Rabin bases alike (the standard draws both from a DRBG). The two primes have
//! `ceil(bits / 2)` and `floor(bits / 2)` bits; the two most significant bits of each candidate are set (step 4.2.1
//! allows it), which guarantees a modulus of exactly `bits` bits. The key is built with its Chinese-remainder
//! components and `d`.
//!
//! # Parameters
//!
//! Any modulus size from 16 to [`crate::bignum::MAX_BITS`] bits and any odd exponent of at least 3 that is below the modulus
//! generate a key; what a deployment refuses is a policy ([`RsaPrivateKey::generate_under_policy`]) or, with the
//! `fips-mode` feature entered, the rules of FIPS 186-5 appendix A.1.3 (2048 bits or more, `2^16 < e < 2^256`) and the
//! pair-wise consistency test that FIPS 140-3 asks of a generated key pair.
//!
//! # Timing
//!
//! The secret values (`p`, `q`, `d`, `dP`, `dQ`, `qInv`) are worked on as fixed-width limb buffers whose widths follow
//! from the public sizes, by the constant-time routines of `bignum::ctlimb`: trial division with a multiply-based
//! reduction by every small prime, binary gcd, the `|p - q|` check and the ordering with masks, shift-and-subtract
//! division, and Miller-Rabin with a fixed exponent width and a fixed number of masked squarings. No variable-time
//! `Uint` division, inversion, exponentiation or comparison sees them.
//!
//! What still depends on the random stream and on secrets: the number of candidates and of redrawn Miller-Rabin bases,
//! which candidates are rejected and at which test (branched on once each: a rejected value is thrown away), and the
//! leading zero limbs of a result when it becomes a `Uint`. `docs/notes/secret-flow.md` has the whole list. This is
//! a property of the source, not of the generated code.

// RSA and Miller-Rabin notation: `w`, `a`, `m`, `b`, `e`, `p`, `q`, `d` are the names of the standards.
#![allow(clippy::many_single_char_names)]

use super::{CrtParts, Policy, RsaPrivateKey};
use crate::bignum::ctlimb::{self as limbs, Limbs, MillerRabin};
use crate::bignum::{MAX_BITS, Uint};
use crate::ct::Secret;
use crate::error::Error;
use crate::policy::Alg;
use crate::random::Random;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

/// Why a key was not generated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RsaKeyGenError {
    /// The size or the exponent is not one a key can have, or the FIPS mode or a policy refuses it. Carries the rule.
    Parameters(Error),
    /// The random source failed.
    Random,
    /// No prime was found within the iteration limit of FIPS 186-5 appendix A.1.3 (a bad random source, or a tiny size).
    Exhausted,
}

impl fmt::Display for RsaKeyGenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parameters(e) => write!(f, "rsa key generation: {e}"),
            Self::Random => f.write_str("rsa key generation: the random source failed"),
            Self::Exhausted => f.write_str("rsa key generation: no prime found within the limit"),
        }
    }
}

impl core::error::Error for RsaKeyGenError {}

impl From<Error> for RsaKeyGenError {
    fn from(e: Error) -> Self {
        Self::Parameters(e)
    }
}

/// The odd primes below 2000, by a sieve (appendix B.7 trial division: a limit between 10^3 and 10^5).
fn small_primes() -> Vec<u32> {
    const LIMIT: usize = 2000;
    let mut composite = vec![false; LIMIT + 1];
    let mut out = Vec::new();
    for i in 2..=LIMIT {
        if !composite[i] {
            out.push(u32::try_from(i).unwrap_or(0));
            for j in (i * i..=LIMIT).step_by(i) {
                composite[j] = true;
            }
        }
    }
    out
}

/// `x mod sp` for `x < 2^32 sp` by a multiplication with `m = floor((2^64 - 1) / sp)` and one masked correction: no
/// division of the secret `x`, whose latency a hardware divider lets follow the operands.
fn reduce_small(x: u64, sp: u64, m: u64) -> u64 {
    // `x < 2^64`, so the estimate is the quotient or one less; the high half of a product fits a `u64`
    let q = u64::try_from((u128::from(x) * u128::from(m)) >> 64).unwrap_or(0);
    let r = x - q * sp;
    let (less, borrow) = r.overflowing_sub(sp);
    let keep = limbs::mask(u64::from(borrow));
    (r & keep) | (less & !keep)
}

/// `c mod sp` for a big-endian `c` and an `sp >= 2`: 32 bits at a time (the leading `len % 4` octets first). The work
/// depends on the length of `c` and not on its value.
fn rem_be(c: &[u8], sp: u32) -> u32 {
    #[cfg(test)]
    crate::mont::trace::event(30);
    let sp = u64::from(sp);
    let m = u64::MAX / sp;
    let head = c.len() % 4;
    let r = c[..head]
        .iter()
        .fold(0u64, |r, &b| reduce_small(r * 256 + u64::from(b), sp, m));
    let r = c[head..].chunks_exact(4).fold(r, |r, w| {
        let word = u64::from(u32::from_be_bytes([w[0], w[1], w[2], w[3]]));
        reduce_small((r << 32) | word, sp, m)
    });
    u32::try_from(r).unwrap_or(0)
}

/// Appendix B.7: the mask of "the candidate `c` (`p` as limbs) has a factor among `small` that is not itself". Every prime
/// is tried, whatever the earlier ones gave.
fn has_small_factor(c: &[u8], p: &[u64], small: &[u32]) -> u64 {
    small.iter().fold(0, |found, &sp| {
        let r = u64::from(rem_be(c, sp));
        found | (limbs::is_zero(&[r]) & !limbs::eq(p, &[u64::from(sp)]))
    })
}

/// The mask of `gcd(p - 1, e) == 1` for an odd `p` and a public `e`: `p - 1` is first reduced modulo `e`, so the gcd
/// has the width of `e`.
fn coprime_to_e(p: &[u64], e: &Uint) -> u64 {
    let mut p1 = limbs::widen(p, p.len());
    p1[0] &= !1;
    let (_, r) = limbs::divrem(&p1, e.limbs());
    limbs::eq(&limbs::gcd(&r, e.limbs()), &[1])
}

/// The mask of `|p - q| > bound`.
fn far_apart(p: &[u64], q: &[u64], bound: &[u64]) -> u64 {
    let len = p.len().max(q.len());
    let mut diff = limbs::widen(p, len);
    let borrow = limbs::sub(&mut diff, q, u64::MAX);
    let mut other = limbs::widen(q, len);
    limbs::sub(&mut other, p, u64::MAX);
    limbs::select(&mut diff, &other, limbs::mask(borrow));
    limbs::lt(bound, &diff)
}

/// The Miller-Rabin rounds for a prime of `bits` bits: the larger column of Table B.1 of FIPS 186-5 (4 from 1536 bits,
/// 5 at 1024), and 16 below 1024 bits, where the table has no row.
const fn mr_rounds(bits: usize) -> usize {
    if bits >= 1536 {
        4
    } else if bits >= 1024 {
        5
    } else {
        16
    }
}

fn fill(rng: &mut dyn Random, buf: &mut [u8]) -> Result<(), RsaKeyGenError> {
    rng.fill(buf).map_err(|_| RsaKeyGenError::Random)
}

/// `bits` random bits as a number, from `ceil(bits / 8)` octets: the high bits of the first octet are cleared.
fn random_bits(rng: &mut dyn Random, bits: usize) -> Result<Secret<Vec<u8>>, RsaKeyGenError> {
    let mut buf = Secret::new(vec![0u8; bits.div_ceil(8)]);
    fill(rng, &mut buf)?;
    buf[0] &= 0xff >> (8 * buf.len() - bits);
    Ok(buf)
}

/// Appendix B.3.1: `rounds` iterations of Miller-Rabin on the odd `w >= 3` with random bases from `rng`.
fn miller_rabin(w: &Uint, rounds: usize, rng: &mut dyn Random) -> Result<bool, RsaKeyGenError> {
    let test = MillerRabin::new(w)?;
    for _ in 0..rounds {
        // 4.1, 4.2: a base `b` with 1 < b < w - 1, redrawn when out of range
        let mut tries = 0usize;
        let b = loop {
            let octets = random_bits(rng, w.bits())?;
            let (b, in_range) = test.base(&octets);
            if in_range != 0 {
                break b;
            }
            tries += 1;
            if tries > 1000 {
                return Err(RsaKeyGenError::Exhausted);
            }
        };
        if !test.passes(&b) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// FIPS 186-5 appendix A.1.1 step 3.(a): `d` is above `2^(nlen / 2)`.
fn d_is_large_enough(d: &[u64], bits: usize) -> Result<bool, Error> {
    Ok(limbs::lt(Uint::one().shl(bits / 2)?.limbs(), d) != 0)
}

/// The private exponent and the reduced exponents.
struct Exponents {
    d: Limbs,
    dp: Limbs,
    dq: Limbs,
}

/// `d = e^-1 mod lcm(p - 1, q - 1)`, `dP = d mod (p - 1)`, `dQ = d mod (q - 1)` for odd `p`, `q` and `e`, on fixed
/// widths.
///
/// The modulus `lambda` of the inverse is even, so `e` is not inverted modulo it directly: with `t = lambda^-1 mod e`
/// (an odd, public modulus) and `k = e - t`, `1 + k lambda` is a multiple of `e`, and `d = (1 + k lambda) / e` is below
/// `lambda` with `d e = 1 (mod lambda)`.
fn exponents(e: &Uint, p: &[u64], q: &[u64]) -> Result<Exponents, Error> {
    let len = p.len().max(q.len());
    let (mut p1, mut q1) = (limbs::widen(p, len), limbs::widen(q, len));
    p1[0] &= !1;
    q1[0] &= !1;
    let g = limbs::gcd(&p1, &q1);
    let (lambda, _) = limbs::divrem(&limbs::mul(&p1, &q1), &g);
    let e = e.limbs();
    let (_, residue) = limbs::divrem(&lambda, e);
    let (t, invertible) = limbs::inverse_odd(&residue, e);
    if invertible == 0 {
        return Err(Error::Invalid("value is not invertible"));
    }
    let mut k = limbs::widen(e, e.len());
    limbs::sub(&mut k, &t, u64::MAX);
    let mut top = limbs::mul(&k, &lambda);
    // `k lambda < e lambda`, so the carry stays inside the product's width
    limbs::add(&mut top, &[1], u64::MAX);
    let (d, _) = limbs::divrem(&top, e);
    // `d < lambda`: the higher limbs are zero
    let d = limbs::widen(&d, lambda.len());
    let (_, dp) = limbs::divrem(&d, &p1);
    let (_, dq) = limbs::divrem(&d, &q1);
    Ok(Exponents { d, dp, dq })
}

/// `q^-1 mod p` for a prime `p > q`: Fermat's inverse `q^(p - 2)` with the fixed-window ladder.
fn coefficient(q: &[u64], p: &Uint) -> Result<Limbs, Error> {
    let mut exp = limbs::widen(p.limbs(), p.limbs().len());
    limbs::sub(&mut exp, &[2], u64::MAX);
    Uint::pow_fixed(q, &exp, p.bits(), p)
}

/// Appendix A.1.3 steps 4.2 to 4.7 (and 5.2 to 5.8 with `other`): a random probable prime of `bits` bits, `gcd(p - 1,
/// e) = 1`, and for the second prime `|p - q|` above `2^(nlen / 2 - 100)`.
fn random_prime(
    rng: &mut dyn Random,
    bits: usize,
    e: &Uint,
    nlen: usize,
    limit: usize,
    other: Option<&Uint>,
    small: &[u32],
) -> Result<Uint, RsaKeyGenError> {
    let rounds = mr_rounds(bits);
    // public: `2^(nlen / 2 - 100)`, or zero for a size under 202 bits
    let bound = if nlen / 2 > 100 {
        Uint::one().shl(nlen / 2 - 100)?
    } else {
        Uint::zero()
    };
    for _ in 0..limit {
        let mut c = random_bits(rng, bits)?;
        // the two most significant bits set, the least significant bit set
        let top = (bits - 1) % 8;
        c[0] |= 1 << top;
        if bits >= 2 {
            let second = bits - 2;
            let idx = c.len() - 1 - second / 8;
            c[idx] |= 1 << (second % 8);
        }
        let last = c.len() - 1;
        c[last] |= 1;
        let p = Uint::from_be_bytes(&c)?;
        // each of the three verdicts is branched on once: a candidate that fails one is thrown away
        if let Some(q) = other {
            if far_apart(p.limbs(), q.limbs(), bound.limbs()) == 0 {
                continue;
            }
        }
        if has_small_factor(&c, p.limbs(), small) != 0 {
            continue;
        }
        if coprime_to_e(p.limbs(), e) == 0 {
            continue;
        }
        if miller_rabin(&p, rounds, rng)? {
            return Ok(p);
        }
    }
    Err(RsaKeyGenError::Exhausted)
}

/// The pair-wise consistency test of a generated key, a private operation on a probe undone with the public key: the
/// key is handed out only if it passes.
fn released(key: RsaPrivateKey) -> Result<RsaPrivateKey, RsaKeyGenError> {
    let consistent = key.check_pair().unwrap_or(false);
    #[cfg(feature = "fips-mode")]
    crate::fips::pairwise(crate::selftest::Test::RsaSign, consistent)?;
    if !consistent {
        return Err(RsaKeyGenError::Exhausted);
    }
    Ok(key)
}

impl RsaPrivateKey {
    /// Generates a key of `bits` bits with public exponent `e` (big-endian) from the caller's random source, by FIPS
    /// 186-5 appendix A.1.3 (see the module documentation for what is and is not done). The key holds `d` and the
    /// Chinese-remainder components, so its private operations take the fault-checked CRT path.
    ///
    /// # Errors
    ///
    /// [`RsaKeyGenError::Parameters`] for a size under 16 or over [`crate::bignum::MAX_BITS`], an even or tiny exponent or one
    /// not below the modulus, and, in the FIPS mode, for a size under 2048 bits or an exponent outside `2^16 < e <
    /// 2^256`; [`RsaKeyGenError::Random`]; [`RsaKeyGenError::Exhausted`].
    pub fn generate(bits: usize, e: &[u8], rng: &mut dyn Random) -> Result<Self, RsaKeyGenError> {
        let e = Uint::from_be_bytes(e)?;
        Self::generate_exponent(bits, &e, rng)
    }

    /// [`RsaPrivateKey::generate`] after the rules of `policy` for a signing key: [`Alg::Rsa`], the modulus and exponent
    /// limits and the rule on the parity of the modulus length.
    ///
    /// # Errors
    ///
    /// [`RsaKeyGenError::Parameters`] carrying [`Error::Policy`] for a refusal; otherwise as [`RsaPrivateKey::generate`].
    pub fn generate_under_policy(
        bits: usize,
        e: &[u8],
        rng: &mut dyn Random,
        policy: &Policy,
    ) -> Result<Self, RsaKeyGenError> {
        let exponent = Uint::from_be_bytes(e)?;
        policy.check_alg(Alg::Rsa)?;
        policy.check_rsa_private(bits, exponent.bits(), exponent >= Uint::from_u64(65537))?;
        Self::generate_exponent(bits, &exponent, rng)
    }

    fn generate_exponent(
        bits: usize,
        e: &Uint,
        rng: &mut dyn Random,
    ) -> Result<Self, RsaKeyGenError> {
        #[cfg(feature = "fips-mode")]
        {
            crate::fips::restrict(
                bits >= 2048,
                "FIPS mode: RSA key generation needs a modulus of 2048 bits or more (FIPS 186-5 A.1.3)",
            )?;
            crate::fips::restrict(
                e.is_odd()
                    && e.bits() > 16
                    && (e > &Uint::from_u64(1 << 16))
                    && e.bits() <= 256
                    && *e < Uint::one().shl(256)?,
                "FIPS mode: the RSA public exponent is odd and between 2^16 and 2^256 (FIPS 186-5 A.1.3)",
            )?;
            crate::fips::require(crate::fips::needs::RSA_SIGN)?;
        }
        if !(16..=MAX_BITS).contains(&bits) {
            return Err(Error::Invalid("rsa modulus size outside 16..=16384 bits").into());
        }
        if !e.is_odd() || e.bits() < 2 {
            return Err(Error::Invalid("rsa public exponent must be odd and at least 3").into());
        }
        let (pb, qb) = (bits.div_ceil(2), bits / 2);
        let small = small_primes();
        // a key that fails the `d` bound is regenerated; the bound only fails for sizes where it can
        for _ in 0..16 {
            let p = random_prime(rng, pb, e, bits, (5 * bits).max(1000), None, &small)?;
            let q = random_prime(rng, qb, e, bits, (10 * bits).max(2000), Some(&p), &small)?;
            // the larger first, by a masked exchange
            let len = p.limbs().len();
            let mut larger = limbs::widen(p.limbs(), len);
            let mut smaller = limbs::widen(q.limbs(), len);
            let swap = limbs::lt(&larger, &smaller);
            limbs::cswap(&mut larger, &mut smaller, swap);
            // where the widths differ by a limb, the order is that of the widths and the trimmed limb is the zero one
            let (p, q) = (Uint::from_fixed(&larger)?, Uint::from_fixed(&smaller)?);
            let Exponents { d, dp, dq } = exponents(e, p.limbs(), q.limbs())?;
            // FIPS 186-5 A.1.1 3.(a): d above 2^(nlen/2)
            if !d_is_large_enough(&d, bits)? {
                continue;
            }
            // `q < p`, so `q` is reduced
            let qinv = Uint::from_fixed(&coefficient(q.limbs(), &p)?)?;
            let (dp, dq) = (Uint::from_fixed(&dp)?, Uint::from_fixed(&dq)?);
            let d = Uint::from_fixed(&d)?;
            let key = Self::from_parts(e.clone(), CrtParts { p, q, dp, dq, qinv }, Some(d))?;
            return released(key);
        }
        Err(RsaKeyGenError::Exhausted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::random::RandomError;

    /// The variable-time Euclid the binary gcd replaced, as the reference of the tests.
    fn gcd(a: &Uint, b: &Uint) -> Result<Uint, Error> {
        let (mut a, mut b) = (a.clone(), b.clone());
        while !b.is_zero() {
            let r = a.divrem_bit_serial(&b)?.1;
            a = b;
            b = r;
        }
        Ok(a)
    }

    /// The multiply-based remainder is the octet-at-a-time one, for every length mod 4 and the primes of the sieve.
    #[test]
    fn rem_be_matches_the_octet_loop() {
        let mut rng = Mix(7);
        let primes = small_primes();
        for len in 1..40usize {
            let mut c = vec![0u8; len];
            rng.fill(&mut c).unwrap();
            if len % 3 == 0 {
                c.fill(0xff);
            }
            for &sp in &primes {
                let want = c.iter().fold(0u32, |r, &b| (r * 256 + u32::from(b)) % sp);
                assert_eq!(rem_be(&c, sp), want, "len {len} sp {sp}");
            }
        }
    }

    /// `SplitMix64`: a deterministic test source, not a CSPRNG.
    struct Mix(u64);
    impl Random for Mix {
        fn fill(&mut self, out: &mut [u8]) -> core::result::Result<(), RandomError> {
            for b in out {
                self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut z = self.0;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                *b = (z ^ (z >> 31)).to_le_bytes()[0];
            }
            Ok(())
        }
    }

    /// The first fill is `first`, then `Mix`.
    struct First(Option<Vec<u8>>, Mix);
    impl Random for First {
        fn fill(&mut self, out: &mut [u8]) -> core::result::Result<(), RandomError> {
            match self.0.take() {
                Some(bytes) => {
                    assert_eq!(bytes.len(), out.len());
                    out.copy_from_slice(&bytes);
                    Ok(())
                }
                None => self.1.fill(out),
            }
        }
    }

    /// Every fill is the integer 1.
    struct One;
    impl Random for One {
        fn fill(&mut self, out: &mut [u8]) -> core::result::Result<(), RandomError> {
            out.fill(0);
            if let Some(last) = out.last_mut() {
                *last = 1;
            }
            Ok(())
        }
    }

    fn hex(s: &str) -> Uint {
        let s = if s.len() % 2 == 1 {
            alloc::format!("0{s}")
        } else {
            s.into()
        };
        let bytes: Vec<u8> = (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect();
        Uint::from_be_bytes(&bytes).unwrap()
    }

    #[test]
    fn miller_rabin_accepts_primes_and_refuses_composites() {
        let mut rng = Mix(1);
        // 65537 is `2^16 + 1` (`a = 16` squarings), 7681 is `15 * 2^9 + 1`, 786433 is `3 * 2^18 + 1`
        for prime in [
            "1fffffffffffffff",
            "1ffffffffffffffffffffff",
            "7fffffffffffffffffffffffffffffff",
            "10001",
            "1e01",
            "c0001",
            "f4243",
            "5",
        ] {
            assert!(miller_rabin(&hex(prime), 16, &mut rng).unwrap(), "{prime}");
        }
        // Carmichael numbers 561, 1105, 41041, 825265, the strong pseudoprime 3215031751 to the bases 2, 3, 5, 7, small
        // composites, a semiprime of two Mersenne primes, 101 * 9901
        for composite in [
            "231",
            "451",
            "a051",
            "c97b1",
            "bfbc2c47",
            "9",
            "f",
            "19",
            "3ffffffffffffffdffffffe000000000000001",
            "f4241",
        ] {
            assert!(
                !miller_rabin(&hex(composite), 16, &mut rng).unwrap(),
                "{composite}"
            );
        }
    }

    /// A base of 1 is never drawn (appendix B.3.1 step 4.2 asks for `1 < b < w - 1`): a source that gives only 1
    /// can never test anything.
    #[test]
    fn the_base_is_above_one() {
        assert_eq!(
            miller_rabin(&hex("231"), 4, &mut One),
            Err(RsaKeyGenError::Exhausted)
        );
        assert_eq!(
            miller_rabin(&hex("10001"), 4, &mut One),
            Err(RsaKeyGenError::Exhausted)
        );
    }

    #[test]
    fn d_must_exceed_two_to_the_half_size() {
        let large = |d: &Uint, bits| d_is_large_enough(d.limbs(), bits).unwrap();
        let bound = Uint::one().shl(8).unwrap();
        assert!(!large(&bound, 16));
        assert!(!large(&bound.sub(&Uint::one()).unwrap(), 16));
        assert!(large(&bound.add(&Uint::one()).unwrap(), 16));
        let big = Uint::one().shl(1024).unwrap();
        assert!(!large(&big, 2048));
        assert!(large(&big.add(&Uint::one()).unwrap(), 2048));
        assert!(!large(&Uint::from_u64(3), 2048));
    }

    /// A second prime within `2^(nlen / 2 - 100)` of the first is refused (A.1.3 step 5.4), even though it is a
    /// prime in every other respect; the next candidate is taken.
    #[test]
    fn a_second_prime_close_to_the_first_is_refused() {
        let small = small_primes();
        let e = Uint::from_u64(65537);
        let p = random_prime(&mut Mix(7), 256, &e, 512, 5000, None, &small).unwrap();
        let mut near = None;
        for delta in (2u64..4000).step_by(2) {
            let cand = p.add(&Uint::from_u64(delta)).unwrap();
            if cand.bits() == 256
                && gcd(&cand.sub(&Uint::one()).unwrap(), &e).unwrap().is_one()
                && miller_rabin(&cand, 16, &mut Mix(3)).unwrap()
            {
                near = Some(cand);
                break;
            }
        }
        let near = near.expect("a prime within 4000 of p");
        let mut rng = First(Some(near.to_be_bytes_padded(32).unwrap()), Mix(11));
        let q = random_prime(&mut rng, 256, &e, 512, 5000, Some(&p), &small).unwrap();
        assert_ne!(q, near);
        let diff = if q >= p {
            q.sub(&p).unwrap()
        } else {
            p.sub(&q).unwrap()
        };
        assert!(diff > Uint::one().shl(512 / 2 - 100).unwrap());
    }

    /// The trial division spares a candidate that is itself a small prime: an 8-bit prime has to be found for a
    /// 16-bit key.
    #[test]
    fn a_small_prime_is_not_its_own_factor() {
        let small = small_primes();
        let p = random_prime(&mut Mix(5), 8, &Uint::from_u64(3), 16, 1000, None, &small).unwrap();
        assert!(p.bits() == 8 && p.is_odd());
        assert!(small.contains(&u32::from(p.to_be_bytes_padded(1).unwrap()[0])));
    }

    #[test]
    fn the_sieve_and_the_round_counts() {
        let small = small_primes();
        assert_eq!(small.len(), 303, "the primes below 2000");
        assert_eq!((small[0], small[1], small[302]), (2, 3, 1999));
        assert_eq!(
            (
                mr_rounds(512),
                mr_rounds(1023),
                mr_rounds(1024),
                mr_rounds(1535),
                mr_rounds(1536),
                mr_rounds(4096)
            ),
            (16, 16, 5, 5, 4, 4)
        );
    }

    /// Key generation and import hand no secret to a variable-time `Uint` operation. The only `mod_exp` (and with it
    /// `divrem`) of a generation is the public operation of the pair-wise check, imports have none, and the tally of
    /// every counted operation is the same for keys that took very different numbers of candidates.
    #[test]
    #[cfg_attr(miri, ignore = "generates RSA keys: too slow under Miri")]
    fn generation_and_import_run_no_variable_time_operation_on_a_secret() {
        use crate::bignum::vartime::{self, Op};
        // the control: the tally sees the operations
        let (seen, _) = vartime::of(|| {
            let m = Uint::from_u64(1009);
            let a = Uint::from_u64(5000).add(&m).unwrap();
            let _ = a.sub(&m).unwrap().mul(&m).unwrap().shr(1);
            let _ = Uint::from_u64(3).mod_exp(&a, &m).unwrap();
            let _ = Uint::from_u64(3).mod_inverse(&m).unwrap();
            let _ = Uint::from_be_bytes(&[1]).unwrap();
            (a > m, a == m)
        });
        for op in [
            Op::Divrem,
            Op::ModInverse,
            Op::ModExp,
            Op::Cmp,
            Op::Add,
            Op::Sub,
            Op::Mul,
            Op::Shr,
            Op::Eq,
            Op::Octet,
        ] {
            assert!(
                seen[op as usize] > 0,
                "operation {} is not counted",
                op as usize
            );
        }

        let mut tallies = Vec::new();
        let mut candidates = Vec::new();
        for seed in 1..6 {
            let mut rng = Counting(Mix(seed), 0);
            let (t, key) =
                vartime::of(|| RsaPrivateKey::generate(384, &[1, 0, 1], &mut rng).unwrap());
            assert_eq!(
                t[Op::ModExp as usize],
                1,
                "the public half of the pair check"
            );
            assert_eq!(t[Op::Divrem as usize], 1, "that exponentiation's base");
            assert_eq!(t[Op::ModInverse as usize], 0);
            // Every comparison of public values, counted, so that one more (of a secret) shows. `e < n` when the key
            // is built; in the pair check `probe < n`, the CRT path's `probe < n`, the public operation's range check and
            // `mod_exp`'s reduction check, then `== probe`. The FIPS build evaluates two more, of `e`.
            let fips = if cfg!(feature = "fips-mode") { 2 } else { 0 };
            assert_eq!(t[Op::Cmp as usize], 5 + fips, "comparisons in generation");
            assert_eq!(t[Op::Eq as usize], 1, "the pair check's probe");
            // the octets read from the random candidates, whose number follows the candidates
            let mut t = t;
            t[Op::Octet as usize] = 0;
            tallies.push(t);
            candidates.push(rng.1);

            let c = key.crt.as_ref().unwrap();
            let [n, e, d] =
                [&key.public.n, &key.public.e, key.d.as_ref().unwrap()].map(Uint::to_be_bytes);
            let [p, q, dp, dq, qi] = [&c.p, &c.q, &c.dp, &c.dq, &c.qinv].map(Uint::to_be_bytes);
            let (crt, _) = vartime::of(|| {
                RsaPrivateKey::from_crt_be_bytes(&e, &p, &q, &dp, &dq, &qi).unwrap()
            });
            let (full, _) = vartime::of(|| {
                RsaPrivateKey::from_components_be_bytes(&n, &e, &d, &p, &q, &dp, &dq, &qi).unwrap()
            });
            let (recovered, _) =
                vartime::of(|| RsaPrivateKey::from_be_bytes_with_factors(&n, &e, &d).unwrap());
            // `e < n` once for each public key built (factor recovery builds two), and `p q == n` where `n` is given
            for (what, t, less, equal) in [
                ("crt", crt, 1, 0),
                ("components", full, 1, 1),
                ("factors", recovered, 2, 1),
            ] {
                assert_eq!(t[Op::Cmp as usize], less, "{what}: comparisons");
                assert_eq!(t[Op::Eq as usize], equal, "{what}: equality tests");
                for op in [
                    Op::Divrem,
                    Op::ModInverse,
                    Op::ModExp,
                    Op::Add,
                    Op::Sub,
                    Op::Shr,
                ] {
                    assert_eq!(t[op as usize], 0, "{what}: operation {}", op as usize);
                }
                assert_eq!(t[Op::Mul as usize], 0, "{what}");
            }
        }
        candidates.dedup();
        assert!(
            candidates.len() > 1,
            "the seeds must differ in work: {candidates:?}"
        );
        for t in &tallies {
            assert_eq!(t, &tallies[0]);
        }
    }

    /// The keys a seed gives are those the variable-time code gave before the constant-time rewrite (the values were
    /// printed by that code). Each rejected candidate and base moves the random stream, so a test dropped from the
    /// candidate search changes them, and so does a change of which prime is `p`.
    #[test]
    #[cfg_attr(miri, ignore = "generates RSA keys: too slow under Miri")]
    fn a_seed_gives_the_same_key_as_before() {
        let expected = [
            (
                384,
                1,
                "d00cdfcedf76bd938f95aeb4143f74df84ccbeb61e3e19d9",
                "c1d6be5a1062014d31141cc6a3298402e2ea2316986410ed",
                "1bc6aed7f70554bcae7381b3d1335fbfda1837a65fcdf4d8dc03d8541d6ca9ce1b01f012c8b3b97b8cdd1c2fe7aca6f1",
            ),
            (
                384,
                2,
                "f93956da4d2390081c2765255a63e5401fccb7d43f42e197",
                "eee4bc08280a14db7aa0bf833fbfa85d4ec63cebc1b18c7b",
                "095de3d8d2bf4710f170968cdf197e0b8e70be8413712768b4930e7e31937ec4828daee80269bca4200298b0917d0a03",
            ),
            (
                384,
                3,
                "ed8901cf9607b8167a72cc7ff4c35ceae6f5a82d32c693d1",
                "e8408a0551d04b931583e283f3a25753092d64ee4ddb62ad",
                "192ecef6f0fe68afe534ee01d8e5cd9aa10393ef26d68924cbbb10938d3744f220332bcf66e7aa0a0489673fc47b5d61",
            ),
            (
                385,
                4,
                "01ba9fbf85bccfaa42e06b093d2a3d83964abe628861bad647",
                "cae7e1386f476cb9253809680e655f4ca13c11bad8676199",
                "869bb862f8c8ff01f4af6ef88143464c831180bdb39f48470265735884806ed955f870995a212347b1caf82a356986a1",
            ),
            (
                385,
                5,
                "019bcfc38680d8e57a5a4e78ee59676f1ef5bf0aafa2aea3eb",
                "eef5e12a15aadeb5ac8856127040caa64e5d96adfb934499",
                "ad8eaf97e238daa1b48affa007c2ae516a54bd34304936f5f4f731b6cbb24a2d69ff137ccfee3f809a50d2502386d8a1",
            ),
            (
                512,
                6,
                "e7a6e2af5b7dfd96737b83f1105038890b4df955ca15d5b73a7af4e9bc69a031",
                "e76d57cac9960989bdb605798143c4d0ac0b411804fba11dd30d82e5f1079953",
                "5ce50c5f7e84c90bdac4174e45450351d49f833da50356119c9f8a582932544186c848ed18897b1bc8ad93d42dc5a19c1aeac34992801e0c4844564164970651",
            ),
        ];
        for (bits, seed, p, q, d) in expected {
            let key = RsaPrivateKey::generate(bits, &[1, 0, 1], &mut Mix(seed)).unwrap();
            let c = key.crt.as_ref().unwrap();
            assert_eq!(
                (&c.p, &c.q, key.d.as_ref().unwrap()),
                (&hex(p), &hex(q), &hex(d)),
                "{bits} bits, seed {seed}"
            );
            assert!(c.p > c.q);
        }
    }

    /// `|p - q|` must be **above** the bound, whichever is larger.
    #[test]
    fn the_distance_of_the_primes_is_strictly_above_the_bound() {
        let far = |p: u64, q: u64| far_apart(&[p, 7], &[q, 7], &[1000, 0]) != 0;
        for (p, q) in [(5000, 4000), (4000, 5000)] {
            assert!(!far(p, q));
        }
        assert!(far(5001, 4000) && far(4000, 5001));
        assert!(!far(4999, 4000) && !far(4000, 4999) && !far(4000, 4000));
    }

    /// The bound is `2^(nlen / 2 - 100)`: a second prime between half of it and it from the first is refused, one
    /// between it and twice it is taken.
    #[test]
    #[cfg_attr(miri, ignore = "searches for primes: too slow under Miri")]
    fn the_second_prime_bound_is_the_power_of_two_of_the_standard() {
        let small = small_primes();
        let e = Uint::from_u64(65537);
        let p = random_prime(&mut Mix(7), 256, &e, 512, 5000, None, &small).unwrap();
        let bound = Uint::one().shl(512 / 2 - 100).unwrap();
        let half = Uint::one().shl(512 / 2 - 101).unwrap();
        // the first prime this generator would accept, `distance` or a little more away from `p`
        let prime_at = |distance: &Uint| {
            (2u64..8000)
                .step_by(2)
                .map(|delta| {
                    p.add(distance)
                        .unwrap()
                        .add(&Uint::from_u64(delta))
                        .unwrap()
                })
                .find(|c| {
                    c.bits() == 256
                        && gcd(&c.sub(&Uint::one()).unwrap(), &e).unwrap().is_one()
                        && miller_rabin(c, 16, &mut Mix(3)).unwrap()
                })
                .expect("a prime near the distance")
        };
        for (distance, taken) in [(&half, false), (&bound, true)] {
            let candidate = prime_at(distance);
            let mut rng = First(Some(candidate.to_be_bytes_padded(32).unwrap()), Mix(11));
            let q = random_prime(&mut rng, 256, &e, 512, 5000, Some(&p), &small).unwrap();
            assert_eq!(q == candidate, taken, "{distance:?}");
        }
    }

    /// A generated key that fails its pair-wise check is not handed out.
    #[test]
    #[cfg_attr(miri, ignore = "generates RSA keys: too slow under Miri")]
    fn a_key_that_fails_the_pair_check_is_not_released() {
        let key = || RsaPrivateKey::generate(384, &[1, 0, 1], &mut Mix(1)).unwrap();
        assert!(released(key()).is_ok());
        let mut broken = key();
        broken.crt = None;
        broken.d = Some(broken.d.unwrap().add(&Uint::from_u64(2)).unwrap());
        assert_eq!(broken.check_pair(), Ok(false));
        // in the FIPS mode the failure also latches the error state, which other tests of this process would see
        #[cfg(not(feature = "fips-mode"))]
        assert!(matches!(released(broken), Err(RsaKeyGenError::Exhausted)));
    }

    /// The upper bound of a Miller-Rabin base: `w - 2` is one, `w - 1` is not.
    #[test]
    fn the_base_is_below_w_minus_one() {
        for w in [hex("10001"), hex("7fffffffffffffffffffffffffffffff")] {
            let test = MillerRabin::new(&w).unwrap();
            let len = w.to_be_bytes().len();
            let base = |below: u64| {
                let b = w.sub(&Uint::from_u64(below)).unwrap();
                test.base(&b.to_be_bytes_padded(len).unwrap()).1 != 0
            };
            assert!(base(2));
            assert!(!base(1));
            assert!(!base(0));
        }
    }

    /// Primes whose `w - 1` has 64 and 65 factors of two, around the fixed 63 squarings: for a base that is not a square
    /// modulo `w`, `-1` appears only at the last squaring the standard makes.
    #[test]
    #[cfg_attr(miri, ignore = "searches for primes: too slow under Miri")]
    fn miller_rabin_makes_the_squarings_past_the_fixed_number() {
        for a in [63usize, 64, 65, 66] {
            let w = (0u64..4000)
                .map(|i| {
                    let m = Uint::from_u64(2 * i + 1);
                    m.shl(a).unwrap().add(&Uint::one()).unwrap()
                })
                .find(|w| w.is_probable_prime(12))
                .expect("a prime m 2^a + 1");
            let half = w.shr(1);
            let non_square = (2u64..200)
                .map(Uint::from_u64)
                .find(|b| !b.mod_exp(&half, &w).unwrap().is_one())
                .expect("a small non-square");
            let test = MillerRabin::new(&w).unwrap();
            let len = w.to_be_bytes().len();
            let (base, in_range) = test.base(&non_square.to_be_bytes_padded(len).unwrap());
            assert!(in_range != 0);
            assert!(test.passes(&base), "a = {a}");
        }
    }

    /// `reduce_small` divides a secret by multiplying: a `/` or `%` there would be a hardware division, whose time
    /// follows the operands, with the same result.
    #[test]
    fn the_small_reduction_has_no_division() {
        let source = include_str!("keygen.rs");
        let body = source
            .split_once("\nfn reduce_small(")
            .and_then(|(_, rest)| rest.split_once("\n}"))
            .expect("the function")
            .0;
        for line in body.lines().filter(|l| !l.trim_start().starts_with("//")) {
            assert!(!line.contains('/') && !line.contains('%'), "{line}");
        }
    }

    /// `Mix` that counts its fills: a measure of the number of candidates and bases.
    struct Counting(Mix, usize);
    impl Random for Counting {
        fn fill(&mut self, out: &mut [u8]) -> core::result::Result<(), RandomError> {
            self.1 += 1;
            self.0.fill(out)
        }
    }

    #[test]
    fn small_reduction_matches_the_remainder_at_the_edges() {
        for sp in (2u64..2000).chain([65521, u64::from(u32::MAX)]) {
            let m = u64::MAX / sp;
            let top = ((sp - 1) << 32) | u64::from(u32::MAX);
            for x in [
                0,
                1,
                sp - 1,
                sp,
                sp + 1,
                2 * sp - 1,
                top,
                top - 1,
                top / sp * sp,
            ] {
                assert_eq!(reduce_small(x, sp, m), x % sp, "{x} mod {sp}");
            }
        }
    }

    /// Trial division, `gcd(p - 1, e)`, `|p - q|` and the derivation of `d`, `dP`, `dQ` do the same for every candidate
    /// and pair of primes of one size, whatever factors they have.
    #[test]
    #[cfg_attr(miri, ignore = "generates RSA keys: too slow under Miri")]
    fn the_candidate_tests_and_the_exponents_perform_the_same_operations_for_every_secret() {
        use crate::mont::trace;
        let small = small_primes();
        let e = Uint::from_u64(65537);
        let primes: Vec<Uint> = (0..8)
            .map(|seed| random_prime(&mut Mix(seed), 192, &e, 384, 5000, None, &small).unwrap())
            .collect();
        // odd candidates of 192 bits: a factor 3, a factor 1999 only, no small factor (a prime), all ones
        let top = Uint::one().shl(191).unwrap();
        let multiple = |sp: u64| {
            let mut c = top.add(&Uint::one()).unwrap();
            while !c.rem(&Uint::from_u64(sp)).unwrap().is_zero() {
                c = c.add(&Uint::from_u64(2)).unwrap();
            }
            c
        };
        let ones = Uint::one().shl(192).unwrap().sub(&Uint::one()).unwrap();
        let candidates = [multiple(3), multiple(1999), primes[0].clone(), ones];
        let test = |c: &Uint| {
            let octets = c.to_be_bytes();
            trace::of(|| {
                let _ = has_small_factor(&octets, c.limbs(), &small);
                let _ = coprime_to_e(c.limbs(), &e);
                let _ = far_apart(c.limbs(), primes[1].limbs(), top.limbs());
            })
            .0
        };
        let reference = test(&candidates[0]);
        assert!(reference.0 > 303, "every prime is tried: {reference:?}");
        for c in &candidates {
            assert_eq!(test(c), reference, "{c:?}");
        }

        let derive = |p: &Uint, q: &Uint| {
            trace::of(|| {
                let x = exponents(&e, p.limbs(), q.limbs()).unwrap();
                let _ = d_is_large_enough(&x.d, 384).unwrap();
                let _ = coefficient(q.limbs(), p).unwrap();
            })
            .0
        };
        let mut reference = None;
        for pair in primes.chunks(2) {
            let (p, q) = if pair[0] > pair[1] {
                (&pair[0], &pair[1])
            } else {
                (&pair[1], &pair[0])
            };
            let t = derive(p, q);
            assert_eq!(*reference.get_or_insert(t), t, "{p:?} {q:?}");
        }
    }

    /// `exponents` is the definition computed with the variable-time operations, for public exponents from 3 to wider
    /// than the primes, and it refuses one that shares a factor with `lambda`.
    #[test]
    #[cfg_attr(miri, ignore = "generates RSA keys: too slow under Miri")]
    fn the_exponents_match_the_definition() {
        let small = small_primes();
        let wide = Uint::one()
            .shl(200)
            .unwrap()
            .add(&Uint::from_u64(0x1235))
            .unwrap();
        let es = [3u64, 5, 17, 65537, 0xffff_ffff_ffff_ffc5].map(Uint::from_u64);
        let mut found = 0;
        for (bits, seed) in [(8, 1), (16, 2), (64, 3), (65, 4), (128, 5), (192, 6)] {
            let three = Uint::from_u64(3);
            let mut rng = Mix(seed);
            let p = random_prime(&mut rng, bits, &three, 2 * bits, 5000, None, &small).unwrap();
            let q = random_prime(&mut rng, bits - 1, &three, 2 * bits, 5000, None, &small).unwrap();
            let p1 = p.sub(&Uint::one()).unwrap();
            let q1 = q.sub(&Uint::one()).unwrap();
            let g = gcd(&p1, &q1).unwrap();
            let lambda = p1.mul(&q1).unwrap().divrem(&g).unwrap().0;
            for e in es.iter().chain([&wide]) {
                let got = exponents(e, p.limbs(), q.limbs());
                let Ok(d) = e.mod_inverse(&lambda) else {
                    assert!(got.is_err());
                    continue;
                };
                let got = got.unwrap();
                assert_eq!(Uint::from_fixed(&got.d).unwrap(), d, "bits {bits} e {e:?}");
                assert_eq!(Uint::from_fixed(&got.dp).unwrap(), d.rem(&p1).unwrap());
                assert_eq!(Uint::from_fixed(&got.dq).unwrap(), d.rem(&q1).unwrap());
                found += 1;
            }
        }
        assert!(found > 20, "{found}");
    }
}
