//! Private keys from the Chinese-remainder components of RFC 8017 section 3.2, and the recovery of those components from
//! `(n, e, d)` (NIST SP 800-56B Rev. 2 appendix C.1).
//!
//! Importing a key checks its arithmetic, and recovers factors, on fixed-width limbs with the constant-time routines of
//! `bignum::ctlimb`: the values of `d`, `p`, `q`, `dP`, `dQ`, `qInv` reach no variable-time `Uint` division,
//! inversion, exponentiation or comparison. The widths are those of the integers as given (leading zeros removed), and
//! the checks end in one verdict. Primality of `p` and `q` is **not** tested here (it costs a
//! full key generation): a composite "prime"
//! makes the re-check of the private operation fail (in all but contrived cases), and a failed re-check releases nothing.

// RSA notation: `n`, `e`, `d`, `p`, `q` are the names of RFC 8017.
#![allow(clippy::many_single_char_names)]

use super::{CrtParts, RsaPrivateKey, RsaPublicKey};
use crate::bignum::Uint;
use crate::bignum::ctlimb::{self as limbs, Limbs};
use crate::error::{Error, Result};

const BAD: Error = Error::Invalid("rsa crt components are inconsistent");

/// The squarings factor recovery always makes (or as many as the modulus has bits, if fewer). Only when the power of
/// two in `d e - 1` exceeds it does the count follow the secret: see "Rare long counts" in `docs/notes/secret-flow.md`
/// for how rare that is (about `2^-59` for `e = 65537`, more for a longer `e`).
const FIXED_SQUARINGS: usize = 63;

/// `x - 1` for `x >= 1`, at the width of `x`.
fn minus_one(x: &[u64]) -> Limbs {
    let mut out = limbs::widen(x, x.len());
    limbs::sub(&mut out, &[1], u64::MAX);
    out
}

/// The mask of `e x = 1 (mod m)` for `m != 0`.
fn is_inverse(e: &[u64], x: &[u64], m: &[u64]) -> u64 {
    let (_, r) = limbs::divrem(&limbs::mul(e, x), m);
    limbs::eq(&r, &[1])
}

/// The mask of `d mod m = want`.
fn reduces_to(d: &[u64], m: &[u64], want: &[u64]) -> u64 {
    let (_, r) = limbs::divrem(d, m);
    limbs::eq(&r, want)
}

impl RsaPrivateKey {
    /// Build from `e` and the Chinese-remainder components, all big-endian: `n = p q` is computed. `dp` is `d mod (p -
    /// 1)`, `dq` is `d mod (q - 1)` and `qinv` is `q ^ -1 mod p` (the `exponent1`, `exponent2` and `coefficient` of a
    /// PKCS #1 `RSAPrivateKey`; this crate parses no ASN.1). A key built this way has no `d`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when `p` or `q` is even or below 3 or `p == q`, when `e * dp` is not 1 modulo `p - 1` (or `e *
    /// dq` modulo `q - 1`), when `q * qinv` is not 1 modulo `p`, or for a modulus or exponent [`RsaPublicKey::new`]
    /// refuses; [`Error::TooLong`] for oversized integers.
    pub fn from_crt_be_bytes(
        e: &[u8],
        p: &[u8],
        q: &[u8],
        dp: &[u8],
        dq: &[u8],
        qinv: &[u8],
    ) -> Result<Self> {
        let parts = CrtParts {
            p: Uint::from_be_bytes(p)?,
            q: Uint::from_be_bytes(q)?,
            dp: Uint::from_be_bytes(dp)?,
            dq: Uint::from_be_bytes(dq)?,
            qinv: Uint::from_be_bytes(qinv)?,
        };
        Self::from_parts(Uint::from_be_bytes(e)?, parts, None)
    }

    /// Build from everything a PKCS #1 `RSAPrivateKey` holds: `n`, `e`, `d` and the components. The components are
    /// checked against `n` and `d` as well as against each other, and the private operations use the components.
    ///
    /// # Errors
    ///
    /// As [`RsaPrivateKey::from_crt_be_bytes`]; also when `p q != n`, or `dp` or `dq` is not `d` reduced.
    #[allow(
        clippy::too_many_arguments,
        reason = "the eight fields of RSAPrivateKey"
    )]
    pub fn from_components_be_bytes(
        n: &[u8],
        e: &[u8],
        d: &[u8],
        p: &[u8],
        q: &[u8],
        dp: &[u8],
        dq: &[u8],
        qinv: &[u8],
    ) -> Result<Self> {
        let n = Uint::from_be_bytes(n)?;
        let d = Uint::from_be_bytes(d)?;
        let parts = CrtParts {
            p: Uint::from_be_bytes(p)?,
            q: Uint::from_be_bytes(q)?,
            dp: Uint::from_be_bytes(dp)?,
            dq: Uint::from_be_bytes(dq)?,
            qinv: Uint::from_be_bytes(qinv)?,
        };
        let key = Self::from_parts(Uint::from_be_bytes(e)?, parts, Some(d))?;
        if key.public.n != n {
            return Err(Error::Invalid("rsa modulus is not p times q"));
        }
        Ok(key)
    }

    /// Build from `(n, e, d)` and recover `p` and `q` (SP 800-56B Rev. 2 appendix C.1) so that the private operations
    /// take the Chinese-remainder path and its fault check. The "random" integer `g` of the recovery is the sequence
    /// 2, 3, 4, ... (they need not be secret, and the probability that a value reveals the factors is at least one half
    /// for a random `g`; for a modulus that is not a product of two primes, or an inconsistent `d`, none does).
    ///
    /// The arithmetic on `d` and the factors is constant time (module documentation). Which `g` reveals a factor, or
    /// that none does, shows in the time, as does a failure.
    ///
    /// # Errors
    ///
    /// As [`RsaPrivateKey::from_be_bytes`]; [`Error::Invalid`] ("prime factors not found") when no value of `g` reveals
    /// a factor.
    pub fn from_be_bytes_with_factors(n: &[u8], e: &[u8], d: &[u8]) -> Result<Self> {
        let key = Self::from_be_bytes(n, e, d)?;
        key.with_factors_recovered()
    }

    /// This key with `p` and `q` recovered from `(n, e, d)` and the private operations switched to them (the key must
    /// hold `d`).
    ///
    /// # Errors
    ///
    /// As [`RsaPrivateKey::from_be_bytes_with_factors`].
    pub fn with_factors_recovered(self) -> Result<Self> {
        let Some(d) = &self.d else {
            return Ok(self);
        };
        let n = &self.public.n;
        let width = n.limbs().len();
        // m = d e - 1 = 2^t r, with r odd (and zero only for `d = e = 1`)
        let mut m = limbs::mul(d.limbs(), self.public.e.limbs());
        let product_is_zero = limbs::is_zero(&m);
        limbs::sub(&mut m, &[1], u64::MAX);
        if (product_is_zero | limbs::is_zero(&m)) != 0 {
            return Err(BAD);
        }
        let bits = 64 * m.len();
        let t = limbs::trailing_zeros(&m);
        limbs::shr(&mut m, t, bits);
        let r = m;
        // public but for the rare case above
        let count = limbs::squaring_count(t, FIXED_SQUARINGS.min(n.bits()), bits);
        let one = limbs::small(1, width);
        for g in 2u64..102 {
            // `g` and `n` are public; `g >= n` only for a modulus of a few bits
            let (_, base) = limbs::divrem(&[g], n.limbs());
            let Some(walk) = Uint::square_root_walk(&base, &r, bits, t, count, n)? else {
                continue;
            };
            if walk.found == 0 {
                // `g^m` is not 1 and `g` is a unit: no `d` with `d e = 1` modulo the order of the group gives that (every
                // key that this function can return does), so the next 99 values of `g` cannot succeed either. Stopping
                // here is what bounds the cost of a hostile `(n, e, d)` to one exponentiation instead of a hundred.
                let unit = limbs::eq(&limbs::gcd(&[g], n.limbs()), &[1]);
                if (!walk.minus_one & unit) != 0 {
                    break;
                }
                continue;
            }
            let p = limbs::gcd(&minus_one(&walk.root), n.limbs());
            if limbs::eq(&p, &one) != 0 {
                continue;
            }
            let (q, _) = limbs::divrem(n.limbs(), &p);
            let mut larger = p;
            let mut smaller = limbs::widen(&q, width);
            let swap = limbs::lt(&larger, &smaller);
            limbs::cswap(&mut larger, &mut smaller, swap);
            let (p, q) = (Uint::from_fixed(&larger)?, Uint::from_fixed(&smaller)?);
            return Self::from_derived(self.public.e.clone(), n, d, p, q);
        }
        Err(Error::Invalid("prime factors not found"))
    }

    /// The components of `d` modulo the two primes, and the coefficient, then the key. `p` and `q` are odd (they divide
    /// an odd `n`).
    fn from_derived(e: Uint, n: &Uint, d: &Uint, p: Uint, q: Uint) -> Result<Self> {
        if p.bits() < 2 {
            return Err(Error::Invalid("modulus must exceed one"));
        }
        let (_, dp) = limbs::divrem(d.limbs(), &minus_one(p.limbs()));
        let (_, dq) = limbs::divrem(d.limbs(), &minus_one(q.limbs()));
        let (_, q_mod_p) = limbs::divrem(q.limbs(), p.limbs());
        let (qinv, invertible) = limbs::inverse_odd(&q_mod_p, p.limbs());
        if invertible == 0 {
            return Err(Error::Invalid("value is not invertible"));
        }
        let (dp, dq) = (Uint::from_fixed(&dp)?, Uint::from_fixed(&dq)?);
        let qinv = Uint::from_fixed(&qinv)?;
        let key = Self::from_parts(e, CrtParts { p, q, dp, dq, qinv }, Some(d.clone()))?;
        if key.public.n != *n {
            return Err(BAD);
        }
        Ok(key)
    }

    /// The checks of the module documentation, then the key.
    pub(super) fn from_parts(e: Uint, parts: CrtParts, d: Option<Uint>) -> Result<Self> {
        let CrtParts { p, q, dp, dq, qinv } = &parts;
        if !p.is_odd() || !q.is_odd() || p.bits() < 2 || q.bits() < 2 {
            return Err(BAD);
        }
        let (p, q, dp, dq, qinv) = (p.limbs(), q.limbs(), dp.limbs(), dq.limbs(), qinv.limbs());
        let p1 = minus_one(p);
        let q1 = minus_one(q);
        // every check is made and there is one verdict
        let mut ok = !limbs::eq(p, q);
        // `d e = 1` modulo `p - 1` and `q - 1`
        ok &= is_inverse(e.limbs(), dp, &p1) & is_inverse(e.limbs(), dq, &q1);
        ok &= limbs::lt(dp, p) & limbs::lt(dq, q) & !limbs::is_zero(dp) & !limbs::is_zero(dq);
        ok &= limbs::lt(qinv, p) & is_inverse(q, qinv, p);
        if let Some(d) = &d {
            ok &= reduces_to(d.limbs(), &p1, dp) & reduces_to(d.limbs(), &q1, dq);
            ok &= limbs::mask(u64::from(d.is_odd()));
        }
        if ok == 0 {
            return Err(BAD);
        }
        // the modulus is public
        let n = Uint::from_fixed(&limbs::mul(p, q))?;
        let public = RsaPublicKey::new(n, e)?;
        Ok(Self {
            public,
            d,
            crt: Some(parts),
        })
    }

    /// Whether the private operations use the Chinese-remainder components.
    #[must_use]
    pub const fn has_crt(&self) -> bool {
        self.crt.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mont::trace;
    use crate::random::{Random, RandomError};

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

    fn keys() -> alloc::vec::Vec<RsaPrivateKey> {
        (20..24)
            .map(|s| RsaPrivateKey::generate(384, &[1, 0, 1], &mut Mix(s)).unwrap())
            .collect()
    }

    /// The import checks do the same for every key of one size, and for every way a key can be wrong: each check is
    /// made whatever the others said.
    #[test]
    #[cfg_attr(miri, ignore = "generates RSA keys: too slow under Miri")]
    fn the_import_checks_perform_the_same_operations_for_every_key() {
        let keys = keys();
        let check = |parts: CrtParts, d: Uint| {
            let e = Uint::from_u64(65537);
            let (t, r) = trace::of(|| RsaPrivateKey::from_parts(e, parts, Some(d)));
            (t, r.is_ok())
        };
        let parts = |k: &RsaPrivateKey| (k.crt.clone().unwrap(), k.d.clone().unwrap());
        let mut reference = None;
        for k in &keys {
            let (c, d) = parts(k);
            let (t, ok) = check(c, d);
            assert!(ok);
            assert_eq!(*reference.get_or_insert(t), t);
        }
        let two = Uint::from_u64(2);
        let mut reference = None;
        for wrong in 0..5 {
            let (mut c, mut d) = parts(&keys[0]);
            match wrong {
                0 => c.dp = c.dp.add(&two).unwrap(),
                1 => c.dq = c.dq.sub(&two).unwrap(),
                2 => c.qinv = c.qinv.add(&Uint::one()).unwrap(),
                3 => d = d.add(&two).unwrap(),
                _ => c.q = c.p.clone(),
            }
            let (t, ok) = check(c, d);
            assert!(!ok, "{wrong}");
            assert_eq!(*reference.get_or_insert(t), t, "{wrong}");
        }
    }

    /// Each check of [`RsaPrivateKey::from_parts`] that the others do not imply refuses a key that passes all the
    /// others.
    #[test]
    #[cfg_attr(miri, ignore = "generates RSA keys: too slow under Miri")]
    fn every_import_check_refuses_on_its_own() {
        let key = &keys()[0];
        let good = key.crt.clone().unwrap();
        let d = key.d.clone().unwrap();
        let import = |parts: CrtParts, d: Option<Uint>| {
            RsaPrivateKey::from_parts(Uint::from_u64(65537), parts, d).is_ok()
        };
        let one = Uint::one();
        let p1 = good.p.sub(&one).unwrap();
        let q1 = good.q.sub(&one).unwrap();
        assert!(import(good.clone(), Some(d.clone())));
        assert!(import(good.clone(), None));
        let with = |change: &dyn Fn(&mut CrtParts)| {
            let mut c = good.clone();
            change(&mut c);
            c
        };
        let cases = [
            // the right residues, not reduced
            (
                "dp < p",
                with(&|c| c.dp = c.dp.add(&p1).unwrap().add(&p1).unwrap()),
            ),
            (
                "dq < q",
                with(&|c| c.dq = c.dq.add(&q1).unwrap().add(&q1).unwrap()),
            ),
            ("qinv < p", with(&|c| c.qinv = c.qinv.add(&c.p).unwrap())),
            // reduced, but not the inverses
            ("e dp = 1", with(&|c| c.dp = c.dp.sub(&one).unwrap())),
            ("e dq = 1", with(&|c| c.dq = c.dq.sub(&one).unwrap())),
            ("q qinv = 1", with(&|c| c.qinv = c.qinv.sub(&one).unwrap())),
        ];
        for (what, parts) in cases {
            assert!(!import(parts, None), "{what}");
        }
        // an odd `d` that is right modulo one of `p - 1`, `q - 1` only
        for (what, step) in [("d mod (p - 1) = dp", &q1), ("d mod (q - 1) = dq", &p1)] {
            let wrong = d.add(step).unwrap();
            assert!(wrong.is_odd());
            assert!(!import(good.clone(), Some(wrong)), "{what}");
        }
    }

    /// Factor recovery hands out the larger prime as `p`, whichever of the two the gcd found.
    #[test]
    #[cfg_attr(miri, ignore = "generates RSA keys: too slow under Miri")]
    fn recovered_factors_are_in_order() {
        for seed in 20..28 {
            let mut key = RsaPrivateKey::generate(384, &[1, 0, 1], &mut Mix(seed)).unwrap();
            let want = key.crt.take().unwrap();
            let got = key.with_factors_recovered().unwrap().crt.unwrap();
            assert_eq!((got.p, got.q), (want.p, want.q), "seed {seed}");
        }
    }

    /// The components derived from recovered factors. (Which `g` recovers them is allowed to show.)
    #[test]
    #[cfg_attr(miri, ignore = "generates RSA keys: too slow under Miri")]
    fn deriving_the_components_performs_the_same_operations_for_every_key() {
        let mut reference = None;
        for k in &keys() {
            let c = k.crt.clone().unwrap();
            let d = k.d.clone().unwrap();
            let (t, r) = trace::of(|| {
                RsaPrivateKey::from_derived(k.public.e.clone(), &k.public.n, &d, c.p, c.q)
            });
            assert!(r.is_ok());
            assert_eq!(*reference.get_or_insert(t), t);
        }
    }
}
