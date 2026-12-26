//! Constant-time arithmetic on fixed-width little-endian limb buffers, for the secret values of RSA key generation and
//! private-key import (`rsa::keygen`, `rsa::crt_key`).
//!
//! # The discipline
//!
//! A buffer's **width** is public; its value is not. Every routine's loop counts, memory addresses and branches depend
//! on widths (and on arguments documented as public) only. Conditions on values are all-ones or all-zero masks behind
//! [`core::hint::black_box`], and every temporary is in a [`Secret`] guard. As everywhere in this crate, this is a
//! property of the source: the compiler is free to undo it, and the `u128` multiply is not guaranteed constant time on
//! every target (`docs/notes/secret-flow.md`).
//!
//! A caller that turns a mask into a `bool` and branches on it does so for a verdict that is public by nature
//! (a candidate was rejected, an import failed).

use super::{LIMB_BITS, Mont, Secret, Uint, hi, lo, vec};
use crate::error::{Error, Result};
use alloc::vec::Vec;

/// A secret number: little-endian limbs of a public width, wiped on drop.
pub(crate) type Limbs = Secret<Vec<u64>>;

/// Records one operation for the unit tests that compare what different secrets make the code do.
#[cfg(test)]
fn event(op: u8) {
    crate::mont::trace::event(op);
}

#[cfg(not(test))]
#[inline]
const fn event(_: u8) {}

/// All ones for `bit == 1`, zero for `bit == 0`.
#[inline]
pub(crate) fn mask(bit: u64) -> u64 {
    core::hint::black_box(bit.wrapping_neg())
}

/// A zero of `len` limbs.
pub(crate) fn zeros(len: usize) -> Limbs {
    Secret::new(vec![0u64; len])
}

/// `x` zero-extended (or cut: the callers never cut a set limb) to `len` limbs.
pub(crate) fn widen(x: &[u64], len: usize) -> Limbs {
    let mut out = zeros(len);
    let n = x.len().min(len);
    out[..n].copy_from_slice(&x[..n]);
    out
}

/// The small value `v` at `len >= 1` limbs.
pub(crate) fn small(v: u64, len: usize) -> Limbs {
    widen(&[v], len)
}

/// Big-endian octets as `len` limbs (`octets.len() <= 8 * len`), leading zeros and all: no trimming.
pub(crate) fn from_be(octets: &[u8], len: usize) -> Limbs {
    let mut out = zeros(len);
    for (i, byte) in octets.iter().rev().enumerate() {
        out[i / 8] |= u64::from(*byte) << (8 * (i % 8));
    }
    out
}

fn limb(x: &[u64], i: usize) -> u64 {
    x.get(i).copied().unwrap_or(0)
}

/// `a += b & m` (`b` zero-extended to the width of `a`); the carry out, 0 or 1.
pub(crate) fn add(a: &mut [u64], b: &[u64], m: u64) -> u64 {
    event(20);
    let mut carry = 0u64;
    for (i, x) in a.iter_mut().enumerate() {
        let v = u128::from(*x) + u128::from(limb(b, i) & m) + u128::from(carry);
        *x = lo(v);
        carry = hi(v);
    }
    carry
}

/// `a -= b & m` (`b` zero-extended to the width of `a`); the borrow out, 0 or 1.
pub(crate) fn sub(a: &mut [u64], b: &[u64], m: u64) -> u64 {
    event(21);
    let mut borrow = 0u64;
    for (i, x) in a.iter_mut().enumerate() {
        let (d1, b1) = x.overflowing_sub(limb(b, i) & m);
        let (d2, b2) = d1.overflowing_sub(borrow);
        *x = d2;
        borrow = u64::from(b1 | b2);
    }
    borrow
}

/// The mask of `a < b`, for any two widths: the borrow of `a - b`.
pub(crate) fn lt(a: &[u64], b: &[u64]) -> u64 {
    event(22);
    let mut borrow = 0u64;
    for i in 0..a.len().max(b.len()) {
        let (d1, b1) = limb(a, i).overflowing_sub(limb(b, i));
        let (_, b2) = d1.overflowing_sub(borrow);
        borrow = u64::from(b1 | b2);
    }
    mask(borrow)
}

/// The squarings to make when `needed` (secret) of them count: `fixed` (public), and `needed` itself only beyond that,
/// which shows it. `needed` is at most `cap`, a public bound.
pub(crate) fn squaring_count(needed: u64, fixed: usize, cap: usize) -> usize {
    if needed > fixed as u64 {
        usize::try_from(needed).unwrap_or(cap)
    } else {
        fixed
    }
}

/// The mask of `x == 0`.
fn is_zero_word(x: u64) -> u64 {
    mask(((x | x.wrapping_neg()) >> 63) ^ 1)
}

/// The mask of `a == b`, for any two widths.
pub(crate) fn eq(a: &[u64], b: &[u64]) -> u64 {
    event(23);
    let diff = (0..a.len().max(b.len())).fold(0, |acc, i| acc | (limb(a, i) ^ limb(b, i)));
    is_zero_word(diff)
}

/// The mask of `a == 0`.
pub(crate) fn is_zero(a: &[u64]) -> u64 {
    eq(a, &[])
}

/// `out = src` where `m` is all ones (equal widths).
pub(crate) fn select(out: &mut [u64], src: &[u64], m: u64) {
    event(24);
    debug_assert_eq!(out.len(), src.len());
    for (o, &s) in out.iter_mut().zip(src) {
        *o = (s & m) | (*o & !m);
    }
}

/// Exchanges `a` and `b` where `m` is all ones (equal widths).
pub(crate) fn cswap(a: &mut [u64], b: &mut [u64], m: u64) {
    event(25);
    debug_assert_eq!(a.len(), b.len());
    for (x, y) in a.iter_mut().zip(b) {
        let t = (*x ^ *y) & m;
        *x ^= t;
        *y ^= t;
    }
}

/// `a >>= 1`, with `top` (0 or 1) as the new top bit.
fn shr1(a: &mut [u64], top: u64) {
    event(26);
    let mut carry = top;
    for x in a.iter_mut().rev() {
        let next = *x & 1;
        *x = (*x >> 1) | (carry << 63);
        carry = next;
    }
}

/// `a >>= n` for a **secret** `n <= max` (`max` public): one masked pass for every bit of `max`.
pub(crate) fn shr(a: &mut [u64], n: u64, max: usize) {
    let mut tmp = zeros(a.len());
    for s in 0..usize::BITS - max.leading_zeros() {
        let by = 1usize << s;
        let (words, bits) = (by / LIMB_BITS, by % LIMB_BITS);
        for i in 0..a.len() {
            let low = limb(a, i + words);
            tmp[i] = if bits == 0 {
                low
            } else {
                (low >> bits) | (limb(a, i + words + 1) << (LIMB_BITS - bits))
            };
        }
        select(a, &tmp, mask((n >> s) & 1));
    }
}

/// `a <<= n` (bits past the width are dropped) for a **secret** `n <= max`, as [`shr`].
fn shl(a: &mut [u64], n: u64, max: usize) {
    let mut tmp = zeros(a.len());
    for s in 0..usize::BITS - max.leading_zeros() {
        let by = 1usize << s;
        let (words, bits) = (by / LIMB_BITS, by % LIMB_BITS);
        for i in 0..a.len() {
            let high = if i >= words { a[i - words] } else { 0 };
            let below = if i > words { a[i - words - 1] } else { 0 };
            tmp[i] = if bits == 0 {
                high
            } else {
                (high << bits) | (below >> (LIMB_BITS - bits))
            };
        }
        select(a, &tmp, mask((n >> s) & 1));
    }
}

/// The number of trailing zero bits of `a` (all of them for zero), by one pass over every bit.
pub(crate) fn trailing_zeros(a: &[u64]) -> u64 {
    event(27);
    let (mut seen, mut count) = (0u64, 0u64);
    for &x in a {
        for i in 0..LIMB_BITS {
            seen |= (x >> i) & 1;
            count += seen ^ 1;
        }
    }
    core::hint::black_box(count)
}

/// `a * b`, on `a.len() + b.len()` limbs.
pub(crate) fn mul(a: &[u64], b: &[u64]) -> Limbs {
    event(28);
    let mut out = zeros(a.len() + b.len());
    for (i, &x) in a.iter().enumerate() {
        let mut carry = 0u64;
        for (j, &y) in b.iter().enumerate() {
            let t = u128::from(out[i + j]) + u128::from(x) * u128::from(y) + u128::from(carry);
            out[i + j] = lo(t);
            carry = hi(t);
        }
        out[i + b.len()] = carry;
    }
    out
}

/// `(u / d, u mod d)` for `d != 0` (the caller's duty; the result for zero is meaningless), by shift and subtract: one
/// shift, one subtraction and one masked select for **every** bit of the width of `u`. The quotient has the width of
/// `u`, the remainder that of `d`.
#[allow(clippy::many_single_char_names)] // long division notation
pub(crate) fn divrem(u: &[u64], d: &[u64]) -> (Limbs, Limbs) {
    let mut q = zeros(u.len());
    let mut r = zeros(d.len() + 1);
    let mut t = zeros(d.len() + 1);
    for i in (0..u.len() * LIMB_BITS).rev() {
        // r = 2 r + bit, which stays below 2 d
        let mut carry = (u[i / LIMB_BITS] >> (i % LIMB_BITS)) & 1;
        for x in r.iter_mut() {
            let next = *x >> 63;
            *x = (*x << 1) | carry;
            carry = next;
        }
        t.copy_from_slice(&r);
        let borrow = sub(&mut t, d, u64::MAX);
        select(&mut r, &t, mask(borrow ^ 1));
        q[i / LIMB_BITS] |= (borrow ^ 1) << (i % LIMB_BITS);
    }
    let r = widen(&r, d.len());
    (q, r)
}

/// `gcd(a, b)` by the binary algorithm with a fixed number of masked steps (twice the bits of the wider operand, and
/// one). `gcd(0, b) = b`.
pub(crate) fn gcd(a: &[u64], b: &[u64]) -> Limbs {
    let len = a.len().max(b.len());
    let (mut a, mut b) = (widen(a, len), widen(b, len));
    let mut tmp = zeros(len);
    let mut twos = 0u64;
    let steps = 2 * len * LIMB_BITS + 1;
    for _ in 0..steps {
        let (a_odd, b_odd) = (limb(&a, 0) & 1, limb(&b, 0) & 1);
        let both_odd = mask(a_odd & b_odd);
        // both odd: make `a` the larger and subtract, leaving `a` even and `b` odd
        let swap = both_odd & lt(&a, &b);
        cswap(&mut a, &mut b, swap);
        sub(&mut a, &b, both_odd);
        let (a_even, b_even) = ((limb(&a, 0) & 1) ^ 1, (limb(&b, 0) & 1) ^ 1);
        // both even: a factor of two of the result
        twos += a_even & b_even;
        tmp.copy_from_slice(&a);
        shr1(&mut tmp, 0);
        select(&mut a, &tmp, mask(a_even));
        tmp.copy_from_slice(&b);
        shr1(&mut tmp, 0);
        select(&mut b, &tmp, mask(b_even));
    }
    // one of the two is zero now
    for (x, &y) in a.iter_mut().zip(b.iter()) {
        *x |= y;
    }
    shl(&mut a, twos, steps);
    a
}

/// The inverse of `a` modulo the **odd** `m > 1` (`a` of any value of at most the width of `m`), by the binary extended
/// algorithm with a fixed number of masked steps (twice the bits of the width). The second value is the mask of "there
/// is an inverse"; the first means nothing when it is zero.
pub(crate) fn inverse_odd(a: &[u64], m: &[u64]) -> (Limbs, u64) {
    let len = m.len();
    let mut u = widen(a, len);
    let mut v = widen(m, len);
    let mut x1 = small(1, len);
    let mut x2 = zeros(len);
    let mut tmp = zeros(len);
    // invariants: `u = x1 a` and `v = x2 a (mod m)`, `v` odd
    for _ in 0..2 * len * LIMB_BITS {
        let odd = mask(limb(&u, 0) & 1);
        let swap = odd & lt(&u, &v);
        cswap(&mut u, &mut v, swap);
        cswap(&mut x1, &mut x2, swap);
        sub(&mut u, &v, odd);
        let borrow = sub(&mut x1, &x2, odd);
        add(&mut x1, m, mask(borrow));
        shr1(&mut u, 0);
        // x1 / 2 (mod m)
        tmp.copy_from_slice(&x1);
        let carry = add(&mut tmp, m, mask(limb(&x1, 0) & 1));
        shr1(&mut tmp, carry);
        x1.copy_from_slice(&tmp);
    }
    let ok = eq(&v, &[1]);
    (x2, ok)
}

impl Uint {
    /// The limbs, little endian and trimmed: their number (the width of the value) is what this module treats as
    /// public.
    pub(crate) fn limbs(&self) -> &[u64] {
        &self.limbs
    }

    /// A [`Uint`] of the value of `limbs`. Trimming branches on the number of leading zero limbs
    /// (`docs/notes/secret-flow.md`).
    pub(crate) fn from_fixed(limbs: &[u64]) -> Result<Self> {
        Self::from_limbs(limbs.to_vec())
    }

    /// `base ^ exp mod m` in fixed width for an odd modulus `m > 1` (which may be secret), a base already below `m` and
    /// a **secret** exponent of at most `bits` bits, where `bits` is public and may exceed the width of `m`. The result
    /// has the width of `m`.
    pub(crate) fn pow_fixed(base: &[u64], exp: &[u64], bits: usize, m: &Self) -> Result<Limbs> {
        if bits == 0 || exp.len() * LIMB_BITS < bits.next_multiple_of(super::WINDOW) {
            return Err(Error::Invalid("exponent width"));
        }
        let mont = Mont::new(m)?;
        let mut scratch = zeros(3 * mont.k + 2);
        let base = Secret::new(mont.to_mont_limbs(&widen(base, mont.k), &mut scratch));
        let acc = Self::ladder(&mont, &base, exp, bits, &mut scratch);
        Ok(Secret::new(mont.finish_fixed(&acc, &mut scratch)))
    }
}

/// What [`Uint::square_root_walk`] found, as masks.
pub(crate) struct Walk {
    /// The last value before a square equal to 1: a square root of 1 other than `1` and `-1` when `found`.
    pub(crate) root: Limbs,
    /// A square was 1.
    pub(crate) found: u64,
    /// A square was `-1`.
    pub(crate) minus_one: u64,
}

impl Uint {
    /// The inner loop of factor recovery (SP 800-56B Rev. 2 appendix C.1) for one `g`: `y = base ^ r mod n`, then up
    /// to `t` squarings until one gives 1 or -1. `n` is odd and public, `base` below `n`; `r` (of at most `bits` bits, a
    /// public bound) and `t` are **secret**. `squarings` squarings are made whatever they give (`squarings >= t`, the
    /// caller's duty), the ones that do not count masked off. `None` when `y` is 1 or -1 already.
    #[allow(clippy::many_single_char_names)] // the notation of SP 800-56B C.1
    pub(crate) fn square_root_walk(
        base: &[u64],
        r: &[u64],
        bits: usize,
        t: u64,
        squarings: usize,
        n: &Self,
    ) -> Result<Option<Walk>> {
        if r.len() * LIMB_BITS < bits.next_multiple_of(super::WINDOW) {
            return Err(Error::Invalid("exponent width"));
        }
        let mont = Mont::new(n)?;
        let k = mont.k;
        let mut scratch = zeros(3 * k + 2);
        let base = Secret::new(mont.to_mont_limbs(&widen(base, k), &mut scratch));
        let mut y = Uint::ladder(&mont, &base, r, bits, &mut scratch);
        let mut minus_one = widen(&mont.n, k);
        sub(&mut minus_one, &mont.one, u64::MAX);
        if (eq(&y, &mont.one) | eq(&y, &minus_one)) != 0 {
            return Ok(None);
        }
        let (mut found, mut saw_minus_one, mut done) = (0u64, 0u64, 0u64);
        let mut x = zeros(k);
        for j in 0..squarings as u64 {
            mont.sqr(&y, &mut x, &mut scratch);
            let active = lt(&[j], &[t]) & !done;
            let is_one = eq(&x, &mont.one);
            let is_minus_one = eq(&x, &minus_one);
            found |= active & is_one;
            saw_minus_one |= active & is_minus_one;
            done |= active & (is_one | is_minus_one);
            // `y` stops before the square that is 1 or -1
            select(&mut y, &x, active & !done);
        }
        Ok(Some(Walk {
            root: Secret::new(mont.finish_fixed(&y, &mut scratch)),
            found,
            minus_one: saw_minus_one,
        }))
    }
}

/// The squarings a Miller-Rabin round always makes (or `bits - 1`, if that is fewer): a candidate `w` whose `w - 1` has
/// a larger power of two than this has probability about `2^-63`, and only then does the count follow the candidate.
const FIXED_SQUARINGS: usize = 63;

/// The Miller-Rabin test of FIPS 186-5 appendix B.3.1 for one **secret** odd candidate `w` of a public bit length: the
/// values every round needs, in the Montgomery domain of `w`.
pub(crate) struct MillerRabin {
    mont: Mont,
    /// `w - 1 = 2^a m` with `m` odd; `a` and `m` are secret.
    a: u64,
    m: Limbs,
    w_minus_1: Limbs,
    /// `-1` in the Montgomery domain.
    minus_one: Limbs,
    bits: usize,
}

impl MillerRabin {
    /// The setup for the odd `w >= 3`.
    pub(crate) fn new(w: &Uint) -> Result<Self> {
        let mont = Mont::new(w)?;
        let bits = w.bits();
        let mut w_minus_1 = widen(w.limbs(), mont.k);
        w_minus_1[0] &= !1;
        let a = trailing_zeros(&w_minus_1);
        let mut m = widen(&w_minus_1, mont.k);
        shr(&mut m, a, bits);
        let mut minus_one = widen(&mont.n, mont.k);
        sub(&mut minus_one, &mont.one, u64::MAX);
        Ok(Self {
            mont,
            a,
            m,
            w_minus_1,
            minus_one,
            bits,
        })
    }

    /// The base of a round from `ceil(bits / 8)` random octets whose bits above `bits` are clear, with the mask of
    /// `1 < b < w - 1` (step 4.2).
    pub(crate) fn base(&self, octets: &[u8]) -> (Limbs, u64) {
        let b = from_be(octets, self.mont.k);
        let ok = lt(&[1], &b) & lt(&b, &self.w_minus_1);
        (b, ok)
    }

    /// One round with a base below `w`: `false` when the base proves `w` composite (a public verdict: the candidate is
    /// thrown away). The exponentiation walks `bits` exponent bits, and the squarings are a fixed number, masked.
    pub(crate) fn passes(&self, base: &[u64]) -> bool {
        let mont = &self.mont;
        let k = mont.k;
        let mut scratch = zeros(3 * k + 2);
        let base = Secret::new(mont.to_mont_limbs(base, &mut scratch));
        let mut z = Uint::ladder(mont, &base, &self.m, self.bits, &mut scratch);
        let mut passed = eq(&z, &mont.one) | eq(&z, &self.minus_one);
        let mut tmp = zeros(k);
        let fixed = FIXED_SQUARINGS.min(self.bits - 1);
        // the squarings for `j < a`: public except for a probability of about 2^-64
        let count = squaring_count(self.a - 1, fixed, self.bits);
        for j in 1..=count as u64 {
            mont.sqr(&z, &mut tmp, &mut scratch);
            core::mem::swap(&mut z, &mut tmp);
            // `j < a`: this squaring is one the standard makes
            let wanted = lt(&[j], &[self.a]);
            passed |= wanted & eq(&z, &self.minus_one);
        }
        passed != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mont::trace;

    /// `SplitMix64`; the extreme limbs reach the carry and borrow chains.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        fn below(&mut self, n: usize) -> usize {
            usize::try_from(self.next() % n as u64).unwrap()
        }

        /// A number of at most `len` limbs, often with a short or extreme value or a run of trailing zeros.
        fn number(&mut self, len: usize) -> Uint {
            let shape = self.below(5);
            let v: Vec<u64> = (0..len)
                .map(|_| {
                    let r = self.next();
                    let edge = [0, 1, 2, u64::MAX, u64::MAX - 1, 1 << 63, (1 << 63) - 1, r];
                    match shape {
                        1 => edge[self.below(8)],
                        2 => edge[self.below(7)],
                        _ => r,
                    }
                })
                .collect();
            let x = Uint::from_limbs(v).unwrap();
            match shape {
                3 => x.shr(self.below(64 * len + 1)),
                4 => {
                    let s = self.below(64 * len);
                    x.shr(s).shl(s).unwrap()
                }
                _ => x,
            }
        }
    }

    fn u(limbs: &[u64]) -> Uint {
        Uint::from_fixed(limbs).unwrap()
    }

    /// The variable-time Euclid the binary gcd replaced.
    fn euclid(a: &Uint, b: &Uint) -> Uint {
        let (mut a, mut b) = (a.clone(), b.clone());
        while !b.is_zero() {
            let r = a.divrem_bit_serial(&b).unwrap().1;
            a = b;
            b = r;
        }
        a
    }

    fn rounds() -> usize {
        if cfg!(miri) { 4 } else { 3000 }
    }

    /// Operands of random widths, padded with extra zero limbs, plus the pairs that are special: zero, one, equal.
    fn pairs(rng: &mut Rng) -> Vec<(Uint, Uint)> {
        let special = [Uint::zero(), Uint::one(), Uint::from_u64(2), rng.number(3)];
        let mut out = Vec::new();
        for a in &special {
            for b in &special {
                out.push((a.clone(), b.clone()));
            }
        }
        for _ in 0..rounds() {
            let (al, bl) = (1 + rng.below(6), 1 + rng.below(6));
            let (a, b) = (rng.number(al), rng.number(bl));
            out.push((a.clone(), a.clone()));
            let common = rng.number(2);
            out.push((a.mul(&common).unwrap(), b.mul(&common).unwrap()));
            out.push((a, b));
        }
        out
    }

    #[test]
    fn compare_add_sub_and_mul_agree_with_uint() {
        let mut rng = Rng(1);
        for (a, b) in pairs(&mut rng) {
            let len = a.limbs().len().max(b.limbs().len()) + 1;
            let (x, y) = (widen(a.limbs(), len), widen(b.limbs(), len));
            assert_eq!(lt(&x, &y) == u64::MAX, a < b);
            assert_eq!(lt(a.limbs(), b.limbs()) == u64::MAX, a < b);
            assert_eq!(eq(a.limbs(), &y) == u64::MAX, a == b);
            assert_eq!(is_zero(&x) == u64::MAX, a.is_zero());
            let mut s = widen(&x, len);
            assert_eq!(add(&mut s, &y, u64::MAX), 0);
            assert_eq!(u(&s), a.add(&b).unwrap());
            let mut d = widen(&x, len);
            assert_eq!(sub(&mut d, b.limbs(), u64::MAX) == 1, a < b);
            if a >= b {
                assert_eq!(u(&d), a.sub(&b).unwrap());
            }
            let mut same = widen(&x, len);
            add(&mut same, &y, 0);
            sub(&mut same, &y, 0);
            assert_eq!(u(&same), a);
            assert_eq!(u(&mul(&x, &y)), a.mul(&b).unwrap());
        }
    }

    #[test]
    fn secret_shifts_and_trailing_zeros_agree_with_uint() {
        let mut rng = Rng(2);
        for _ in 0..rounds() {
            let len = 1 + rng.below(5);
            let a = rng.number(len);
            let n = rng.below(64 * len + 1);
            let mut x = widen(a.limbs(), len);
            shr(&mut x, n as u64, 64 * len);
            assert_eq!(u(&x), a.shr(n), "{a:?} >> {n}");
            let mut x = widen(a.limbs(), len);
            shl(&mut x, n as u64, 64 * len);
            let mut want = widen(a.shl(n).unwrap().limbs(), len);
            assert_eq!(u(&x), u(&want), "{a:?} << {n}");
            want[0] = 0;
            let tz = (0..64 * len).take_while(|&i| !a.bit(i)).count();
            assert_eq!(trailing_zeros(&widen(a.limbs(), len)), tz as u64);
        }
    }

    /// Against the bit-serial division, over operands of every relation of widths, the divisor wider than the dividend
    /// among them.
    #[test]
    #[cfg_attr(
        miri,
        ignore = "bit-level loops over many operands: too slow under Miri"
    )]
    fn division_agrees_with_the_bit_serial_reference() {
        let mut rng = Rng(3);
        for (a, b) in pairs(&mut rng) {
            if b.is_zero() {
                continue;
            }
            for pad in [0, 2] {
                let x = widen(a.limbs(), a.limbs().len() + pad);
                let y = widen(b.limbs(), b.limbs().len() + pad);
                let (q, r) = divrem(&x, &y);
                let (wq, wr) = a.divrem_bit_serial(&b).unwrap();
                assert_eq!((u(&q), u(&r)), (wq, wr), "{:x?} / {:x?}", a.limbs, b.limbs);
                assert_eq!((q.len(), r.len()), (x.len(), y.len()));
            }
        }
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "bit-level loops over many operands: too slow under Miri"
    )]
    fn gcd_agrees_with_euclid() {
        let mut rng = Rng(4);
        for (a, b) in pairs(&mut rng) {
            assert_eq!(
                u(&gcd(a.limbs(), b.limbs())),
                euclid(&a, &b),
                "gcd({:x?}, {:x?})",
                a.limbs,
                b.limbs
            );
        }
        // the largest power of two in both, and a zero operand of a non-zero width
        let big = Uint::one().shl(191).unwrap();
        assert_eq!(u(&gcd(big.limbs(), big.limbs())), big);
        assert_eq!(u(&gcd(&[0, 0, 0], big.limbs())), big);
        assert_eq!(u(&gcd(&[0, 0], &[0])), Uint::zero());
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "bit-level loops over many operands: too slow under Miri"
    )]
    fn inverse_agrees_with_the_extended_euclid() {
        let mut rng = Rng(5);
        let mut found = 0;
        let mut none = 0;
        for (a, mut m) in pairs(&mut rng) {
            if !m.is_odd() {
                m = m.add(&Uint::one()).unwrap();
            }
            if m.bits() < 2 {
                continue;
            }
            let a = a.divrem_bit_serial(&m).unwrap().1;
            let (x, ok) = inverse_odd(a.limbs(), m.limbs());
            if let Ok(want) = a.mod_inverse_bit_serial(&m) {
                assert_eq!((ok, u(&x)), (u64::MAX, want), "{:x?} mod {:x?}", a, m.limbs);
                found += 1;
            } else {
                assert_eq!(ok, 0, "{:x?} mod {:x?}", a.limbs, m.limbs);
                none += 1;
            }
        }
        assert!(found > 0 && none > 0, "{found} {none}");
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "bit-level loops over many operands: too slow under Miri"
    )]
    fn pow_fixed_takes_an_exponent_wider_than_the_modulus() {
        let mut rng = Rng(6);
        for _ in 0..=rounds() / 30 {
            let mut m = rng.number(3);
            if !m.is_odd() {
                m = m.add(&Uint::one()).unwrap();
            }
            if m.bits() < 2 {
                continue;
            }
            let b = rng.number(3).divrem_bit_serial(&m).unwrap().1;
            let e = rng.number(6);
            let got = Uint::pow_fixed(b.limbs(), &widen(e.limbs(), 6), 6 * 64, &m).unwrap();
            assert_eq!(u(&got), b.mod_exp(&e, &m).unwrap());
        }
    }

    /// Miller-Rabin against the public-number test, over every odd candidate and base of a small range (every 2-adic
    /// valuation up to 9) and primes and composites with a large one.
    #[test]
    #[cfg_attr(miri, ignore = "many exponentiations: too slow under Miri")]
    fn miller_rabin_rounds_agree_with_the_public_test() {
        let check = |w: &Uint, b: &Uint| {
            let mr = MillerRabin::new(w).unwrap();
            let setup = w.mr_setup();
            // `mr_setup` settles small numbers by trial division: the definition for those
            let want = setup.map_or_else(
                || {
                    let w1 = w.sub(&Uint::one()).unwrap();
                    let a = (0..w1.bits()).take_while(|&i| !w1.bit(i)).count();
                    let mut z = b.mod_exp(&w1.shr(a), w).unwrap();
                    let mut ok = z.is_one() || z == w1;
                    for _ in 1..a {
                        z = z.mod_mul(&z, w).unwrap();
                        ok |= z == w1;
                    }
                    ok
                },
                |s| w.mr_round_is_composite(b, &s) == Some(false),
            );
            let len = w.limbs().len();
            assert_eq!(mr.passes(&widen(b.limbs(), len)), want, "w {w:?} b {b:?}");
        };
        let top = if cfg!(miri) { 40 } else { 1100 };
        for w in (5..top).step_by(2) {
            for b in (2..w - 1).step_by(if w < 100 { 1 } else { 37 }) {
                check(&Uint::from_u64(w), &Uint::from_u64(b));
            }
        }
        // 3 * 2^189 + 1 is above the fixed number of squarings (its primality does not matter: the rounds agree)
        let tall = Uint::from_u64(3)
            .shl(189)
            .unwrap()
            .add(&Uint::one())
            .unwrap();
        // 2^128 + 1 = composite with a = 128; 2^61 - 1 has a = 1
        let fermat = Uint::one().shl(128).unwrap().add(&Uint::one()).unwrap();
        let mersenne = Uint::one().shl(61).unwrap().sub(&Uint::one()).unwrap();
        for w in [&tall, &fermat, &mersenne, &Uint::from_u64(786_433)] {
            for b in [2u64, 3, 5, 7, 11, 101] {
                check(w, &Uint::from_u64(b));
            }
            check(w, &w.sub(&Uint::from_u64(2)).unwrap());
        }
    }

    #[test]
    fn the_squaring_count_is_fixed_until_more_are_needed() {
        for needed in [0, 1, 17, 62, 63] {
            assert_eq!(squaring_count(needed, 63, 512), 63, "{needed}");
        }
        assert_eq!(squaring_count(64, 63, 512), 64);
        assert_eq!(squaring_count(200, 63, 512), 200);
        assert_eq!(squaring_count(3, 15, 16), 15);
    }

    /// Asserts that `f` records the same operations for every one of `inputs`, and that it records some.
    fn same_operations<T: core::fmt::Debug>(inputs: &[T], f: impl Fn(&T)) {
        let (reference, ()) = trace::of(|| f(&inputs[0]));
        assert!(reference.0 > 0, "the trace must see the routine");
        for i in inputs {
            let (t, ()) = trace::of(|| f(i));
            assert_eq!(t, reference, "{i:x?}");
        }
    }

    /// Three-limb values of every shape: what an early exit, a skipped subtraction or a length taken from a value would
    /// tell apart.
    fn shapes() -> Vec<[u64; 3]> {
        vec![
            [0, 0, 0],
            [1, 0, 0],
            [2, 0, 0],
            [0, 0, 1 << 63],
            [u64::MAX; 3],
            [u64::MAX, 0, 0],
            [0xaaaa_aaaa_aaaa_aaaa; 3],
            [0x0123_4567_89ab_cdef, 0xfedc_ba98_7654_3210, 0x0f1e_2d3c],
        ]
    }

    fn shape_pairs() -> Vec<([u64; 3], [u64; 3])> {
        let s = shapes();
        s.iter()
            .flat_map(|a| s.iter().map(move |b| (*a, *b)))
            .collect()
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "operation counts over many secrets: too slow under Miri"
    )]
    fn the_primitives_perform_the_same_operations_for_every_value() {
        let pairs = shape_pairs();
        same_operations(&pairs, |(a, b)| {
            let _ = (lt(a, b), eq(a, b), is_zero(a), trailing_zeros(a), mul(a, b));
            let mut x = widen(a, 3);
            add(&mut x, b, mask(b[0] & 1));
            sub(&mut x, b, u64::MAX);
            shr(&mut x, b[0] % 193, 192);
            shl(&mut x, b[1] % 193, 192);
        });
        same_operations(&pairs, |(a, b)| {
            let _ = divrem(a, b);
        });
        same_operations(&pairs, |(a, b)| {
            let _ = gcd(a, b);
        });
        same_operations(&pairs, |(a, m)| {
            let mut m = *m;
            m[0] |= 1;
            let _ = inverse_odd(a, &m);
        });
    }

    /// The setup and a round of Miller-Rabin for candidates of one bit length and very different `w - 1 = 2^a m`: `a`
    /// of 1, 2, 17 and 40, and primes beside composites, under one base.
    #[test]
    #[cfg_attr(
        miri,
        ignore = "operation counts over many secrets: too slow under Miri"
    )]
    fn miller_rabin_performs_the_same_operations_for_every_candidate() {
        let low = [
            (1u64 << 40) - 1,          // a = 1
            (1 << 40) - 3,             // a = 2
            (5 << 17) + 1,             // a = 17
            (1 << 62) + 1,             // a = 62
            (1 << 40) + 1,             // a = 40
            0x0012_3456_789a_bcdf_u64, // any
        ];
        let candidates: Vec<Uint> = low.iter().map(|&l| u(&[l, 1 << 15])).collect();
        assert!(candidates.iter().all(|c| c.bits() == 80));
        // Primes too, so that rounds pass, at different squarings: the first of each form `m 2^a + 1`.
        let primes = [1usize, 2, 17, 40].map(|a| {
            (0u64..1000)
                .map(|i| {
                    let top = Uint::one().shl(79 - a).unwrap();
                    let m = top.add(&Uint::from_u64(2 * i + 1)).unwrap();
                    m.shl(a).unwrap().add(&Uint::one()).unwrap()
                })
                .find(|w| w.is_probable_prime(12))
                .unwrap()
        });
        let candidates: Vec<Uint> = candidates.into_iter().chain(primes).collect();
        assert!(candidates.iter().all(|c| c.bits() == 80));
        let round = |w: &Uint| {
            let mr = MillerRabin::new(w).unwrap();
            let _ = mr.passes(&[3, 0]);
        };
        same_operations(&candidates, round);
        // Control, and the one case where the count follows the candidate: `2^79 + 1` has `a = 79`, above the fixed
        // number of squarings.
        let tall = u(&[1, 1 << 15]);
        let (usual, ()) = trace::of(|| round(&candidates[0]));
        let (more, ()) = trace::of(|| round(&tall));
        assert!(more.0 > usual.0, "{more:?} {usual:?}");
    }

    /// The walk of factor recovery does the same for every secret exponent and every `t` under one squaring count,
    /// wherever in it a square gives 1 or -1, or none does. The modulus is the prime 65537, under which 3 has order
    /// `2^16`: `3^r` reaches -1 sooner the more factors of two `r` has.
    #[test]
    #[cfg_attr(
        miri,
        ignore = "operation counts over many secrets: too slow under Miri"
    )]
    fn the_square_root_walk_performs_the_same_operations_for_every_secret() {
        let n = Uint::from_u64(65537);
        // (r, t, whether -1 is reached within t squarings)
        let secrets: Vec<(u64, u64, bool)> = vec![
            (1, 3, false),
            (1, 40, true),
            (4, 40, true),
            (256, 63, true),
            (0xdead_beef, 2, false),
            (u64::MAX, 63, true),
        ];
        same_operations(&secrets, |&(r, t, reaches)| {
            let walk = Uint::square_root_walk(&[3], &[r, 0], 128, t, 63, &n).unwrap();
            let walk = walk.expect("3^r is neither 1 nor -1");
            assert_eq!(walk.minus_one != 0, reaches, "r {r} t {t}");
            assert_eq!(walk.found, 0);
        });
    }
}
