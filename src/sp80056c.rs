//! The key-derivation methods of NIST SP 800-56C Rev. 2: the one-step functions of section 4 (`H` a hash, HMAC or KMAC),
//! the two-step extraction-then-expansion procedure of section 5 (HMAC or AES-CMAC to extract, an SP 800-108 KDF to
//! expand) and, as the same construction with a fixed counter start, the Concat KDF of SP 800-56A and RFC 7518 section
//! 4.6 ([`concat_kdf`], [`jwa_concat_fixed_info`]).
//!
//! Read from SP 800-56C Rev. 2: section 4.1 (the process: a counter of 4 octets, big-endian, incremented to 1 before the
//! first block, `K(i) = H (counter || Z || FixedInfo)`, the leftmost `L` bits of the concatenation; the three options
//! for `H`, `default_salt` of one hash block of zeros for HMAC, 164 octets for KMAC128 and 132 for KMAC256, the KMAC
//! customization string "KDF"), 4.2 (the tables), 5.1 (extract with `MAC (salt, Z)`, expand with an SP 800-108 KDF
//! whose PRF is the same HMAC, or AES-128-CMAC when the extraction was CMAC) and 5.2. Section 5.3 (several expansions
//! after one extraction) is not a separate function: call [`extract_hmac`] once and the expansion as often as needed.
//!
//! **What is implemented, and what is not a limit here.** `L` is in octets (a derivation of a number of bits that is not a
//! multiple of 8 is not offered, as in [`crate::kbkdf`]). `L` is at least 1 and `reps = ceil (L / H_outputBits)` is at
//! most `2^32 - 1` (section 4.1 steps 1 and 2). **`max_H_inputBits` is not enforced** (the standard lets a deployment
//! set it; the hash's own limit is far beyond memory), and the hash may be any [`Hash`] of the crate, including ones the
//! standard does not list (BLAKE2, SHA-1 is listed, MD5 is not): which are acceptable is a [`crate::policy::Policy`]
//! matter ([`crate::policy::Alg::Sp80056c`], `mac_hashes`). KMAC's `H_outputBits` is the `block_len` argument, in
//! octets: pass `out.len ()` for the form the standard calls the most efficient (one block of `L` bits).
//!
//! Secrets: `Z`, every block `K(i)`, the key-derivation key and the extracted salt block are held in guards that are
//! wiped on every exit. In the FIPS mode these functions are refused: they are approved functions, but this crate has no
//! known-answer self-test for them yet.

#![allow(
    clippy::doc_markdown,
    reason = "algorithm and standard names (BLAKE2b, KMAC128, prf+, PBKDF2) are prose, not code"
)]

use crate::cmac::Cmac;
use crate::cshake::{Kmac128, Kmac256};
use crate::ct;
use crate::error::Error;
use crate::hash::{Hash, MAX_BLOCK_LEN};
use crate::hmac::Hmac;
use crate::kbkdf::{self, Layout};
use crate::prf::{HmacPrf, Prf};
use alloc::vec;
use alloc::vec::Vec;

/// The customization string of the KMAC option, "KDF" (section 4.1, option 3).
const KMAC_CUSTOM: &[u8] = b"KDF";

#[allow(
    clippy::unnecessary_wraps,
    reason = "without the `fips-mode` feature there is nothing to refuse"
)]
fn refuse_in_fips_mode() -> Result<(), Error> {
    #[cfg(feature = "fips-mode")]
    crate::fips::restrict(
        false,
        "FIPS mode: the SP 800-56C KDFs have no self-test in this crate yet",
    )?;
    Ok(())
}

/// The loop of section 4.1 steps 3 to 8 with the auxiliary function `h` given as a closure that finishes the
/// `counter || Z || FixedInfo` block of `block_len` octets into its argument.
fn one_step(
    z: &[u8],
    fixed_info: &[u8],
    block_len: usize,
    out: &mut [u8],
    mut h: impl FnMut(&[u8; 4], &[u8], &[u8], &mut [u8]),
) -> Result<(), Error> {
    refuse_in_fips_mode()?;
    if out.is_empty() {
        return Err(Error::Invalid(
            "SP 800-56C derives at least one octet (L > 0)",
        ));
    }
    if block_len == 0 {
        return Err(Error::Invalid(
            "SP 800-56C auxiliary output is at least one octet",
        ));
    }
    if (out.len().div_ceil(block_len) as u64) > u64::from(u32::MAX) {
        return Err(Error::TooLong("SP 800-56C output over 2^32 - 1 blocks"));
    }
    let mut block = ct::Secret::new(vec![0u8; block_len]);
    for (i, chunk) in (1u32..).zip(out.chunks_mut(block_len)) {
        h(&i.to_be_bytes(), z, fixed_info, &mut block);
        chunk.copy_from_slice(&block[..chunk.len()]);
    }
    Ok(())
}

/// One-step KDF, option 1: `H (x) = hash (x)`; fills `out` with `L = 8 out.len ()` bits.
///
/// # Errors
///
/// [`Error::Invalid`] for an empty `out`; [`Error::TooLong`] over `2^32 - 1` blocks; [`Error::Fips`] in the FIPS mode.
pub fn one_step_hash<H: Hash>(z: &[u8], fixed_info: &[u8], out: &mut [u8]) -> Result<(), Error> {
    one_step(
        z,
        fixed_info,
        H::OUTPUT_LEN,
        out,
        |counter, z, info, block| {
            let mut h = H::new();
            h.update(counter);
            h.update(z);
            h.update(info);
            let d = h.finalize_reset();
            block.copy_from_slice(d.as_bytes());
        },
    )
}

/// One-step KDF, option 2: `H (x) = HMAC-hash (salt, x)`. An empty `salt` is replaced by the default salt, one input
/// block of zero octets (section 4.1), which as an HMAC key is the same as no salt.
///
/// # Errors
///
/// As [`one_step_hash`].
pub fn one_step_hmac<H: Hash>(
    z: &[u8],
    salt: &[u8],
    fixed_info: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    let zeros = [0u8; MAX_BLOCK_LEN];
    let key = if salt.is_empty() {
        &zeros[..H::BLOCK_LEN]
    } else {
        salt
    };
    let keyed = Hmac::<H>::new_unchecked(key);
    one_step(
        z,
        fixed_info,
        H::OUTPUT_LEN,
        out,
        |counter, z, info, block| {
            let mut m = keyed.clone();
            m.update(counter);
            m.update(z);
            m.update(info);
            let d = m.finalize_wiping_unchecked();
            block.copy_from_slice(d.as_bytes());
        },
    )
}

/// Which KMAC an option 3 derivation uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KmacVariant {
    /// KMAC128 (default salt: 164 zero octets).
    Kmac128,
    /// KMAC256 (default salt: 132 zero octets).
    Kmac256,
}

/// One-step KDF, option 3: `H (x) = KMAC# (salt, x, H_outputBits, "KDF")` with `H_outputBits = 8 block_len`. An empty
/// `salt` is replaced by the default salt of the variant. `block_len = out.len ()` is the form of one block.
///
/// # Errors
///
/// As [`one_step_hash`]; [`Error::Invalid`] for a `block_len` of 0.
pub fn one_step_kmac(
    variant: KmacVariant,
    z: &[u8],
    salt: &[u8],
    fixed_info: &[u8],
    block_len: usize,
    out: &mut [u8],
) -> Result<(), Error> {
    let zeros = [0u8; 164];
    let default_len = match variant {
        KmacVariant::Kmac128 => 164,
        KmacVariant::Kmac256 => 132,
    };
    let key = if salt.is_empty() {
        &zeros[..default_len]
    } else {
        salt
    };
    one_step(
        z,
        fixed_info,
        block_len,
        out,
        |counter, z, info, block| match variant {
            KmacVariant::Kmac128 => {
                let mut k = Kmac128::new(key, KMAC_CUSTOM);
                k.update(counter);
                k.update(z);
                k.update(info);
                k.finalize_into(block);
            }
            KmacVariant::Kmac256 => {
                let mut k = Kmac256::new(key, KMAC_CUSTOM);
                k.update(counter);
                k.update(z);
                k.update(info);
                k.finalize_into(block);
            }
        },
    )
}

/// The Concat KDF of SP 800-56A section 5.8.1 and RFC 7518 section 4.6.2: the one-step KDF over a hash, with
/// `OtherInfo` as `fixed_info`. It is [`one_step_hash`] under the name the JOSE and CMS specifications use.
///
/// # Errors
///
/// As [`one_step_hash`].
pub fn concat_kdf<H: Hash>(z: &[u8], other_info: &[u8], out: &mut [u8]) -> Result<(), Error> {
    one_step_hash::<H>(z, other_info, out)
}

/// The `OtherInfo` of the ECDH-ES key agreement of RFC 7518 section 4.6.2: `AlgorithmID || PartyUInfo || PartyVInfo ||
/// SuppPubInfo`, each of the first three a 32-bit big-endian length followed by the octets, and `SuppPubInfo` the
/// 32-bit big-endian number of bits of the derived key (`8 key_len`). `SuppPrivInfo` is empty.
///
/// # Errors
///
/// [`Error::TooLong`] when a field or the key length in bits does not fit 32 bits.
pub fn jwa_concat_fixed_info(
    algorithm_id: &[u8],
    apu: &[u8],
    apv: &[u8],
    key_len: usize,
) -> Result<Vec<u8>, Error> {
    let mut info = Vec::new();
    for field in [algorithm_id, apu, apv] {
        let n = u32::try_from(field.len()).map_err(|_| Error::TooLong("Concat KDF field"))?;
        info.extend_from_slice(&n.to_be_bytes());
        info.extend_from_slice(field);
    }
    let bits = u32::try_from(key_len)
        .ok()
        .and_then(|n| n.checked_mul(8))
        .ok_or(Error::TooLong("Concat KDF key length in bits"))?;
    info.extend_from_slice(&bits.to_be_bytes());
    Ok(info)
}

/// The PRF-based KDF of SP 800-108 that expands the key-derivation key (section 5.1, "Implementation-Dependent
/// Auxiliary PRF-based KDF").
#[derive(Clone, Copy, Debug)]
pub enum Expansion<'a> {
    /// Counter mode (SP 800-108 section 4.1).
    Counter,
    /// Feedback mode (4.2) with the given `IV` (an `IV` is included if and only if this mode is chosen).
    Feedback {
        /// The initial value, which may be empty.
        iv: &'a [u8],
    },
    /// Double-pipeline iteration mode (4.3).
    DoublePipeline,
}

fn expand(
    prf: &impl Prf,
    expansion: &Expansion<'_>,
    layout: &Layout,
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    match expansion {
        Expansion::Counter => kbkdf::counter_mode(prf, layout, label, context, out),
        Expansion::Feedback { iv } => kbkdf::feedback_mode(prf, layout, iv, label, context, out),
        Expansion::DoublePipeline => kbkdf::double_pipeline_mode(prf, layout, label, context, out),
    }
}

/// The randomness-extraction step with HMAC (section 5.1 step 1): `KDK = HMAC-hash (salt, Z)`, `salt` the default of
/// one block of zero octets when empty. The KDK is returned in a [`crate::hash::Digest`], which wipes itself.
///
/// # Errors
///
/// [`Error::Fips`] in the FIPS mode.
pub fn extract_hmac<H: Hash>(salt: &[u8], z: &[u8]) -> Result<crate::hash::Digest, Error> {
    refuse_in_fips_mode()?;
    let zeros = [0u8; MAX_BLOCK_LEN];
    let key = if salt.is_empty() {
        &zeros[..H::BLOCK_LEN]
    } else {
        salt
    };
    let mut m = Hmac::<H>::new_unchecked(key);
    m.update(z);
    Ok(m.finalize_wiping_unchecked())
}

/// The two-step procedure with HMAC for both steps: `KDK = HMAC-hash (salt, Z)`, then the SP 800-108 KDF `expansion` with
/// `HMAC-hash` keyed by the KDK as its PRF, `label`, `context` and `[L]2` as `layout` says.
///
/// # Errors
///
/// As [`extract_hmac`] and the chosen function of [`crate::kbkdf`].
pub fn two_step_hmac<H: Hash>(
    z: &[u8],
    salt: &[u8],
    expansion: &Expansion<'_>,
    layout: &Layout,
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    let kdk = extract_hmac::<H>(salt, z)?;
    let prf = HmacPrf::<H>::new(kdk.as_bytes());
    drop(kdk);
    expand(&prf, expansion, layout, label, context, out)
}

/// AES-128-CMAC keyed once, as the [`Prf`] of the expansion step after an AES-CMAC extraction (section 5.1 b).
pub struct AesCmacPrf {
    mac: Cmac<crate::aes::Aes>,
}

impl AesCmacPrf {
    /// Key the PRF with `key`, 16, 24 or 32 octets of AES key (the standard uses AES-128 for the expansion).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for another key length.
    pub fn new(key: &[u8]) -> Result<Self, Error> {
        Ok(Self {
            mac: Cmac::new(crate::aes::Aes::new(key)?)?,
        })
    }
}

impl core::fmt::Debug for AesCmacPrf {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AesCmacPrf { .. }")
    }
}

impl Prf for AesCmacPrf {
    fn output_len(&self) -> usize {
        16
    }

    fn compute(&self, parts: &[&[u8]], out: &mut [u8]) {
        let tag = self.mac.mac_parts(parts);
        out.copy_from_slice(&tag);
    }
}

/// The two-step procedure with AES-CMAC: `KDK = AES-CMAC (salt, Z)` (a 128-bit value for any AES key size, Table 5), then
/// the SP 800-108 KDF `expansion` with AES-128-CMAC keyed by the KDK. An empty `salt` is replaced by 16 zero octets
/// (AES-128, the default of section 5.1).
///
/// # Errors
///
/// [`Error::Invalid`] when `salt` is not 16, 24 or 32 octets (or empty); otherwise as the chosen function of
/// [`crate::kbkdf`]; [`Error::Fips`] in the FIPS mode.
pub fn two_step_aes_cmac(
    z: &[u8],
    salt: &[u8],
    expansion: &Expansion<'_>,
    layout: &Layout,
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    refuse_in_fips_mode()?;
    let zeros = [0u8; 16];
    let key = if salt.is_empty() { &zeros[..] } else { salt };
    let kdk = ct::Secret::new(Cmac::new(crate::aes::Aes::new(key)?)?.mac(z));
    let prf = AesCmacPrf::new(&kdk[..])?;
    drop(kdk);
    expand(&prf, expansion, layout, label, context, out)
}

/// [`one_step_hash`] after the rules of `policy`: [`crate::policy::Alg::Sp80056c`] allowed, `H` in `mac_hashes` and the
/// output at least `kdf_min_output_len` octets.
///
/// # Errors
///
/// [`Error::Policy`] for a refusal; otherwise as [`one_step_hash`].
pub fn one_step_hash_under_policy<H: Hash>(
    z: &[u8],
    fixed_info: &[u8],
    out: &mut [u8],
    policy: &crate::policy::Policy,
) -> Result<(), Error> {
    policy.check_alg(crate::policy::Alg::Sp80056c)?;
    policy.check_mac_hash_type::<H>()?;
    policy.check_kdf(
        crate::policy::Alg::Sp80056c,
        policy.kdf_min_salt_len,
        policy.kdf_min_iterations,
        out.len(),
    )?;
    one_step_hash::<H>(z, fixed_info, out)
}

/// [`one_step_hmac`] after the rules of `policy`: as [`one_step_hash_under_policy`] and the salt at least
/// `kdf_min_salt_len` octets (an empty salt is the default salt, which has the length of a hash block).
///
/// # Errors
///
/// [`Error::Policy`] for a refusal; otherwise as [`one_step_hmac`].
pub fn one_step_hmac_under_policy<H: Hash>(
    z: &[u8],
    salt: &[u8],
    fixed_info: &[u8],
    out: &mut [u8],
    policy: &crate::policy::Policy,
) -> Result<(), Error> {
    policy.check_alg(crate::policy::Alg::Sp80056c)?;
    policy.check_mac_hash_type::<H>()?;
    let effective_salt = if salt.is_empty() {
        H::BLOCK_LEN
    } else {
        salt.len()
    };
    policy.check_kdf(
        crate::policy::Alg::Sp80056c,
        effective_salt,
        policy.kdf_min_iterations,
        out.len(),
    )?;
    one_step_hmac::<H>(z, salt, fixed_info, out)
}

#[cfg(all(test, feature = "sha2"))]
mod tests {
    use super::*;
    use crate::sha2::Sha256;

    /// Every block `K(i)` is held in a guard: one guard per call, non-zero when it drops.
    #[test]
    fn the_block_is_wiped() {
        let before = ct::observe::nonzero_drops();
        let mut out = [0u8; 70];
        one_step_hash::<Sha256>(b"z", b"info", &mut out).unwrap();
        assert_eq!(ct::observe::nonzero_drops() - before, 1);
    }

    /// A refused call holds no secret.
    #[test]
    fn a_refused_call_holds_no_secret() {
        let before = ct::observe::drops();
        assert!(one_step_hash::<Sha256>(b"z", b"info", &mut []).is_err());
        assert_eq!(ct::observe::drops() - before, 0);
    }
}
