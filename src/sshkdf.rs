//! The SSH key derivation (RFC 4253 section 7.2): the keys, IVs and integrity keys of a connection from the shared
//! secret `K`, the exchange hash `H` and the session identifier.
//!
//! `K1 = HASH (K || H || X || session_id)`, `K2 = HASH (K || H || K1)`, `K3 = HASH (K || H || K1 || K2)`, ..., the key
//! the first octets of `K1 || K2 || K3 || ...`; `X` is a letter, `A` to `F` for the six values of the section. `HASH` is
//! the hash of the key exchange method, so it is a type parameter. `K` is hashed **as the exchange gives it**: RFC 4253
//! says it is "encoded as mpint", so the caller passes the `mpint` encoding of RFC 4251 (this module does not encode it,
//! and the sources for that encoding were not read here). Refused in the FIPS mode (no self-test yet).

#![allow(
    clippy::doc_markdown,
    reason = "algorithm and standard names (BLAKE2b, KMAC128, prf+, PBKDF2) are prose, not code"
)]

use crate::ct;
use crate::error::Error;
use crate::hash::Hash;

/// `X` for the initial IV, client to server.
pub const IV_CLIENT_TO_SERVER: u8 = b'A';
/// `X` for the initial IV, server to client.
pub const IV_SERVER_TO_CLIENT: u8 = b'B';
/// `X` for the encryption key, client to server.
pub const ENCRYPTION_KEY_CLIENT_TO_SERVER: u8 = b'C';
/// `X` for the encryption key, server to client.
pub const ENCRYPTION_KEY_SERVER_TO_CLIENT: u8 = b'D';
/// `X` for the integrity key, client to server.
pub const INTEGRITY_KEY_CLIENT_TO_SERVER: u8 = b'E';
/// `X` for the integrity key, server to client.
pub const INTEGRITY_KEY_SERVER_TO_CLIENT: u8 = b'F';

/// The key material `X` of RFC 4253 section 7.2 into `out`, as many octets as `out` holds.
///
/// `k` is `K` as the exchange hashes it (the `mpint` encoding), `exchange_hash` is `H` and `session_id` the first `H`.
///
/// # Errors
///
/// [`Error::Fips`] in the FIPS mode.
pub fn derive<H: Hash>(
    k: &[u8],
    exchange_hash: &[u8],
    letter: u8,
    session_id: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    #[cfg(feature = "fips-mode")]
    crate::fips::restrict(
        false,
        "FIPS mode: the SSH key derivation has no self-test in this crate yet",
    )?;
    let h = H::OUTPUT_LEN;
    let blocks = out.len().div_ceil(h);
    // allocated at its final size, so that no earlier allocation is left unwiped by growth
    let mut keys = ct::Secret::new(alloc::vec![0u8; blocks * h]);
    for i in 0..blocks {
        let mut hash = H::new();
        hash.update(k);
        hash.update(exchange_hash);
        if i == 0 {
            hash.update(&[letter]);
            hash.update(session_id);
        } else {
            hash.update(&keys[..i * h]);
        }
        let d = hash.finalize_reset();
        keys[i * h..(i + 1) * h].copy_from_slice(d.as_bytes());
    }
    out.copy_from_slice(&keys[..out.len()]);
    Ok(())
}

/// [`derive()`] after the rules of `policy`: [`crate::policy::Alg::Kbkdf`] allowed and the hash in `mac_hashes`.
///
/// # Errors
///
/// [`Error::Policy`] for a refusal; otherwise as [`derive()`].
pub fn derive_under_policy<H: Hash>(
    k: &[u8],
    exchange_hash: &[u8],
    letter: u8,
    session_id: &[u8],
    out: &mut [u8],
    policy: &crate::policy::Policy,
) -> Result<(), Error> {
    policy.check_alg(crate::policy::Alg::Kbkdf)?;
    policy.check_mac_hash_type::<H>()?;
    derive::<H>(k, exchange_hash, letter, session_id, out)
}

#[cfg(all(test, feature = "sha2"))]
mod tests {
    use super::*;
    use crate::sha2::Sha256;

    /// The key so far, which is hashed into each next block and is the key material itself, is one guard of the whole
    /// length (here three blocks), and the octets wiped are exactly those.
    #[test]
    fn the_key_so_far_is_wiped() {
        let (drops, octets) = (ct::observe::nonzero_drops(), ct::observe::vec_octets());
        derive::<Sha256>(b"K", b"H", b'C', b"sid", &mut [0u8; 70]).unwrap();
        assert_eq!(ct::observe::nonzero_drops() - drops, 1);
        assert_eq!(ct::observe::vec_octets() - octets, 96);
    }
}
