//! The key derivation and the MAC of RDP Standard Security (MS-RDPBCGR section 5.3): the session keys from the client and
//! server randoms (5.3.5.1, MD5 and SHA-1 "SaltedHash"), the reduction to 40 and 56 bits (Table 1), the MAC with and
//! without the encryption count (5.3.6.1, 5.3.6.1.1), the periodic session key update (5.3.7.1), and the FIPS variant:
//! the SHA-1 temporary keys, their expansion to Triple DES keys with odd parity, the HMAC key and the HMAC signature
//! (5.3.5.2, 5.3.6.2).
//!
//! **Legacy, and refused in the FIPS mode of this crate.** Standard RDP Security is RC4 or Triple DES with SHA-1 and
//! MD5; [`crate::policy::Alg::RdpStandardSecurity`] lets a [`crate::policy::Policy`] refuse it ([`check_policy`]) and
//! the functions here are refused (`Error::Fips`, or a panic where they cannot return an error) in the FIPS mode, in which the
//! SHA-1 and MD5 signature uses of this module are not approved. (The "FIPS" of the RDP "FIPS Encryption Level" is a
//! different thing: it names the Triple DES variant and does not make it approved today.)
//!
//! **RC4 is not in this crate.** The session key update needs RC4 to turn the temporary key into the new key (5.3.7.1);
//! it takes the caller's RC4 through [`StreamCipher`] and a constructor closure. The encryption and decryption of the
//! data stream, and the Triple DES CBC of the FIPS variant with the IV [`FIPS_IV`], are the caller's.
//!
//! **Evidence.** MS-RDPBCGR prints no numeric example for these functions that was found; the only value read is the
//! 168-to-192-bit key expansion example of 5.3.5.2 (`D1 5E C4 7E DA` becomes `51 3D 10 76 26`). The remaining tests
//! are oracle data from an independent Python implementation of the same text (hashlib), and are labelled as such.
//!
//! **What 5.3.5.1 says that is easy to get wrong.** The client's decryption key and the server's encryption key are the
//! same bytes (`FinalHash (Second128Bits)`), as are the client's encryption key and the server's decryption key
//! (`FinalHash (Third128Bits)`); the salted 40- and 56-bit keys keep the **last** 40 or 56 bits of the first 64 bits of
//! the 128-bit key. `SaltedHash (S, I) = MD5 (S + SHA (I + S + ClientRandom + ServerRandom))` where `I` is the repeated
//! letters `A`, `BB`, `CCC` (0x41, 0x4242, 0x434343) for the master secret and `X`, `YY`, `ZZZ` (0x58, 0x5959, 0x5A5A5A)
//! for the session key blob, as the spec writes them.

#![allow(
    clippy::doc_markdown,
    reason = "algorithm and standard names (BLAKE2b, KMAC128, prf+, PBKDF2) are prose, not code"
)]

use crate::ct;
use crate::error::Error;
use crate::hash::Hash;
use crate::hmac::Hmac;
use crate::md5::Md5;
use crate::policy::{Alg, Policy};
use crate::sha1::Sha1;
use alloc::vec::Vec;

/// The Triple DES CBC initialization vector of 5.3.6.2.
pub const FIPS_IV: [u8; 8] = [0x12, 0x34, 0x56, 0x78, 0x90, 0xab, 0xcd, 0xef];

const PAD1: [u8; 40] = [0x36; 40];
const PAD2: [u8; 48] = [0x5c; 48];

/// A key of RDP Standard Security: wiped when dropped, `Debug` shows nothing.
pub struct Key {
    bytes: ct::Secret<Vec<u8>>,
}

impl Key {
    fn new(bytes: &[u8]) -> Self {
        Self {
            bytes: ct::Secret::new(bytes.to_vec()),
        }
    }

    /// The octets.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The number of octets.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// `true` for no octets.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

impl core::fmt::Debug for Key {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Key { .. }")
    }
}

pub use crate::streamcipher::StreamCipher;

/// The negotiated key strength (Table 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyStrength {
    /// 40 bits: `0xD1 0x26 0x9E` and 5 octets, an 8-octet RC4 key.
    Bits40,
    /// 56 bits: `0xD1` and 7 octets, an 8-octet RC4 key.
    Bits56,
    /// 128 bits: no salt, a 16-octet RC4 key.
    Bits128,
}

/// Whether the caller's policy allows Standard RDP Security.
///
/// # Errors
///
/// [`Error::Policy`] when [`Alg::RdpStandardSecurity`] is not allowed.
pub fn check_policy(policy: &Policy) -> Result<(), Error> {
    policy.check_alg(Alg::RdpStandardSecurity)
}

fn md5_of(parts: &[&[u8]]) -> [u8; 16] {
    let mut h = Md5::new();
    for p in parts {
        h.update(p);
    }
    let d = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(d.as_bytes());
    out
}

fn sha1_of(parts: &[&[u8]]) -> crate::hash::Digest {
    let mut h = Sha1::new();
    for p in parts {
        h.update(p);
    }
    h.finalize()
}

/// `SaltedHash (S, I) = MD5 (S + SHA (I + S + ClientRandom + ServerRandom))`.
fn salted_hash(
    s: &[u8],
    i: &[u8],
    client_random: &[u8; 32],
    server_random: &[u8; 32],
) -> ct::Secret<[u8; 16]> {
    let sha = sha1_of(&[i, s, client_random, server_random]);
    ct::Secret::new(md5_of(&[s, sha.as_bytes()]))
}

/// `FinalHash (K) = MD5 (K + ClientRandom + ServerRandom)`.
fn final_hash(
    k: &[u8],
    client_random: &[u8; 32],
    server_random: &[u8; 32],
) -> ct::Secret<[u8; 16]> {
    ct::Secret::new(md5_of(&[k, client_random, server_random]))
}

/// The salting of Table 1: the key of 8 or 16 octets for the strength from a 128-bit key.
fn reduce(k128: &[u8; 16], strength: KeyStrength) -> Key {
    match strength {
        KeyStrength::Bits128 => Key::new(k128),
        KeyStrength::Bits56 => {
            let mut k = ct::Secret::new([0u8; 8]);
            k[0] = 0xd1;
            k[1..].copy_from_slice(&k128[1..8]);
            Key::new(&*k)
        }
        KeyStrength::Bits40 => {
            let mut k = ct::Secret::new([0u8; 8]);
            k[..3].copy_from_slice(&[0xd1, 0x26, 0x9e]);
            k[3..].copy_from_slice(&k128[3..8]);
            Key::new(&*k)
        }
    }
}

/// The keys of the non-FIPS Standard RDP Security (5.3.5.1), for one side.
pub struct SessionKeys {
    /// `MACKey`: 16 octets, or 8 for 40 and 56 bits.
    pub mac_key: Key,
    /// The initial key this side encrypts with.
    pub encrypt_key: Key,
    /// The initial key this side decrypts with.
    pub decrypt_key: Key,
}

impl core::fmt::Debug for SessionKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SessionKeys { .. }")
    }
}

/// The side that derives the keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    /// The client: encrypts with the third 128 bits of the blob, decrypts with the second.
    Client,
    /// The server: encrypts with the second 128 bits of the blob, decrypts with the third.
    Server,
}

/// The initial session keys of 5.3.5.1.
///
/// # Errors
///
/// [`Error::Fips`] in the FIPS mode.
pub fn session_keys(
    side: Side,
    client_random: &[u8; 32],
    server_random: &[u8; 32],
    strength: KeyStrength,
) -> Result<SessionKeys, Error> {
    #[cfg(feature = "fips-mode")]
    crate::fips::restrict(
        false,
        "FIPS mode: RDP Standard Security uses RC4, MD5 and SHA-1",
    )?;
    // PreMasterSecret = First192Bits (ClientRandom) + First192Bits (ServerRandom)
    let mut pre = ct::Secret::new([0u8; 48]);
    pre[..24].copy_from_slice(&client_random[..24]);
    pre[24..].copy_from_slice(&server_random[..24]);
    // MasterSecret = PreMasterHash (0x41) + PreMasterHash (0x4242) + PreMasterHash (0x434343)
    let mut master = ct::Secret::new([0u8; 48]);
    for (n, i) in [&b"A"[..], b"BB", b"CCC"].into_iter().enumerate() {
        master[16 * n..16 * (n + 1)].copy_from_slice(&*salted_hash(
            &*pre,
            i,
            client_random,
            server_random,
        ));
    }
    // SessionKeyBlob = MasterHash (0x58) + MasterHash (0x5959) + MasterHash (0x5A5A5A)
    let mut blob = ct::Secret::new([0u8; 48]);
    for (n, i) in [&b"X"[..], b"YY", b"ZZZ"].into_iter().enumerate() {
        blob[16 * n..16 * (n + 1)].copy_from_slice(&*salted_hash(
            &*master,
            i,
            client_random,
            server_random,
        ));
    }
    let second = final_hash(&blob[16..32], client_random, server_random);
    let third = final_hash(&blob[32..], client_random, server_random);
    let (encrypt, decrypt) = match side {
        Side::Server => (&second, &third),
        Side::Client => (&third, &second),
    };
    let mut mac128 = ct::Secret::new([0u8; 16]);
    mac128.copy_from_slice(&blob[..16]);
    Ok(SessionKeys {
        mac_key: reduce(&mac128, strength),
        encrypt_key: reduce(encrypt, strength),
        decrypt_key: reduce(decrypt, strength),
    })
}

/// The MAC signature of 5.3.6.1 and 5.3.6.1.1, 8 octets: `First64Bits (MD5 (MACKeyN + Pad2 + SHA (MACKeyN + Pad1 +
/// DataLength + Data [+ EncryptionCount])))`, the length and the count as little-endian 32-bit integers. Pass the
/// encryption count for the salted MAC (the `SEC_SECURE_CHECKSUM` of 5.3.6.1.1), `None` for the plain one.
///
/// # Panics
///
/// In the FIPS mode, and for data of 4 GiB or more.
#[must_use]
pub fn mac_signature(mac_key: &Key, data: &[u8], encryption_count: Option<u32>) -> [u8; 8] {
    #[cfg(feature = "fips-mode")]
    crate::fips::forbid("FIPS mode: RDP Standard Security uses MD5 and SHA-1");
    let len = u32::try_from(data.len())
        .expect("data under 4 GiB")
        .to_le_bytes();
    let mut h = Sha1::new();
    h.update(mac_key.as_bytes());
    h.update(&PAD1);
    h.update(&len);
    h.update(data);
    if let Some(n) = encryption_count {
        h.update(&n.to_le_bytes());
    }
    let sha = h.finalize();
    let md = md5_of(&[mac_key.as_bytes(), &PAD2, sha.as_bytes()]);
    let mut out = [0u8; 8];
    out.copy_from_slice(&md[..8]);
    out
}

/// The session key update of 5.3.7.1 (due after 4,096 packets) for one direction: from the initial key and the current key
/// (both as [`session_keys`] returns them) the new key, with which the caller re-initializes its RC4. `new_cipher`
/// builds an RC4 stream from a key, as the caller's RC4 does.
///
/// # Errors
///
/// [`Error::Invalid`] when the keys are not 8 octets (40 and 56 bits) or 16 octets (128 bits); [`Error::Fips`] in the
/// FIPS mode.
pub fn update_key<C: StreamCipher>(
    initial_key: &Key,
    current_key: &Key,
    strength: KeyStrength,
    new_cipher: impl Fn(&[u8]) -> C,
) -> Result<Key, Error> {
    #[cfg(feature = "fips-mode")]
    crate::fips::restrict(
        false,
        "FIPS mode: RDP Standard Security uses RC4, MD5 and SHA-1",
    )?;
    let want = if strength == KeyStrength::Bits128 {
        16
    } else {
        8
    };
    if initial_key.len() != want || current_key.len() != want {
        return Err(Error::Invalid(
            "RDP session key length does not match the key strength",
        ));
    }
    // SHAComponent = SHA (InitialKey + Pad1 + CurrentKey); TempKey128 = MD5 (InitialKey + Pad2 + SHAComponent)
    let sha = sha1_of(&[initial_key.as_bytes(), &PAD1, current_key.as_bytes()]);
    let temp = ct::Secret::new(md5_of(&[initial_key.as_bytes(), &PAD2, sha.as_bytes()]));
    if strength == KeyStrength::Bits128 {
        let mut k = ct::Secret::new(*temp);
        new_cipher(&*temp).apply_keystream(&mut *k);
        return Ok(Key::new(&*k));
    }
    let mut pre_salt = ct::Secret::new([0u8; 8]);
    pre_salt.copy_from_slice(&temp[..8]);
    let key64 = ct::Secret::new(*pre_salt);
    new_cipher(&*key64).apply_keystream(&mut *pre_salt);
    // NewEncryptKey40 = 0xD1269E + Last40Bits (PreSaltKey); NewEncryptKey56 = 0xD1 + Last56Bits (PreSaltKey)
    let mut k = ct::Secret::new(*pre_salt);
    if strength == KeyStrength::Bits40 {
        k[..3].copy_from_slice(&[0xd1, 0x26, 0x9e]);
    } else {
        k[0] = 0xd1;
    }
    Ok(Key::new(&*k))
}

/// The keys of the FIPS Standard RDP Security (5.3.5.2), for one side.
pub struct FipsKeys {
    /// The 24-octet Triple DES key (three keys, odd parity) this side encrypts with.
    pub encrypt_key: Key,
    /// The Triple DES key this side decrypts with.
    pub decrypt_key: Key,
    /// `HMACKey`, 20 octets.
    pub hmac_key: Key,
}

impl core::fmt::Debug for FipsKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("FipsKeys { .. }")
    }
}

/// The 168-bit key (21 octets) to the 192-bit key with odd parity (5.3.5.2): reverse every byte, insert a zero bit after
/// every seventh bit, reverse every byte, and set the least significant bit of every byte so that it has odd parity.
#[must_use]
pub fn expand_168_to_192(key: &[u8; 21]) -> Key {
    // bit i of the stream, after the reversal of each byte, MSB first
    let bit = |i: usize| -> u8 { (key[i / 8].reverse_bits() >> (7 - i % 8)) & 1 };
    let mut out = ct::Secret::new([0u8; 24]);
    for (n, o) in out.iter_mut().enumerate() {
        // seven bits of the stream, then the inserted zero bit as the lowest bit of the byte
        let mut b = 0u8;
        for j in 0..7 {
            b |= bit(7 * n + j) << (7 - j);
        }
        // reverse the byte (the zero is now the highest bit), then make the byte odd by setting bit 0
        let r = b.reverse_bits();
        let ones = (r >> 1).count_ones();
        *o = (r & 0xfe) | (u8::from(ones % 2 == 0));
    }
    Key::new(&*out)
}

/// The keys of 5.3.5.2: the SHA-1 temporary keys, their expansion and the HMAC key.
///
/// # Errors
///
/// [`Error::Fips`] in the FIPS mode.
pub fn fips_keys(
    side: Side,
    client_random: &[u8; 32],
    server_random: &[u8; 32],
) -> Result<FipsKeys, Error> {
    #[cfg(feature = "fips-mode")]
    crate::fips::restrict(
        false,
        "FIPS mode: RDP Standard Security uses SHA-1 and Triple DES",
    )?;
    // the temporary keys: the last and the first 128 bits of each random
    let last = sha1_of(&[&client_random[16..], &server_random[16..]]);
    let first = sha1_of(&[&client_random[..16], &server_random[..16]]);
    // ClientEncryptKeyT = ServerDecryptKeyT = SHA (Last128...), ClientDecryptKeyT = ServerEncryptKeyT = SHA (First128...)
    let (enc_t, dec_t) = match side {
        Side::Client => (&last, &first),
        Side::Server => (&first, &last),
    };
    let expand = |t: &crate::hash::Digest| -> Key {
        let mut k = ct::Secret::new([0u8; 21]);
        k[..20].copy_from_slice(t.as_bytes());
        k[20] = t.as_bytes()[0];
        expand_168_to_192(&k)
    };
    // HMACKey: the client SHA (ClientDecryptKeyT + ClientEncryptKeyT), the server SHA (ServerEncryptKeyT + ServerDecryptKeyT)
    let hmac = match side {
        Side::Client => sha1_of(&[dec_t.as_bytes(), enc_t.as_bytes()]),
        Side::Server => sha1_of(&[enc_t.as_bytes(), dec_t.as_bytes()]),
    };
    Ok(FipsKeys {
        encrypt_key: expand(enc_t),
        decrypt_key: expand(dec_t),
        hmac_key: Key::new(hmac.as_bytes()),
    })
}

/// The signature of 5.3.6.2, 8 octets: `First64Bits (HMAC-SHA-1 (HMACKey, Data + EncryptionCount))`, the count a
/// little-endian 32-bit integer.
///
/// # Panics
///
/// In the FIPS mode.
#[must_use]
pub fn fips_mac_signature(hmac_key: &Key, data: &[u8], encryption_count: u32) -> [u8; 8] {
    #[cfg(feature = "fips-mode")]
    crate::fips::forbid("FIPS mode: RDP Standard Security uses SHA-1");
    let mut m = Hmac::<Sha1>::new_unchecked(hmac_key.as_bytes());
    m.update(data);
    m.update(&encryption_count.to_le_bytes());
    let d = m.finalize_wiping_unchecked();
    let mut out = [0u8; 8];
    out.copy_from_slice(&d.as_bytes()[..8]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 5.3.5.2: the example of the key expansion, which the spec prints for the first five octets.
    #[test]
    fn expansion_example() {
        let mut k = [0u8; 21];
        k[..5].copy_from_slice(&[0xd1, 0x5e, 0xc4, 0x7e, 0xda]);
        let e = expand_168_to_192(&k);
        assert_eq!(&e.as_bytes()[..5], [0x51, 0x3d, 0x10, 0x76, 0x26]);
        assert_eq!(e.len(), 24);
    }
}
