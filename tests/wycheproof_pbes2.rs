//! Project Wycheproof PBES2 (PBKDF2 and AES-CBC) and JOSE AES-CBC-HMAC files. `pbes2_key`, the CBC and the HMAC are the
//! crate's; the PKCS #5 padding, and for JOSE the composition of RFC 7518 section 5.2, are the test's (the crate has no
//! composite AEAD of that shape).
//!
//! Each file runs under the features it needs: the JOSE files want no PBES2, and only the `hmacsha1` files want SHA-1.
#![cfg(all(feature = "aes", feature = "sha2", feature = "hmac"))]

// only the PBES2 files encrypt
#[cfg_attr(not(feature = "pbes"), allow(dead_code))]
#[path = "common/wy_cbc.rs"]
mod cbc_pad;
#[path = "common/wy_sym.rs"]
mod wy;

use cryptokit::aes::Aes;
use cryptokit::hash::Hash;
use cryptokit::hmac::Hmac;
#[cfg(feature = "pbes")]
use cryptokit::pbes::{Pbkdf2Params, Prf, pbes2_key};
use cryptokit::sha2::{Sha256, Sha384, Sha512};
use wy::{Verdict, check};

#[cfg(feature = "pbes")]
fn pbes2(file: &str, prf: Prf, key_len: usize) {
    wy::run(file, |c| {
        check(
            c.verdict == Verdict::Valid,
            "every case of these files is valid",
        )?;
        let salt = c.hex("salt");
        let params = Pbkdf2Params {
            salt: &salt,
            iterations: u64::try_from(c.test.field("iterationCount").int()).unwrap(),
            key_length: None,
            prf,
        };
        let mut key = vec![0; key_len];
        pbes2_key(&params, &c.hex("password"), &mut key)
            .map_err(|e| format!("pbes2_key: {e:?}"))?;
        let aes = Aes::new(&key).map_err(|e| format!("key: {e:?}"))?;
        let iv: [u8; 16] = c.hex("iv").try_into().map_err(|_| "IV length")?;
        let (msg, ct) = (c.hex("msg"), c.hex("ct"));
        check(cbc_pad::encrypt(&aes, &iv, &msg) == ct, "wrong ciphertext")?;
        check(
            cbc_pad::decrypt(&aes, &iv, &ct) == Some(msg),
            "wrong plaintext",
        )
    });
}

macro_rules! pbes2_tests {
    ($($(#[$only:meta])* $name:ident: $file:literal, $prf:ident, $len:literal;)+) => { $(
        $(#[$only])*
        #[cfg(feature = "pbes")]
        #[test]
        fn $name() {
            pbes2($file, Prf::$prf, $len);
        }
    )+ };
}
pbes2_tests! {
    #[cfg(feature = "sha1")]
    pbes2_hmacsha1_aes_128: "pbes2_hmacsha1_aes_128_test", HmacSha1, 16;
    #[cfg(feature = "sha1")]
    pbes2_hmacsha1_aes_192: "pbes2_hmacsha1_aes_192_test", HmacSha1, 24;
    #[cfg(feature = "sha1")]
    pbes2_hmacsha1_aes_256: "pbes2_hmacsha1_aes_256_test", HmacSha1, 32;
    pbes2_hmacsha224_aes_128: "pbes2_hmacsha224_aes_128_test", HmacSha224, 16;
    pbes2_hmacsha224_aes_192: "pbes2_hmacsha224_aes_192_test", HmacSha224, 24;
    pbes2_hmacsha224_aes_256: "pbes2_hmacsha224_aes_256_test", HmacSha224, 32;
    pbes2_hmacsha256_aes_128: "pbes2_hmacsha256_aes_128_test", HmacSha256, 16;
    pbes2_hmacsha256_aes_192: "pbes2_hmacsha256_aes_192_test", HmacSha256, 24;
    pbes2_hmacsha256_aes_256: "pbes2_hmacsha256_aes_256_test", HmacSha256, 32;
    pbes2_hmacsha384_aes_128: "pbes2_hmacsha384_aes_128_test", HmacSha384, 16;
    pbes2_hmacsha384_aes_192: "pbes2_hmacsha384_aes_192_test", HmacSha384, 24;
    pbes2_hmacsha384_aes_256: "pbes2_hmacsha384_aes_256_test", HmacSha384, 32;
    pbes2_hmacsha512_aes_128: "pbes2_hmacsha512_aes_128_test", HmacSha512, 16;
    pbes2_hmacsha512_aes_192: "pbes2_hmacsha512_aes_192_test", HmacSha512, 24;
    pbes2_hmacsha512_aes_256: "pbes2_hmacsha512_aes_256_test", HmacSha512, 32;
}

/// RFC 7518 section 5.2: the MAC key is the first half; the tag is the leftmost half of HMAC over `A || IV || E || AL`.
fn cbc_hmac<H: Hash>(file: &str) {
    wy::run(file, |c| {
        let (key, iv, aad, ct, tag) = (
            c.hex("key"),
            c.hex("iv"),
            c.hex("aad"),
            c.hex("ct"),
            c.hex("tag"),
        );
        let (mac_key, enc_key) = key.split_at(key.len() / 2);
        let aes = Aes::new(enc_key).map_err(|e| format!("key: {e:?}"))?;
        let mut h = Hmac::<H>::new(mac_key);
        h.update(&aad);
        h.update(&iv);
        h.update(&ct);
        h.update(&(aad.len() as u64 * 8).to_be_bytes());
        let authentic = tag.len() == mac_key.len() && h.verify_truncated(&tag);
        let iv: Option<[u8; 16]> = iv.try_into().ok();
        let plain = iv
            .filter(|_| authentic)
            .and_then(|iv| cbc_pad::decrypt(&aes, &iv, &ct));
        match c.verdict {
            Verdict::Valid => check(plain == Some(c.hex("msg")), "valid refused or wrong"),
            Verdict::Invalid => check(plain.is_none(), "invalid accepted"),
            Verdict::Acceptable => Err("an acceptable case with no decision".to_owned()),
        }
    });
}

#[test]
fn a128cbc_hs256() {
    cbc_hmac::<Sha256>("a128cbc_hs256_test");
}
#[test]
fn a192cbc_hs384() {
    cbc_hmac::<Sha384>("a192cbc_hs384_test");
}
#[test]
fn a256cbc_hs512() {
    cbc_hmac::<Sha512>("a256cbc_hs512_test");
}
