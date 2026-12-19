//! Cryptographic primitives in Rust: no third-party dependency, no unsafe, `no_std` with `alloc`.
//!
//! One module per primitive and one cargo feature per family; the default is everything but the legacy SHA-1, MD5, MD4 and MD2
//! and the self-tests (`selftest`), and `full` is everything. The modules were moved from
//! `tlskit` `3e0632a`. `ROADMAP.md` says what is proven, `PLAN.md` holds the split.
//!
//! The `selftest` and `fips-mode` features add known-answer self-tests and an opt-in mode that gates on them. **This
//! crate is not FIPS 140-3 validated**: it has no CMVP certificate and no software integrity test, and entering the
//! mode does not make a product compliant (`docs/notes/fips-selftests.md`).

#![no_std]
// With only some features, shared helpers have unused parts. The full build is linted in full.
#![cfg_attr(not(feature = "full"), allow(dead_code, unused_imports))]

extern crate alloc;

pub mod aead;
#[cfg(feature = "aes")]
pub mod aes;
#[cfg(feature = "argon2")]
pub mod argon2;
#[cfg(feature = "aria")]
pub mod aria;
#[cfg(feature = "bignum")]
pub mod bignum;
#[cfg(feature = "blake2")]
pub mod blake2;
pub mod blockcipher;
#[cfg(feature = "brainpool")]
pub mod bp224r1;
#[cfg(feature = "brainpool")]
pub mod bp256r1;
#[cfg(feature = "brainpool")]
pub mod bp320r1;
#[cfg(feature = "brainpool")]
pub mod bp384r1;
#[cfg(feature = "brainpool")]
pub mod bp512r1;
#[cfg(feature = "camellia")]
pub mod camellia;
#[cfg(feature = "cast128")]
pub mod cast128;
#[cfg(any(
    feature = "aes",
    feature = "des",
    feature = "camellia",
    feature = "aria",
    feature = "seed",
    feature = "rc2",
    feature = "cast128",
    feature = "rc5",
    feature = "kuznyechik",
    feature = "magma",
    feature = "gost28147"
))]
pub mod cbc;
#[cfg(feature = "ccm")]
pub mod ccm;
#[cfg(feature = "cfb")]
pub mod cfb;
#[cfg(feature = "chacha")]
pub mod chacha;
#[cfg(feature = "cmac")]
pub mod cmac;
#[cfg(feature = "composite")]
pub mod composite;
#[cfg(feature = "crc32")]
pub mod crc32;
#[cfg(feature = "cshake")]
pub mod cshake;
pub mod ct;
#[cfg(feature = "ctr")]
pub mod ctr;
#[cfg(feature = "cts")]
pub mod cts;
#[cfg(feature = "des")]
pub mod des;
#[cfg(feature = "ffdh")]
pub mod dh;
#[cfg(feature = "dsa")]
pub mod dsa;
#[cfg(feature = "ecb")]
pub mod ecb;
#[cfg(feature = "ecc")]
pub mod ecdsa;
#[cfg(feature = "ed25519")]
pub mod ed25519;
#[cfg(feature = "ed448")]
pub mod ed448;
pub mod error;
#[cfg(test)]
pub(crate) mod fault;
#[cfg(feature = "ffdh")]
pub mod ffdhe;
#[cfg(feature = "fips-mode")]
pub mod fips;
#[cfg(feature = "gcm")]
pub mod gcm;
#[cfg(feature = "gost28147")]
pub mod gost28147;
#[cfg(feature = "gost3410")]
pub mod gost3410;
#[cfg(feature = "gost341194")]
pub mod gost341194;
#[cfg(feature = "gostsym")]
pub mod gostsym;
#[cfg(feature = "gost3410")]
#[rustfmt::skip]
mod gost3410_params;
#[cfg(feature = "ecc-binary")]
mod ecdsa_binary;
#[cfg(feature = "gcm-siv")]
pub mod gcmsiv;
#[cfg(feature = "ecc-binary")]
mod gf2m;
pub mod hash;
#[cfg(feature = "hkdf")]
pub mod hkdf;
#[cfg(feature = "hmac")]
pub mod hmac;
#[cfg(feature = "hybrid")]
pub mod hybrid;
#[cfg(feature = "ikeprf")]
pub mod ikeprf;
#[cfg(feature = "kbkdf")]
pub mod kbkdf;
#[cfg(feature = "kerberos")]
pub mod kerberos;
#[cfg(feature = "kerberos-camellia")]
pub mod kerberos_camellia;
#[cfg(feature = "kw")]
pub mod keywrap;
#[cfg(feature = "kuznyechik")]
pub mod kuznyechik;
#[cfg(feature = "lms")]
pub mod lms;
#[cfg(feature = "magma")]
pub mod magma;
#[cfg(feature = "md2")]
pub mod md2;
#[cfg(feature = "md4")]
pub mod md4;
#[cfg(feature = "md5")]
pub mod md5;
#[cfg(feature = "mgm")]
pub mod mgm;
#[cfg(feature = "mldsa")]
pub mod mldsa;
#[cfg(feature = "mlkem")]
pub mod mlkem;
#[cfg(feature = "ffdh")]
pub mod modp;
#[cfg(any(
    feature = "bignum",
    feature = "x25519",
    feature = "x448",
    feature = "ecc",
    feature = "ed25519",
    feature = "ed448"
))]
mod mont;
#[cfg(feature = "ntlm")]
pub mod ntlm;
#[cfg(feature = "ocb")]
pub mod ocb;
#[cfg(feature = "ofb")]
pub mod ofb;
#[cfg(feature = "ecc-p192")]
pub mod p192;
#[cfg(feature = "ecc")]
pub mod p224;
#[cfg(feature = "ecc")]
pub mod p256;
#[cfg(feature = "ecc")]
pub mod p384;
#[cfg(feature = "ecc")]
pub mod p521;
#[cfg(feature = "pbes")]
pub mod pbes;
#[cfg(feature = "pbkdf2")]
pub mod pbkdf2;
#[cfg(feature = "pkcs12")]
pub mod pkcs12;
pub mod policy;
#[cfg(feature = "prf")]
pub mod prf;
pub mod random;
#[cfg(feature = "rc2")]
pub mod rc2;
#[cfg(feature = "rc5")]
pub mod rc5;
#[cfg(feature = "rdpsec")]
pub mod rdpsec;
#[cfg(feature = "rsa")]
pub mod rsa;
#[cfg(any(
    feature = "camellia",
    feature = "aria",
    feature = "seed",
    feature = "cast128",
    feature = "kuznyechik",
    feature = "magma",
    feature = "rc2",
    feature = "gost28147"
))]
mod sbox;
#[cfg(feature = "scrypt")]
pub mod scrypt;
#[cfg(feature = "secp256k1")]
pub mod secp256k1;
#[cfg(feature = "ecc-binary")]
pub mod sectb233;
#[cfg(feature = "ecc-binary")]
pub mod sectb283;
#[cfg(feature = "ecc-binary")]
pub mod sectb409;
#[cfg(feature = "ecc-binary")]
pub mod sectb571;
#[cfg(feature = "ecc-binary")]
pub mod sectk233;
#[cfg(feature = "ecc-binary")]
pub mod sectk283;
#[cfg(feature = "ecc-binary")]
pub mod sectk409;
#[cfg(feature = "ecc-binary")]
pub mod sectk571;
#[cfg(feature = "seed")]
pub mod seed;
#[cfg(feature = "selftest")]
pub mod selftest;
#[cfg(feature = "sha1")]
pub mod sha1;
#[cfg(feature = "sha2")]
pub mod sha2;
#[cfg(feature = "sha3")]
pub mod sha3;
#[cfg(feature = "siv")]
pub mod siv;
#[cfg(feature = "slhdsa")]
pub mod slhdsa;
#[cfg(feature = "sshkdf")]
pub mod sshkdf;
#[cfg(feature = "streebog")]
pub mod streebog;
#[cfg(feature = "streebog")]
#[rustfmt::skip]
mod streebog_tables;
#[cfg(feature = "ascon")]
pub mod ascon;
#[cfg(feature = "blake3")]
pub mod blake3;
#[cfg(feature = "sp80056c")]
pub mod sp80056c;
#[cfg(any(feature = "kerberos", feature = "ntlm", feature = "rdpsec"))]
pub mod streamcipher;
#[cfg(feature = "tlsprf")]
pub mod tlsprf;
#[cfg(feature = "umac")]
pub mod umac;
#[cfg(feature = "ecc")]
mod weier;
#[cfg(feature = "x25519")]
pub mod x25519;
#[cfg(feature = "x448")]
pub mod x448;
#[cfg(feature = "xaes")]
pub mod xaes;
#[cfg(feature = "xcbc")]
pub mod xcbc;
#[cfg(feature = "xmss")]
pub mod xmss;

pub use error::{Error, Result};

/// The name of this crate, as Cargo knows it.
#[must_use]
pub const fn name() -> &'static str {
    env!("CARGO_PKG_NAME")
}

#[cfg(test)]
mod tests {
    #[test]
    fn name_is_the_package_name() {
        assert_eq!(super::name(), "cryptokit");
    }
}
