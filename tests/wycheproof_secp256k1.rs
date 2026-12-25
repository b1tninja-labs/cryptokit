//! Project Wycheproof ECDSA verification over secp256k1: every case of every file, DER and P1363. The default
//! verification accepts either `s` of a signature; the `bitcoin` file, which calls the high one invalid, is run through
//! the opt-in [`verify_der_low_s`](cryptokit::ecdsa::secp256k1::verify_der_low_s). The ECDH files are run by
//! `tests/binary_curves.rs`.
#![cfg(all(feature = "secp256k1", feature = "sha2", feature = "sha3"))]

#[path = "common/ec_wycheproof.rs"]
mod support;
#[path = "common/public_key_wycheproof.rs"]
mod wp;

use cryptokit::bignum::Uint;
use cryptokit::ecdsa::secp256k1 as k1;
use cryptokit::secp256k1::{PublicKey, SecretKey};
use support::digest;
use wp::{Verdict, check, judge, unhex};

fn ecdsa(file: &str) {
    let p1363 = file.ends_with("_p1363_test");
    let bitcoin = file.ends_with("_bitcoin_test");
    // cases that are `invalid` only because `s` is high: the default verification accepts them
    let mut high_s = 0;
    wp::run(file, |c| {
        let point = unhex(c.group.field("publicKey").field("uncompressed").str());
        let key = PublicKey::from_sec1_uncompressed(&point)
            .map_err(|e| format!("group key refused: {e:?}"))?;
        let d = digest(c.group_str("sha"), &c.hex("msg"));
        let sig = c.hex("sig");
        let ok = if p1363 {
            k1::verify(&key, &d, &sig).is_ok()
        } else {
            k1::verify_der(&key, &d, &sig).is_ok()
        };
        if !bitcoin {
            return judge(c, ok, None);
        }
        let strict = k1::verify_der_low_s(&key, &d, &sig).is_ok();
        if ok && !strict {
            high_s += 1;
            let raw = k1::parse_der(&sig).map_err(|e| format!("{e:?}"))?;
            check(
                k1::verify_low_s(&key, &d, &raw).is_err(),
                "verify_low_s accepted a high s",
            )?;
            check(
                c.verdict == Verdict::Invalid,
                "a high s the file calls valid",
            )?;
        }
        judge(c, strict, None)
    });
    if bitcoin {
        assert_eq!(high_s, HIGH_S, "cases only the low-s rule refuses");
    }
}

/// Cases of the `bitcoin` file that are valid ECDSA and `invalid` only under the low-s rule (see [`ecdsa`]): the
/// malleability case and tcId 388.
const HIGH_S: usize = 2;

wp::files!(
    ecdsa,
    prefixes ["ecdsa_secp256k1"],
    k1_sha256 => "ecdsa_secp256k1_sha256_test",
    k1_sha256_p1363 => "ecdsa_secp256k1_sha256_p1363_test",
    k1_sha256_bitcoin => "ecdsa_secp256k1_sha256_bitcoin_test",
    k1_sha3_256 => "ecdsa_secp256k1_sha3_256_test",
    k1_sha3_512 => "ecdsa_secp256k1_sha3_512_test",
    k1_sha512 => "ecdsa_secp256k1_sha512_test",
    k1_sha512_p1363 => "ecdsa_secp256k1_sha512_p1363_test",
    k1_shake128 => "ecdsa_secp256k1_shake128_test",
    k1_shake128_p1363 => "ecdsa_secp256k1_shake128_p1363_test",
    k1_shake256 => "ecdsa_secp256k1_shake256_test",
    k1_shake256_p1363 => "ecdsa_secp256k1_shake256_p1363_test",
);

/// `(r, s)` and `(r, n - s)` both verify; the strict verification takes exactly the one with the low `s`, raw and DER.
#[test]
fn only_the_strict_verification_refuses_the_other_s() {
    // the group order, RFC 9591 section 6.5
    let n = Uint::from_be_bytes(&unhex(
        "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
    ))
    .unwrap();
    let mut scalar = [0x5au8; 32];
    scalar[0] = 0x01;
    let key = SecretKey::from_bytes(&scalar).unwrap();
    let public = key.public_key();
    let half = n.shr(1);
    for i in 0..16u8 {
        let digest = [i; 32];
        let mut nonce = [0x33u8; 32];
        nonce[31] = i + 1;
        let sig = k1::sign_with_nonce(&key, &digest, &nonce).unwrap();
        let s = Uint::from_be_bytes(&sig[32..]).unwrap();
        let mut other = sig;
        other[32..].copy_from_slice(&n.sub(&s).unwrap().to_be_bytes_padded(32).unwrap());
        for candidate in [sig, other] {
            let low = Uint::from_be_bytes(&candidate[32..]).unwrap() <= half;
            assert!(k1::verify(&public, &digest, &candidate).is_ok(), "{i}");
            assert_eq!(k1::verify_low_s(&public, &digest, &candidate).is_ok(), low);
            let der = k1::encode_der(&candidate).unwrap();
            assert_eq!(k1::verify_der_low_s(&public, &digest, &der).is_ok(), low);
        }
        // a low s does not make a wrong digest verify
        assert!(k1::verify_low_s(&public, &[0xee; 32], &sig).is_err());
    }
}
