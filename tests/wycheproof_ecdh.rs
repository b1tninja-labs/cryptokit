//! Project Wycheproof ECDH over P-256, P-384 and P-521. The `ecpoint` files give raw SEC1 points; there the one
//! `acceptable` class (a compressed point) is refused. The SPKI, PEM and JWK files are unwrapped by the test
//! (`common/wy_decode.rs`), which pins how many non-valid cases it refuses before the crate sees them.
#![cfg(feature = "ecc")]

#[path = "common/public_key_wycheproof.rs"]
mod wp;
#[path = "common/wy_decode.rs"]
mod wyd;

use cryptokit::{p256, p384, p521};
use wp::{Case, Verdict, check};

/// How many cases of a wrapped-key file the test's decoder refuses.
const REFUSED: &[(&str, usize)] = &[
    ("ecdh_secp256r1_test", 249),
    ("ecdh_secp256r1_pem_test", 249),
    ("ecdh_secp256r1_webcrypto_test", 5),
    ("ecdh_secp384r1_test", 249),
    ("ecdh_secp384r1_pem_test", 249),
    ("ecdh_secp384r1_webcrypto_test", 5),
    ("ecdh_secp521r1_test", 247),
    ("ecdh_secp521r1_pem_test", 247),
    ("ecdh_secp521r1_webcrypto_test", 5),
];

fn wrapped(file: &str) {
    let mut refused = 0;
    wp::run(file, |c| {
        if file.contains("secp256r1") {
            wyd::wrapped_ecdh_case!(p256, file, c, refused)
        } else if file.contains("secp384r1") {
            wyd::wrapped_ecdh_case!(p384, file, c, refused)
        } else {
            wyd::wrapped_ecdh_case!(p521, file, c, refused)
        }
    });
    let want = REFUSED.iter().find(|e| e.0 == file).expect("pinned").1;
    assert_eq!(refused, want, "{file}: cases refused by the test's decoder");
}

/// The private key as `len` big-endian octets: the files write it with or without leading zero octets.
fn pad(mut v: Vec<u8>, len: usize) -> Vec<u8> {
    while v.len() > len && v[0] == 0 {
        v.remove(0);
    }
    assert!(v.len() <= len, "scalar wider than {len} octets");
    let mut out = vec![0; len - v.len()];
    out.extend(v);
    out
}

macro_rules! agree_case {
    ($curve:ident, $c:expr) => {{
        let c: &Case<'_> = $c;
        let public = c.hex("public");
        let sk = $curve::SecretKey::from_bytes(&pad(c.hex("private"), $curve::SCALAR_LEN))
            .map_err(|e| format!("private key refused: {e:?}"))?;
        let peer = $curve::PublicKey::from_sec1_uncompressed(&public);
        match c.verdict {
            Verdict::Valid => {
                let peer = peer.map_err(|e| format!("valid point refused: {e:?}"))?;
                let z = $curve::ecdh(&sk, &peer).map_err(|e| format!("ecdh: {e:?}"))?;
                check(
                    z.as_bytes()[..] == c.hex("shared")[..],
                    "wrong shared secret",
                )
            }
            Verdict::Invalid => check(peer.is_err(), "invalid point accepted"),
            Verdict::Acceptable => {
                check(
                    c.has_flag("CompressedPoint") && matches!(public.first(), Some(2 | 3)),
                    "an acceptable case that is not a compressed point",
                )?;
                check(peer.is_err(), "compressed point accepted")
            }
        }
    }};
}

fn ecdh(file: &str) {
    wp::run(file, |c| match c.group_str("curve") {
        "secp256r1" => agree_case!(p256, c),
        "secp384r1" => agree_case!(p384, c),
        "secp521r1" => agree_case!(p521, c),
        other => Err(format!("curve {other}")),
    });
}

/// The raw-point files and the wrapped-key files.
fn either(file: &str) {
    if file.ends_with("_ecpoint_test") {
        ecdh(file);
    } else {
        wrapped(file);
    }
}

wp::files!(
    either,
    prefixes ["ecdh_secp256r1", "ecdh_secp384r1", "ecdh_secp521r1"],
    ecdh_p256_ecpoint => "ecdh_secp256r1_ecpoint_test",
    ecdh_p384_ecpoint => "ecdh_secp384r1_ecpoint_test",
    ecdh_p521_ecpoint => "ecdh_secp521r1_ecpoint_test",
    ecdh_p256_spki => "ecdh_secp256r1_test",
    ecdh_p256_pem => "ecdh_secp256r1_pem_test",
    ecdh_p256_jwk => "ecdh_secp256r1_webcrypto_test",
    ecdh_p384_spki => "ecdh_secp384r1_test",
    ecdh_p384_pem => "ecdh_secp384r1_pem_test",
    ecdh_p384_jwk => "ecdh_secp384r1_webcrypto_test",
    ecdh_p521_spki => "ecdh_secp521r1_test",
    ecdh_p521_pem => "ecdh_secp521r1_pem_test",
    ecdh_p521_jwk => "ecdh_secp521r1_webcrypto_test",
);
