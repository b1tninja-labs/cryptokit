//! Project Wycheproof X25519. `acceptable` cases (twist points, non-canonical `u`, low order): the raw function gives
//! the file's value in every case, and `diffie_hellman` refuses exactly the all-zero ones (RFC 7748 6.1).
#![cfg(feature = "x25519")]

#[path = "common/public_key_wycheproof.rs"]
mod wp;
#[path = "common/wy_decode.rs"]
mod wyd;

use cryptokit::x25519;
use cryptokit::x25519::{SecretKey, diffie_hellman, x25519};
use wp::{Verdict, check};
use wyd::Enc;

fn run(file: &str) {
    wp::run(file, |c| {
        let key = |name: &str| -> Result<[u8; 32], String> {
            c.hex(name)
                .try_into()
                .map_err(|_| format!("{name} is not 32 octets"))
        };
        let (public, private, shared) = (key("public")?, key("private")?, key("shared")?);
        check(x25519(&private, &public) == shared, "raw function")?;
        let zero = shared == [0; 32];
        check(
            zero == c.has_flag("ZeroSharedSecret"),
            "the ZeroSharedSecret flag and the value disagree",
        )?;
        check(
            c.verdict == Verdict::Acceptable || (c.verdict == Verdict::Valid && !zero),
            "unexpected verdict",
        )?;
        let dh = diffie_hellman(&SecretKey::from_random_octets(private), &public);
        match dh {
            Ok(z) => check(!zero && *z.as_bytes() == shared, "agreement"),
            Err(_) => check(zero, "non-zero shared secret refused"),
        }
    });
}

/// The ASN.1, JWK and PEM files: the test unwraps the keys (`common/wy_decode.rs`) and pins how many non-valid cases
/// it refuses before the crate sees them.
fn wrapped(file: &str) {
    let mut refused = 0;
    wp::run(file, |c| {
        wyd::wrapped_xdh_case!(x25519, file, c, refused, 32)
    });
    let want = match Enc::of(file) {
        Enc::Asn => 19,
        Enc::Jwk => 13,
        Enc::Pem => 0,
    };
    assert_eq!(refused, want, "{file}: cases refused by the test's decoder");
}

fn either(file: &str) {
    if file == "x25519_test" {
        run(file);
    } else {
        wrapped(file);
    }
}

wp::files!(
    either,
    prefixes ["x25519_"],
    x25519_raw => "x25519_test",
    x25519_asn => "x25519_asn_test",
    x25519_jwk => "x25519_jwk_test",
    x25519_pem => "x25519_pem_test",
);
