//! The FIPS mode (`fips-mode`) and the prime curves beyond P-256, P-384 and P-521, entered for real, in a binary of its
//! own because the switch is one way (as `tests/fips_mode.rs`). What the mode does with these curves:
//!
//! * P-224 is approved for ECDSA (FIPS 186-5 table 1 lists `len(n)` from 224) and for ECDH (SP 800-56A rev. 3 table 24)
//!   and runs its own self-test (`EcSmall`) before first use;
//! * P-192 may **verify** only, as legacy use (SP 800-131A rev. 2 table 2: `160 <= len(n) < 224`); it may not sign, agree
//!   or generate a key;
//! * the Brainpool curves are refused outright. SP 800-186 appendix H.1 *allows* them for interoperability, but this
//!   crate's mode approves only what its owner listed (P-224, P-256, P-384, P-521): the refusal is a decision, written down
//!   in `docs/notes/ec-curves.md`, not something SP 800-186 says;
//! * X448 is refused like X25519.
//!
//! **The mode is not a FIPS 140-3 validation** (`docs/notes/fips-selftests.md`).
#![cfg(all(feature = "fips-mode", feature = "full"))]

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;

use cryptokit::error::Error;
use cryptokit::fips::{self, HmacSha224, HmacSha256};
use cryptokit::policy::{Alg, Curve, Policy};
use cryptokit::selftest;
use cryptokit::sha2::{sha224, sha256};
use cryptokit::{bp256r1, bp512r1, ecdsa, p192, p224, x448};

fn unhex(s: &str) -> Vec<u8> {
    let s = if s.len() % 2 == 1 {
        format!("0{s}")
    } else {
        s.to_owned()
    };
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// One row of the RFC 6979 vectors: the curve's, for this hash and "sample".
fn rfc6979(curve: &str, hash: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/rfc6979_ecdsa.tsv");
    let text = std::fs::read_to_string(path).unwrap();
    let row: Vec<&str> = text
        .lines()
        .filter(|l| !l.starts_with('#'))
        .map(|l| l.split('\t').collect::<Vec<_>>())
        .find(|r| r[0] == curve && r[4] == hash && r[5] == "sample")
        .unwrap();
    let pad = |s: &str, len: usize| {
        let v = unhex(s);
        let mut out = vec![0u8; len - v.len()];
        out.extend(v);
        out
    };
    let len = if curve == "P-192" { 24 } else { 28 };
    let mut public = vec![4u8];
    public.extend(pad(row[2], len));
    public.extend(pad(row[3], len));
    let mut sig = pad(row[7], len);
    sig.extend(pad(row[8], len));
    (pad(row[1], len), public, sig)
}

#[allow(
    clippy::needless_pass_by_value,
    reason = "the call sites hand over the result"
)]
fn fips_error<T: std::fmt::Debug>(what: &str, r: Result<T, Error>) {
    assert!(matches!(r, Err(Error::Fips(_))), "{what}: {r:?}");
}

fn panics<T>(what: &str, f: impl FnOnce() -> T) {
    let msg = catch_unwind(AssertUnwindSafe(f)).err().map(|e| {
        e.downcast_ref::<String>()
            .cloned()
            .or_else(|| e.downcast_ref::<&str>().map(|s| (*s).to_owned()))
    });
    let msg = msg
        .unwrap_or_else(|| panic!("{what} did not panic"))
        .unwrap_or_default();
    assert!(msg.starts_with("cryptokit: FIPS mode:"), "{what}: {msg}");
}

#[test]
fn p224_is_approved_and_signs_with_the_module_hmac() {
    fips::enable();
    let (private, public, sig) = rfc6979("P-224", "SHA-224");
    assert_eq!(selftest::ec_small(), Ok(()), "its own self-test");
    let key = p224::SecretKey::from_bytes(&private).unwrap();
    assert_eq!(key.public_key().to_sec1_uncompressed()[..], public[..]);
    let digest = sha224(b"sample");
    // RFC 6979 A.2.4: SHA-224, "sample"
    let got = ecdsa::p224::sign_deterministic(&key, &digest, &HmacSha224).unwrap();
    assert_eq!(got[..], sig[..]);
    let pk = p224::PublicKey::from_sec1_uncompressed(&public).unwrap();
    assert_eq!(ecdsa::p224::verify(&pk, &digest, &sig), Ok(()));
    // SHA-256 over a 224-bit curve is allowed (at least as strong as the curve), with the matching HMAC
    let d256 = sha256(b"sample");
    let sig256 = ecdsa::p224::sign_deterministic(&key, &d256, &HmacSha256).unwrap();
    assert_eq!(ecdsa::p224::verify(&pk, &d256, &sig256), Ok(()));
    // a digest shorter than the curve's order, a mismatched HMAC and a caller-chosen nonce are refused as on every curve
    fips_error(
        "SHA-1 sized digest",
        ecdsa::p224::sign_deterministic(&key, &[1; 20], &HmacSha256),
    );
    fips_error(
        "HMAC of another hash",
        ecdsa::p224::sign_deterministic(&key, &digest, &HmacSha256),
    );
    fips_error(
        "nonce",
        ecdsa::p224::sign_with_nonce(&key, &digest, &[1; 28]),
    );
    // key generation with its pair-wise test, and ECDH
    let fresh = p224::SecretKey::from_random_octets(&[0x42; 28]).unwrap();
    let other = p224::SecretKey::from_random_octets(&[0x24; 28]).unwrap();
    let z1 = p224::ecdh(&fresh, &other.public_key()).unwrap();
    let z2 = p224::ecdh(&other, &fresh.public_key()).unwrap();
    assert_eq!(z1.as_bytes(), z2.as_bytes());
    assert_eq!(selftest::status(), Ok(()));
}

#[test]
fn p192_may_only_verify() {
    fips::enable();
    let (private, public, sig) = rfc6979("P-192", "SHA-256");
    let digest = sha256(b"sample");
    let pk = p192::PublicKey::from_sec1_uncompressed(&public).unwrap();
    assert_eq!(
        ecdsa::p192::verify(&pk, &digest, &sig),
        Ok(()),
        "legacy verification"
    );
    let key = p192::SecretKey::from_bytes(&private).unwrap();
    fips_error(
        "sign",
        ecdsa::p192::sign_deterministic(&key, &digest, &HmacSha256),
    );
    fips_error(
        "nonce",
        ecdsa::p192::sign_with_nonce(&key, &digest, &[1; 24]),
    );
    fips_error(
        "key generation",
        p192::SecretKey::from_random_octets(&[0x42; 24]),
    );
    fips_error("ECDH", p192::ecdh(&key, &pk));
    panics("public key from a private key", || key.public_key());
}

#[test]
fn the_brainpool_curves_are_refused_everywhere() {
    fips::enable();
    // brainpoolP256r1: G, and the scalar 1 (public key data cannot be derived in the mode, so use the specification's G)
    let gx = unhex("8bd2aeb9cb7e57cb2c4b482ffc81b7afb9de27e1e3bd23c23a4453bd9ace3262");
    let gy = unhex("547ef835c3dac4fd97f8461a14611dc9c27745132ded8e545c1d54c72f046997");
    let mut point = vec![4u8];
    point.extend(&gx);
    point.extend(&gy);
    let pk = bp256r1::PublicKey::from_sec1_uncompressed(&point).unwrap();
    let mut d = [0u8; 32];
    d[31] = 7;
    let key = bp256r1::SecretKey::from_bytes(&d).unwrap();
    let digest = sha256(b"sample");
    fips_error(
        "ECDSA verify",
        ecdsa::bp256r1::verify(&pk, &digest, &[1; 64]),
    );
    fips_error(
        "ECDSA verify, DER",
        ecdsa::bp256r1::verify_der(&pk, &digest, &ecdsa::bp256r1::encode_der(&[1; 64]).unwrap()),
    );
    fips_error(
        "ECDSA sign",
        ecdsa::bp256r1::sign_deterministic(&key, &digest, &HmacSha256),
    );
    fips_error("ECDH", bp256r1::ecdh(&key, &pk));
    fips_error(
        "key generation",
        bp256r1::SecretKey::from_random_octets(&[0x42; 32]),
    );
    panics("public key", || key.public_key());
    // the largest, to see that the refusal does not depend on the size
    fips_error(
        "P512 key generation",
        bp512r1::SecretKey::from_random_octets(&[0x42; 64]),
    );
    // parsing a point is not an operation of the mode
    assert!(bp256r1::PublicKey::from_sec1_compressed(&pk.to_sec1_compressed()).is_ok());
}

#[test]
fn x448_is_refused_like_x25519() {
    fips::enable();
    let key = x448::SecretKey::from_random_octets([0x42; 56]);
    fips_error(
        "diffie_hellman",
        x448::diffie_hellman(&key, &x448::BASEPOINT),
    );
    panics("x448", || x448::x448(&[0x42; 56], &x448::BASEPOINT));
    panics("public key", || key.public_key());
}

/// The static profile says what the run-time mode does: the same curves sign, the same legacy curve verifies.
#[test]
fn policy_fips_agrees_with_the_mode() {
    let p = Policy::FIPS;
    for c in [Curve::P224, Curve::P256, Curve::P384, Curve::P521] {
        assert!(
            p.check_curve(c).is_ok() && p.check_verify_curve(c).is_ok(),
            "{c:?}"
        );
    }
    assert!(
        p.check_curve(Curve::P192).is_err(),
        "P-192 does not sign or agree"
    );
    assert!(
        p.check_verify_curve(Curve::P192).is_ok(),
        "P-192 verifies as legacy use"
    );
    for c in [
        Curve::BrainpoolP224r1,
        Curve::BrainpoolP256r1,
        Curve::BrainpoolP320r1,
        Curve::BrainpoolP384r1,
        Curve::BrainpoolP512r1,
    ] {
        assert!(
            p.check_curve(c).is_err() && p.check_verify_curve(c).is_err(),
            "{c:?}"
        );
    }
    assert!(p.check_alg(Alg::X448).is_err());
    assert!(
        Policy::PERMISSIVE
            .check_verify_curve(Curve::BrainpoolP512r1)
            .is_ok()
    );
}
