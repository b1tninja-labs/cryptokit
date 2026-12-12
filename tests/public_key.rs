//! The public-key rows of `ROADMAP.md`: one test per built row, and ignored stubs for the unbuilt ones (fill them in;
//! never delete them).

#[cfg(any(feature = "x25519", feature = "ecc"))]
#[path = "common/json.rs"]
mod json;
#[cfg(all(feature = "rsa", feature = "sha1", feature = "sha2"))]
#[path = "common/public_key_rfc8448.rs"]
mod rfc8448;
#[cfg(all(feature = "rsa", feature = "sha1", feature = "sha2"))]
#[path = "common/public_key_support.rs"]
mod support;

/// `pk.bignum` (RFC 8017): the size bound, and the secret-exponent exponentiation against the public one and Fermat.
/// More in `tests/bignum.rs`.
#[cfg(feature = "bignum")]
#[test]
fn bignum() {
    use cryptokit::Error;
    use cryptokit::bignum::{MAX_BITS, Uint};
    let max = vec![0xff; MAX_BITS / 8];
    assert_eq!(Uint::from_be_bytes(&max).unwrap().bits(), MAX_BITS);
    let over = [&[1u8][..], &max].concat();
    assert!(matches!(Uint::from_be_bytes(&over), Err(Error::TooLong(_))));
    // 2^521 - 1 is prime, so a^(p - 1) = 1 and a^p = a.
    let p = Uint::one().shl(521).unwrap().sub(&Uint::one()).unwrap();
    let p1 = p.sub(&Uint::one()).unwrap();
    for a in [2u64, 3, 0xdead_beef_0bad_cafe] {
        let a = Uint::from_u64(a);
        assert!(a.mod_exp_secret(&p1, &p).unwrap().is_one());
        assert_eq!(a.mod_exp(&p, &p).unwrap(), a);
        let e = Uint::from_u64(0x1234_5678_9abc_def1);
        assert_eq!(
            a.mod_exp_secret(&e, &p).unwrap(),
            a.mod_exp(&e, &p).unwrap()
        );
    }
    // The secret path reduces nothing: an unreduced base is refused.
    assert!(p.mod_exp_secret(&Uint::one(), &p).is_err());
}

/// `pk.rsa` (RFC 8017): the RFC 8448 server's PSS and PKCS#1 v1.5 signatures verify, and a test-only key signs,
/// verifies and decrypts. More in `tests/rsa.rs`, `tests/audit_rsa.rs` and `tests/wycheproof_rsa.rs`.
#[cfg(all(feature = "rsa", feature = "sha1", feature = "sha2"))]
#[test]
fn rsa() {
    use cryptokit::rsa::{HashAlg, RsaPrivateKey, RsaPublicKey};
    use rfc8448::{RFC8448_0_CERT_SIG, RFC8448_0_CERT_TBS_SHA256, RFC8448_0_E, RFC8448_0_N};
    use support::{TestHasher, gen_key, sha256, unhex};

    let server =
        RsaPublicKey::from_be_bytes(&unhex(RFC8448_0_N), &RFC8448_0_E.to_be_bytes()).unwrap();
    let (d, sig) = (unhex(RFC8448_0_CERT_TBS_SHA256), unhex(RFC8448_0_CERT_SIG));
    server.verify_pkcs1_v15(HashAlg::Sha256, &d, &sig).unwrap();
    assert!(
        server
            .verify_pkcs1_v15(HashAlg::Sha256, &sha256(b"x"), &sig)
            .is_err()
    );

    let k = gen_key(0x5eed_0001, 1024, 65537);
    let private = RsaPrivateKey::from_be_bytes(&k.n, &k.e, &k.d).unwrap();
    let public = private.public_key();
    let d = sha256(b"pk.rsa");
    let other = sha256(b"pk.rsb");
    let h = HashAlg::Sha256;

    let sig = private.sign_pkcs1_v15(h, &d).unwrap();
    public.verify_pkcs1_v15(h, &d, &sig).unwrap();
    assert!(public.verify_pkcs1_v15(h, &other, &sig).is_err());

    let sig = private.sign_pss(&TestHasher, h, h, &d, &[7; 32]).unwrap();
    public.verify_pss(&TestHasher, h, h, 32, &d, &sig).unwrap();
    assert!(
        public
            .verify_pss(&TestHasher, h, h, 32, &other, &sig)
            .is_err()
    );

    let ct = public
        .encrypt_pkcs1_v15(b"secret", &[9; 128 - 6 - 3])
        .unwrap();
    assert_eq!(private.decrypt_pkcs1_v15(&ct).unwrap(), b"secret");
    assert_eq!(private.decrypt_pkcs1_v15_fixed(&ct, b"------"), b"secret");
}

/// `pk.x25519` (RFC 7748 6.1): the Diffie-Hellman example, and an all-zero result refused.
#[cfg(feature = "x25519")]
#[test]
fn x25519() {
    use cryptokit::x25519::{SecretKey, diffie_hellman};
    let a = SecretKey::from_random_octets(hex32(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    ));
    let b = SecretKey::from_random_octets(hex32(
        "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
    ));
    let shared = hex32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    assert_eq!(
        diffie_hellman(&a, &b.public_key()).unwrap().as_bytes(),
        &shared
    );
    assert_eq!(
        diffie_hellman(&b, &a.public_key()).unwrap().as_bytes(),
        &shared
    );
    // u = 0 and u = 1 have small order.
    let mut one = [0; 32];
    one[0] = 1;
    assert!(diffie_hellman(&a, &[0; 32]).is_err());
    assert!(diffie_hellman(&a, &one).is_err());
}

#[cfg(feature = "x25519")]
fn hex32(s: &str) -> [u8; 32] {
    json::unhex(s).try_into().expect("32 octets")
}

/// `pk.ecdh` (SP 800-186): on each curve the first Wycheproof `ecpoint` case agrees, and a point off the curve, a
/// compressed point and a truncated point are refused. More in `tests/ec_nist.rs`, `tests/ec_p521.rs` and
/// `tests/wycheproof_ecdh.rs`.
#[cfg(feature = "ecc")]
#[test]
fn ecdh() {
    use cryptokit::{p256, p384, p521};
    macro_rules! curve {
        ($c:ident, $file:literal) => {{
            let data = json::parse_file(concat!("tests/data/wycheproof/", $file, ".json"));
            let case = &data.field("testGroups").arr()[0].field("tests").arr()[0];
            assert_eq!(case.field("result").str(), "valid");
            let mut private = case.hex("private");
            while private.len() > $c::SCALAR_LEN {
                assert_eq!(private.remove(0), 0);
            }
            while private.len() < $c::SCALAR_LEN {
                private.insert(0, 0);
            }
            let sk = $c::SecretKey::from_bytes(&private).unwrap();
            let public = case.hex("public");
            let peer = $c::PublicKey::from_sec1_uncompressed(&public).unwrap();
            assert_eq!(
                $c::ecdh(&sk, &peer).unwrap().as_bytes()[..],
                case.hex("shared")[..]
            );
            let mut off = public.clone();
            *off.last_mut().unwrap() ^= 1;
            assert!($c::PublicKey::from_sec1_uncompressed(&off).is_err());
            let mut form = public.clone();
            form[0] = 2;
            assert!($c::PublicKey::from_sec1_uncompressed(&form).is_err());
            assert!($c::PublicKey::from_sec1_uncompressed(&public[1..]).is_err());
        }};
    }
    curve!(p256, "ecdh_secp256r1_ecpoint_test");
    curve!(p384, "ecdh_secp384r1_ecpoint_test");
    curve!(p521, "ecdh_secp521r1_ecpoint_test");
}

/// `pk.ecdsa` (FIPS 186-5, RFC 6979 A.2.5): deterministic signing gives the published P-256 signature, which verifies
/// raw and as DER and not for another digest. More in `tests/ec_ecdsa.rs`, `tests/ec_p521.rs` and
/// `tests/wycheproof_ecdsa.rs`.
#[cfg(all(feature = "ecc", feature = "hmac", feature = "sha2"))]
#[test]
fn ecdsa() {
    use cryptokit::ecdsa::{Hmac, p256 as e256};
    use cryptokit::hmac::Hmac as HmacOf;
    use cryptokit::p256::SecretKey;
    use cryptokit::sha2::{Sha256, sha256};

    struct Mac;
    impl Hmac for Mac {
        fn output_len(&self) -> usize {
            32
        }
        fn mac(&self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
            let mut m = HmacOf::<Sha256>::new(key);
            for p in parts {
                m.update(p);
            }
            m.finalize().as_bytes().to_vec()
        }
    }

    let key = SecretKey::from_bytes(&json::unhex(
        "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721",
    ))
    .unwrap();
    let want = json::unhex(concat!(
        "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716",
        "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8",
    ));
    let d = sha256(b"sample");
    let sig = e256::sign_deterministic(&key, &d, &Mac).unwrap();
    assert_eq!(sig[..], want[..]);
    let public = key.public_key();
    e256::verify(&public, &d, &sig).unwrap();
    e256::verify_der(&public, &d, &e256::encode_der(&sig).unwrap()).unwrap();
    let other = sha256(b"sampld");
    assert!(e256::verify(&public, &other, &sig).is_err());
    let mut bad = sig;
    bad[63] ^= 1;
    assert!(e256::verify(&public, &d, &bad).is_err());
}

/// `pk.ffdhe` (RFC 7919): two parties agree in `ffdhe2048`, the public value is `2^x mod p`, and `1` and `p - 1` are
/// refused. All five groups are in `tests/ffdhe.rs`.
#[cfg(feature = "ffdh")]
#[allow(clippy::many_single_char_names)] // number-theory notation
#[test]
fn ffdhe() {
    use cryptokit::bignum::Uint;
    use cryptokit::ffdhe::{Group, PublicKey, SecretKey, agree};
    let g = Group::Ffdhe2048;
    let (xa, xb) = (vec![0x9a; g.exponent_len()], vec![0xc5; g.exponent_len()]);
    let a = SecretKey::from_random_octets(g, &xa).unwrap();
    let b = SecretKey::from_random_octets(g, &xb).unwrap();
    let z = agree(&a, &b.public_key()).unwrap();
    assert_eq!(z.as_bytes(), agree(&b, &a.public_key()).unwrap().as_bytes());
    assert_eq!(z.as_bytes().len(), g.prime_len());
    let p = Uint::from_be_bytes(&g.prime_be()).unwrap();
    let y = Uint::from_u64(2)
        .mod_exp(&Uint::from_be_bytes(&xa).unwrap(), &p)
        .unwrap();
    assert_eq!(
        a.public_key().as_bytes(),
        &y.to_be_bytes_padded(g.prime_len()).unwrap()[..]
    );
    let enc = |u: &Uint| u.to_be_bytes_padded(g.prime_len()).unwrap();
    assert!(PublicKey::from_bytes(g, &enc(&Uint::one())).is_err());
    assert!(PublicKey::from_bytes(g, &enc(&p.sub(&Uint::one()).unwrap())).is_err());
}

#[test]
#[ignore = "not implemented: pk.modp"]
fn modp() {
    panic!("not implemented: pk.modp");
}

#[test]
#[ignore = "not implemented: pk.ed25519"]
fn ed25519() {
    panic!("not implemented: pk.ed25519");
}
