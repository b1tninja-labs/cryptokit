//! Readers for the Wycheproof files that carry keys only wrapped: PEM, `SubjectPublicKeyInfo`, PKCS #8 and JWK. The
//! crate decodes none of these, so the decoding is the test's, strict, and a case it refuses is counted: each runner pins
//! how many cases never reached the crate. A `valid` case may never be refused here.
#![allow(
    dead_code,
    unused_imports,
    unused_macros,
    reason = "each test crate uses a different subset"
)]

use super::wp::{Case, Json};

/// How a file writes its keys.
#[derive(Clone, Copy)]
pub enum Enc {
    /// DER: `SubjectPublicKeyInfo` public keys; ECDH files write the scalar raw, XDH files as PKCS #8.
    Asn,
    /// PEM around `SubjectPublicKeyInfo` and PKCS #8.
    Pem,
    /// JSON Web Key objects.
    Jwk,
}

impl Enc {
    /// The encoding of a file, by its name.
    pub fn of(file: &str) -> Self {
        if file.ends_with("_pem_test") {
            Self::Pem
        } else if file.ends_with("_jwk_test") || file.ends_with("_webcrypto_test") {
            Self::Jwk
        } else {
            Self::Asn
        }
    }
}

/// Base64 of either alphabet, padding and line breaks ignored.
fn b64(s: &str) -> Option<Vec<u8>> {
    let (mut acc, mut bits, mut out) = (0u32, 0, Vec::new());
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' | b'\n' | b'\r' => continue,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((acc >> bits) & 0xff).unwrap());
        }
    }
    Some(out)
}

fn pem(s: &str) -> Option<Vec<u8>> {
    let body: String = s.lines().filter(|l| !l.starts_with("-----")).collect();
    b64(&body)
}

/// One DER element `(tag, content, rest)`.
fn der(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&l0, mut rest) = rest.split_first()?;
    let len = if l0 < 0x80 {
        usize::from(l0)
    } else {
        let n = usize::from(l0 & 0x7f);
        if n == 0 || n > 2 || rest.len() < n {
            return None;
        }
        let len = rest[..n].iter().fold(0, |a, b| (a << 8) | usize::from(*b));
        if len < 0x80 || rest[0] == 0 {
            return None;
        }
        rest = &rest[n..];
        len
    };
    (rest.len() >= len).then(|| (tag, &rest[..len], &rest[len..]))
}

/// The BIT STRING payload of a `SubjectPublicKeyInfo` with exactly this algorithm content.
fn spki(input: &[u8], alg: &[u8]) -> Option<Vec<u8>> {
    let (0x30, body, []) = der(input)? else {
        return None;
    };
    let (0x30, a, bits) = der(body)? else {
        return None;
    };
    let (0x03, b, []) = der(bits)? else {
        return None;
    };
    (a == alg && b.first() == Some(&0)).then(|| b[1..].to_vec())
}

/// The `privateKey` OCTET STRING content of a PKCS #8 `PrivateKeyInfo`.
fn pkcs8(input: &[u8]) -> Option<&[u8]> {
    let (0x30, body, []) = der(input)? else {
        return None;
    };
    let (0x02, _, r) = der(body)? else {
        return None;
    };
    let (0x30, _, r) = der(r)? else { return None };
    let (0x04, k, _) = der(r)? else { return None };
    Some(k)
}

/// Big-endian integer to exactly `len` octets; `None` if it does not fit.
fn pad(mut v: &[u8], len: usize) -> Option<Vec<u8>> {
    while v.len() > len && v[0] == 0 {
        v = &v[1..];
    }
    (v.len() <= len).then(|| {
        let mut out = vec![0; len - v.len()];
        out.extend_from_slice(v);
        out
    })
}

fn member<'a>(j: &'a Json, key: &str) -> Option<&'a str> {
    match j.get(key) {
        Some(Json::Str(s)) => Some(s),
        _ => None,
    }
}

/// The content octets of the named curve's OID (`OBJECT IDENTIFIER` content) and its JWK `crv` name.
fn curve(file: &str) -> (&'static [u8], &'static str) {
    let has = |name: &str| file.contains(name);
    if has("secp224r1") {
        (&[0x2b, 0x81, 0x04, 0x00, 0x21], "P-224")
    } else if has("secp256r1") {
        (&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07], "P-256")
    } else if has("secp384r1") {
        (&[0x2b, 0x81, 0x04, 0x00, 0x22], "P-384")
    } else if has("secp521r1") {
        (&[0x2b, 0x81, 0x04, 0x00, 0x23], "P-521")
    } else if has("secp256k1") {
        (&[0x2b, 0x81, 0x04, 0x00, 0x0a], "P-256K")
    } else if has("sect283k1") {
        (&[0x2b, 0x81, 0x04, 0x00, 0x10], "")
    } else if has("sect283r1") {
        (&[0x2b, 0x81, 0x04, 0x00, 0x11], "")
    } else if has("sect409k1") {
        (&[0x2b, 0x81, 0x04, 0x00, 0x24], "")
    } else if has("sect409r1") {
        (&[0x2b, 0x81, 0x04, 0x00, 0x25], "")
    } else if has("sect571k1") {
        (&[0x2b, 0x81, 0x04, 0x00, 0x26], "")
    } else if has("sect571r1") {
        (&[0x2b, 0x81, 0x04, 0x00, 0x27], "")
    } else {
        panic!("{file}: unknown curve")
    }
}

/// The public point (SEC1) and the private scalar (`len` octets) of an ECDH case, each as far as it decodes.
pub fn ec_keys(file: &str, c: &Case<'_>, len: usize) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
    let (oid, crv) = curve(file);
    // AlgorithmIdentifier content: id-ecPublicKey and the named curve.
    let mut alg = vec![0x06, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06];
    alg.push(u8::try_from(oid.len()).unwrap());
    alg.extend_from_slice(oid);
    let sec1_private = |k: &[u8]| -> Option<Vec<u8>> {
        let (0x30, body, []) = der(k)? else {
            return None;
        };
        let (0x02, _, r) = der(body)? else {
            return None;
        };
        let (0x04, d, _) = der(r)? else { return None };
        pad(d, len)
    };
    let t = c.test;
    match Enc::of(file) {
        Enc::Asn => (spki(&t.hex("public"), &alg), pad(&t.hex("private"), len)),
        Enc::Pem => (
            pem(t.field("public").str()).and_then(|d| spki(&d, &alg)),
            pem(t.field("private").str()).and_then(|d| pkcs8(&d).and_then(sec1_private)),
        ),
        Enc::Jwk => {
            let public = t.field("public");
            let point = (|| {
                if member(public, "kty")? != "EC" || member(public, "crv")? != crv {
                    return None;
                }
                let (x, y) = (b64(member(public, "x")?)?, b64(member(public, "y")?)?);
                // RFC 7518 6.2.1: full-width coordinates
                (x.len() == len && y.len() == len).then(|| [&[4u8][..], &x, &y].concat())
            })();
            let d = member(t.field("private"), "d")
                .and_then(b64)
                .and_then(|d| pad(&d, len));
            (point, d)
        }
    }
}

/// The public and private keys of an X25519 or X448 case, each as far as it decodes.
pub fn x_keys(file: &str, c: &Case<'_>) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
    let (oid, crv) = if file.starts_with("x25519") {
        (0x6e, "X25519")
    } else {
        (0x6f, "X448")
    };
    let alg = [0x06, 3, 0x2b, 0x65, oid];
    let private = |d: Vec<u8>| {
        let (0x04, key, []) = der(pkcs8(&d)?)? else {
            return None;
        };
        Some(key.to_vec())
    };
    let t = c.test;
    match Enc::of(file) {
        Enc::Asn => (spki(&t.hex("public"), &alg), private(t.hex("private"))),
        Enc::Pem => (
            pem(t.field("public").str()).and_then(|d| spki(&d, &alg)),
            pem(t.field("private").str()).and_then(private),
        ),
        Enc::Jwk => {
            let get = |j: &Json, k: &str| {
                (member(j, "kty")? == "OKP" && member(j, "crv")? == crv).then_some(())?;
                b64(member(j, k)?)
            };
            (get(t.field("public"), "x"), get(t.field("private"), "d"))
        }
    }
}

/// One ECDH case of a wrapped-key file: `Ok` or why it failed; `$refused` counts the cases this module's decoder turned
/// away. An `acceptable` case (explicit parameters, a loose encoding, a compressed point) may be refused; if it is
/// accepted the secret must be the file's.
macro_rules! wrapped_ecdh_case {
    ($curve:ident, $file:expr, $c:expr, $refused:expr) => {{
        let c: &$crate::wp::Case<'_> = $c;
        let (point, d) = $crate::wyd::ec_keys($file, c, $curve::SCALAR_LEN);
        let valid = c.verdict == $crate::wp::Verdict::Valid;
        match (point, d) {
            (Some(point), Some(d)) => match $curve::SecretKey::from_bytes(&d) {
                Err(e) => $crate::wp::check(!valid, &format!("private key refused: {e:?}")),
                Ok(sk) => {
                    let z =
                        $curve::PublicKey::from_sec1(&point).and_then(|p| $curve::ecdh(&sk, &p));
                    match (c.verdict, z) {
                        ($crate::wp::Verdict::Invalid, Ok(_)) => {
                            Err("invalid input accepted".to_owned())
                        }
                        ($crate::wp::Verdict::Valid, Err(e)) => {
                            Err(format!("valid input refused: {e:?}"))
                        }
                        (_, Err(_)) => Ok(()),
                        (_, Ok(z)) => $crate::wp::check(
                            z.as_bytes()[..] == c.hex("shared")[..],
                            "wrong shared secret",
                        ),
                    }
                }
            },
            _ => {
                $refused += 1;
                $crate::wp::check(!valid, "the test's decoder refused a valid case")
            }
        }
    }};
}
pub(crate) use wrapped_ecdh_case;

/// One X25519 or X448 case of a wrapped-key file: the raw function gives the file's value, and the checked agreement
/// refuses exactly the all-zero output (RFC 7748 6).
macro_rules! wrapped_xdh_case {
    ($curve:ident, $file:expr, $c:expr, $refused:expr, $len:literal) => {{
        let c: &$crate::wp::Case<'_> = $c;
        let (public, private) = $crate::wyd::x_keys($file, c);
        let public: Option<[u8; $len]> = public.and_then(|p| p.try_into().ok());
        let private: Option<[u8; $len]> = private.and_then(|p| p.try_into().ok());
        match (public, private) {
            (Some(p), Some(d)) => {
                let z = $curve::$curve(&d, &p);
                let checked = $curve::diffie_hellman(&$curve::SecretKey::from_random_octets(d), &p);
                $crate::wp::check(z[..] == c.hex("shared")[..], "wrong shared secret").and_then(
                    |()| {
                        $crate::wp::check(
                            checked.is_ok() == z.iter().any(|&b| b != 0),
                            "diffie_hellman disagrees",
                        )
                    },
                )
            }
            _ => {
                $refused += 1;
                $crate::wp::check(
                    c.verdict != $crate::wp::Verdict::Valid,
                    "the test's decoder refused a valid case",
                )
            }
        }
    }};
}
pub(crate) use wrapped_xdh_case;
