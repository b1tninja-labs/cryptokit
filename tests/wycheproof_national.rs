//! Project Wycheproof files of the national standards the crate implements: ARIA, Camellia, SEED and SM4 (CBC, CCM,
//! GCM, CMAC, key wrap), and HMAC-SM3. Every case of every file runs; the counts are pinned in `common/wy_sym.rs`.
#![cfg(all(
    feature = "aria",
    feature = "camellia",
    feature = "seed",
    feature = "sm4",
    feature = "sm3",
    feature = "ccm",
    feature = "gcm",
    feature = "cmac",
    feature = "kw",
    feature = "hmac"
))]

#[path = "common/wy_cbc.rs"]
mod cbc_pad;
#[path = "common/wy_sym.rs"]
mod wy;

use cryptokit::Error;
use cryptokit::aria::Aria;
use cryptokit::blockcipher::BlockCipher;
use cryptokit::camellia::Camellia;
use cryptokit::ccm::Ccm;
use cryptokit::cmac::Cmac;
use cryptokit::gcm::GcmWith;
use cryptokit::hmac::Hmac;
use cryptokit::keywrap;
use cryptokit::seed::Seed;
use cryptokit::sm3::Sm3;
use cryptokit::sm4::Sm4;
use wy::{Case, Verdict, check};

type Seal<'a> = &'a dyn Fn(&[u8], &[u8], &mut [u8], &mut [u8]) -> Result<(), Error>;
type Open<'a> = &'a dyn Fn(&[u8], &[u8], &mut [u8], &[u8]) -> Result<(), Error>;

/// A key the cipher refuses: only a case that is not `valid` may carry one.
fn refused_key(c: &Case<'_>, e: &Error) -> Result<(), String> {
    check(c.verdict != Verdict::Valid, &format!("key refused: {e:?}"))
}

/// The verdict of an AEAD case. An `acceptable` case may be refused; if it opens, it must be right.
fn aead(c: &Case<'_>, seal: Seal<'_>, open: Open<'_>) -> Result<(), String> {
    let (iv, aad, msg, ct, tag) = (
        c.hex("iv"),
        c.hex("aad"),
        c.hex("msg"),
        c.hex("ct"),
        c.hex("tag"),
    );
    let mut buf = ct.clone();
    match (c.verdict, open(&iv, &aad, &mut buf, &tag)) {
        (Verdict::Invalid, Ok(())) => Err("forgery or bad parameter accepted".to_owned()),
        (Verdict::Invalid, Err(_)) => check(
            buf == ct || buf.iter().all(|&b| b == 0),
            "plaintext released on failure",
        ),
        (Verdict::Valid, Err(e)) => Err(format!("valid refused: {e:?}")),
        (Verdict::Acceptable, Err(_)) => Ok(()),
        (_, Ok(())) => {
            check(buf == msg, "wrong plaintext")?;
            let mut out = vec![0; tag.len()];
            seal(&iv, &aad, &mut buf, &mut out).map_err(|e| format!("seal refused: {e:?}"))?;
            check(buf == ct && out == tag, "wrong ciphertext or tag on seal")
        }
    }
}

fn ccm_file<C: BlockCipher<Block = [u8; 16]>>(file: &str, new: fn(&[u8]) -> Result<C, Error>) {
    wy::run(file, |c| {
        let ccm = match new(&c.hex("key")) {
            Ok(k) => Ccm::new(k),
            Err(e) => return refused_key(c, &e),
        };
        aead(
            c,
            &|n, a, d, t| ccm.seal_detached(n, a, d, t),
            &|n, a, d, t| ccm.open_detached(n, a, d, t),
        )
    });
}

fn gcm_file<C: BlockCipher<Block = [u8; 16]>>(file: &str, new: fn(&[u8]) -> Result<C, Error>) {
    wy::run(file, |c| {
        let gcm = match new(&c.hex("key")).and_then(GcmWith::new) {
            Ok(k) => k,
            Err(e) => return refused_key(c, &e),
        };
        aead(
            c,
            &|n, a, d, t| gcm.seal_detached(n, a, d, t),
            &|n, a, d, t| gcm.open_detached(n, a, d, t),
        )
    });
}

fn cmac_file<C: BlockCipher<Block = [u8; 16]>>(file: &str, new: fn(&[u8]) -> Result<C, Error>) {
    wy::run(file, |c| {
        let cmac = match new(&c.hex("key")).and_then(Cmac::new) {
            Ok(k) => k,
            Err(e) => return refused_key(c, &e),
        };
        let (msg, tag) = (c.hex("msg"), c.hex("tag"));
        let mac = cmac.mac(&msg);
        let same = !tag.is_empty() && tag.len() <= 16 && mac[..tag.len()] == tag[..];
        let verified = cmac.verify(&msg, &tag).is_ok();
        match c.verdict {
            Verdict::Valid => check(same && verified, "valid tag refused"),
            Verdict::Invalid => check(!same && !verified, "invalid tag accepted"),
            Verdict::Acceptable => Err("an acceptable case with no decision".to_owned()),
        }
    });
}

/// Key wrap (`padded` false) and key wrap with padding. An `acceptable` case may be refused; never computed wrongly.
fn wrapping<C: BlockCipher<Block = [u8; 16]>>(
    file: &str,
    new: fn(&[u8]) -> Result<C, Error>,
    padded: bool,
) {
    wy::run(file, |c| {
        let k = match new(&c.hex("key")) {
            Ok(k) => k,
            Err(e) => return refused_key(c, &e),
        };
        let (msg, ct) = (c.hex("msg"), c.hex("ct"));
        let (w, u) = if padded {
            (
                keywrap::wrap_with_padding(&k, &msg),
                keywrap::unwrap_with_padding(&k, &ct),
            )
        } else {
            (keywrap::wrap(&k, &msg), keywrap::unwrap(&k, &ct))
        };
        match c.verdict {
            Verdict::Invalid => check(u.is_err(), "invalid wrapping unwrapped"),
            Verdict::Valid => check(
                w.as_ref().is_ok_and(|w| *w == ct) && u.as_ref().is_ok_and(|u| *u == msg),
                "refused or wrong",
            ),
            Verdict::Acceptable => check(
                w.map_or(true, |w| w == ct) && u.map_or(true, |u| u == msg),
                "an acceptable case computed a wrong value",
            ),
        }
    });
}

fn wrap_file<C: BlockCipher<Block = [u8; 16]>>(file: &str, new: fn(&[u8]) -> Result<C, Error>) {
    wrapping(file, new, false);
}

fn kwp_file<C: BlockCipher<Block = [u8; 16]>>(file: &str, new: fn(&[u8]) -> Result<C, Error>) {
    wrapping(file, new, true);
}

fn cbc_file<C: BlockCipher<Block = [u8; 16]>>(file: &str, new: fn(&[u8]) -> Result<C, Error>) {
    wy::run(file, |c| {
        let k = match new(&c.hex("key")) {
            Ok(k) => k,
            Err(e) => return refused_key(c, &e),
        };
        let iv: [u8; 16] = c.hex("iv").try_into().map_err(|_| "IV length")?;
        let (msg, ct) = (c.hex("msg"), c.hex("ct"));
        let plain = cbc_pad::decrypt(&k, &iv, &ct);
        match c.verdict {
            Verdict::Invalid => check(plain.is_none(), "bad padding accepted"),
            _ => check(
                cbc_pad::encrypt(&k, &iv, &msg) == ct && plain == Some(msg),
                "wrong CBC result",
            ),
        }
    });
}

#[test]
fn aria_cbc() {
    cbc_file("aria_cbc_pkcs5_test", Aria::new);
}

#[test]
fn aria_ccm() {
    ccm_file("aria_ccm_test", Aria::new);
}

#[test]
fn aria_gcm() {
    gcm_file("aria_gcm_test", Aria::new);
}

#[test]
fn aria_cmac() {
    cmac_file("aria_cmac_test", Aria::new);
}

#[test]
fn aria_wrap() {
    wrap_file("aria_wrap_test", Aria::new);
}

#[test]
fn aria_kwp() {
    kwp_file("aria_kwp_test", Aria::new);
}

#[test]
fn camellia_cbc() {
    cbc_file("camellia_cbc_pkcs5_test", Camellia::new);
}

#[test]
fn camellia_ccm() {
    ccm_file("camellia_ccm_test", Camellia::new);
}

#[test]
fn camellia_cmac() {
    cmac_file("camellia_cmac_test", Camellia::new);
}

#[test]
fn camellia_wrap() {
    wrap_file("camellia_wrap_test", Camellia::new);
}

#[test]
fn seed_ccm() {
    ccm_file("seed_ccm_test", Seed::new);
}

#[test]
fn seed_gcm() {
    gcm_file("seed_gcm_test", Seed::new);
}

#[test]
fn seed_wrap() {
    wrap_file("seed_wrap_test", Seed::new);
}

#[test]
fn sm4_ccm() {
    ccm_file("sm4_ccm_test", Sm4::new);
}

#[test]
fn sm4_gcm() {
    gcm_file("sm4_gcm_test", Sm4::new);
}

#[test]
fn hmac_sm3() {
    wy::run("hmac_sm3_test", |c| {
        let mut h = Hmac::<Sm3>::new(&c.hex("key"));
        h.update(&c.hex("msg"));
        let ok = h.verify_truncated(&c.hex("tag"));
        wy_judge(c, ok)
    });
}

fn wy_judge(c: &Case<'_>, ok: bool) -> Result<(), String> {
    match c.verdict {
        Verdict::Valid => check(ok, "valid tag refused"),
        Verdict::Invalid => check(!ok, "invalid tag accepted"),
        Verdict::Acceptable => Err("an acceptable case with no decision".to_owned()),
    }
}
