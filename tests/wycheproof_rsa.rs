//! Project Wycheproof RSA: RSASSA-PKCS1-v1_5 signing and verification, RSASSA-PSS verification and RSAES-PKCS1-v1_5
//! decryption. A group whose hash `rsa::HashAlg` does not have is still executed and must be refused under every hash
//! the crate has; the number of such cases is asserted. Decisions: `docs/notes/public_key.md`.
#![cfg(all(feature = "rsa", feature = "sha1", feature = "sha2"))]

#[path = "common/public_key_wycheproof.rs"]
mod wp;

use cryptokit::rsa::{HashAlg, RsaHasher, RsaPrivateKey, RsaPublicKey, RsaVerifyPolicy};
use cryptokit::sha1::sha1;
use cryptokit::sha2::{sha256, sha384, sha512};
use wp::{Case, Verdict, check, judge, unhex};

const ALL: [HashAlg; 4] = [
    HashAlg::Sha1,
    HashAlg::Sha256,
    HashAlg::Sha384,
    HashAlg::Sha512,
];

fn alg(name: &str) -> Option<HashAlg> {
    match name {
        "SHA-1" => Some(HashAlg::Sha1),
        "SHA-256" => Some(HashAlg::Sha256),
        "SHA-384" => Some(HashAlg::Sha384),
        "SHA-512" => Some(HashAlg::Sha512),
        "SHA-224" | "SHA-512/224" | "SHA-512/256" => None,
        other => panic!("unexpected hash {other}"),
    }
}

fn digest(alg: HashAlg, msg: &[u8]) -> Vec<u8> {
    match alg {
        HashAlg::Sha1 => sha1(msg).to_vec(),
        HashAlg::Sha256 => sha256(msg).to_vec(),
        HashAlg::Sha384 => sha384(msg).to_vec(),
        HashAlg::Sha512 => sha512(msg).to_vec(),
        _ => unreachable!("a hash these tests do not use"),
    }
}

struct Hasher;

impl RsaHasher for Hasher {
    fn digest(&self, alg: HashAlg, parts: &[&[u8]]) -> Vec<u8> {
        digest(alg, &parts.concat())
    }
}

fn number(c: &Case<'_>, key: &str, name: &str) -> Vec<u8> {
    unhex(c.group.field(key).field(name).str())
}

fn public_key(c: &Case<'_>) -> Result<RsaPublicKey, String> {
    RsaPublicKey::from_be_bytes(
        &number(c, "publicKey", "modulus"),
        &number(c, "publicKey", "publicExponent"),
    )
    .map_err(|e| format!("key refused: {e:?}"))
}

fn private_key(c: &Case<'_>) -> Result<RsaPrivateKey, String> {
    RsaPrivateKey::from_be_bytes(
        &number(c, "privateKey", "modulus"),
        &number(c, "privateKey", "publicExponent"),
        &number(c, "privateKey", "privateExponent"),
    )
    .map_err(|e| format!("key refused: {e:?}"))
}

/// Under the default policy the `MissingNull` case (the only `acceptable` one) is refused; under the opt-in it
/// verifies. Both run over every case.
fn pkcs1_verify(file: &str) {
    for (policy, acceptable) in [
        (RsaVerifyPolicy::Strict, false),
        (RsaVerifyPolicy::AcceptMissingNullParameters, true),
    ] {
        wp::run(file, |c| {
            let key = public_key(c)?;
            let alg = alg(c.group_str("sha")).ok_or("no HashAlg")?;
            let d = digest(alg, &c.hex("msg"));
            let sig = c.hex("sig");
            let ok = key
                .verify_pkcs1_v15_with_policy(alg, &d, &sig, policy)
                .is_ok();
            if policy == RsaVerifyPolicy::Strict {
                check(
                    ok == key.verify_pkcs1_v15(alg, &d, &sig).is_ok(),
                    "verify_pkcs1_v15 differs from the Strict policy",
                )?;
            }
            if c.verdict == Verdict::Acceptable {
                check(c.has_flag("MissingNull"), "acceptable without MissingNull")?;
            }
            judge(c, ok, Some(acceptable)).map_err(|e| format!("{policy:?}: {e}"))
        });
    }
}

/// Signs what the file signed. `unsupported` is the number of cases whose hash the crate does not have.
fn pkcs1_sign(file: &str, unsupported: usize) {
    let mut seen = 0;
    wp::run(file, |c| {
        let key = private_key(c)?;
        let (msg, want) = (c.hex("msg"), c.hex("sig"));
        let Some(alg) = alg(c.group_str("sha")) else {
            seen += 1;
            for h in ALL {
                let d = digest(h, &msg);
                check(
                    key.public_key().verify_pkcs1_v15(h, &d, &want).is_err(),
                    "a signature with a hash the crate lacks verified",
                )?;
                let got = key.sign_pkcs1_v15(h, &d).map_err(|e| format!("{e:?}"))?;
                check(got != want, "a hash the crate lacks was reproduced")?;
            }
            return Ok(());
        };
        let d = digest(alg, &msg);
        let got = key
            .sign_pkcs1_v15(alg, &d)
            .map_err(|e| format!("sign: {e:?}"))?;
        // `acceptable` (small modulus, SHA-1, small exponent): the crate signs them, so the value must match.
        judge(c, got == want, Some(true))?;
        check(
            key.public_key().verify_pkcs1_v15(alg, &d, &want).is_ok(),
            "the file's signature does not verify",
        )
    });
    assert_eq!(
        seen, unsupported,
        "{file}: cases with a hash the crate lacks"
    );
}

fn pss(file: &str, unsupported: usize) {
    let mut seen = 0;
    wp::run(file, |c| {
        let key = public_key(c)?;
        check(c.group_str("mgf") == "MGF1", "not MGF1")?;
        let salt_len = usize::try_from(c.group.field("sLen").int()).map_err(|e| e.to_string())?;
        let (msg, sig) = (c.hex("msg"), c.hex("sig"));
        let (Some(h), Some(mgf)) = (alg(c.group_str("sha")), alg(c.group_str("mgfSha"))) else {
            seen += 1;
            for h in ALL {
                let d = digest(h, &msg);
                for mgf in ALL {
                    check(
                        key.verify_pss(&Hasher, h, mgf, salt_len, &d, &sig).is_err(),
                        "a signature with a hash the crate lacks verified",
                    )?;
                }
            }
            return Ok(());
        };
        let ok = key
            .verify_pss(&Hasher, h, mgf, salt_len, &digest(h, &msg), &sig)
            .is_ok();
        judge(c, ok, None)
    });
    assert_eq!(
        seen, unsupported,
        "{file}: cases with a hash the crate lacks"
    );
}

fn decrypt(file: &str) {
    wp::run(file, |c| {
        let key = private_key(c)?;
        let (msg, ct) = (c.hex("msg"), c.hex("ct"));
        let got = key.decrypt_pkcs1_v15(&ct);
        judge(c, got.is_ok(), None)?;
        if let Ok(m) = got {
            check(m == msg, "wrong plaintext")?;
            let fallback = vec![0xa5; msg.len()];
            check(
                key.decrypt_pkcs1_v15_fixed(&ct, &fallback) == msg,
                "fixed form, valid",
            )
        } else {
            let fallback = [0x5a; 16];
            check(
                key.decrypt_pkcs1_v15_fixed(&ct, &fallback) == fallback,
                "fixed form, invalid: not the fallback",
            )
        }
    });
}

/// One run function per kind, chosen by the file name. `n` is the number of cases with a hash the crate lacks.
fn run(file: &str) {
    let n = match file {
        "rsa_pkcs1_1024_sig_gen_test"
        | "rsa_pkcs1_1536_sig_gen_test"
        | "rsa_pkcs1_2048_sig_gen_test" => 8,
        "rsa_pss_misc_test" | "rsa_pss_misc_params_test" => UNSUPPORTED_PSS_MISC,
        _ => 0,
    };
    if file.ends_with("_sig_gen_test") {
        pkcs1_sign(file, n);
    } else if file.starts_with("rsa_signature_") {
        pkcs1_verify(file);
    } else if file.starts_with("rsa_pss_") {
        pss(file, n);
    } else {
        decrypt(file);
    }
}

/// The cases of each of the two `misc` files whose hash or MGF hash is SHA-224 (150 cases, 96 with supported hashes).
const UNSUPPORTED_PSS_MISC: usize = 54;

wp::files!(
    run,
    prefixes ["rsa_"],
    sig_gen_1024 => "rsa_pkcs1_1024_sig_gen_test",
    sig_gen_1536 => "rsa_pkcs1_1536_sig_gen_test",
    sig_gen_2048 => "rsa_pkcs1_2048_sig_gen_test",
    sig_gen_3072 => "rsa_pkcs1_3072_sig_gen_test",
    sig_gen_4096 => "rsa_pkcs1_4096_sig_gen_test",
    decrypt_2048 => "rsa_pkcs1_2048_test",
    decrypt_3072 => "rsa_pkcs1_3072_test",
    decrypt_4096 => "rsa_pkcs1_4096_test",
    pss_2048_sha1_params => "rsa_pss_2048_sha1_mgf1_20_params_test",
    pss_2048_sha1 => "rsa_pss_2048_sha1_mgf1_20_test",
    pss_2048_sha256_salt0_params => "rsa_pss_2048_sha256_mgf1_0_params_test",
    pss_2048_sha256_salt0 => "rsa_pss_2048_sha256_mgf1_0_test",
    pss_2048_sha256_params => "rsa_pss_2048_sha256_mgf1_32_params_test",
    pss_2048_sha256 => "rsa_pss_2048_sha256_mgf1_32_test",
    pss_2048_sha256_mgf1sha1 => "rsa_pss_2048_sha256_mgf1sha1_20_test",
    pss_2048_sha384 => "rsa_pss_2048_sha384_mgf1_48_test",
    pss_2048_sha512_mgf1sha256_params => "rsa_pss_2048_sha512_mgf1sha256_32_params_test",
    pss_3072_sha256_params => "rsa_pss_3072_sha256_mgf1_32_params_test",
    pss_3072_sha256 => "rsa_pss_3072_sha256_mgf1_32_test",
    pss_4096_sha256 => "rsa_pss_4096_sha256_mgf1_32_test",
    pss_4096_sha384 => "rsa_pss_4096_sha384_mgf1_48_test",
    pss_4096_sha512_salt32_params => "rsa_pss_4096_sha512_mgf1_32_params_test",
    pss_4096_sha512_salt32 => "rsa_pss_4096_sha512_mgf1_32_test",
    pss_4096_sha512_salt64_params => "rsa_pss_4096_sha512_mgf1_64_params_test",
    pss_4096_sha512_salt64 => "rsa_pss_4096_sha512_mgf1_64_test",
    pss_misc_params => "rsa_pss_misc_params_test",
    pss_misc => "rsa_pss_misc_test",
    sign_2048_sha256 => "rsa_signature_2048_sha256_test",
    sign_2048_sha384 => "rsa_signature_2048_sha384_test",
    sign_2048_sha512 => "rsa_signature_2048_sha512_test",
    sign_3072_sha256 => "rsa_signature_3072_sha256_test",
    sign_3072_sha384 => "rsa_signature_3072_sha384_test",
    sign_3072_sha512 => "rsa_signature_3072_sha512_test",
    sign_4096_sha256 => "rsa_signature_4096_sha256_test",
    sign_4096_sha384 => "rsa_signature_4096_sha384_test",
    sign_4096_sha512 => "rsa_signature_4096_sha512_test",
    sign_8192_sha256 => "rsa_signature_8192_sha256_test",
    sign_8192_sha384 => "rsa_signature_8192_sha384_test",
    sign_8192_sha512 => "rsa_signature_8192_sha512_test",
);
