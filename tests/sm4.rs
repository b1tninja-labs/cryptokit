//! SM4 (feature `sm4`).
//!
//! * RFC 8998 (read): section 3.5.1 (`AEAD_SM4_GCM`: GCM over SM4, 12-octet nonce, 16-octet tag), section 3.5.2
//!   (`AEAD_SM4_CCM`: nonce length 12, tag length 16, q = 3) and the **published** vectors of appendix A.1 and A.2.
//! * ECB, CBC and CTR: an **oracle**, OpenSSL 3.5 (`tests/data/sm4_oracle.tsv`, made by
//!   `tests/data/new_algos_oracle.py`). No GB/T text is served.
#![cfg(feature = "sm4")]
#![allow(clippy::pedantic)]

use cryptokit::blockcipher::BlockCipher;
use cryptokit::policy::Policy;
use cryptokit::sm4::Sm4;

fn unhex(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    let s: String = s.split_whitespace().collect();
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

#[test]
fn ecb_matches_the_oracle_over_2000_keys() {
    let mut n = 0;
    for l in include_str!("data/sm4_oracle.tsv")
        .lines()
        .filter(|l| l.starts_with("ecb"))
    {
        let f: Vec<&str> = l.split('\t').collect();
        let c = Sm4::new(&unhex(f[1])).unwrap();
        let mut b: [u8; 16] = unhex(f[3]).try_into().unwrap();
        c.encrypt_blocks(core::slice::from_mut(&mut b));
        assert_eq!(b.to_vec(), unhex(f[4]));
        c.decrypt_blocks(core::slice::from_mut(&mut b));
        assert_eq!(b.to_vec(), unhex(f[3]));
        n += 1;
    }
    assert_eq!(n, 2000);
}

#[cfg(feature = "ctr")]
#[test]
fn cbc_and_ctr_over_sm4_match_the_oracle() {
    use cryptokit::cbc;
    let mut cbc_rows = 0;
    let mut ctr_rows = 0;
    for l in include_str!("data/sm4_oracle.tsv")
        .lines()
        .filter(|l| l.starts_with("cbc") || l.starts_with("ctr"))
    {
        let f: Vec<&str> = l.split('\t').collect();
        let c = Sm4::new(&unhex(f[1])).unwrap();
        let iv: [u8; 16] = unhex(f[2]).try_into().unwrap();
        let mut buf = unhex(f[3]);
        if f[0] == "cbc" {
            cbc::encrypt_in_place(&c, &iv, &mut buf).unwrap();
            assert_eq!(buf, unhex(f[4]));
            cbc::decrypt_in_place(&c, &iv, &mut buf).unwrap();
            assert_eq!(buf, unhex(f[3]));
            cbc_rows += 1;
        } else {
            cryptokit::ctr::Ctr::new(&c, &iv, 128)
                .unwrap()
                .apply(&mut buf)
                .unwrap();
            assert_eq!(buf, unhex(f[4]));
            ctr_rows += 1;
        }
    }
    assert_eq!((cbc_rows, ctr_rows), (40, 40));
}

const KEY: &str = "0123456789ABCDEFFEDCBA9876543210";
const IV: &str = "00001234567800000000ABCD";
const PT: &str = "AAAAAAAAAAAAAAAABBBBBBBBBBBBBBBB CCCCCCCCCCCCCCCCDDDDDDDDDDDDDDDD EEEEEEEEEEEEEEEEFFFFFFFFFFFFFFFF EEEEEEEEEEEEEEEEAAAAAAAAAAAAAAAA";
#[cfg(any(feature = "gcm", feature = "ccm"))]
const AAD: &str = "FEEDFACEDEADBEEFFEEDFACEDEADBEEFABADDAD2";

/// RFC 8998 appendix A.1: SM4-GCM.
#[cfg(feature = "gcm")]
#[test]
fn rfc8998_a1_sm4_gcm() {
    let g = cryptokit::gcm::GcmWith::new(Sm4::new(&unhex(KEY)).unwrap()).unwrap();
    let mut buf = unhex(PT);
    let mut tag = [0u8; 16];
    g.seal_detached(&unhex(IV), &unhex(AAD), &mut buf, &mut tag)
        .unwrap();
    assert_eq!(
        buf,
        unhex(
            "17F399F08C67D5EE19D0DC9969C4BB7D 5FD46FD3756489069157B282BB200735 D82710CA5C22F0CCFA7CBF93D496AC15 A56834CBCF98C397B4024A2691233B8D"
        )
    );
    assert_eq!(tag.to_vec(), unhex("83DE3541E4C2B58177E065A9BF7B62EC"));
    g.open_detached(&unhex(IV), &unhex(AAD), &mut buf, &tag)
        .unwrap();
    assert_eq!(buf, unhex(PT));
    let mut bad = tag;
    bad[0] ^= 1;
    assert!(
        g.open_detached(&unhex(IV), &unhex(AAD), &mut buf, &bad)
            .is_err()
    );
}

/// RFC 8998 appendix A.2: SM4-CCM (12-octet nonce, 16-octet tag).
#[cfg(feature = "ccm")]
#[test]
fn rfc8998_a2_sm4_ccm() {
    let c = cryptokit::ccm::Ccm::new(Sm4::new(&unhex(KEY)).unwrap());
    let mut buf = unhex(PT);
    let mut tag = [0u8; 16];
    c.seal_detached(&unhex(IV), &unhex(AAD), &mut buf, &mut tag)
        .unwrap();
    assert_eq!(
        buf,
        unhex(
            "48AF93501FA62ADBCD414CCE6034D895 DDA1BF8F132F042098661572E7483094 FD12E518CE062C98ACEE28D95DF4416B ED31A2F04476C18BB40C84A74B97DC5B"
        )
    );
    assert_eq!(tag.to_vec(), unhex("16842D4FA186F56AB33256971FA110F4"));
    c.open_detached(&unhex(IV), &unhex(AAD), &mut buf, &tag)
        .unwrap();
    assert_eq!(buf, unhex(PT));
}

#[test]
fn keys_policy_and_debug() {
    assert!(Sm4::new(&[0u8; 32]).is_err());
    assert!(Sm4::new_under_policy(&[0u8; 16], &Policy::PERMISSIVE).is_ok());
    assert!(Sm4::new_under_policy(&[0u8; 16], &Policy::FIPS).is_err());
    assert!(format!("{:?}", Sm4::new(&[1u8; 16]).unwrap()).contains("redacted"));
}

/// The first ciphertext block of each vector of appendix A is the bare cipher's doing: the plaintext XOR `E_K` of the first
/// counter block (GCM: the nonce and the 32-bit counter 2; CCM: the flags octet `q - 1`, the nonce and the counter 1).
#[test]
fn rfc8998_first_ciphertext_blocks_are_the_bare_cipher() {
    let c = Sm4::new(&unhex(KEY)).unwrap();
    let first = |counter_block: &str| {
        let mut b: [u8; 16] = unhex(counter_block).try_into().unwrap();
        c.encrypt_block(&mut b);
        b.iter()
            .zip(unhex(PT))
            .map(|(k, p)| k ^ p)
            .collect::<Vec<u8>>()
    };
    assert_eq!(
        first(&format!("{IV}00000002")),
        unhex("17F399F08C67D5EE19D0DC9969C4BB7D")
    );
    assert_eq!(
        first(&format!("02{IV}000001")),
        unhex("48AF93501FA62ADBCD414CCE6034D895")
    );
}
