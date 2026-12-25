//! SM3 (feature `sm3`); SM4 is in `tests/sm4.rs`.
//!
//! * An **oracle**, OpenSSL 3.5 and `hashlib` (`tests/data/sm3_oracle.tsv`, made by `tests/data/new_algos_oracle.py`).
//!   No GB/T or GM/T text is served.
#![allow(clippy::pedantic, dead_code)]

fn unhex(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    let s: String = s.split_whitespace().collect();
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

#[cfg(feature = "sm3")]
mod sm3 {
    use super::unhex;
    use cryptokit::hash::Hash;
    use cryptokit::policy::{HashId, HashIdentity};
    use cryptokit::sm3::{Sm3, sm3};

    #[test]
    fn matches_the_oracle_for_every_length_and_a_million() {
        let mut n = 0;
        for l in include_str!("data/sm3_oracle.tsv")
            .lines()
            .filter(|l| !l.starts_with('#') && !l.is_empty())
        {
            let (m, d) = l.split_once('\t').unwrap();
            let msg = if m == "million_a" {
                vec![b'a'; 1_000_000]
            } else {
                unhex(m)
            };
            assert_eq!(sm3(&msg).to_vec(), unhex(d), "{} octets", msg.len());
            let mut h = Sm3::new();
            let cut = msg.len() / 3;
            h.update(&msg[..cut]);
            h.update(&msg[cut..]);
            assert_eq!(h.finalize().as_bytes(), &unhex(d)[..]);
            n += 1;
        }
        assert_eq!(n, 139);
    }

    #[test]
    fn the_identity_is_not_sha256() {
        assert_eq!(Sm3::IDENTITY, HashIdentity::Is(HashId::Sm3));
        assert_eq!((Sm3::BLOCK_LEN, Sm3::OUTPUT_LEN), (64, 32));
    }

    /// RFC 9563 section 2: the SM3 DS digest is the SM3 of the owner name and the DNSKEY RDATA, as the SHA-256 one is
    /// (RFC 4509), so any `Hash` plugs in; here only that SM3 is usable through HMAC and the generic interface.
    #[cfg(feature = "hmac")]
    #[test]
    fn works_under_hmac() {
        let mac = cryptokit::hmac::Hmac::<Sm3>::mac(b"key", b"message");
        assert_eq!(mac.len(), 32);
        assert_ne!(
            mac.as_bytes(),
            cryptokit::hmac::Hmac::<Sm3>::mac(b"key2", b"message").as_bytes()
        );
    }
}
