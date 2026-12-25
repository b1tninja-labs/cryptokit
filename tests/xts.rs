//! XTS (feature `xts`): AES-XTS-128 and AES-XTS-256 against OpenSSL, ciphertext stealing at every partial length from 1 to 15,
//! the SP 800-38E ordering convention, and the policy items (equal key halves, the 2^20-block data unit).
//!
//! **Evidence class: oracle** (`tests/data/xts_oracle.tsv`, OpenSSL 3.5 AES-128-XTS and AES-256-XTS): neither IEEE 1619 nor a
//! vector set of it is served. The IEEE 1619-2007 annex B vector 1 is checked in `src/xts.rs` as recalled.
#![cfg(feature = "xts")]
#![allow(clippy::pedantic)]

use cryptokit::aes::Aes;
use cryptokit::blockcipher::BlockCipher;
use cryptokit::error::Error;
use cryptokit::policy::{Alg, AlgSet, Policy};
use cryptokit::xts::{Xts, from_swapped_order, to_swapped_order, tweak_from_sector};

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn rows() -> Vec<Vec<Vec<u8>>> {
    include_str!("data/xts_oracle.tsv")
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| l.split('\t').map(unhex).collect())
        .collect()
}

#[test]
fn matches_the_oracle_for_every_length_and_both_key_sizes() {
    let rows = rows();
    assert_eq!(rows.len(), 142);
    let mut partial = 0;
    for r in &rows {
        let x = Xts::<Aes>::aes(&r[0]).unwrap();
        let tweak: [u8; 16] = r[1].clone().try_into().unwrap();
        let mut buf = r[2].clone();
        x.encrypt_data_unit(&tweak, &mut buf).unwrap();
        assert_eq!(
            buf,
            r[3],
            "encrypt, key {} bytes, unit {}",
            r[0].len(),
            r[2].len()
        );
        x.decrypt_data_unit(&tweak, &mut buf).unwrap();
        assert_eq!(buf, r[2]);
        partial += usize::from(r[2].len() % 16 != 0);
    }
    assert!(partial > 60);
}

#[test]
fn the_sector_number_is_a_little_endian_tweak() {
    assert_eq!(tweak_from_sector(1)[0], 1);
    assert_eq!(tweak_from_sector(0x0102)[..2], [2, 1]);
    assert_eq!(tweak_from_sector(u128::MAX), [0xff; 16]);
}

#[test]
fn the_swapped_ordering_of_sp800_38e_section_5_round_trips() {
    let x = Xts::<Aes>::aes(&(0..64).collect::<Vec<u8>>()).unwrap();
    let pt: Vec<u8> = (0..37).collect();
    let mut c = pt.clone();
    x.encrypt_data_unit(&[9u8; 16], &mut c).unwrap();
    let ieee = c.clone();
    to_swapped_order(&mut c).unwrap();
    // partial block first: C_m (5 octets), then C_{m-1} (16 octets), after the leading full block
    assert_eq!(c[16..21], ieee[32..37]);
    assert_eq!(c[21..37], ieee[16..32]);
    from_swapped_order(&mut c).unwrap();
    assert_eq!(c, ieee);
    assert!(to_swapped_order(&mut [0u8; 32]).is_err());
    assert!(to_swapped_order(&mut [0u8; 16]).is_err());
}

#[test]
fn equal_halves_and_long_units_are_policy_not_primitive() {
    let equal = [0x11u8; 32];
    let x = Xts::<Aes>::aes(&equal).unwrap(); // the primitive computes it
    assert!(x.keys_equal());
    let mut b = [0u8; 48];
    x.encrypt_data_unit(&[0u8; 16], &mut b).unwrap();
    // the profile refuses it
    assert!(Xts::<Aes>::aes_under_policy(&equal, &Policy::PERMISSIVE).is_ok());
    assert!(Xts::<Aes>::aes_under_policy(&equal, &Policy::FIPS).is_err());
    let mut k = equal;
    k[31] = 0;
    assert!(Xts::<Aes>::aes_under_policy(&k, &Policy::FIPS).is_ok());
    // 2^20 blocks: SP 800-38E section 4
    let fips = Xts::<Aes>::aes(&k).unwrap();
    let limit = (1usize << 20) * 16;
    assert!(Xts::<Aes>::check_data_unit_under_policy(limit, &Policy::FIPS).is_ok());
    assert!(Xts::<Aes>::check_data_unit_under_policy(limit + 1, &Policy::FIPS).is_err());
    assert!(Xts::<Aes>::check_data_unit_under_policy(limit + 1, &Policy::PERMISSIVE).is_ok());
    let mut big = vec![0u8; limit + 16];
    assert!(
        fips.encrypt_data_unit_under_policy(&[0u8; 16], &mut big, &Policy::FIPS)
            .is_err()
    );
    assert!(
        fips.encrypt_data_unit_under_policy(&[0u8; 16], &mut big[..limit], &Policy::FIPS)
            .is_ok()
    );
    // an AES-128 key under a 256-bit floor
    let mut p = Policy::PERMISSIVE;
    p.aes_min_key_len = 32;
    assert!(Xts::<Aes>::aes_under_policy(&k, &p).is_err());
}

#[test]
fn key_sizes_and_short_units() {
    assert!(Xts::<Aes>::aes(&[0u8; 16]).is_err());
    assert!(Xts::<Aes>::aes(&[0u8; 33]).is_err());
    let x192 = Xts::<Aes>::aes(&(0..48).collect::<Vec<u8>>()).unwrap(); // 2 x AES-192, no standard names it
    let mut b = [7u8; 20];
    x192.encrypt_data_unit(&[1u8; 16], &mut b).unwrap();
    x192.decrypt_data_unit(&[1u8; 16], &mut b).unwrap();
    assert_eq!(b, [7u8; 20]);
    assert!(x192.encrypt_data_unit(&[1u8; 16], &mut [0u8; 15]).is_err());
}

/// Different tweaks and different positions give different ciphertext for the same plaintext block.
#[test]
fn tweak_and_position_matter() {
    let x = Xts::<Aes>::aes(&(0..32).collect::<Vec<u8>>()).unwrap();
    let mut a = [0u8; 64];
    x.encrypt_data_unit(&tweak_from_sector(1), &mut a).unwrap();
    let blocks: Vec<&[u8]> = a.chunks(16).collect();
    for i in 0..4 {
        for j in i + 1..4 {
            assert_ne!(blocks[i], blocks[j]);
        }
    }
    let mut b = [0u8; 64];
    x.encrypt_data_unit(&tweak_from_sector(2), &mut b).unwrap();
    assert_ne!(a, b);
}

/// The data-unit calls under a policy apply its key rules too, not only the length limit.
#[test]
fn the_data_unit_calls_under_a_policy_check_the_keys_and_the_algorithm() {
    let refuses = |x: &Xts<Aes>, p: &Policy| {
        let mut b = [0u8; 32];
        let e = x
            .encrypt_data_unit_under_policy(&[0; 16], &mut b, p)
            .is_err();
        let d = x
            .decrypt_data_unit_under_policy(&[0; 16], &mut b, p)
            .is_err();
        assert_eq!(e, d);
        e
    };
    let distinct: Vec<u8> = (0..64).collect();
    let good = Xts::<Aes>::aes(&distinct[..32]).unwrap();
    assert!(!refuses(&good, &Policy::FIPS));
    // equal halves
    let equal = Xts::<Aes>::aes(&[1u8; 32]).unwrap();
    assert!(refuses(&equal, &Policy::FIPS));
    assert!(!refuses(&equal, &Policy::PERMISSIVE));
    // the algorithm: CNSA 2.0 does not list AES-XTS
    let big = Xts::<Aes>::aes(&distinct).unwrap();
    assert!(refuses(&big, &Policy::CNSA2));
    // the key size
    let mut floor = Policy::PERMISSIVE;
    floor.aes_min_key_len = 32;
    assert!(refuses(&good, &floor));
    assert!(!refuses(&big, &floor));
}

/// SP 800-38E section 4 names the 256-bit and 512-bit XTS keys only: the primitive takes 384 bits, `Policy::FIPS` does not.
#[test]
fn xts_aes_192_is_refused_by_the_fips_policy_only() {
    let k: Vec<u8> = (0..48).collect();
    let x = Xts::<Aes>::aes(&k).unwrap();
    assert!(Xts::<Aes>::aes_under_policy(&k, &Policy::PERMISSIVE).is_ok());
    assert!(Xts::<Aes>::aes_under_policy(&k, &Policy::FIPS).is_err());
    let mut b = [0u8; 16];
    assert!(
        x.encrypt_data_unit_under_policy(&[0; 16], &mut b, &Policy::FIPS)
            .is_err()
    );
}

/// The flag of `from_ciphers` is the caller's word; equal keys are found whatever it says.
#[test]
fn from_ciphers_does_not_trust_a_false_keys_equal_flag() {
    let aes = |b: u8| Aes::new(&[b; 16]).unwrap();
    let x = Xts::from_ciphers(aes(1), aes(1), false).unwrap();
    assert!(x.keys_equal());
    let y = Xts::from_ciphers(aes(1), aes(2), false).unwrap();
    assert!(!y.keys_equal());
}

/// Whether both data-unit calls under `policy` refuse the pair; they must agree.
fn units_refused<C: BlockCipher>(x: &Xts<C>, policy: &Policy) -> bool {
    let mut b = [0u8; 32];
    let e = x.encrypt_data_unit_under_policy(&[0; 16], &mut b, policy);
    let d = x.decrypt_data_unit_under_policy(&[0; 16], &mut b, policy);
    assert_eq!(e.is_err(), d.is_err());
    e.is_err()
}

/// AES-128 with AES-256 is neither XTS-AES-128 nor XTS-AES-256: the primitive takes the pair, the FIPS policy does not.
#[test]
fn aes_keys_of_two_sizes_are_refused_by_the_fips_policy_only() {
    let short = || Aes::new(&[1; 16]).unwrap();
    let long = || Aes::new(&[2; 32]).unwrap();
    for x in [
        Xts::from_ciphers(short(), long(), false).unwrap(),
        Xts::from_ciphers(long(), short(), false).unwrap(),
    ] {
        assert!(units_refused(&x, &Policy::FIPS));
        assert!(!units_refused(&x, &Policy::PERMISSIVE));
    }
}

/// A cipher of a caller that names `IDENTITY` as what governs it in XTS (AES underneath, for a 128-bit block).
struct Named(Aes, Option<(Alg, usize)>);

impl BlockCipher for Named {
    const BLOCK_LEN: usize = 16;
    type Block = <Aes as BlockCipher>::Block;

    fn encrypt_blocks(&self, blocks: &mut [Self::Block]) {
        BlockCipher::encrypt_blocks(&self.0, blocks);
    }

    fn decrypt_blocks(&self, blocks: &mut [Self::Block]) {
        BlockCipher::decrypt_blocks(&self.0, blocks);
    }

    fn xts_identity(&self) -> Option<(Alg, usize)> {
        self.1
    }
}

fn named(identity: Option<(Alg, usize)>) -> Xts<Named> {
    let half = |b: u8| Named(Aes::new(&[b; 16]).unwrap(), identity);
    Xts::from_ciphers(half(1), half(2), false).unwrap()
}

/// A cipher that is not AES is held to its own algorithm, not to AES-XTS or the AES key sizes.
#[test]
fn a_cipher_other_than_aes_is_held_to_its_algorithm_in_the_policy_calls() {
    let x = named(Some((Alg::Camellia, 16)));
    let mut without = Policy::PERMISSIVE;
    without.algs = AlgSet::ALL.without(Alg::Camellia);
    assert!(units_refused(&x, &without));
    let mut other = Policy::PERMISSIVE;
    other.algs = AlgSet::ALL.without(Alg::AesXts);
    other.aes_min_key_len = 32;
    assert!(!units_refused(&x, &other));
}

/// A cipher that names no algorithm passes only a policy that allows every one.
#[test]
fn a_cipher_of_no_known_algorithm_needs_a_policy_that_allows_all() {
    let x = named(None);
    assert!(!units_refused(&x, &Policy::PERMISSIVE));
    let mut narrowed = Policy::PERMISSIVE;
    narrowed.algs = AlgSet::ALL.without(Alg::Camellia);
    assert!(units_refused(&x, &narrowed));
}

/// AES names its algorithm through a borrow too, so `Xts<&Aes>` is held to the AES rules and passes `Policy::FIPS`.
#[test]
fn a_borrowed_cipher_keeps_its_xts_identity() {
    let (a, b) = (Aes::new(&[1; 16]).unwrap(), Aes::new(&[2; 16]).unwrap());
    assert_eq!(
        <&Aes as BlockCipher>::xts_identity(&&a),
        Some((Alg::AesXts, 16))
    );
    let x = Xts::from_ciphers(&a, &b, false).unwrap();
    assert!(!units_refused(&x, &Policy::FIPS));
    let long = Aes::new(&[3; 32]).unwrap();
    let mixed = Xts::from_ciphers(&a, &long, false).unwrap();
    assert!(units_refused(&mixed, &Policy::FIPS));
}

/// The key rules of a policy are applied to both halves, whichever of the two is the short one.
#[test]
fn the_key_floor_of_a_policy_holds_for_each_half() {
    let short = || Aes::new(&[1; 16]).unwrap();
    let long = || Aes::new(&[2; 32]).unwrap();
    let mut floor = Policy::PERMISSIVE;
    floor.aes_min_key_len = 32;
    let x = Xts::from_ciphers(short(), long(), false).unwrap();
    assert!(units_refused(&x, &floor), "short data key");
    let y = Xts::from_ciphers(long(), short(), false).unwrap();
    assert!(units_refused(&y, &floor), "short tweak key");
}

/// Decryption under `Policy::FIPS` holds the data unit to 2^20 blocks, as encryption does.
#[test]
fn the_data_unit_limit_of_a_policy_holds_for_decryption() {
    let k: Vec<u8> = (0..32).collect();
    let x = Xts::<Aes>::aes(&k).unwrap();
    let mut big = vec![0u8; (1 << 20) * 16 + 1];
    assert!(matches!(
        x.decrypt_data_unit_under_policy(&[0; 16], &mut big, &Policy::FIPS),
        Err(Error::Policy(_))
    ));
    assert!(matches!(
        x.encrypt_data_unit_under_policy(&[0; 16], &mut big, &Policy::FIPS),
        Err(Error::Policy(_))
    ));
}

/// `CNSA2` asks for two AES keys of one size. It does not list AES-XTS, so only the rule itself shows it.
#[test]
fn cnsa2_wants_xts_keys_of_one_size() {
    assert!(Policy::CNSA2.check_xts_key_sizes(32, 16).is_err());
    assert!(Policy::CNSA2.check_xts_key_sizes(32, 32).is_ok());
}

/// A cipher whose `mode_gate` refuses when the flag is set.
struct Gated(Aes, bool);

impl BlockCipher for Gated {
    const BLOCK_LEN: usize = 16;
    type Block = <Aes as BlockCipher>::Block;

    fn encrypt_blocks(&self, blocks: &mut [Self::Block]) {
        BlockCipher::encrypt_blocks(&self.0, blocks);
    }

    fn decrypt_blocks(&self, blocks: &mut [Self::Block]) {
        BlockCipher::decrypt_blocks(&self.0, blocks);
    }

    fn mode_gate(&self, _decrypt: bool) -> Result<(), Error> {
        if self.1 {
            Err(Error::Fips("refused by the test cipher"))
        } else {
            Ok(())
        }
    }
}

/// `from_ciphers` asks each of the two ciphers whether the mode takes it.
#[test]
fn from_ciphers_asks_the_mode_gate_of_both_ciphers() {
    let gated = |b: u8, refuse| Gated(Aes::new(&[b; 16]).unwrap(), refuse);
    assert!(Xts::from_ciphers(gated(1, false), gated(2, false), false).is_ok());
    for (data, tweak) in [(true, false), (false, true)] {
        assert!(matches!(
            Xts::from_ciphers(gated(1, data), gated(2, tweak), false),
            Err(Error::Fips(_))
        ));
    }
}

/// Each block cipher of the crate that XTS can take names the algorithm a policy holds it to.
#[test]
fn every_block_cipher_names_itself_to_xts() {
    fn identity<C: BlockCipher>(cipher: C) -> Option<(Alg, usize)> {
        cipher.xts_identity()
    }
    let k = [1u8; 16];
    assert_eq!(identity(Aes::new(&k).unwrap()), Some((Alg::AesXts, 16)));
    #[cfg(feature = "aria")]
    assert_eq!(
        identity(cryptokit::aria::Aria::new(&k).unwrap()),
        Some((Alg::Aria, 0))
    );
    #[cfg(feature = "camellia")]
    assert_eq!(
        identity(cryptokit::camellia::Camellia::new(&k).unwrap()),
        Some((Alg::Camellia, 0))
    );
    #[cfg(feature = "kuznyechik")]
    assert_eq!(
        identity(cryptokit::kuznyechik::Kuznyechik::new(&[1; 32]).unwrap()),
        Some((Alg::Kuznyechik, 0))
    );
    #[cfg(feature = "seed")]
    assert_eq!(
        identity(cryptokit::seed::Seed::new(&k).unwrap()),
        Some((Alg::Seed, 0))
    );
    #[cfg(feature = "serpent")]
    assert_eq!(
        identity(cryptokit::serpent::Serpent::new(&k).unwrap()),
        Some((Alg::Serpent, 0))
    );
    #[cfg(feature = "sm4")]
    assert_eq!(
        identity(cryptokit::sm4::Sm4::new(&k).unwrap()),
        Some((Alg::Sm4, 16))
    );
    #[cfg(feature = "twofish")]
    assert_eq!(
        identity(cryptokit::twofish::Twofish::new(&k).unwrap()),
        Some((Alg::Twofish, 0))
    );
}
