//! The `cipher.*` rows of `ROADMAP.md`: a test for each built one, a stub for each unbuilt one (fill those in; never
//! delete them). The wider suites are `aes`, `gcm`, `chacha`, `audit_aead` and `wycheproof_cipher`.

#[cfg(any(feature = "aes", feature = "chacha"))]
fn h(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// The SP 800-38A appendix F plaintext, four blocks.
#[cfg(feature = "aes")]
const SP38A_PT: &str = "6bc1bee22e409f96e93d7e117393172a ae2d8a571e03ac9c9eb76fac45af8e51
    30c81c46a35ce411e5fbc1191a0a52ef f69f2445df4f9b17ad2b417be66c3710";
#[cfg(feature = "aes")]
const K128: &str = "2b7e151628aed2a6abf7158809cf4f3c";
#[cfg(feature = "aes")]
const K192: &str = "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b";
#[cfg(feature = "aes")]
const K256: &str = "603deb1015ca71be2b73aef0857d7781 1f352c073b6108d72d9810a30914dff4";

/// FIPS 197 appendix B and SP 800-38A F.1 (ECB, all three key sizes), both directions. "Without secret-indexed
/// tables" is held only as far as a test can: the declared backend, and no 256-entry array outside the unit tests of
/// `src/aes.rs`. It is not a timing measurement.
#[cfg(feature = "aes")]
#[test]
fn aes() {
    use cryptokit::aes::{Aes, BACKEND, Backend};

    let one = |key: &str, pt: &[u8], ct: &[u8]| {
        let aes = Aes::new(&h(key)).unwrap();
        let mut b: [u8; 16] = pt.try_into().unwrap();
        aes.encrypt_block(&mut b);
        assert_eq!(b.to_vec(), ct, "encrypt, key {key}");
        aes.decrypt_block(&mut b);
        assert_eq!(b.to_vec(), pt, "decrypt, key {key}");
    };
    one(
        K128,
        &h("3243f6a8885a308d313198a2e0370734"),
        &h("3925841d02dc09fbdc118597196a0b32"),
    );
    let ecb = [
        (
            K128,
            "3ad77bb40d7a3660a89ecaf32466ef97 f5d3d58503b9699de785895a96fdbaaf
             43b1cd7f598ece23881b00e3ed030688 7b0c785e27e8ad3f8223207104725dd4",
        ),
        (
            K192,
            "bd334f1d6e45f25ff712a214571fa5cc 974104846d0ad3ad7734ecb3ecee4eef
             ef7afd2270e2e60adce0ba2face6444e 9a4b41ba738d6c72fb16691603c18e0e",
        ),
        (
            K256,
            "f3eed1bdb5d2a03c064b5a7e3db181f8 591ccb10d410ed26dc5ba74a31362870
             b6ed21b99ca6f4f9f153e7b1beafed1d 23304b7a39f9f3ff067d8d8f9e24ecc7",
        ),
    ];
    for (key, ct) in ecb {
        for (p, c) in h(SP38A_PT).chunks(16).zip(h(ct).chunks(16)) {
            one(key, p, c);
        }
    }

    assert_eq!(BACKEND, Backend::BitslicedConstantTime);
    let source = include_str!("../src/aes.rs");
    let (code, _) = source.split_once("\nmod tests {").expect("unit tests");
    assert!(
        !code.contains("; 256]"),
        "a 256-entry array in the cipher: an S-box table?"
    );
}

/// SP 800-38A F.2 (CBC, all three key sizes), both directions; a partial block is refused and left alone.
#[cfg(feature = "aes")]
#[test]
fn cbc() {
    use cryptokit::{aes::Aes, cbc};

    let iv: [u8; 16] = h("000102030405060708090a0b0c0d0e0f").try_into().unwrap();
    let cases = [
        (
            K128,
            "7649abac8119b246cee98e9b12e9197d 5086cb9b507219ee95db113a917678b2
             73bed6b8e3c1743b7116e69e22229516 3ff1caa1681fac09120eca307586e1a7",
        ),
        (
            K192,
            "4f021db243bc633d7178183a9fa071e8 b4d9ada9ad7dedf4e5e738763f69145a
             571b242012fb7ae07fa9baac3df102e0 08b0e27988598881d920a9e64f5615cd",
        ),
        (
            K256,
            "f58c4c04d6e5f1ba779eabfb5f7bfbd6 9cfc4e967edb808d679f777bc6702c7d
             39f23369a9d9bacfa530e26304231461 b2eb05e2c39be9fcda6c19078c6a9d1b",
        ),
    ];
    for (key, ct) in cases {
        let aes = Aes::new(&h(key)).unwrap();
        let mut buf = h(SP38A_PT);
        cbc::encrypt_in_place(&aes, &iv, &mut buf).unwrap();
        assert_eq!(buf, h(ct), "encrypt, key {key}");
        cbc::decrypt_in_place(&aes, &iv, &mut buf).unwrap();
        assert_eq!(buf, h(SP38A_PT), "decrypt, key {key}");
    }
    let aes = Aes::new(&h(K128)).unwrap();
    let mut partial = [7u8; 17];
    assert!(cbc::encrypt_in_place(&aes, &iv, &mut partial).is_err());
    assert!(cbc::decrypt_in_place(&aes, &iv, &mut partial).is_err());
    assert_eq!(partial, [7u8; 17]);
}

#[test]
#[ignore = "not implemented: cipher.ctr"]
fn ctr() {
    panic!("not implemented: cipher.ctr");
}

/// The RFC 7714 `AEAD_AES_128_GCM` and `AEAD_AES_256_GCM` known answers; then, on each of them, every single-bit
/// change of the tag, the ciphertext or the additional data is refused and the buffer stays ciphertext.
#[cfg(feature = "gcm")]
#[test]
fn gcm() {
    use cryptokit::aead::Aead;
    use cryptokit::gcm::{Aes128Gcm, Aes256Gcm};

    let mut rows = 0;
    for line in include_str!("data/rfc7714_gcm.txt")
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let r: Vec<&str> = line.split('|').collect();
        let (name, key, nonce, aad) = (r[0], h(r[1]), h(r[2]), h(r[3]));
        let (pt, ct, tag) = (h(r[4]), h(r[5]), h(r[6]));
        let g: Box<dyn Aead> = if key.len() == 16 {
            Box::new(Aes128Gcm::new(&key).unwrap())
        } else {
            Box::new(Aes256Gcm::new(&key).unwrap())
        };
        let mut buf = pt.clone();
        let mut out = [0u8; 16];
        g.seal_detached(&nonce, &aad, &mut buf, &mut out).unwrap();
        assert_eq!((&buf, out.to_vec()), (&ct, tag.clone()), "{name} seal");
        g.open_detached(&nonce, &aad, &mut buf, &tag).unwrap();
        assert_eq!(buf, pt, "{name} open");

        let all = [tag.clone(), ct.clone(), aad.clone()];
        for (which, original) in all.iter().enumerate() {
            for bit in 0..original.len() * 8 {
                let mut changed = all.clone();
                changed[which][bit / 8] ^= 1 << (bit % 8);
                let [tag, ct, aad] = changed;
                let mut buf = ct.clone();
                assert!(
                    g.open_detached(&nonce, &aad, &mut buf, &tag).is_err(),
                    "{name} input {which} bit {bit} accepted"
                );
                assert_eq!(
                    buf, ct,
                    "{name} input {which} bit {bit}: plaintext released"
                );
            }
        }
        rows += 1;
    }
    assert_eq!(rows, 6);
}

/// RFC 8439 sections 2.3.2 (`ChaCha20` block), 2.5.2 (Poly1305) and 2.8.2 (the AEAD); then every single-bit change
/// of the tag or the ciphertext is refused and the buffer stays ciphertext.
#[cfg(feature = "chacha")]
#[test]
fn chacha20poly1305() {
    use cryptokit::aead::Aead;
    use cryptokit::chacha::{ChaCha20Poly1305, chacha20_block, poly1305};

    let seq: [u8; 32] = std::array::from_fn(|i| u8::try_from(i).unwrap());
    let nonce: [u8; 12] = h("000000090000004a00000000").try_into().unwrap();
    assert_eq!(
        chacha20_block(&seq, 1, &nonce).to_vec(),
        h(
            "10f1e7e4d13b5915500fdd1fa32071c4 c7d1f4c733c068030422aa9ac3d46c4e
           d2826446079faa0914c2d705d98b02a2 b5129cd1de164eb9cbd083e8a2503c4e"
        )
    );
    let key: [u8; 32] = h("85d6be7857556d337f4452fe42d506a8 0103808afb0db2fd4abff6af4149f51b")
        .try_into()
        .unwrap();
    assert_eq!(
        poly1305(&key, b"Cryptographic Forum Research Group").to_vec(),
        h("a8061dc1305136c6c22b8baf0c0127a9")
    );

    let key: [u8; 32] = std::array::from_fn(|i| 0x80 + u8::try_from(i).unwrap());
    let cipher = ChaCha20Poly1305::new(&key).unwrap();
    let nonce = h("070000004041424344454647");
    let aad = h("50515253c0c1c2c3c4c5c6c7");
    let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let ct = h(
        "d31a8d34648e60db7b86afbc53ef7ec2 a4aded51296e08fea9e2b5a736ee62d6
        3dbea45e8ca9671282fafb69da92728b 1a71de0a9e060b2905d6a5b67ecd3b36
        92ddbd7f2d778b8c9803aee328091b58 fab324e4fad675945585808b4831d7bc
        3ff4def08e4b7a9de576d26586cec64b 6116",
    );
    let tag = h("1ae10b594f09e26a7e902ecbd0600691");
    let mut buf = pt.to_vec();
    let mut out = [0u8; 16];
    cipher
        .seal_detached(&nonce, &aad, &mut buf, &mut out)
        .unwrap();
    assert_eq!((&buf, out.to_vec()), (&ct, tag.clone()));
    cipher.open_detached(&nonce, &aad, &mut buf, &tag).unwrap();
    assert_eq!(buf, pt);

    for bit in 0..(tag.len() + ct.len()) * 8 {
        let mut joined = [ct.clone(), tag.clone()].concat();
        joined[bit / 8] ^= 1 << (bit % 8);
        let before = joined.clone();
        assert!(cipher.open(&nonce, &aad, &mut joined).is_err(), "bit {bit}");
        assert_eq!(joined, before, "bit {bit}: plaintext released");
    }
}

#[test]
#[ignore = "not implemented: cipher.rc4"]
fn rc4() {
    panic!("not implemented: cipher.rc4");
}

#[test]
#[ignore = "not implemented: cipher.des"]
fn des() {
    panic!("not implemented: cipher.des");
}
