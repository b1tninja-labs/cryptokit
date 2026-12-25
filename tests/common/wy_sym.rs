//! The runner of the Wycheproof files that are not public-key protocol files: the block ciphers and MACs of the national
//! standards, Ascon, PBES2, the JOSE CBC-HMAC files, the curve parameters and the primality list. Every case runs, a
//! panic in the code under test is a failure, and the number of `valid`, `invalid` and `acceptable` cases is pinned in
//! [`COUNTS`]. The runner itself is that of `public_key_wycheproof.rs`; the files are listed in
//! `tests/data/wycheproof/manifest/other.tsv`.
#![allow(dead_code, reason = "each test crate uses a different subset")]

#[path = "public_key_wycheproof.rs"]
mod wp;

#[allow(unused_imports)] // not every test crate uses all of them
pub use wp::{Case, Json, Verdict, check, unhex};

/// `(file stem, valid, invalid, acceptable)`, the file's own totals.
const COUNTS: &[(&str, usize, usize, usize)] = &[
    ("a128cbc_hs256_test", 67, 27, 0),
    ("a192cbc_hs384_test", 67, 27, 0),
    ("a256cbc_hs512_test", 67, 27, 0),
    ("aes_xts_test", 123, 0, 0),
    ("aria_cbc_pkcs5_test", 72, 144, 0),
    ("aria_ccm_test", 405, 147, 0),
    ("aria_cmac_test", 63, 248, 0),
    ("aria_gcm_test", 224, 87, 0),
    ("aria_kwp_test", 75, 177, 0),
    ("aria_wrap_test", 30, 126, 3),
    ("ascon_sp800_232_aead128_test", 128, 124, 0),
    ("camellia_cbc_pkcs5_test", 72, 144, 0),
    ("camellia_ccm_test", 405, 147, 0),
    ("camellia_cmac_test", 63, 248, 0),
    ("camellia_wrap_test", 30, 126, 3),
    ("ec_prime_order_curves_test", 26, 0, 0),
    ("hmac_sm3_test", 66, 108, 0),
    ("pbes2_hmacsha1_aes_128_test", 84, 0, 0),
    ("pbes2_hmacsha1_aes_192_test", 84, 0, 0),
    ("pbes2_hmacsha1_aes_256_test", 84, 0, 0),
    ("pbes2_hmacsha224_aes_128_test", 84, 0, 0),
    ("pbes2_hmacsha224_aes_192_test", 84, 0, 0),
    ("pbes2_hmacsha224_aes_256_test", 84, 0, 0),
    ("pbes2_hmacsha256_aes_128_test", 84, 0, 0),
    ("pbes2_hmacsha256_aes_192_test", 84, 0, 0),
    ("pbes2_hmacsha256_aes_256_test", 84, 0, 0),
    ("pbes2_hmacsha384_aes_128_test", 84, 0, 0),
    ("pbes2_hmacsha384_aes_192_test", 84, 0, 0),
    ("pbes2_hmacsha384_aes_256_test", 84, 0, 0),
    ("pbes2_hmacsha512_aes_128_test", 84, 0, 0),
    ("pbes2_hmacsha512_aes_192_test", 84, 0, 0),
    ("pbes2_hmacsha512_aes_256_test", 84, 0, 0),
    ("primality_test", 66, 243, 8),
    ("seed_ccm_test", 135, 49, 0),
    ("seed_gcm_test", 75, 29, 0),
    ("seed_wrap_test", 4, 30, 1),
    ("sm4_ccm_test", 135, 49, 0),
    ("sm4_gcm_test", 75, 29, 0),
    ("xchacha20_poly1305_test", 246, 69, 0),
];

/// Runs `f` on every case of `file` and checks the totals.
pub fn run(file: &str, f: impl FnMut(&Case<'_>) -> Result<(), String>) {
    let e = COUNTS
        .iter()
        .find(|e| e.0 == file)
        .unwrap_or_else(|| panic!("{file} has no pinned count"));
    wp::run_counted(file, (e.1, e.2, e.3), f);
}
