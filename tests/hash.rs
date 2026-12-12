//! The hash, MAC and KDF rows of `ROADMAP.md`. The cases of each built row are in `tests/common/base_hash_mac_kdf_*.rs`;
//! the rows of unbuilt code are stubs: fill them in, never delete them.

#[path = "common/base_hash_mac_kdf_util.rs"]
mod util;

#[cfg(all(feature = "sha1", feature = "sha2"))]
#[path = "common/base_hash_mac_kdf_sha.rs"]
mod sha_cases;

#[cfg(all(feature = "sha3", feature = "sha2"))]
#[path = "common/base_hash_mac_kdf_sha3.rs"]
mod sha3_cases;

#[cfg(feature = "md5")]
#[path = "common/base_hash_mac_kdf_md5.rs"]
mod md5_cases;

#[cfg(all(feature = "hmac", feature = "sha1", feature = "sha2"))]
#[path = "common/base_hash_mac_kdf_hmac.rs"]
mod hmac_cases;

#[cfg(all(feature = "hkdf", feature = "sha1", feature = "sha2"))]
#[path = "common/base_hash_mac_kdf_hkdf.rs"]
mod hkdf_cases;

#[cfg(all(feature = "sha1", feature = "sha2"))]
#[test]
fn sha1() {
    sha_cases::sha1();
}

#[cfg(all(feature = "sha1", feature = "sha2"))]
#[test]
fn sha2() {
    sha_cases::sha2();
}

#[cfg(all(feature = "sha3", feature = "sha2"))]
#[test]
fn sha3() {
    sha3_cases::all();
}

#[cfg(feature = "md5")]
#[test]
fn md5() {
    md5_cases::all();
}

#[test]
#[ignore = "not implemented: hash.md4"]
fn md4() {
    panic!("not implemented: hash.md4");
}

#[cfg(all(feature = "hmac", feature = "sha1", feature = "sha2"))]
#[test]
fn hmac() {
    hmac_cases::all();
}

#[cfg(all(feature = "hkdf", feature = "sha1", feature = "sha2"))]
#[test]
fn hkdf() {
    hkdf_cases::all();
}

#[test]
#[ignore = "not implemented: kdf.pbkdf2"]
fn pbkdf2() {
    panic!("not implemented: kdf.pbkdf2");
}

#[test]
#[ignore = "not implemented: kdf.bcrypt_pbkdf"]
fn bcrypt_pbkdf() {
    panic!("not implemented: kdf.bcrypt_pbkdf");
}
