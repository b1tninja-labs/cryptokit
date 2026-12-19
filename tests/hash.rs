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

#[cfg(any(feature = "md4", feature = "md2"))]
#[path = "common/base_hash_mac_kdf_md4.rs"]
mod md4_cases;

#[cfg(all(feature = "pbkdf2", feature = "sha1", feature = "sha2"))]
#[path = "common/base_hash_mac_kdf_pbkdf2.rs"]
mod pbkdf2_cases;

#[cfg(all(
    feature = "kbkdf",
    feature = "ikeprf",
    feature = "tlsprf",
    feature = "sshkdf",
    feature = "md5",
    feature = "sha1",
    feature = "sha2"
))]
#[path = "common/base_hash_mac_kdf_kdfs.rs"]
mod kdf_cases;

#[cfg(all(feature = "cshake", feature = "sha3"))]
#[path = "common/base_hash_mac_kdf_sp800_185.rs"]
mod sp800_185_cases;

#[cfg(feature = "blake2")]
#[path = "common/base_hash_mac_kdf_blake2.rs"]
mod blake2_cases;

#[cfg(feature = "sha2")]
#[path = "common/base_hash_mac_kdf_sha512t.rs"]
mod sha512t_cases;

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

#[cfg(feature = "md4")]
#[test]
fn md4() {
    md4_cases::all_md4();
}

#[cfg(feature = "md2")]
#[test]
fn md2() {
    md4_cases::all_md2();
}

#[cfg(feature = "sha2")]
#[test]
fn sha512_t() {
    sha512t_cases::all();
}

#[cfg(feature = "blake2")]
#[test]
fn blake2() {
    blake2_cases::all();
}

#[cfg(all(feature = "cshake", feature = "sha3"))]
#[test]
fn sp800_185() {
    sp800_185_cases::all();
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

#[cfg(all(feature = "pbkdf2", feature = "sha1", feature = "sha2"))]
#[test]
fn pbkdf2() {
    pbkdf2_cases::all();
}

#[cfg(all(
    feature = "kbkdf",
    feature = "ikeprf",
    feature = "tlsprf",
    feature = "sshkdf",
    feature = "md5",
    feature = "sha1",
    feature = "sha2"
))]
#[test]
fn kbkdf() {
    kdf_cases::kbkdf();
}

#[cfg(all(
    feature = "kbkdf",
    feature = "ikeprf",
    feature = "tlsprf",
    feature = "sshkdf",
    feature = "md5",
    feature = "sha1",
    feature = "sha2"
))]
#[test]
fn prf_plus() {
    kdf_cases::prf_plus();
}

#[cfg(all(
    feature = "kbkdf",
    feature = "ikeprf",
    feature = "tlsprf",
    feature = "sshkdf",
    feature = "md5",
    feature = "sha1",
    feature = "sha2"
))]
#[test]
fn tls_prf() {
    kdf_cases::tls_prf();
}

#[cfg(all(
    feature = "kbkdf",
    feature = "ikeprf",
    feature = "tlsprf",
    feature = "sshkdf",
    feature = "md5",
    feature = "sha1",
    feature = "sha2"
))]
#[test]
fn ssh_kdf() {
    kdf_cases::ssh_kdf();
}

#[test]
#[ignore = "not implemented: kdf.bcrypt_pbkdf"]
fn bcrypt_pbkdf() {
    panic!("not implemented: kdf.bcrypt_pbkdf");
}
