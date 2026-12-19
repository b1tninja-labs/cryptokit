//! Stubs for the round-8 obligations that are not built (`ROADMAP.md`, `docs/notes/kdf-round8.md`). Each is `#[ignore]`d
//! until its row is built; none is to be deleted.

#[test]
#[ignore = "Ascon (SP 800-232): the served text renders its mathematical symbols as replacement characters; not built"]
fn ascon() {
    unimplemented!("Ascon-Hash256, Ascon-XOF128, Ascon-CXOF128, Ascon-AEAD128");
}

#[test]
#[ignore = "RFC 6803 Camellia for Kerberos: Camellia is another agent's work and is not depended on; not built"]
fn kerberos_camellia() {
    unimplemented!("camellia128-cts-cmac and camellia256-cts-cmac");
}

#[test]
#[ignore = "the RFC 3961 PRF of des3 and AES-SHA1 has no published vector read; not built"]
fn kerberos_simplified_prf() {
    unimplemented!("PRF of the des3-cbc-sha1-kd and aes-cts-hmac-sha1-96 types");
}
