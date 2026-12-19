//! The stream cipher the legacy protocol modules ask the caller for.
//!
//! RC4 is not in this crate (the crate implements what the standards it follows call for, and RC4 is prohibited by RFC
//! 7465 for TLS and deprecated by RFC 8429 for Kerberos), but NTLM (MS-NLMP), RDP Standard Security (MS-RDPBCGR) and the
//! RC4-HMAC Kerberos types (RFC 4757) are defined over it. Their key schedules, key derivations and MACs are here; the
//! stream goes through this trait, which a caller implements over an RC4 of its own, keyed with the octets the module
//! says. A test-only RC4 in `tests/ntlm.rs`, `tests/rdpsec.rs` and `tests/kerberos.rs` checks the modules against the published
//! values and is not part of the crate.

/// One keyed stream: the next octets of the keystream are combined by XOR into the data, in place.
pub trait StreamCipher {
    /// XORs the next `data.len ()` octets of the keystream into `data`.
    fn apply_keystream(&mut self, data: &mut [u8]);
}
