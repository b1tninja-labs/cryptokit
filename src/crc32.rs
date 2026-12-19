//! CRC-32 as MS-NLMP uses it for the signature of NTLM without extended session security (MS-NLMP section 6 names
//! `CRC32(M)` "a 32-bit CRC calculated over M", without a polynomial).
//!
//! The algorithm is that of RFC 1952 appendix 8 (reflected, polynomial `0xedb88320`, preset and final complement),
//! which that RFC also cites as ISO 3309 and ITU-T V.42. That this is the CRC MS-NLMP means is checked by its own
//! example (section 4.2.2.4: the CRC-32 of the UTF-16LE "Plaintext" is `7d 84 aa 93` in transmission order, that is
//! the little-endian octets of `0x93aa847d`). The CRC is not a secret-dependent computation here (the message it
//! covers is plaintext that is sent encrypted afterwards), so the table lookup is not a timing concern for a key.

const fn table() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut n = 0;
    while n < 256 {
        #[allow(clippy::cast_possible_truncation, reason = "n < 256")]
        let mut c = n as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 == 1 {
                0xedb8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        t[n] = c;
        n += 1;
    }
    t
}

static TABLE: [u32; 256] = table();

/// Updates a running CRC-32 with `data` (RFC 1952 `update_crc`; start from 0, no conditioning is left to the caller).
#[must_use]
pub fn update(crc: u32, data: &[u8]) -> u32 {
    let mut c = crc ^ 0xffff_ffff;
    for &b in data {
        c = TABLE[usize::from((c.to_le_bytes()[0]) ^ b)] ^ (c >> 8);
    }
    c ^ 0xffff_ffff
}

/// The CRC-32 of `data`.
#[must_use]
pub fn crc32(data: &[u8]) -> u32 {
    update(0, data)
}
