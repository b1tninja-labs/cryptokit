//! CRC-32 (RFC 1952 appendix 8; the CRC MS-NLMP means). The vector is MS-NLMP section 4.2.2.4: the CRC-32 of the
//! UTF-16LE octets of "Plaintext" is `7d 84 aa 93` on the wire, which is `0x93aa847d` little-endian. Oracle data
//! (labelled): Python `zlib.crc32` of the same inputs, and the well-known check value of the ASCII digits "123456789"
//! (`0xcbf43926`), which no constant of this crate was taken from.
#![cfg(feature = "crc32")]

use cryptokit::crc32::{crc32, update};

#[test]
fn ms_nlmp_example() {
    let pt: Vec<u8> = "Plaintext"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    assert_eq!(crc32(&pt).to_le_bytes(), [0x7d, 0x84, 0xaa, 0x93]);
}

#[test]
fn check_values_and_streaming() {
    assert_eq!(crc32(b""), 0);
    assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    assert_eq!(crc32(b"a"), 0xe8b7_be43);
    assert_eq!(crc32(&[0u8; 32]), 0x190a_55ad);
    let whole = crc32(b"hello world, this is a longer message");
    assert_eq!(whole, 0xfc17_84f7);
    let part = update(update(0, b"hello world, "), b"this is a longer message");
    assert_eq!(part, whole);
}
