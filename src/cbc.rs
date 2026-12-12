//! Cipher block chaining over caller buffers (NIST SP 800-38A section 6.2), and the TLS 1.2 MAC-then-encrypt
//! padding helpers (RFC 5246 section 6.2.3.2).
//!
//! The CBC functions do no padding: the buffer length must be a whole number of blocks. The record layer
//! chooses the IV (RFC 5246 requires it unpredictable) and does the MAC.
//!
//! # Side channels (`Lucky13`)
//!
//! [`check_tls12_padding`] examines a fixed number of bytes whatever the padding length claims, and does not branch
//! on a padding byte. That removes the padding-oracle *timing* in this function. It does **not** remove the
//! `Lucky13` effect (Al-Fardan and Paterson, 2013): the number of compression-function calls in the HMAC depends on
//! the plaintext length that the padding implies, so a MAC implementation that hashes only that many bytes leaks it.
//! The caller must compute the MAC over a data-independent amount of input (or accept the leak), and must combine
//! the padding verdict and the MAC verdict before reporting one undifferentiated `bad_record_mac`. Preferring
//! AEAD suites (the `gcm` and `chacha` modules) or encrypt-then-MAC avoids the problem altogether.

use crate::{aes::Aes, ct, error::Error};

/// The CBC block length.
pub const BLOCK_LEN: usize = 16;

/// Blocks decrypted per batch (a multiple of the four bitsliced lanes).
const BATCH: usize = 32;

/// CBC-encrypts `buf` in place under `aes` with `iv`.
///
/// # Errors
///
/// [`Error::Invalid`] unless the length of `buf` is a multiple of 16.
pub fn encrypt_in_place(aes: &Aes, iv: &[u8; 16], buf: &mut [u8]) -> Result<(), Error> {
    if buf.len() % BLOCK_LEN != 0 {
        return Err(Error::Invalid(
            "CBC length not a multiple of the block size",
        ));
    }
    let mut prev = *iv;
    for chunk in buf.chunks_exact_mut(BLOCK_LEN) {
        let Ok(block) = <&mut [u8; 16]>::try_from(chunk) else {
            continue; // unreachable: chunks_exact_mut yields 16 octets
        };
        for (b, p) in block.iter_mut().zip(&prev) {
            *b ^= p;
        }
        aes.encrypt_block(block);
        prev = *block;
    }
    Ok(())
}

/// CBC-decrypts `buf` in place under `aes` with `iv`.
///
/// # Errors
///
/// [`Error::Invalid`] unless the length of `buf` is a multiple of 16.
pub fn decrypt_in_place(aes: &Aes, iv: &[u8; 16], buf: &mut [u8]) -> Result<(), Error> {
    if buf.len() % BLOCK_LEN != 0 {
        return Err(Error::Invalid(
            "CBC length not a multiple of the block size",
        ));
    }
    // Decryption has no chaining dependency between blocks, so decrypt a batch at once through the
    // four-lane `decrypt_blocks` and chain afterwards. The stack batch holds plaintext and is wiped.
    let mut prev = *iv;
    let mut cipher = [[0u8; 16]; BATCH];
    let mut plain = [[0u8; 16]; BATCH];
    for run in buf.chunks_mut(BLOCK_LEN * BATCH) {
        let n = run.len() / BLOCK_LEN;
        for ((c, p), src) in cipher
            .iter_mut()
            .zip(plain.iter_mut())
            .zip(run.chunks_exact(BLOCK_LEN))
        {
            c.copy_from_slice(src);
            p.copy_from_slice(src);
        }
        aes.decrypt_blocks(&mut plain[..n]);
        for ((p, c), dst) in plain[..n]
            .iter_mut()
            .zip(&cipher[..n])
            .zip(run.chunks_exact_mut(BLOCK_LEN))
        {
            for (b, x) in p.iter_mut().zip(&prev) {
                *b ^= x;
            }
            dst.copy_from_slice(p);
            prev = *c;
        }
    }
    for p in &mut plain {
        ct::zeroize(p);
    }
    Ok(())
}
