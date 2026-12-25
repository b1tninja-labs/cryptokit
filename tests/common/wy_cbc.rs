//! Raw CBC with the PKCS #5 padding of the Wycheproof `*_cbc_pkcs5` and PBES2 files: the cipher and the chaining are
//! the crate's, the padding and its check are the test's.

use cryptokit::blockcipher::BlockCipher;
use cryptokit::cbc;

/// `v` without its padding, or `None` when the padding is bad.
pub fn unpad(mut v: Vec<u8>) -> Option<Vec<u8>> {
    let n = usize::from(*v.last()?);
    if n == 0 || n > 16 || n > v.len() || v[v.len() - n..].iter().any(|&b| usize::from(b) != n) {
        return None;
    }
    v.truncate(v.len() - n);
    Some(v)
}

/// Decrypts `ct` and checks the padding.
pub fn decrypt<C: BlockCipher<Block = [u8; 16]>>(
    c: &C,
    iv: &[u8; 16],
    ct: &[u8],
) -> Option<Vec<u8>> {
    let mut d = ct.to_vec();
    cbc::decrypt_in_place(c, iv, &mut d).ok()?;
    unpad(d)
}

/// Pads and encrypts `msg`.
pub fn encrypt<C: BlockCipher<Block = [u8; 16]>>(c: &C, iv: &[u8; 16], msg: &[u8]) -> Vec<u8> {
    let n = 16 - msg.len() % 16;
    let mut v = msg.to_vec();
    v.resize(msg.len() + n, u8::try_from(n).unwrap());
    cbc::encrypt_in_place(c, iv, &mut v).expect("whole blocks");
    v
}
