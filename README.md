# cryptokit

Cryptographic primitives in Rust: no third-party dependency, no unsafe, `no_std` with `alloc`.

Status: 0.1.0 is on crates.io. The primitives of `tlskit` `3e0632a` are here with their tests and vectors, and `tlskit`'s
main branch takes them from this crate.
`ROADMAP.md` says what is proven and what is not built. No review or audit of any kind has been done.

One feature per primitive. Everything except the legacy `sha1`, `md5`, `md4` and `md2` and the self-tests is on by default; take only
what you need with `default-features = false`.

One feature per primitive. Everything except the legacy `sha1`, `md5`, `des`, `rc2`, `cast128` and `rc5` and the self-tests is on by default; take
only what you need with `default-features = false`.

`sign-verify` (on by default) makes ECDSA, DSA, Ed25519 and Ed448 verify each signature they make before returning it, as a defence against
faults in the signing computation; it costs about 3.5 times the signing time of ECDSA and EdDSA (RSA always checks its private operation).

Password and key derivation (features `scrypt`, `argon2`, `sp80056c`, `pbes`, `pkcs12` and `crc32`, all on by default):
scrypt (RFC 7914), Argon2d/i/id (RFC 9106), the SP 800-56C one-step, two-step and Concat KDFs, the PBES1, PBES2 and PBMAC1 key
derivations without ASN.1 (RFC 8018, RFC 9879) and the PKCS #12 derivation (RFC 7292). The Windows and Kerberos functions
(features `kerberos`, `ntlm`, `rdpsec`) are legacy, in `full` only, and take their RC4 from the caller through
`streamcipher::StreamCipher`; the crate has no RC4. See `docs/notes/kdf-round8.md`.

Block cipher modes are generic over `cryptokit::blockcipher::BlockCipher` (AES; with `des`, DES and Triple DES): `cbc`,
`ctr`, `cmac`, `ccm`, `keywrap` (feature `kw`) and `cts`; `ecb`, `cfb`, `ofb`, `xcbc`, `ocb`, `siv` and `gcm-siv` (OCB, SIV, GCM-SIV and XCBC are not approved; the FIPS mode refuses them), and `gcm::Gmac`. DES is legacy and constant time by bitslicing (one pass costs 6 us for one block and 10 us for 64, see

Block cipher modes are generic over `cryptokit::blockcipher::BlockCipher` (AES; with `des`, DES and Triple DES; with `camellia`, `aria`, `seed`, `kuznyechik`, `magma`, and the legacy `rc2`, `cast128` and `rc5`, those too; `mgm` is the AEAD of RFC 9058 over a 64- or 128-bit one): `cbc`,
`ctr`, `cmac`, `ccm`, `keywrap` (feature `kw`) and `cts`. DES is legacy and constant time by bitslicing (one pass costs 6 us for one block and 10 us for 64, see
`docs/notes/cipher.md`). RC4 is not built: its algorithm is in no source this project
can read (`docs/notes/cipher.md`).

Round 10 adds `umac` (UMAC-32/64/96/128, RFC 4418, over AES), `ascon` (Ascon-Hash256, XOF128, CXOF128 and AEAD128, SP 800-232),
`blake3` (hash, keyed hash, derive-key, XOF) and `xaes` (XAES-256-GCM, C2SP): each its own feature, in `default` and `full`,
refused by the FIPS mode (`docs/notes/round10-umac-ascon-blake3-xaes.md`). The Ascon AEAD has no published vector in this tree.

## Policy

cryptokit is an implementation, not a preference: a primitive accepts what a published protocol uses (a 512-bit RSA key
for DNSSEC, an RSA exponent of 4096 bits, a truncated HMAC or GCM tag, a GCM IV of any length) and refuses what is
malformed or breaks a property every protocol needs (a point off the curve, a non-canonical Ed25519 `S`). What a
deployment refuses is a `cryptokit::policy::Policy` passed to the `*_under_policy` variants: `Policy::PERMISSIVE` (what
the plain functions do), `Policy::FIPS` (the input limits of the FIPS mode) and `Policy::CNSA2` (the algorithm set of
CNSA 2.0 as an IETF draft states it; partial). **A plain function does not refuse a weak key or hash; sign through a
policy variant if you want to be refused.** `docs/notes/policy.md` says what each module accepts and what stays refused.

## Self-tests and FIPS mode

**This crate is not FIPS 140-3 validated.** It has no CMVP certificate and no software integrity test, and nothing below
makes a product compliant.

- `selftest`: a known-answer test per approved algorithm, run on demand, and a latched error state.
- `fips-mode`: an opt-in mode, entered with `cryptokit::fips::enable()`, that runs those tests before first use, stops
  output after a failure, refuses what is not approved and tests new key pairs. Some functions that cannot return an
  error panic in it, and nothing can encrypt with AES-GCM in it.

What both do and do not do: `docs/notes/fips-selftests.md`.

Finite-field Diffie-Hellman (feature `ffdh`): `ffdhe` is the five groups of RFC 7919; `dh` is any `(p, g, q)` with the peer-value
rules of RFC 9846, RFC 8268, RFC 4419 and RFC 6989; `modp` names the Oakley, RFC 3526 and RFC 5114 groups. DSA (feature `dsa`, legacy,
not a default): any `(p, q, g)`, RFC 6979 nonces, verification and the RFC 2536 layouts; FIPS 186-5 approves it for
verification only, so `fips-mode` and `Policy::FIPS` refuse to sign. Parameter generation is not built.

Ed25519 (feature `ed25519`): signing from a 32-octet seed and cofactored verification; see `cryptokit::ed25519` for
exactly which signatures and keys are accepted. Ed25519ctx (a context string) and Ed25519ph (SHA-512 prehash) are there too,
with the RFC 8032 vectors.

Ed448 (feature `ed448`, which needs `sha3`): PureEdDSA over edwards448 with SHAKE256 (RFC 8032 section 5.2), signing
from a 57-octet seed and verification, under an optional context of up to 255 octets, and Ed448ph (SHAKE256 prehash). The
verification policy is that of Ed25519; see `cryptokit::ed448`.

Curves: ECDH and ECDSA over P-256, P-384, P-521 and P-224 (feature `ecc`), P-192 (feature `ecc-p192`, legacy) and the
Brainpool curves of RFC 5639 (feature `brainpool`), with SEC1 compressed points and DNSSEC's bare `X || Y`; X25519 and
X448 (feature `x448`). secp256k1 (feature `secp256k1`; its base point is derived from RFC 9591, SEC 2 is not served) and
the binary-field curves K/B-233, 283, 409 and 571 (feature `ecc-binary`, deprecated by SP 800-186, constant-time
bit-serial arithmetic, slow: a K-571 scalar multiplication takes a fraction of a second) with ECDH, ECDSA and SEC1 points;
the FIPS mode refuses both. The other SEC 2 curves (secp160r1, secp160r2, secp160k1, secp192k1, secp224k1, sect163, sect193,
sect239) are not built (their parameters are in no served specification). `docs/notes/ec-curves.md`, `docs/notes/ec-binary.md`.

GOST (features `streebog` and `gost3410`): Streebog (GOST R 34.11-2012, RFC 6986) with HMAC, and GOST R 34.10-2012 and
-2001 signatures (RFC 7091) over eight parameter sets, with the little-endian wire forms of RFC 9558, VKO, `KDF_TREE` and
`KEG` (RFC 7836, RFC 9189) and the IKEv2 shared value (RFC 9385). Signing takes the caller's nonce; there is no
deterministic mode. The hash is slow on purpose (no secret-indexed table). The ASN.1 forms and SM2, SM3 and SM4 are not
built. `docs/notes/gost.md`.

GOST, the older generation and the protocols over the ciphers (round 9; features `gost28147`, `gost341194` and `gostsym`,
in `default` and `full`): GOST 28147-89 (RFC 5830) with the S-boxes of RFC 4357 (the test set, CryptoPro A to D, the
TC26 set Z and the two hash sets) as a `BlockCipher`, with CFB, CNT with the CryptoPro key meshing, the `CNT-IMIT` MAC and
the CryptoPro key diversification and wrap; GOST R 34.11-94 (RFC 5831), so that DNSSEC algorithm 12 and DS digest type 3
(RFC 5933) work end to end; and over Kuznyechik and Magma the `ACPKM` re-keying, `CTR-ACPKM`, `ACPKM-Master`,
`OMAC-ACPKM-Master` (RFC 8645), `TLSTREE` (RFC 9189, RFC 9367), `KExp15`/`KImp15` (RFC 9189), the TLS 1.3 record
protection (RFC 9367) and the `KTREE` of the IKEv2/ESP transforms (RFC 9227, RFC 9385). GOST 28147-89 and GOST R 34.11-94
are legacy and are refused by `Policy::FIPS` and in the FIPS mode. `docs/notes/gost-symmetric.md`.

SLH-DSA (feature `slhdsa`, which needs `sha2`, `sha3` and `hmac`): FIPS 205, all twelve parameter sets (SHA-2 and
SHAKE, 128, 192 and 256, `s` and `f`), pure and pre-hash, hedged (caller-supplied randomness) and deterministic, strict
verification, byte-exact keys and signatures. The standard has no examples and no vector file of NIST is served: the
evidence is the RFC 9909 key and certificate signature (SHA2-128s) and an independent Python oracle for all twelve
sets. `docs/notes/slhdsa.md` says what that does not prove.

Hybrid and composite (features `hybrid` and `composite`): the TLS 1.3 groups `X25519MLKEM768`, `SecP256r1MLKEM768` and
`SecP384r1MLKEM1024` (RFC 10024), the SSH methods `mlkem768x25519-sha256`, `mlkem768nistp256-sha256` and
`mlkem1024nistp384-sha384` (RFC 10042), the OpenPGP composite KEMs ML-KEM-768+X25519 and ML-KEM-1024+X448 and the composite
signatures ML-DSA-65+Ed25519 and ML-DSA-87+Ed448 (RFC 9980). RFC 9980's appendix samples are the independent evidence; the TLS
and SSH hybrids are checked against this crate's own components only. X-Wing, `sntrup761x25519` and the other drafts are not
built (no text served). `docs/notes/hybrid.md`.

## Develop

    cargo fmt --check
    cargo clippy --all-targets --all-features -- -D warnings
    cargo test --all-features
    cargo doc --no-deps

Mutation testing and Miri run weekly; what they cover and do not is in `docs/notes/assurance.md`.
The `tests/fuzz_*.rs` targets (deterministic, seedable, scalable with `CRYPTOKIT_FUZZ_ITERS`) feed every opener, verifier and
parser random, mutated, truncated and hostile-length input and check streaming against one-shot; see `docs/notes/fuzz-round10.md`.

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`.
