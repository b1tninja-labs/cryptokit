# Test vectors

The owner's rule (2026-12-12): all of Wycheproof and the related work comes along. Read here as: every upstream file
that applies to a primitive of this crate is run, with every case; every other file is listed with the reason; and no
check `tlskit` runs today is lost in the move.

## Wycheproof today

Counted on 2026-12-12 against `C2SP/wycheproof` `c0cfeee` (2026-11-29), `testvectors_v1/`: 359 files, 145,424 cases.
`tlskit` vendors vectors from **60 files** (13,337 cases in those files upstream, fewer after its filtering and
thinning). Upstream HEAD may have moved since.

| Family | Files upstream | Cases | Files in `tlskit` | Note |
|---|---|---|---|---|
| HMAC (SHA-1, SHA-2) | 7 | 1,212 | 4 | |
| HMAC, other hashes | 4 | 694 | 0 | includes hashes the crate has |
| HKDF | 4 | 339 | 4 | |
| PBKDF2 | 5 | 298 | 0 | comes with `kdf.pbkdf2` |
| PBES2 (PBKDF2 with AES-CBC) | 15 | not counted | 0 | composite; needs `pbkdf2` and `cbc` |
| AES-GCM | 1 | 316 | 1 | filtered |
| AES-CBC | 1 | 216 | 0 | |
| ChaCha20-Poly1305 | 1 | 325 | 1 | filtered |
| X25519 | 4 | 2,104 | 1 | three are ASN.1, JWK and PEM wrappings |
| Ed25519 | 2 | 244 | 0 | `ed25519_test` run (210 cases); the conversion to X25519 is not built |
| Ed448 | 1 | 87 | 0 | `ed448_test` run (87 cases: 17 valid, 70 invalid, none acceptable) |
| ECDH P-256, P-384, P-521 | 12 | 8,758 | 3 | the rest are wrapped keys |
| ECDSA P-256, P-384, P-521 | 22 | 9,652 | 9 | |
| RSA verify | 50 | 9,699 | 14 | |
| RSA decryption | 30 | 1,457 | 2 | includes OAEP, which no row asks for |
| ML-KEM | 12 | 1,725 | 12 | |
| ML-DSA | 9 | 1,138 | 9 | |

The other files are for algorithms no row asks for (other curves, DSA, AES modes, HPKE, BLS and more); the manifest
will list them with that reason, so adding a primitive finds its vectors.

A wrapped key (ASN.1, PEM, JWK) needs a parser this crate does not have. Such a file is either run through its raw
fields or listed; it is not silently skipped.

## How they are kept

As built (the counts and the `tlskit` column above are from before the move): the applicable JSON files verbatim under `tests/data/wycheproof/`, with the upstream commit, a SHA-256
manifest and the licence file, read by a small `std` JSON reader in the tests (`tlskit` has one).

Line endings: the vendored files and the pins in `UPSTREAM.tsv` are in CRLF form (`git ls-files --eol` says `i/crlf`), while upstream publishes LF. The weekly drift check therefore hashes each upstream file after converting
LF to CRLF; hashing the raw upstream bytes made its first run (2026-12-14) report all 359 files as changed when upstream
had changed none of them. Whether to restore byte-for-byte LF files and LF pins is an open owner decision. Roughly 50 MB,
outside the published package. `tlskit` converts most files to text with a script that is not in its repository; verbatim
files need none. A test that finds no data fails; it never skips.

## The related work

| What | Where in `tlskit` | Here |
|---|---|---|
| NIST ACVP ML-KEM, ML-DSA | `tests/data/acvp`, reduced | carried, then unreduced |
| NIST ACVP LMS | `tests/data/lms/acvp` | carried |
| RFC vectors (LMS, XMSS certificates, GCM, FFDHE primes, SHA-3 oracle) | `tests/data` | carried |
| Extra Wycheproof files | `tests/data/wycheproof_extra` | part of the one set |
| Wider Wycheproof coverage not on `main` | branch `wycheproof-full-backup` (`61617d4`, four commits ahead) | check before moving: it has `aes_cbc_pkcs5`, `rsa_signature_2048_sha512` and `rsa_signature_3072_sha256`, which `main` does not |
| Upstream drift check, weekly | `.github/workflows/wycheproof-drift.yml` | carried |
| Constant-time, leak and second-reader tests | `constant_time`, `noleak`, `timing`, `second_reader` | the primitive cases carried |
| CAVP and ACVP through `primarysource` | not used | `docs/extras.md` |

Every backend (`docs/backends.md`) runs the same suites as the native code.
