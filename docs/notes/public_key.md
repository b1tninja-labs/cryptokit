# Public-key tests: bignum, rsa, ffdhe, x25519, p256, p384, p521, ecdsa

The tests were carried from `tlskit` `3e0632a`. Vector sources named in the test headers are in that commit's
`docs/notes/` (`ec.md`, `ffdhe.md`).

## Files

| File | What |
|---|---|
| `tests/bignum.rs`, `rsa.rs`, `audit_rsa.rs`, `wipe.rs`, `ffdhe.rs` | integers, RSA, FFDHE |
| `tests/ec_ecdsa.rs`, `ec_nist.rs`, `ec_p521.rs`, `ec_x25519.rs`, `audit_der.rs`, `audit_ec.rs`, `pk_speed.rs` | curves |
| `tests/public_key.rs` | one test per built `pk.*` row; `modp` and `ed25519` stay ignored |
| `tests/wycheproof_{rsa,ecdsa,ecdh,x25519}.rs` | Project Wycheproof |
| `tests/common/public_key_{support,rfc8448,wycheproof}.rs` | helpers, RFC 8448 RSA vectors, the runner |

`tests/common/ec.rs` still names the crate `tlskit`; the files that include it declare
`extern crate cryptokit as tlskit;`.

No test case of the twelve carried files was dropped. The public-key parts of `tlskit`'s `wycheproof.rs` and all of
`wycheproof_extra.rs` are replaced by the JSON files, run whole; their decisions are kept below.

`ec_x25519::rfc7748_5_2_iterated_1000000` is ignored in a debug build, as before. It passed under `--release`.

## Wycheproof

`tests/data/wycheproof/manifest/public-key.tsv` lists all 118 candidate files: 65 run, 53 excluded with the reason.
The run files are verbatim copies (SHA-256 checked against `UPSTREAM.tsv` when copied). The counts asserted are in
`RUN` in `tests/common/public_key_wycheproof.rs`.

| Kind | Files | valid | invalid | acceptable |
|---|---|---|---|---|
| ECDSA | 22 | 4672 | 4980 | 0 |
| ECDH (`ecpoint`) | 3 | 1733 | 70 | 3 |
| X25519 | 1 | 264 | 0 | 254 |
| RSA | 39 | 2027 | 3850 | 90 |

`rsa_signature_*` files are run twice (both `DigestInfo` policies); the counts above are cases, not executions.

### Decisions for `acceptable`

| Class | Decision |
|---|---|
| ECDH, `CompressedPoint` | refused: only the uncompressed SEC1 form is parsed |
| X25519, every class | the raw function gives the file's value; `diffie_hellman` refuses exactly the all-zero results (`ZeroSharedSecret`) and returns the value otherwise (twist, non-canonical `u`, edge cases) |
| RSA verify, `MissingNull` | refused by `RsaVerifyPolicy::Strict`, accepted by `AcceptMissingNullParameters`; both are run |
| RSA sign, `SmallModulus`, `WeakHash` (SHA-1), `SmallPublicKey` | signed, and the signature must equal the file's: the crate accepts 1024 bits, SHA-1 and `e = 3` |

ECDSA and RSASSA-PSS files have no `acceptable` case, and one would fail the run.

### The curves added on 2026-12-18 (`docs/notes/ec-curves.md`)

Thirty-six more files run, in their own test binaries so that each is built only with its feature: ECDSA secp224r1 (11
files), secp192r1 (2, feature `ecc-p192`), brainpoolP224r1 to P512r1 (15, feature `brainpool`); ECDH secp224r1 raw points
(1), ECDH secp224r1 and brainpool through SPKI DER (6), and `x448_test` (1, feature `x448`): 17,377 cases.
`ecdh_secp224r1_ecpoint_test` has one `acceptable` case, a compressed point, decided as for the other curves for
`from_sec1_uncompressed` (refused) and, new, accepted by `from_sec1` with the file's secret. In the SPKI ECDH files,
`acceptable` means keys with explicit parameters or loose encodings: the test's reader refuses them, or, if the point is
accepted, the secret must be the file's. The existing runners for P-256, P-384 and P-521 now name their curves in
`prefixes`, since `ecdsa_` and `ecdh_` matched the new files too. The 25 files for secp256k1, secp160, secp192k1 and
secp224k1 stay excluded, with the reason that SEC 2 is not served.

### Cases for a feature the crate does not have

Executed and asserted refused under every `HashAlg` the crate has: 54 cases in each of `rsa_pss_misc_test` and
`rsa_pss_misc_params_test` (SHA-224 as hash or MGF1 hash), and the 8 SHA-224 cases in each of the 1024, 1536 and 2048
bit `sig_gen` files. Whole files for hashes `rsa::HashAlg` lacks, RSAES-OAEP, and keys carried only as DER, PEM or JWK
are excluded.

## Mutations

Made in a copy of the crate under the session scratch directory; `src/` here was not touched. Each was caught by the
row's test and by the fuller files.

| Row | Broken | Failed |
|---|---|---|
| `pk.bignum` | `secret_pow_bits` no longer refuses an unreduced base | `public_key::bignum`, `bignum::modexp_refusals` |
| `pk.bignum` | the secret ladder's window digit masked to 3 bits | `public_key::bignum`, 4 tests of `bignum` |
| `pk.rsa` | PKCS#1 v1.5 verify accepts any block | `public_key::rsa`, `wycheproof_rsa::sign_2048_sha256`, 8 tests of `rsa` |
| `pk.rsa` | PSS skips the `H` comparison | `public_key::rsa`, 5 `wycheproof_rsa::pss_2048_sha256*` |
| `pk.x25519` | the all-zero result is returned | `public_key::x25519`, `wycheproof_x25519::x25519_raw`, `ec_x25519::small_order_points_are_refused` |
| `pk.ecdh` | the curve equation is not checked | `public_key::ecdh`, 3 tests of `wycheproof_ecdh`, `ec_nist::invalid_public_points_are_refused` |
| `pk.ecdsa` | verify accepts any `r` | `public_key::ecdsa`, `wycheproof_ecdsa::p256_sha256_der`, `ec_ecdsa::verification_rejects_invalid_signatures` |
| `pk.ffdhe` | `p - 1` accepted as a public value | `public_key::ffdhe`, `ffdhe::peer_values_are_validated_as_rfc9846_4_3_8_1_requires` |

With `x25519_test.json` removed from the copy, `wycheproof_x25519` fails.

## Time

Debug build: the slowest test binaries are `wycheproof_rsa` (about 40 s), `pk_speed` (31 s), `ffdhe` (15 s) and
`ec_ecdsa` (12 s); the 17 public-key binaries take a little over two minutes in total.
