# cryptokit obligation matrix

`Status | Obligation | Anchor | Test`. `[ok]` means the test it names passes and would fail if the behaviour
regressed; `[open]` means unbuilt, with an `#[ignore]` stub. `tests/roadmap_rows.rs` checks both. Anchors name the
document; the section citations travel with the moved code and are recorded in `docs/sources.md` as each row is built.

## Crate rules

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | `crate.no_deps`: the manifest declares no dependency of any kind | AGENTS.md invariant 2 | `tests/smoke.rs::manifest_declares_no_dependency` |
| [ok] | `crate.no_unsafe`: the lint table forbids `unsafe` | AGENTS.md invariant 7 | `tests/smoke.rs::manifest_forbids_unsafe` |
| [ok] | `crate.no_std`: the library is `no_std` | AGENTS.md invariant 7 | `tests/smoke.rs::library_is_no_std` |
| [open] | `crate.api_paths`: every public path of the `tlskit` 0.1.0 primitive modules exists at the same path here, so that `tlskit` can re-export it (M3) | `tlskit` 0.1.0 `src/lib.rs` | `tests/api_paths.rs::paths_of_tlskit_0_1_exist` |

## Base and hashes (M1)

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [open] | `base.ct`: constant-time comparison and selection, and best-effort wiping | AGENTS.md invariant 5 | `tests/base.rs::ct` |
| [open] | `base.error`: the crate's error type carries no TLS alert and no input octet | AGENTS.md invariant 6 | `tests/base.rs::error` |
| [open] | `base.random`: randomness comes through a caller's `Random`, and its failure fails the operation | AGENTS.md invariant 8 | `tests/base.rs::random` |
| [open] | `hash.sha1`: SHA-1, one-shot and streaming | FIPS 180-4; RFC 3174 | `tests/hash.rs::sha1` |
| [open] | `hash.sha2`: SHA-224, SHA-256, SHA-384, SHA-512 | FIPS 180-4 | `tests/hash.rs::sha2` |
| [open] | `hash.sha3`: SHA3-224 to SHA3-512, SHAKE128, SHAKE256 | FIPS 202 | `tests/hash.rs::sha3` |
| [open] | `hash.md5`: MD5, legacy and opt-in | RFC 1321 | `tests/hash.rs::md5` |
| [open] | `hash.md4`: MD4, legacy and opt-in (M5) | RFC 1320; RFC 6150 | `tests/hash.rs::md4` |
| [open] | `mac.hmac`: HMAC over any hash of the crate | RFC 2104; FIPS 198-1 | `tests/hash.rs::hmac` |
| [open] | `kdf.hkdf`: HKDF extract and expand | RFC 5869 | `tests/hash.rs::hkdf` |
| [open] | `kdf.pbkdf2`: PBKDF2 with a caller's iteration cap (M5) | RFC 8018 | `tests/hash.rs::pbkdf2` |
| [open] | `kdf.bcrypt_pbkdf`: the OpenSSH private key derivation (M4) | OpenSSH `bcrypt_pbkdf.c`; no standard, unverified | `tests/hash.rs::bcrypt_pbkdf` |

## Symmetric ciphers (M2)

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [open] | `cipher.aes`: AES-128, AES-192, AES-256 block encryption and decryption without secret-indexed tables | FIPS 197 | `tests/cipher.rs::aes` |
| [open] | `cipher.cbc`: CBC mode | SP 800-38A | `tests/cipher.rs::cbc` |
| [open] | `cipher.ctr`: CTR mode (M4) | SP 800-38A; RFC 4344 | `tests/cipher.rs::ctr` |
| [open] | `cipher.gcm`: AES-GCM; a bad tag releases no plaintext | SP 800-38D | `tests/cipher.rs::gcm` |
| [open] | `cipher.chacha20poly1305`: ChaCha20, Poly1305 and the AEAD; a bad tag releases no plaintext | RFC 8439 | `tests/cipher.rs::chacha20poly1305` |
| [open] | `cipher.rc4`: RC4, legacy and opt-in (M5) | RFC 6229 (vectors) | `tests/cipher.rs::rc4` |
| [open] | `cipher.des`: DES, legacy and opt-in (M5) | FIPS 46-3 (withdrawn) | `tests/cipher.rs::des` |

## Public key (M3, M4)

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [open] | `pk.bignum`: bounded unsigned integers, with a secret-exponent modular exponentiation | RFC 8017 | `tests/public_key.rs::bignum` |
| [open] | `pk.rsa`: RSASSA-PKCS1-v1_5 and RSASSA-PSS sign and verify; RSAES-PKCS1-v1_5 for the callers that need it | RFC 8017 | `tests/public_key.rs::rsa` |
| [open] | `pk.x25519`: X25519, an all-zero result refused | RFC 7748 | `tests/public_key.rs::x25519` |
| [open] | `pk.ecdh`: P-256, P-384, P-521 key agreement with the peer point validated | SP 800-186 | `tests/public_key.rs::ecdh` |
| [open] | `pk.ecdsa`: ECDSA sign (deterministic) and verify, raw and DER | FIPS 186-5; RFC 6979 | `tests/public_key.rs::ecdsa` |
| [open] | `pk.ffdhe`: the TLS finite-field groups | RFC 7919 | `tests/public_key.rs::ffdhe` |
| [open] | `pk.modp`: the MODP groups SSH uses, the peer value range-checked (M4) | RFC 3526; RFC 8268 | `tests/public_key.rs::modp` |
| [open] | `pk.ed25519`: Ed25519 keys, signing and verification (M4) | RFC 8032 | `tests/public_key.rs::ed25519` |

## Post-quantum (M3)

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [open] | `pq.mlkem`: ML-KEM-512, -768, -1024 | FIPS 203 | `tests/pq.rs::mlkem` |
| [open] | `pq.mldsa`: ML-DSA-44, -65, -87 | FIPS 204 | `tests/pq.rs::mldsa` |
| [open] | `pq.lms`: LM-OTS, LMS and HSS verification, and signing only through a state store that reserves before it signs | RFC 8554; SP 800-208 | `tests/pq.rs::lms` |
| [open] | `pq.xmss`: XMSS and XMSS^MT, with the same rule for state | RFC 8391; SP 800-208 | `tests/pq.rs::xmss` |

## Test vectors (M1 to M3, `docs/vectors.md`)

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [open] | `vectors.wycheproof_files`: every upstream file at the pinned commit is run or listed with its reason | Wycheproof `c0cfeee` | `tests/vectors.rs::wycheproof_every_file_accounted` |
| [open] | `vectors.wycheproof_cases`: every case of a file that is run is executed, with the counts asserted and none thinned | Wycheproof `c0cfeee` | `tests/vectors.rs::wycheproof_no_case_dropped` |
| [open] | `vectors.tlskit`: every vector set `tlskit` runs for a moved module runs here before `tlskit` deletes its copy | `tlskit` `tests/data` | `tests/vectors.rs::tlskit_vector_sets_carried` |
| [open] | `vectors.drift`: a scheduled check reports upstream changes to the pinned vectors | `tlskit` `wycheproof-drift.yml` | `tests/vectors.rs::drift_check_names_the_pinned_commit` |

## Open decisions for the owner

- **D1, the breaking change.** Decided 2026-12-12 by the owner: `tlskit` goes to 0.2.0 and depends on this crate
  (`PLAN.md`, "Moving tlskit to 0.2.0").
- **D2, tlskit's no-dependency rule.** Decided with D1: the rule is amended to allow `cryptokit`, a first-party
  sibling, and nothing else. The amendment lands in `tlskit` with the dependency.
- **D3, the split.** Recommended: one crate with a feature per primitive (`PLAN.md`). The alternative is a workspace of
  hash, cipher, public-key and post-quantum crates.
- **D4, the name.** Decided 2026-12-12 by the owner: `cryptokit` (`docs/names.md`), knowing that Apple and OCaml have
  libraries of that name and that PyPI and npm hold it. Trademarks are unchecked and nothing is reserved until something
  is published.
- **D5, when to move.** `tlskit` is changing (ML-KEM, SHA-3, LMS and XMSS, CNSA 2.0). Recommended: agree a commit with
  its session, move the primitive modules in one step, and take no parallel edits to them until `tlskit` depends on
  this crate.
- **D6, legacy primitives.** MD4, RC4 and DES come from `rdpkit`, whose published 0.1.0 exposes them and has no
  dependency. Recommended: they live here behind their features; `rdpkit` adopting them is a later decision of its own.
- **D7, new primitives.** Recommended: Ed25519, AES-CTR, the MODP groups and `bcrypt_pbkdf` are written here, not in
  `tlskit`. This answers `sshkit`'s D3 and D4.
- **D8, tier, wave and arrows.** Registered untiered and unsequenced with no dependency arrow. The arrow from
  `tlskit` lands in `projecthub` with the dependency itself.
- **D9, backends.** Decided in part by the owner (2026-12-12): the default is the fully native, first-party
  implementation; another backend is something a consumer names. The interface itself (`docs/backends.md`: separate
  backend crates behind provider traits, written once a CNG prototype exists, outside `tlskit` 0.2.0) is recommended and
  not decided.
