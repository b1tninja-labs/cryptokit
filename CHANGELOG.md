# Changelog

## Unreleased

- Ed25519 (RFC 8032 PureEdDSA), feature `ed25519`, on by default: signing from a seed and verification.
- Ed448 (RFC 8032 section 5.2 PureEdDSA, SHAKE256 with `dom4`), feature `ed448` (needs `sha3`), on by default and in
  `full`: signing from a 57-octet seed, with an optional context of up to 255 octets, and verification with the same
  policy as Ed25519 (canonical encodings, `S < L`, cofactored equation, a key of small order refused). Ed448ph is not
  built. It has signing and verification self-tests (RFC 8032 section 7.4), so the FIPS mode allows it (FIPS 186-5
  section 7); `selftest::TESTS` has two more entries. Tested against the RFC vectors, Wycheproof `ed448_test`, and an
  independent Python model (`tests/data/ed448_differential.tsv`).
- Weekly mutation testing and Miri runs, and tests for the gaps the first mutation run found.
- `selftest` feature (in `full`): known-answer tests of the approved algorithms, run on demand, with a latched error
  state.
- `fips-mode` feature (in neither `default` nor `full`): an opt-in mode that runs the tests before first use, refuses
  what is not approved and runs pair-wise consistency tests on new keys. **Not a FIPS 140-3 validation.**
- Ed25519 has signing and verification self-tests (RFC 8032 section 7.1), so the FIPS mode allows it (FIPS 186-5
  section 7). `SecretKey::from_seed` runs a pair-wise consistency test in the mode.
- `Error::Fips` is new (`Error` is `non_exhaustive`). With `fips-mode`, `MlKemError` has a `Fips` variant, which an
  exhaustive match must cover.
- Temporaries holding secrets are wiped (`docs/notes/secret-flow.md`, "Wiping of temporaries"). `Aes` keeps its key
  schedule on the heap.

## 0.1.0 - 2026-12-12

- Scaffold: plan, obligation matrix, inventory and sources.
- The primitives of `tlskit` `3e0632a`, one feature each, with their unit tests, integration tests and vectors.
  `Error` carries no TLS alert; the TLS 1.2 CBC padding and the TLS HKDF labels stayed in `tlskit`.
- Every Wycheproof file at `c0cfeee` run or listed with its reason, and a weekly drift check.
