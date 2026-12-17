# Cipher family: tests carried from `tlskit`, Wycheproof, and what proves each row

Modules `aead`, `aes`, `cbc`, `gcm`, `chacha`. The tests were copied from `tlskit` 3e0632a.

## Test files

| File | Tests | Source |
|---|---|---|
| `tests/aead.rs` | 6 | `tlskit` `tests/aead.rs` |
| `tests/aes.rs` | 6 | `tlskit` `tests/aes.rs`, without the padding cases |
| `tests/aes_speed.rs` | 3 | `tlskit` `tests/aes_speed.rs` |
| `tests/gcm.rs` | 3 | `tlskit` `tests/gcm.rs`, data `tests/data/rfc7714_gcm.txt` |
| `tests/chacha.rs` | 12 | `tlskit` `tests/chacha.rs` |
| `tests/audit_aead.rs` | 23 | `tlskit` `tests/audit_aead.rs`, without the padding cases |
| `tests/perf_diff.rs` | 3 | `tlskit` `tests/perf_diff.rs` |
| `tests/wycheproof_cipher.rs` | 5 | replaces the AEAD part of `tlskit` `tests/wycheproof.rs` |
| `tests/cipher.rs` | 4, and 3 stubs | the `cipher.*` rows |

Two sets of expected values are carried with the mark `tlskit` gave them, unverified source: the FIPS 197 appendix C
vectors of the 2001 edition (`aes.rs`) and the eight GCM specification cases (`gcm.rs`).

## Left in `tlskit`

The TLS 1.2 CBC padding functions did not move, so these cases are dropped:

- `aes.rs`: `tls12_padding_round_trip_every_length`, `tls12_padding_example_from_rfc_5246`,
  `tls12_padding_rejects_every_single_corruption`, `tls12_padding_full_range_255`.
- `audit_aead.rs`: `tls12_min_padding_len_is_minimal_and_aligns_for_every_input`,
  `tls12_write_padding_every_length_and_its_bounds`, `tls12_padding_check_every_padding_length_0_to_255`,
  `tls12_padding_check_ignores_octets_before_the_padding`, `tls12_padding_check_range_boundary_against_the_mac`,
  `tls12_padding_check_short_and_degenerate_records`, `tls12_padding_content_len_boundaries`,
  `tls12_padding_round_trip_through_cbc_for_every_padding_length`,
  `tls12_padding_check_two_equal_corruptions_do_not_cancel`,
  `tls12_padding_check_every_bit_of_every_padding_octet` (and the helper `tls_record`).

## Wycheproof

Commit `c0cfeee0654850a5f407628a00381e6e685227cd`; the five files are byte for byte the upstream ones. None has an
`acceptable` case, and the reader panics if one appears. "Refused" means the case asks for something the crate does
not have; it is executed and the refusal asserted, whatever its verdict.

| File | Computed valid / invalid | Refused valid / invalid | Why refused |
|---|---|---|---|
| `aes_gcm_test.json` (316) | 229 / 87 | 0 / 0 | none since 2026-12-16: every IV size and `AES-192` are computed (`Aes192Gcm` is new) |
| `aes_gmac_test.json` (414) | 90 / 324 | 0 / 0 | none since 2026-12-16 |
| `chacha20_poly1305_test.json` (325) | 256 / 60 | 0 / 9 | nonce not 96 bits |
| `chacha20_counter_test.json` (42) | 11 / 3 | 25 / 3 | `XChaCha20` |
| `aes_cbc_pkcs5_test.json` (216) | 72 / 144 | 0 / 0 | |

- **GMAC** is run as GCM with an empty plaintext and the message as additional data (SP 800-38D section 5.2).
- **`XChaCha20`** (192-bit nonce, 64-bit counter) cannot be expressed to `chacha20_xor`, whose parameters are typed
  `[u8; 12]` and `u32`. The refusal asserted is that the nonce does not convert and that the AEAD rejects it. No
  `XChaCha20` keystream is tested.
- **PKCS #5.** `cbc` is raw CBC, so the test pads and strips (RFC 8018 appendix B.2.5). A `valid` case must strip to
  `msg` and `pad(msg)` must encrypt to `ct`. An `invalid` case (bad or absent padding) must fail the strip, and its
  raw decryption must encrypt back to `ct`. The rejection of bad padding is therefore a property of the test's strip
  function, not of the crate; the crate has no padding function here and these cases say nothing about padding
  oracles.

## Rows and mutations

Each mutation was made in a copy of the crate outside the tree; the named test failed and the copy was restored.

| Row and test | Broken in the copy |
|---|---|
| `cipher.aes`, `tests/cipher.rs::aes` | `MixColumns` skipped in encryption; a `[u8; 256]` constant added to `src/aes.rs` |
| `cipher.cbc`, `tests/cipher.rs::cbc` | encryption does not chain; decryption chains on the IV only; decryption accepts a partial block |
| `cipher.gcm`, `tests/cipher.rs::gcm` | a bad tag decrypts before returning the error; decryption before verification; 15 tag octets compared |
| `cipher.chacha20poly1305`, `tests/cipher.rs::chacha20poly1305` | a bad tag decrypts before returning the error; decryption before verification; 15 tag octets compared; AAD length left out of the MAC |

Also broken, to show the Wycheproof tests can fail: 15 GCM tag octets compared (`aes_gcm`, `aes_gmac`), the `ChaCha20`
counter check loosened (`chacha20_counter`), CBC decryption chaining on the IV only (`aes_cbc_pkcs5`).

The "without secret-indexed tables" clause of `cipher.aes` is held only by the declared `BACKEND` and by the absence
of a 256-entry array outside the unit tests of `src/aes.rs`. A table spelled another way would pass it.

## Proof

`cargo test`, `cargo clippy -- -D warnings` and `rustfmt --check` on the nine test files above, with default features;
clippy also with `--no-default-features` and each of `aes`, `gcm`, `chacha`.
