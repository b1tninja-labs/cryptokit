# Assurance runs: mutation testing and Miri

Both run weekly on GitHub and by hand, never on a push, with a read-only token and no secrets.

## Mutation testing

`.github/workflows/assurance-mutation.yml` runs cargo-mutants 27.1.0 over every source file in 24 shards, with the
features named in `.cargo/mutants.toml`. Surviving mutants are listed in the job summary and do not fail the job.
By hand: `cargo mutants --file src/<module>.rs`.

### First triage (2026-12-13)

All 4816 mutants of `54793cb` were run locally, split by file among six runs. No bug was found in `src/`.

| | caught | missed | timeout | unviable |
|---|---|---|---|---|
| with the tests as they were | 3932 | 183 | 95 | 606 |
| with `tests/mutants_*.rs`, five new unit tests and one `noleak` line | 4048 | 134 | 28 | 606 |

The counts are not those of one run of the final tree. To finish in hours, most groups built only the test targets
that reach their files and then re-ran survivors; not every mutant caught by a narrowed run was run against the whole
suite, and `tests/mutants_bignum.rs` mutants were re-run by file. The first scheduled run on GitHub is the first full
measurement.

Gaps the run found and these tests close include: an HSS `verify` that accepts everything was caught only by a test
that reads the source; broken PKCS #1 v1.5 padding checks in RSA decryption and the raw sign and verify pair had
survived; nothing checked that the SHA-384/512 state is wiped.

### What survives

* Equivalent mutants: mostly `|` replaced by `^` on disjoint bits, `>` by `>=` around a zero-length step, and
  arithmetic with the same residue or quotient.
* Inputs no test can build: GCM and ChaCha20 length limits (64 GiB and more), sampling bounds that no seed reaches.
* Wipes safe code cannot observe: `Drop` for `Sponge` and `Uint`, `mont::wipe`.
* Timeouts: the mutant loops forever, which is a detection. Some of them would also fail by assertion if the hanging
  test did not run first.

### What it does not cover

cargo-mutants does not mutate inside `macro_rules!`. **All of ECDSA** (`ecdsa_curve!`), the curve key handling and
ECDH (`nist_curve_api!` in `weier.rs`), the `sha2!` types and the round macro, `sha3_hash!`, `shake!`, the ML-KEM
`by_params!` and `gcm_type!` get no mutants. Their tests are the specification examples, Wycheproof and ACVP vectors.
The hand mutation records in `audit-*.md` cover some of `gcm_type!`.

### Hand mutation of the macro bodies

A second pass changed the macro bodies and their call-site arguments by hand, one change at a time (2026-12-13).

| Macros | Mutants | Caught before | Caught with the new tests | Unviable | Tests |
|---|---|---|---|---|---|
| `ecdsa_curve!`, `nist_curve_api!` | 192 | 161 | 176 | 1 | `tests/mutants_ecdsa.rs`, one unit test in `ecdsa.rs` |
| `sha1_*`, `sha2_*`, `sha3_hash!`, `shake!`, `gcm_type!`, `by_params!` | 220 | 205 | 209 | 0 | `tests/mutants_macros.rs` |

What survives: changes that cannot alter an output, two ECDSA cases no valid input reaches, and skipped wipes that safe
code cannot observe (11 in ECDSA and the curve code, 3 `forget`s in the hash finalizers). The pass predates the FIPS
mode and the wiping changes, and it is not repeated by the weekly run.

### Ed25519 (2026-12-13)

`src/ed25519.rs` of `120cf83` has 64 mutants and no `macro_rules!`: 49 caught, 15 unviable, none missed, before the new
tests and after. A second pass changed 26 things the tool does not (the range of `S`, the small-order refusal, the
cofactor, the decoding checks, clamping, the FIPS gates, the wipes):

| Hand mutants | Survived before | Survive with the new tests |
|---|---|---|
| 26 | 7 | 4 |

The three gaps: `S = L` was let through to the equation, and the decoder could drop or widen its `y < p` check. A
fourth, the refusal of a `y` with no point, was caught only by the test that reads the source. `tests/mutants_ed25519.rs`
and four unit tests close them; no bug was found. The four that survive are wipes safe code cannot observe: the table
entry in `Point::mul`, the seed, and the scalar and prefix in `Drop` (`tests/noleak.rs` sees that there is a wiping
`Drop`, not which fields it reaches).

### Ed448 (2026-12-16)

`src/ed448.rs` was **not** run through `cargo mutants`. Instead 20 hand mutants were made one at a time and the Ed448
tests run (`tests/mutants_ed448.rs`, the unit tests, `tests/public_key.rs`, Wycheproof, the differential test and
`tests/noleak.rs`): the range of `S` and its last octet, the spare bits and the `y < p` check, the square-root check,
the sign of `x` and `x = 0` with a sign, the cofactor 4 (as 2, and as no cofactor), the small-order key refusal, both
clamping steps, the context length in `dom4`, the nonce prefix half, the weight of the parts in `reduce_wide` (two
mutants), an `R` that fails to decode, and a plain value in place of the `entry` guard. 18 were caught. One did not
compile (a plain scalar field). One survives and cannot be caught by a functional test: the table lookup rewritten as
a branch on the digit (`signing_performs_the_same_operations_for_every_secret` counts field operations, which that
does not change). The first run of the `y < p` and spare-bit mutants showed "survived" only because a name filter had
left `tests/mutants_ed448.rs` out; run again with it, both were caught. Not covered: the FIPS gates and the wipes of
the table, the seed and the `Drop` fields, as for Ed25519.

## Miri

`.github/workflows/assurance-miri.yml` runs in 16 jobs. Before Ed25519 and the last mutation tests were added it
ran 308 tests and the doctest and left out 248; those counts have not been redone. In the first GitHub run (started
by hand on `120cf83`, 2026-12-13) all 16 jobs passed; the longest took 121 minutes.
Left out are mostly RSA, finite-field and curve arithmetic, the post-quantum and
hash-based suites, the Wycheproof files and the `fips_mode` tests. Of the tests left out, 74 have been timed only on a
loaded machine and may be practical. Two `robustness` tests fail under Miri on their own 20 second wall-clock limit.
No undefined-behaviour report in any run.
A new test target is not picked up until a shard names it.
