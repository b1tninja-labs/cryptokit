# cryptokit sources: the specification spine

Started 2026-12-12. **Status** means `rfc_info` or `nist_info` confirmed number, title and status on that day, and the
text was not read here. Section numbers are cited only where a row below says the text was read. `tlskit/docs/sources.md` records the sections read for the code
that moved here; `docs/notes/sources-carried.md` lists the entries still to be copied into this file. Nothing here quotes
a specification.

| Document | Used for | State |
|---|---|---|
| FIPS 180-4, Secure Hash Standard | SHA-1, SHA-2 | Status: final |
| FIPS 197 (updated 2023-05), AES | AES | Status: final |
| FIPS 198-1, HMAC | HMAC | Status: final |
| FIPS 202, SHA-3 | SHA-3, SHAKE | Status: final |
| FIPS 186-5, Digital Signature Standard | ECDSA | Status: final |
| FIPS 203, ML-KEM | `mlkem` | Status: final |
| FIPS 204, ML-DSA | `mldsa` | Status: final |
| SP 800-38A, block cipher modes | CBC, CTR (§6.5, found by `nist_search`) | Status: final |
| SP 800-38D, GCM | GCM | Status: final |
| SP 800-186, elliptic curve domain parameters | P-256, P-384, P-521 | Status: final |
| SP 800-208, stateful hash-based signatures | LMS, XMSS | Status: final |
| RFC 1320, MD4 | MD4 | Status: HISTORIC, obsoleted by RFC 6150 |
| RFC 1321, MD5 | MD5 | Status: informational; updated by RFC 6151 |
| RFC 2104, HMAC | HMAC | Status: informational; updated by RFC 6151 |
| RFC 3174, SHA-1 | SHA-1 | Status: informational |
| RFC 3526, MODP groups | SSH finite-field groups | Status: proposed standard |
| RFC 3962, AES for Kerberos 5 | the modes in `rdpkit::kerberos` | Status: proposed standard; updated by RFC 9141 |
| RFC 4344, SSH transport encryption modes | AES-CTR | Status: proposed standard |
| RFC 5869, HKDF | HKDF | Status: informational |
| RFC 6150, MD4 to Historic | MD4 | Status: informational |
| RFC 6229, RC4 test vectors | RC4 | Status: informational |
| RFC 6979, deterministic ECDSA | ECDSA signing | Status: informational |
| RFC 7748, elliptic curves | X25519 | Status: informational |
| RFC 7919, FFDHE groups | `ffdhe` | Status: proposed standard |
| RFC 8017, PKCS #1 v2.2 | RSA | Status: informational |
| RFC 8018, PKCS #5 v2.1 | PBKDF2 | Status: informational; updated by RFC 9579, 9879 |
| RFC 8032, EdDSA | Ed25519 | Status: informational. Read 2026-12-13: §5.1 to §5.1.7 (parameters, decoding, addition, key generation, sign, verify), §7.1 (vectors, extracted from the local mirror by script; TEST 3 is the known answer of the Ed25519 self-tests), and the errata list: none changes the algorithm as built (5519 and 5968 fix the range of `S`, `0 <= S < L`) |
| RFC 8032, EdDSA | Ed448 | Read 2026-12-16 through `rfc_read`: §5.2 (parameters, table 2), §5.2.1 to §5.2.7 (arithmetic, encoding, decoding, addition and doubling formulas, key generation, sign, verify), §2 (`dom4`), §7.4 (the nine vectors, extracted from the local mirror by script into `tests/data/rfc8032_ed448.tsv`; "1 octet" is the known answer of the Ed448 self-tests). The decimal and hexadecimal constants were checked by a script (`d`, `B` on the curve, `[L]B` the identity) and by unit tests. §5.2.7 allows either equation; the cofactored one is built. Ed448ph (§5.2, §7.5) was not read and is not built |
| RFC 7748 §4.2 (Curve448) | the constants of edwards448 | Read 2026-12-16 through `rfc_read`: `p`, `d = -39081`, `X(P)`, `Y(P)`, the order `2^446 - 0x8335dc16...` and the cofactor 4; a unit test recomputes `d`, `(p - 3) / 4`, `L` from both forms and the curve equation, and `[L]B` |
| FIPS 186-5 (Ed448) | §7.1, §7.6, §7.7 | Read 2026-12-16 through `nist_read`: SHAKE256 shall be used with Ed448, the context is at most 255 octets and empty by default, and the equation `[2^c t]G = [2^c]R + [2^c u]Q'` (`c = 2`). The IG's text for EdDSA self-tests (10.3.A Resolution 10) was NOT re-read for Ed448 on 2026-12-16; the Ed448 tests copy the Ed25519 ones |
| RFC 8080, EdDSA for DNSSEC | why Ed448 is built (a DNSSEC validator) | Read 2026-12-16 through `rfc_read`: §4, an Ed448 signature is 114 octets, made and verified as RFC 8032 sections 5.2.6 and 5.2.7. RFC 9904 (validators should support Ed448) was not read here |
| RFC 6376, DKIM | the canonicalisation in the RFC 8463 test | Read 2026-12-13: §3.4.2 (relaxed header), §3.7 (what is hashed), §5.4 (a name in `h=` with no field) |
| RFC 7748 §4.1 | the constants of edwards25519 | Read 2026-12-13: `d`, `X(P)`, `Y(P)`; a unit test recomputes `d`, `4/5` and the curve equation |
| RFC 8463, Ed25519 for DKIM | `ed25519-sha256` | Status: proposed standard. Read 2026-12-13: §3 and appendix A. Its one erratum (7930) is rejected; the appendix signature is reproduced |
| RFC 8268, more MODP groups for SSH | MODP groups | Status: proposed standard |
| RFC 8391, XMSS | XMSS | Status: informational |
| RFC 8439, ChaCha20 and Poly1305 | `chacha` | Status: informational |
| RFC 8554, LMS | LMS | Status: informational |
| FIPS 46-3, DES | DES | Unverified: `nist_info` knows the id `fips46-3`; withdrawn status not read |
| OpenSSH `bcrypt_pbkdf.c` | `kdf.bcrypt_pbkdf` | Unverified: source code, not a specification (`sshkit/docs/extras.md`) |
| Blowfish | `bcrypt_pbkdf` | Unverified: no source identified |

## Policy and the widened limits (2026-12-16)

Read for `src/policy.rs` and `docs/notes/policy.md`. "Read" means the text was returned by the `primarysource` tools.

| Document | Read | Used for |
|---|---|---|
| RFC 5702 | §2.1 (RSA keys of 512 to 4096 bits, "for interoperability"), §6.1 (the 512-bit key, the DNSKEY, the RRSIG; reproduced by `tests/policy.rs`) | the RSA modulus floor is not a primitive's business |
| RFC 3110 | §2 (exponent and modulus each limited to 4096 bits "for interoperability") | the RSA exponent ceiling is not a primitive's business |
| RFC 4034 | the order of the signed data (RRSIG RDATA without the signature, then the canonical RRs); **not re-read this day**, the test's bytes are confirmed by the published signature verifying | the test of RFC 5702 §6.1 |
| RFC 8017 | §9.2 and note 1 (the `DigestInfo` of MD5, SHA-224, SHA-512/224, SHA-512/256 added to `rsa::HashAlg`) | the hash names a PKCS #1 v1.5 signature can carry |
| SP 800-38D | §5.2.1.2 (tag lengths 128, 120, 112, 104, 96 and, for certain applications, 64 and 32), §7.1 (`J0` for any IV length; `MSB_t`) | `gcm`: any IV, tags of 4, 8, 12 to 16 octets. Checked against the Wycheproof GCM and GMAC files (`tests/wycheproof_cipher.rs`) |
| RFC 4106 | §12 (ICV of 8, 12 and 16 octets), via search hits only | a protocol that uses a short GCM tag |
| RFC 4231 | §4.6 (test case 5, HMAC truncated to 128 bits) | `Hmac::verify_truncated` |
| `draft-becker-cnsa2-tls-profile-07` | §3 and §4 | the algorithm set of `Policy::CNSA2`. **A work in progress, second-hand.** The NSA's CNSA 2.0 advisory and FAQ are not in the corpora (`nist`, `rfc`, `draft`, `info` were searched) and were not read |
| RFC 8603, RFC 9212 | §1 of RFC 8603 only | CNSA 1.0 profiles; not used |

## Self-tests and the FIPS mode (2026-12-13)

Read for `docs/notes/fips-selftests.md`. The Implementation Guidance was read as a text conversion of the PDF; line
positions are not stable, so sections are cited.

| Document | Read | Used for |
|---|---|---|
| FIPS 140-3 Implementation Guidance, last updated 2026-12-03 (<https://csrc.nist.gov/csrc/media/Projects/cryptographic-module-validation-program/documents/fips%20140-3/FIPS%20140-3%20IG.pdf>) | 1.B, 10.2.A, 10.3.A, 10.3.B, 10.3.D, 10.3.E, C.H, C.K, C.M, C.N, D.F, D.G (parts); 10.3.A again for Ed25519 (Resolution 10 with Note11 and Note12, GeneralNote3, Additional Comment 1) | what is tested, gated and refused |
| SP 800-140 | §6.10 | the error state |
| SP 800-131A r2 | §3, §5, §8, §9, §10 | sizes and hashes that are disallowed or legacy |
| FIPS 186-5 | §5.1, §5.4, §6.3, §6.4.1, §7 (§7.1 to §7.7), §A.2.3, §A.3.3 | RSA and ECDSA restrictions; EdDSA is approved, with SHA-512 for Ed25519, and how its keys are made |
| FIPS 203 | §3.3 | internal functions, randomness, stored seeds |
| FIPS 204 | §3.6.1, §3.6.3, §5.4, §6.2 | the same for ML-DSA |

The sources of the self-tests' expected values are beside each constant in `src/selftest/vectors.rs`.
