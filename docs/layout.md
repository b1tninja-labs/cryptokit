# Crate layout

A single crate: `Cargo.toml`, `src/lib.rs`, `tests/`.

- Library code lives under `src/`; keep `lib.rs` to module declarations and re-exports.
- Integration tests live in `tests/` and use only the public API. Unit tests sit beside the code in
  `#[cfg(test)]` modules.
- Lints are configured in the manifest (`[lints]`), not with `#![...]` attributes scattered in files.
- One module per primitive, one feature per module or family of modules (`PLAN.md`). A module imports no protocol type.
- A test file per family: `base`, `hash`, `cipher`, `public_key`, `pq`. Vectors go under `tests/data/`, each set with its
  licence file and source.

## Derivations and hashes (2026-12-18)

`prf` is the one interface (`Prf`, `HmacPrf`) that `kbkdf` (SP 800-108) and `ikeprf` (`prf+`) are written against, so that
CMAC and XCBC plug in where they are built. `tlsprf` and `sshkdf` are generic over the hash and carry no label, seed order
or cipher-suite choice: `tlskit` keeps those and the TLS 1.3 `HKDF-Expand-Label`. `cshake` holds cSHAKE, KMAC and TupleHash
over the sponge of `sha3`. `md4` and `md2` are legacy (feature never in `default`), `blake2` is on by default.
