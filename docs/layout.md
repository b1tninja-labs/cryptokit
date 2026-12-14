# Crate layout

A single crate: `Cargo.toml`, `src/lib.rs`, `tests/`.

- Library code lives under `src/`; keep `lib.rs` to module declarations and re-exports.
- Integration tests live in `tests/` and use only the public API. Unit tests sit beside the code in
  `#[cfg(test)]` modules.
- Lints are configured in the manifest (`[lints]`), not with `#![...]` attributes scattered in files.
- One module per primitive, one feature per module or family of modules (`PLAN.md`). A module imports no protocol type.
- A test file per family: `base`, `hash`, `cipher`, `public_key`, `pq`. Vectors go under `tests/data/`, each set with its
  licence file and source.
