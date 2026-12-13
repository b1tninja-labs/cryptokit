# cryptokit

Cryptographic primitives in Rust: no third-party dependency, no unsafe, `no_std` with `alloc`.

Status: the primitives of `tlskit` `3e0632a` are here with their tests and vectors; `tlskit` still has its own copy.
`ROADMAP.md` says what is proven and what is not built. No review or audit of any kind has been done.

One feature per primitive. Everything except the legacy `sha1` and `md5` is on by default; take only what you need with
`default-features = false`.

## Develop

    cargo fmt --check
    cargo clippy --all-targets --all-features -- -D warnings
    cargo test --all-features
    cargo doc --no-deps

Mutation testing and Miri run weekly; what they cover and do not is in `docs/notes/assurance.md`.

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`.
