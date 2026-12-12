# cryptokit

Cryptographic primitives in Rust: no third-party dependency, no unsafe, `no_std` with `alloc`.

Status: scaffold. Nothing here is implemented beyond `name()`. The plan is to move the primitives of `tlskit` here so
that other projects can take only the pieces they need (`PLAN.md`). No review or audit of any kind has been done, and
the name is not reserved anywhere.

## Develop

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`.
