//! Cryptographic primitives in Rust: no third-party dependency, no unsafe, `no_std` with `alloc`.
//!
//! Nothing is implemented yet. The primitives to be moved here from `tlskit`, and the ones to be written here, are the
//! rows of `ROADMAP.md`; `PLAN.md` holds the crate split and `docs/inventory.md` what exists today and where.

#![no_std]

/// The name of this crate, as Cargo knows it.
#[must_use]
pub const fn name() -> &'static str {
    env!("CARGO_PKG_NAME")
}

#[cfg(test)]
mod tests {
    #[test]
    fn name_is_the_package_name() {
        assert_eq!(super::name(), "cryptokit");
    }
}
