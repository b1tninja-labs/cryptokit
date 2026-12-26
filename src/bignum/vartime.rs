//! Test instrumentation: how often the variable-time [`super::Uint`] operations run on this thread. The RSA tests use it
//! to show that key generation and private-key import give none of them a secret.

extern crate std;
use core::cell::Cell;

/// A variable-time operation.
#[derive(Clone, Copy)]
pub(crate) enum Op {
    Divrem,
    ModInverse,
    ModExp,
    Cmp,
    Add,
    Sub,
    Mul,
    Shr,
    Eq,
    /// One octet read by `Uint::from_be_bytes`.
    Octet,
}

const OPS: usize = 10;

std::thread_local! {
    static TALLY: Cell<[u64; OPS]> = const { Cell::new([0; OPS]) };
}

pub(super) fn record(op: Op) {
    TALLY.with(|t| {
        let mut v = t.get();
        v[op as usize] += 1;
        t.set(v);
    });
}

/// Runs `f` and returns how often each operation ran in it, indexed by [`Op`].
pub(crate) fn of<R>(f: impl FnOnce() -> R) -> ([u64; OPS], R) {
    let before = TALLY.with(Cell::get);
    let r = f();
    let mut after = TALLY.with(Cell::get);
    for (a, b) in after.iter_mut().zip(before) {
        *a -= b;
    }
    (after, r)
}
