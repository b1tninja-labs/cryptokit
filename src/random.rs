//! Randomness comes from the caller: this crate has no random source.

use core::fmt;

/// The random source failed. Carries no detail: the caller knows its own source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RandomError;

impl fmt::Display for RandomError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the random source failed")
    }
}

impl core::error::Error for RandomError {}

/// The one place randomness enters: cryptographically secure octets, supplied by the caller.
pub trait Random {
    /// Fills `out` completely with random octets, or reports that it could not. A source that fails must not fill
    /// `out` with a value it would also give later.
    ///
    /// # Errors
    ///
    /// [`RandomError`] when the source cannot deliver.
    fn fill(&mut self, out: &mut [u8]) -> core::result::Result<(), RandomError>;
}
