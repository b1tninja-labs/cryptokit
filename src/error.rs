//! The error type.
//!
//! `Error` payloads are `&'static str` and never carry input data, so a key or a plaintext octet cannot reach a log
//! through an error.

use core::fmt;

/// Why an operation failed. Payloads are fixed strings that name the rule, never the input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The input ended before a complete item; more octets may complete it.
    Truncated,
    /// The input is complete but breaks a rule of the specification.
    Invalid(&'static str),
    /// The input is well formed but asks for something this crate does not implement.
    Unsupported(&'static str),
    /// A length or count exceeds the limit the specification or this crate sets.
    TooLong(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated input"),
            Self::Invalid(why) => write!(f, "invalid: {why}"),
            Self::Unsupported(what) => write!(f, "unsupported: {what}"),
            Self::TooLong(what) => write!(f, "too long: {what}"),
        }
    }
}

impl core::error::Error for Error {}

/// The result type of this crate.
pub type Result<T> = core::result::Result<T, Error>;
