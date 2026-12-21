//! Typed errors. Every rejection is fail-closed: nothing in this crate retries with, or falls back
//! to, weaker parameters.

use core::fmt;

/// Why a derivation, a parameter set or a header was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The header names an algorithm id this build does not implement.
    UnknownAlgorithm(u8),
    /// The header is truncated, has trailing bytes, or its salt length field disagrees with its
    /// size.
    MalformedHeader,
    /// A cost (memory, time or lanes) is outside the structural range in [`crate::limits`].
    CostOutOfRange,
    /// A stored header's costs are below the record floor ([`crate::limits::RECORD_MIN_M_KIB`],
    /// [`crate::limits::RECORD_MIN_T`]).
    CostBelowFloor,
    /// A stored header's costs exceed the ceiling the caller passed to
    /// [`crate::Header::decode`].
    CostAboveCeiling,
    /// The salt is not [`crate::limits::MIN_SALT_LEN`]..=[`crate::limits::MAX_SALT_LEN`] bytes.
    InvalidSalt,
    /// The secret is longer than [`crate::limits::MAX_SECRET_LEN`] bytes.
    InvalidSecret,
    /// The context label is empty or longer than [`crate::limits::MAX_CONTEXT_LEN`] bytes.
    InvalidContext,
    /// The output is not [`crate::limits::MIN_OUTPUT_LEN`]..=[`crate::limits::MAX_OUTPUT_LEN`]
    /// bytes.
    InvalidOutputLength,
    /// The password is longer than `u32::MAX` bytes.
    PasswordTooLong,
    /// The working memory could not be allocated.
    AllocationFailed,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownAlgorithm(id) => write!(f, "unknown password-hash algorithm id {id:#04x}"),
            Self::MalformedHeader => f.write_str("malformed password-hash header"),
            Self::CostOutOfRange => f.write_str("cost parameter out of range"),
            Self::CostBelowFloor => f.write_str("stored cost parameters are below the floor"),
            Self::CostAboveCeiling => f.write_str("stored cost parameters exceed the ceiling"),
            Self::InvalidSalt => f.write_str("invalid salt length"),
            Self::InvalidSecret => f.write_str("invalid secret length"),
            Self::InvalidContext => f.write_str("invalid context label length"),
            Self::InvalidOutputLength => f.write_str("invalid output length"),
            Self::PasswordTooLong => f.write_str("password too long"),
            Self::AllocationFailed => f.write_str("could not allocate working memory"),
        }
    }
}

impl core::error::Error for Error {}
