#![no_std]
#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]
#![warn(missing_docs, unreachable_pub)]

extern crate alloc;

mod error;
mod fill;
mod header;
mod params;

pub use error::Error;
pub use header::{HEADER_FIXED_LEN, HEADER_MAX_LEN, Header};
pub use params::{DeviceClass, Params, limits};

/// Algorithm id of TSMH-1, the first byte of every [`Header`] and an input to `H0`.
pub const ALG_TSMH1: u8 = 0x01;

/// TurboSHAKE256 domain byte for `H0`, the hash of parameters and inputs.
pub const DS_H0: u8 = 0x50;
/// TurboSHAKE256 domain byte for the first two blocks of each lane.
pub const DS_INIT: u8 = 0x51;
/// TurboSHAKE256 domain byte for the compression function `G`.
pub const DS_G: u8 = 0x52;
/// TurboSHAKE256 domain byte for the data-independent address blocks.
pub const DS_ADDR: u8 = 0x53;
/// TurboSHAKE256 domain byte for the final tag.
pub const DS_TAG: u8 = 0x54;

/// Derives `out.len()` bytes from `password` under `params`, `salt` and the consumer's `context`
/// label. Equivalent to [`derive_with_secret`] with an empty secret.
pub fn derive(
    params: &Params,
    password: &[u8],
    salt: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    derive_with_secret(params, password, salt, &[], context, out)
}

/// Derives `out.len()` bytes with TSMH-1.
///
/// * `salt`: 16..=64 bytes, unique per record.
/// * `secret`: an optional pepper of 0..=64 bytes (for example a device-bound key).
/// * `context`: 1..=255 bytes naming the consumer and purpose, so that two consumers given the same
///   password and salt still derive unrelated keys.
/// * `out`: 16..=1024 bytes; its length is bound into the result.
///
/// Every check fails closed with a typed [`Error`]; nothing is clamped or retried.
pub fn derive_with_secret(
    params: &Params,
    password: &[u8],
    salt: &[u8],
    secret: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    if u32::try_from(password.len()).is_err() {
        return Err(Error::PasswordTooLong);
    }
    if !(limits::MIN_SALT_LEN..=limits::MAX_SALT_LEN).contains(&salt.len()) {
        return Err(Error::InvalidSalt);
    }
    if secret.len() > limits::MAX_SECRET_LEN {
        return Err(Error::InvalidSecret);
    }
    if context.is_empty() || context.len() > limits::MAX_CONTEXT_LEN {
        return Err(Error::InvalidContext);
    }
    if !(limits::MIN_OUTPUT_LEN..=limits::MAX_OUTPUT_LEN).contains(&out.len()) {
        return Err(Error::InvalidOutputLength);
    }
    fill::tsmh1(params, password, salt, secret, context, out)
}
