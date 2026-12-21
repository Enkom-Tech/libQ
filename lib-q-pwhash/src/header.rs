//! The versioned record header: algorithm id, costs and salt, stored next to whatever the derived
//! key protects so that a later cost raise can re-derive on the next unlock.
//!
//! Encoding (all integers little-endian), exactly `HEADER_FIXED_LEN + salt_len` bytes:
//!
//! | offset | size | field                                   |
//! |--------|------|-----------------------------------------|
//! | 0      | 1    | algorithm id, `0x01` = TSMH-1           |
//! | 1      | 4    | `m_kib`                                 |
//! | 5      | 4    | `t`                                     |
//! | 9      | 1    | `p`                                     |
//! | 10     | 1    | `salt_len`, 16..=64                     |
//! | 11     | n    | salt                                    |

use alloc::vec::Vec;

use crate::error::Error;
use crate::params::{Params, limits};
use crate::{ALG_TSMH1, derive_with_secret};

/// Bytes before the salt.
pub const HEADER_FIXED_LEN: usize = 11;
/// Longest possible encoded header.
pub const HEADER_MAX_LEN: usize = HEADER_FIXED_LEN + limits::MAX_SALT_LEN;

/// A decoded, validated TSMH-1 record header.
#[derive(Clone, PartialEq, Eq)]
pub struct Header {
    params: Params,
    salt: [u8; limits::MAX_SALT_LEN],
    salt_len: u8,
}

impl core::fmt::Debug for Header {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Header")
            .field("params", &self.params)
            .field("salt_len", &self.salt_len)
            .finish_non_exhaustive()
    }
}

impl Header {
    /// A header for a NEW record. Refuses parameters below the record floor, so a record can never
    /// be written with costs that decoding would later reject.
    pub fn new(params: Params, salt: &[u8]) -> Result<Self, Error> {
        if !params.meets_record_floor() {
            return Err(Error::CostBelowFloor);
        }
        Self::build(params, salt)
    }

    fn build(params: Params, salt: &[u8]) -> Result<Self, Error> {
        if !(limits::MIN_SALT_LEN..=limits::MAX_SALT_LEN).contains(&salt.len()) {
            return Err(Error::InvalidSalt);
        }
        let mut buf = [0u8; limits::MAX_SALT_LEN];
        buf[..salt.len()].copy_from_slice(salt);
        Ok(Self {
            params,
            salt: buf,
            salt_len: salt.len() as u8,
        })
    }

    /// The cost parameters.
    pub const fn params(&self) -> Params {
        self.params
    }

    /// The salt.
    pub fn salt(&self) -> &[u8] {
        &self.salt[..usize::from(self.salt_len)]
    }

    /// Length of [`Header::encode`]'s output.
    pub fn encoded_len(&self) -> usize {
        HEADER_FIXED_LEN + usize::from(self.salt_len)
    }

    /// The canonical encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        out.push(ALG_TSMH1);
        out.extend_from_slice(&self.params.m_kib().to_le_bytes());
        out.extend_from_slice(&self.params.t().to_le_bytes());
        // p <= limits::MAX_P = 16, so it fits in one byte.
        out.push(self.params.p() as u8);
        out.push(self.salt_len);
        out.extend_from_slice(self.salt());
        out
    }

    /// Decodes a stored header and fails closed on anything unexpected: an unknown algorithm id,
    /// a wrong length, costs outside the structural range, below the record floor, or above
    /// `ceiling` (typically [`crate::DeviceClass::ceiling`] for the device doing the unlock).
    pub fn decode(bytes: &[u8], ceiling: &Params) -> Result<Self, Error> {
        let (&alg, rest) = bytes.split_first().ok_or(Error::MalformedHeader)?;
        if alg != ALG_TSMH1 {
            return Err(Error::UnknownAlgorithm(alg));
        }
        // A header must have room for at least one salt byte. Exactly the fixed length can only
        // carry `salt_len == 0`, which is a malformed record, not merely an invalid salt.
        if bytes.len() <= HEADER_FIXED_LEN {
            return Err(Error::MalformedHeader);
        }
        let u32_at =
            |i: usize| u32::from_le_bytes([rest[i], rest[i + 1], rest[i + 2], rest[i + 3]]);
        let m_kib = u32_at(0);
        let t = u32_at(4);
        let p = u32::from(rest[8]);
        let salt_len = usize::from(rest[9]);
        if bytes.len() != HEADER_FIXED_LEN + salt_len {
            return Err(Error::MalformedHeader);
        }
        let params = Params::new(m_kib, t, p)?;
        if !params.meets_record_floor() {
            return Err(Error::CostBelowFloor);
        }
        if !params.within(ceiling) {
            return Err(Error::CostAboveCeiling);
        }
        Self::build(params, &bytes[HEADER_FIXED_LEN..])
    }

    /// True when the record should be re-derived under `target` on this unlock: `target` differs
    /// from the stored parameters and is at least as strong in memory and passes. A `target` weaker
    /// in either of those never triggers a re-derivation, so memory and passes only ever ratchet
    /// upward.
    ///
    /// Lanes are not part of the ratchet. They set how the same memory is split for parallel
    /// filling, not how much work a guess costs, so a `target` that differs only in `p`, in
    /// either direction, re-derives the record under the target's lane count.
    pub fn needs_rehash(&self, target: &Params) -> bool {
        let cur = &self.params;
        *target != *cur && target.m_kib() >= cur.m_kib() && target.t() >= cur.t()
    }

    /// Derives the key for this record.
    pub fn derive(
        &self,
        password: &[u8],
        secret: &[u8],
        context: &[u8],
        out: &mut [u8],
    ) -> Result<(), Error> {
        derive_with_secret(&self.params, password, self.salt(), secret, context, out)
    }
}
