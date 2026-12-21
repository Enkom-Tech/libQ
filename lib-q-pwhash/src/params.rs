//! Cost parameters, their structural limits and the per-device-class presets.

use crate::error::Error;

/// Every structural limit TSMH-1 enforces. Values outside these ranges are refused with a typed
/// error; none is ever clamped.
pub mod limits {
    /// Fewest lanes.
    pub const MIN_P: u32 = 1;
    /// Most lanes. Argon2 allows 2^24 - 1; no device class needs more than a handful.
    pub const MAX_P: u32 = 16;
    /// Fewest passes.
    pub const MIN_T: u32 = 1;
    /// Most passes: bounds the work a tampered header can request.
    pub const MAX_T: u32 = 32;
    /// Most memory, in KiB (4 GiB).
    pub const MAX_M_KIB: u32 = 4 * 1024 * 1024;
    /// Fewest memory KiB per lane (two 1 KiB blocks in each of the four slices), as in Argon2.
    pub const MIN_M_KIB_PER_LANE: u32 = 8;
    /// Shortest salt, in bytes.
    pub const MIN_SALT_LEN: usize = 16;
    /// Longest salt, in bytes.
    pub const MAX_SALT_LEN: usize = 64;
    /// Longest optional secret (pepper), in bytes.
    pub const MAX_SECRET_LEN: usize = 64;
    /// Longest context label, in bytes. The label must not be empty.
    pub const MAX_CONTEXT_LEN: usize = 255;
    /// Shortest output, in bytes.
    pub const MIN_OUTPUT_LEN: usize = 16;
    /// Longest output, in bytes.
    pub const MAX_OUTPUT_LEN: usize = 1024;
    /// Least memory a stored [`crate::Header`] may carry, in KiB (16 MiB). Decoding a record below
    /// this floor fails with [`crate::Error::CostBelowFloor`].
    pub const RECORD_MIN_M_KIB: u32 = 16 * 1024;
    /// Fewest passes a stored [`crate::Header`] may carry.
    pub const RECORD_MIN_T: u32 = 2;
}

/// TSMH-1 cost parameters: memory in KiB, passes and lanes. Always within [`limits`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    m_kib: u32,
    t: u32,
    p: u32,
}

impl Params {
    /// Validates the structural range: `p` in `1..=16`, `t` in `1..=32`, `m_kib` in
    /// `8 * p..=4 GiB`. This is the only range check `derive` applies; it does NOT apply the record
    /// floor, which [`crate::Header`] enforces for stored parameters.
    pub const fn new(m_kib: u32, t: u32, p: u32) -> Result<Self, Error> {
        if p < limits::MIN_P || p > limits::MAX_P {
            return Err(Error::CostOutOfRange);
        }
        if t < limits::MIN_T || t > limits::MAX_T {
            return Err(Error::CostOutOfRange);
        }
        if m_kib < limits::MIN_M_KIB_PER_LANE * p || m_kib > limits::MAX_M_KIB {
            return Err(Error::CostOutOfRange);
        }
        Ok(Self { m_kib, t, p })
    }

    /// Memory cost in KiB, as requested (the fill uses it rounded down to a multiple of `4 * p`).
    pub const fn m_kib(&self) -> u32 {
        self.m_kib
    }

    /// Number of passes over memory.
    pub const fn t(&self) -> u32 {
        self.t
    }

    /// Number of lanes.
    pub const fn p(&self) -> u32 {
        self.p
    }

    /// True when every cost is at or below `ceiling`'s.
    pub const fn within(&self, ceiling: &Params) -> bool {
        self.m_kib <= ceiling.m_kib && self.t <= ceiling.t && self.p <= ceiling.p
    }

    /// True when these costs meet the record floor for stored headers.
    pub const fn meets_record_floor(&self) -> bool {
        self.m_kib >= limits::RECORD_MIN_M_KIB && self.t >= limits::RECORD_MIN_T
    }
}

/// The device classes TSMH-1 is calibrated for. See the ADR for the measurements behind each
/// preset and `benches/calibration.rs` to re-measure on a target device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceClass {
    /// Handsets: one unlock, interactive.
    Phone,
    /// Laptops and workstations: one unlock, interactive.
    Desktop,
    /// Always-on servers and relay nodes that may serve several unlocks concurrently.
    Server,
}

impl DeviceClass {
    /// The preset a new record on this class is written with.
    pub const fn params(self) -> Params {
        match self {
            Self::Phone => Params {
                m_kib: 64 * 1024,
                t: 2,
                p: 1,
            },
            Self::Desktop => Params {
                m_kib: 128 * 1024,
                t: 2,
                p: 1,
            },
            Self::Server => Params {
                m_kib: 32 * 1024,
                t: 3,
                p: 1,
            },
        }
    }

    /// The largest costs a stored header may request on this class: four times the preset memory
    /// and passes, and at most four lanes. A header asking for more is refused instead of being
    /// allowed to exhaust the device.
    pub const fn ceiling(self) -> Params {
        let preset = self.params();
        Params {
            m_kib: preset.m_kib * 4,
            t: preset.t * 4,
            p: 4,
        }
    }
}

// A ceiling is exactly four times its preset. Pinned at compile time, so a changed preset or a
// mutated operator in `ceiling` fails the build instead of producing a `Params` outside the range
// `Params::new` accepts. Exact equality (rather than an inequality against the structural limits)
// is deliberate: an inequality has enough slack that most mutations of it still hold, and mutation
// testing cannot tell those from a no-op. (The former runtime clamps were unreachable with these
// presets and untestable through the public API for the same reason.)
const _: () = {
    assert!(DeviceClass::Phone.ceiling().m_kib() == 64 * 1024 * 4);
    assert!(DeviceClass::Phone.ceiling().t() == 2 * 4);
    assert!(DeviceClass::Phone.ceiling().p() == 4);
    assert!(DeviceClass::Desktop.ceiling().m_kib() == 128 * 1024 * 4);
    assert!(DeviceClass::Desktop.ceiling().t() == 2 * 4);
    assert!(DeviceClass::Desktop.ceiling().p() == 4);
    assert!(DeviceClass::Server.ceiling().m_kib() == 32 * 1024 * 4);
    assert!(DeviceClass::Server.ceiling().t() == 3 * 4);
    assert!(DeviceClass::Server.ceiling().p() == 4);
};
