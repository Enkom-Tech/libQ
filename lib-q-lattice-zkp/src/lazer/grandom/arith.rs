//! Constant-time arithmetic of LaZer's sampler: the CDF table, `exp_small`, the 128-bit
//! comparison, `cdfsampler` and `BerExp`, on `CtF64` and integers only.

use zeroize::Zeroize;

use super::super::ctfloat::{CtF64, ulsh, ursh};

/// `CDF155` from `src/grandom.c`: `(hi, lo)` halves of a 128-bit cumulative table, strictly
/// decreasing, ending in zero.
pub(crate) const CDF155: [(u64, u64); 21] = [
    (10894764499197476522, 10804844707381617341),
    (4761708367981796450, 6209732027000382074),
    (1476784279527800432, 14108379346150813303),
    (316388870594767345, 17827298407763885637),
    (46043503515468600, 18385899657892021654),
    (4503729779335039, 3860889375818664979),
    (294122444862326, 13947176349836216550),
    (12769598070895, 14321894682751135119),
    (367552986472, 10286761328368440884),
    (7001273393, 2287787188970898528),
    (88153536, 17843977990435837663),
    (733119, 12174894787802692461),
    (4024, 18067426722645776197),
    (14, 10764017821655913055),
    (0, 643125733022530080),
    (0, 1014291014134832),
    (0, 1055215183460),
    (0, 724109373),
    (0, 327744),
    (0, 98),
    (0, 0),
];

// The binary64 constants of `src/grandom.c`, as gcc folds them: `log(2)`, `1 / log(2)`,
// `1 / (2 * 1.55 * 1.55)` and `pow(2, 53)`. Rust evaluates these in IEEE binary64 with
// the same per-operation rounding.
pub(super) const LN2: CtF64 = CtF64::from_bits(core::f64::consts::LN_2.to_bits());
pub(super) const INV_LN2: CtF64 = CtF64::from_bits((1.0 / core::f64::consts::LN_2).to_bits());
pub(super) const DSS: CtF64 = CtF64::from_bits((1.0f64 / (2.0 * 1.55 * 1.55)).to_bits());
pub(super) const TWO_POW_53: CtF64 = CtF64::from_bits(9_007_199_254_740_992.0f64.to_bits());
pub(super) const ONE: CtF64 = CtF64::from_bits(1.0f64.to_bits());
pub(super) const TWO: CtF64 = CtF64::from_bits(2.0f64.to_bits());

/// `exp_small`: `exp(x)` for `|x| <= 0.5 ln 2`, fdlibm-derived (`src/grandom.c`).
///
/// The coefficients are LaZer's decimal literals verbatim, so they can be compared with the C
/// source by eye; they parse to the same binary64 values as their shortest forms.
#[allow(clippy::excessive_precision)]
pub(super) fn exp_small(x: CtF64) -> CtF64 {
    const C1: CtF64 = CtF64::from_bits(1.666_666_666_666_660_190_37e-1f64.to_bits());
    const C2: CtF64 = CtF64::from_bits((-2.777_777_777_701_559_338_42e-3f64).to_bits());
    const C3: CtF64 = CtF64::from_bits(6.613_756_321_437_934_361_17e-5f64.to_bits());
    const C4: CtF64 = CtF64::from_bits((-1.653_390_220_546_525_153_90e-6f64).to_bits());
    const C5: CtF64 = CtF64::from_bits(4.138_136_797_057_238_460_39e-8f64.to_bits());
    // t = x*x; t = x - t*(C1 + t*(C2 + t*(C3 + t*(C4 + t*C5))))
    let t = x.mul(x);
    let p = C4.add(t.mul(C5));
    let p = C3.add(t.mul(p));
    let p = C2.add(t.mul(p));
    let p = C1.add(t.mul(p));
    let t = x.sub(t.mul(p));
    // 1.0 - ((x*t)/(t - 2.0) - x)
    ONE.sub(x.mul(t).div(t.sub(TWO)).sub(x))
}

/// `1` iff the 128-bit value `(hi, lo)` is below `(c_hi, c_lo)`: the borrow out of the
/// subtraction, from bitwise formulas only.
#[inline(always)]
pub(super) fn lt128(hi: u64, lo: u64, c_hi: u64, c_lo: u64) -> u32 {
    let d_lo = lo.wrapping_sub(c_lo);
    let b_lo = ((!lo & c_lo) | (!(lo ^ c_lo) & d_lo)) >> 63;
    let d_hi = hi.wrapping_sub(c_hi).wrapping_sub(b_lo);
    (((!hi & c_hi) | (!(hi ^ c_hi) & d_hi)) >> 63) as u32
}

/// `cdfsampler(state, CDF155)` on the draw `(hi, lo)`: the number of table entries strictly
/// above it. The table is decreasing, so that count is the index where LaZer's scan stops.
/// Every entry is compared.
#[inline]
pub(super) fn cdf_index(hi: u64, lo: u64) -> u32 {
    CDF155
        .iter()
        .fold(0u32, |z, &(c_hi, c_lo)| z + lt128(hi, lo, c_hi, c_lo))
}

/// `BerExp(state, x)` on the draw `(w0, w1)`: 1 with probability `exp(-x)`, for `x >= 0`.
#[inline]
pub(super) fn ber_exp(w0: u64, w1: u64, x: CtF64) -> u32 {
    // u = (uint64_t)(x * (1 / ln2)); x -= ln2 * u. Here x < 2^7, so u fits easily.
    let mut u = x.mul(INV_LN2).trunc() as u64;
    let x = x.sub(LN2.mul(CtF64::from_i64(u as i64)));
    let over = (63u64.wrapping_sub(u) as i64 >> 63) as u64; // all ones iff u > 63
    u ^= (u ^ 63) & over;
    let t = w0 ^ ulsh(ursh(w0, u as u32), u as u32); // keep u random bits
    let b = (1 - ((t | t.wrapping_neg()) >> 63)) as u32; // 1 with probability 2^-u

    let t = w1 & ((1u64 << 53) - 1);
    let u = exp_small(x.neg()).mul(TWO_POW_53).trunc() as u64;
    b & (t.wrapping_sub(u) >> 63) as u32
}

pub(super) fn le_u64(bytes: &[u8]) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&bytes[..8]);
    let v = u64::from_le_bytes(b);
    b.zeroize();
    v
}
