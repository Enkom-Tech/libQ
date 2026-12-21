//! LaZer's discrete-Gaussian sampler, `sigma = 1.55 * 2^log2o`, for `log2o < 24` only.
//!
//! Reference: LaZer `src/grandom.c` (`exp_small`, `cdfsampler`, `BerExp`, `gaussian155`,
//! `_grandom_sample_i32`), `src/intvec.c` (`_intvec_grandom`) and `src/polyvec.c`
//! (`polyvec_grandom`) at commit `10eafeca4cd53ff4fc54193dce904dbd0026fefd`.
//!
//! **LaZer's wide path is defective and is not reproduced.** For `log2o >= 24` LaZer's
//! `_intvec_grandom` calls `_grandom_sample` once per coefficient with the SAME `(seed, dom)`,
//! re-initialising the generator each time, so all coefficients of a polynomial share their
//! uniform offset and their CDF and Bernoulli draws. Measured at LaZer 10eafeca, 64
//! coefficients at `log2o = 24` and at `log2o = 29` each take exactly two distinct values
//! (`tests::corrected_wide_sampler_breaks_the_reseed_defect` pins this against the transcribed
//! C control flow). Reproducing it byte for byte would reproduce the defect, so the byte-exact
//! entry points refuse such widths ([`LazerSampleError::UnsupportedGaussianWidth`]).
//!
//! **Corrected wide sampler.** [`polyvec_grandom_wide`] samples the same distribution with an
//! independent uniform and independent CDF/Bernoulli draws per coefficient: one generator per
//! polynomial, all `nelems * 64` uniforms drawn up front, then LaZer's rejection loop. It is
//! therefore NOT byte-equal to LaZer for `log2o >= 24` — no correct sampler can be — and exists
//! for the presentation's `p2` mask (`log2stdev4 = 29`), per the card's resolved ask A. It is
//! constant time in its secrets by the same construction as the narrow path.
//!
//! **Sign-bit state.** LaZer's `gaussian155` draws the sign of each sample from a 64-bit buffer
//! kept in function-static storage (`static int pos = 64; static uint64_t bits;`). The buffer
//! is refilled from whichever generator is active when it runs dry, and it outlives the call,
//! the seed and the generator. LaZer's output therefore depends on every Gaussian sample drawn
//! earlier in the process. Here that buffer is an explicit [`GaussianSignBits`] value the
//! caller threads through. A fresh value is a fresh LaZer process.
//!
//! **Floating point.** LaZer's acceptance test is IEEE-754 binary64 arithmetic in the exact
//! operation order of the C source, with no fused multiply-add. The port evaluates the same
//! operations, in the same order, on `CtF64`, which rounds as binary64 does. `log(2)`,
//! `1 / log(2)`, `1 / (2 * 1.55^2)` and `pow(2, 53)` are the correctly rounded constants gcc
//! folds them to.
//!
//! **Constant time.** LaZer samples secrets with this code (the presentation's masks), so the
//! port runs in time independent of every secret value, while still emitting LaZer's bytes:
//!
//! * the CDF table is scanned in full with branch-free 128-bit comparisons;
//! * the acceptance test runs on `CtF64`, an integer-only emulation of binary64 that rounds
//!   exactly as the hardware LaZer was built for, so no secret reaches a floating-point unit;
//! * the rejection loop runs a fixed, public number of iterations for each call (see
//!   `iteration_budget`), whatever the samples are. Each iteration consumes LaZer's keystream
//!   at offsets fixed by the iteration index and by one secret bit, the sign-buffer phase.
//!   That bit is resolved with a constant-time select, not an index. An accepted sample is
//!   written to its output slot with a constant-time scatter, and iterations after the last
//!   sample are computed and discarded.
//!
//! The one residual: if the budget runs out before all samples are accepted, the call runs
//! further blocks of `EXTENSION_ITERATIONS`. Taking that path is observable. For every
//! output length up to `2^16` it happens with probability below `2^-64` (see
//! `iteration_budget`); longer outputs have more headroom.
//!
//! Evidence: `tests::matches_vartime_reference` checks the output and the final sign state
//! against the variable-time oracle (`grandom_ref.rs`, LaZer's control flow on hardware
//! `f64`). The committed LaZer vectors still pass. `dudect.rs` is the timing check:
//! a dudect-style fixed-vs-random Welch t-test, `#[ignore]`d, to be run in release.
//!
//! A rejected attempt in LaZer consumes keystream that an accepted one would not have, so the
//! *amount* of keystream used depends on the samples. This port pre-expands a public,
//! fixed amount of keystream, and the generator is dropped at the end of the call as in LaZer,
//! so the amount actually used is never observable.

use alloc::vec::Vec;

use zeroize::Zeroize;

use super::rng::LazerRng;
use super::urandom::{LAZER_DEG, LazerSampleError, read_bits_lsb_first};

mod arith;
mod stream;
#[cfg(test)]
mod tests;
mod wide;

#[cfg(test)]
pub(crate) use arith::CDF155;
pub(crate) use stream::{EXTENSION_ITERATIONS, iteration_budget};
use stream::{SamplerState, extend_stream, step, stream_len_for};
pub use wide::{grandom_i64_wide, poly_grandom_wide, polyvec_grandom_wide};

/// Largest `log2o` this port accepts; LaZer switches to its defective wide path at 24.
pub const GRANDOM_MAX_LOG2O: u32 = 23;

/// Smallest `log2o` LaZer routes to its defective wide path.
pub const GRANDOM_WIDE_MIN_LOG2O: u32 = 24;

/// Largest width [`polyvec_grandom_wide`] accepts: `(k << log2o) - urand` must fit in `i64`.
pub const GRANDOM_WIDE_MAX_LOG2O: u32 = 31;

/// One polynomial of signed Gaussian coefficients, coefficient `k` at index `k`.
pub type LazerGaussPoly = [i32; LAZER_DEG];

/// One polynomial of corrected wide Gaussian coefficients (`log2o >= 24`).
pub type LazerGaussPolyWide = [i64; LAZER_DEG];

/// LaZer `gaussian155`'s function-static sign-bit buffer, made explicit.
///
/// Interop only: the buffer carries sign bits across calls, so sign bits drawn from one seed's
/// stream feed samples made under another seed. That is what byte-equality with LaZer needs. A
/// non-interop caller (the corrected wide sampler of the presentation's `p2`) should not share it:
/// start each call from [`GaussianSignBits::fresh`] so a sample depends only on its own seed.
///
/// [`GaussianSignBits::fresh`] is the state at process start (`pos = 64`, i.e. empty). To
/// reproduce a LaZer process, use one value for every Gaussian sample that process draws, in
/// the same order. Both fields are secret: `pos` follows from how many attempts earlier
/// samples were rejected, and `bits` are unused sign bits.
pub struct GaussianSignBits {
    pos: u32,
    bits: u64,
}

impl GaussianSignBits {
    /// The state of a freshly started LaZer process.
    pub const fn fresh() -> Self {
        Self { pos: 64, bits: 0 }
    }

    /// An arbitrary mid-process state, for tests: `pos` in `0..=64` bits used, `bits` unread.
    #[cfg(test)]
    pub(super) const fn with_state(pos: u32, bits: u64) -> Self {
        Self { pos, bits }
    }
}

impl Default for GaussianSignBits {
    fn default() -> Self {
        Self::fresh()
    }
}

impl Drop for GaussianSignBits {
    fn drop(&mut self) {
        self.bits.zeroize();
        self.pos.zeroize();
    }
}

fn check_width(log2o: u32) -> Result<(), LazerSampleError> {
    if log2o > GRANDOM_MAX_LOG2O {
        return Err(LazerSampleError::UnsupportedGaussianWidth);
    }
    Ok(())
}

/// `_grandom_sample_i32(ret, nelems, log2o, seed, dom)`: fill `out` with independent samples of
/// the centred discrete Gaussian of width `1.55 * 2^log2o`, all from one generator
/// `rng_init(seed, dom)`. Constant time in everything but `out.len()` and `log2o` (see the
/// module documentation for the one negligible-probability exception).
pub fn grandom_i32(
    out: &mut [i32],
    log2o: u32,
    seed: &[u8; 32],
    dom: u64,
    signs: &mut GaussianSignBits,
) -> Result<(), LazerSampleError> {
    grandom_i32_with_budget(out, log2o, seed, dom, signs, iteration_budget(out.len()))
}

pub(super) fn grandom_i32_with_budget(
    out: &mut [i32],
    log2o: u32,
    seed: &[u8; 32],
    dom: u64,
    signs: &mut GaussianSignBits,
    budget: usize,
) -> Result<(), LazerSampleError> {
    check_width(log2o)?;
    let n = u32::try_from(out.len()).map_err(|_| LazerSampleError::MatrixTooLarge)?;
    let base = (log2o as usize)
        .checked_mul(out.len())
        .ok_or(LazerSampleError::UnsupportedGaussianWidth)?
        .div_ceil(8);

    let mut rng = LazerRng::new(seed, dom);
    // LaZer draws every centre's offset first, then runs the attempts.
    // Sized for the whole budget up front: the keystream holds secret uniform offsets, and a
    // `resize` would free the smaller block unwiped.
    let mut stream = Vec::with_capacity(stream_len_for(base, budget));
    stream.resize(base, 0);
    rng.fill(&mut stream);
    let mut urand: Vec<u32> = (0..out.len())
        .map(|i| read_bits_lsb_first(&stream, i * log2o as usize, log2o as usize) as u32)
        .collect();

    let mut st = SamplerState {
        cur: 0,
        pos: signs.pos,
        bits: signs.bits,
        refills: 0,
        done_pos: signs.pos,
        done_bits: signs.bits,
    };
    out.zeroize();
    let cap = stream.capacity();
    extend_stream(&mut rng, &mut stream, base, budget);
    debug_assert_eq!(
        stream.capacity(),
        cap,
        "keystream buffer reallocated within the budget"
    );
    let mut t = 0;
    while t < budget {
        step(&mut st, out, &urand, log2o, &stream, base, t);
        t += 1;
    }
    // Probability < 2^-64 (see `iteration_budget`); the only secret-dependent branch here.
    while st.cur < n {
        extend_stream(&mut rng, &mut stream, base, t + EXTENSION_ITERATIONS);
        for _ in 0..EXTENSION_ITERATIONS {
            step(&mut st, out, &urand, log2o, &stream, base, t);
            t += 1;
        }
    }
    signs.pos = st.done_pos;
    signs.bits = st.done_bits;
    stream.zeroize();
    urand.zeroize();
    Ok(())
}

/// `intvec_grandom(r, log2o, seed, dom)` / `poly_grandom` for one polynomial: the 32-bit `dom`
/// is widened to the 64-bit generator domain unchanged.
pub fn poly_grandom(
    log2o: u32,
    seed: &[u8; 32],
    dom: u32,
    signs: &mut GaussianSignBits,
) -> Result<LazerGaussPoly, LazerSampleError> {
    let mut p = [0i32; LAZER_DEG];
    grandom_i32(&mut p, log2o, seed, u64::from(dom), signs)?;
    Ok(p)
}

/// `polyvec_grandom(r, log2o, seed, dom)`: element `i` is sampled with the 64-bit domain
/// `(dom << 32) | (i + 1)` (LaZer's `union dom`, low word pre-incremented).
pub fn polyvec_grandom(
    nelems: usize,
    log2o: u32,
    seed: &[u8; 32],
    dom: u32,
    signs: &mut GaussianSignBits,
) -> Result<Vec<LazerGaussPoly>, LazerSampleError> {
    check_width(log2o)?;
    let mut out = Vec::with_capacity(nelems);
    for i in 0..nelems {
        let low = u32::try_from(i + 1).map_err(|_| LazerSampleError::MatrixTooLarge)?;
        let mut p = [0i32; LAZER_DEG];
        grandom_i32(
            &mut p,
            log2o,
            seed,
            (u64::from(dom) << 32) | u64::from(low),
            signs,
        )?;
        out.push(p);
    }
    Ok(out)
}

/// Squared Euclidean norm of a Gaussian vector, as `polyvec_t.l2sqr()` sums it.
pub fn l2sqr(v: &[LazerGaussPoly]) -> i64 {
    v.iter()
        .flat_map(|p| p.iter())
        .map(|&c| i64::from(c) * i64::from(c))
        .sum()
}
