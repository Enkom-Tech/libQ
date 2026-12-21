//! The rejection loop's secret state and public keystream buffer: budget, sizing, extension and
//! one constant-time iteration (`step`).

use alloc::vec::Vec;

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, ConstantTimeLess};
use zeroize::Zeroize;

use super::super::ctfloat::CtF64;
use super::super::rng::LazerRng;
use super::arith::{DSS, ber_exp, cdf_index, le_u64};

/// Initial rejection-loop budget for `n` samples: `ceil(n * 3 / 2) + 64` iterations.
///
/// Every attempt is accepted with probability at least `P_MIN` (measured below, whatever the
/// centre), independently of earlier attempts, because each attempt reads fresh keystream. So
/// the number of attempts `n` samples need is dominated by a negative binomial with parameter
/// `P_MIN`. `iteration_budget_tail_is_negligible` checks that this budget leaves a tail
/// below `2^-64` for every `n` up to `2^16`. Larger `n` only adds headroom: the slope `3/2`
/// exceeds the mean `1/P_MIN`.
pub(crate) fn iteration_budget(n: usize) -> usize {
    n + n.div_ceil(2) + 64
}

/// Iterations added per extension block once the budget is spent (probability `< 2^-64`).
pub(crate) const EXTENSION_ITERATIONS: usize = 64;

/// The secret state of one `_grandom_sample_i32` call, advanced one rejection-loop iteration
/// at a time.
pub(super) struct SamplerState {
    /// Index of the next sample to accept; `n` once all are accepted.
    pub(super) cur: u32,
    /// The sign buffer as the iteration sequence runs. Past the last accepted sample it keeps
    /// running so the keystream offsets stay a function of the iteration index.
    pub(super) pos: u32,
    pub(super) bits: u64,
    /// Refills of the sign buffer so far.
    pub(super) refills: u32,
    /// The sign buffer as LaZer leaves it: frozen after the last accepted sample.
    pub(super) done_pos: u32,
    pub(super) done_bits: u64,
}

impl Drop for SamplerState {
    fn drop(&mut self) {
        self.cur.zeroize();
        self.pos.zeroize();
        self.bits.zeroize();
        self.refills.zeroize();
        self.done_pos.zeroize();
        self.done_bits.zeroize();
    }
}

/// Keystream bytes iterations `0..t` may read: the window of iteration `t - 1` ends at
/// `base + 32 (t-1) + 8 ((t-1) / 64) + 40`.
pub(super) fn stream_len_for(base: usize, t: usize) -> usize {
    if t == 0 {
        base
    } else {
        base + 32 * (t - 1) + 8 * ((t - 1) / 64) + 40
    }
}

/// Grows `stream` to cover iterations `0..t`, continuing the keystream. The length is public.
pub(super) fn extend_stream(rng: &mut LazerRng, stream: &mut Vec<u8>, base: usize, t: usize) {
    let want = stream_len_for(base, t);
    let have = stream.len();
    if want > have {
        if want > stream.capacity() {
            // Only the < 2^-64 extension path: move to a bigger block and wipe the old one
            // (a plain `resize` would free it unwiped).
            let mut bigger = Vec::with_capacity(want);
            bigger.extend_from_slice(stream);
            stream.zeroize();
            *stream = bigger;
        }
        stream.resize(want, 0);
        rng.fill(&mut stream[have..]);
    }
}

/// One iteration `t` of LaZer's rejection loop for sample `st.cur`, in constant time.
///
/// LaZer's keystream after the `base` offset bytes is, per attempt, an 8-byte sign refill when
/// the buffer is empty, then 16 bytes for `cdfsampler` and 16 for `BerExp`. Refills happen
/// once per 64 attempts, so after `t` attempts plus this one, `r` refills have been read with
/// `r` in `{t / 64, t / 64 + 1}`. Which of the two it is depends on the sign-buffer phase.
/// The refill (if any) sits at `base + 32 t + 8 (r - 1)` and the draws at `base + 32 t + 8 r`,
/// so both are found by a constant-time choice between two public windows.
///
/// Cost: `urand` and `out` are scanned in full on every attempt, O(n^2) per call. Fine for
/// `n = 64` (one polynomial); revisit before larger `n` reach this path.
pub(super) fn step(
    st: &mut SamplerState,
    out: &mut [i32],
    urand: &[u32],
    log2o: u32,
    stream: &[u8],
    base: usize,
    t: usize,
) {
    let n = out.len() as u32;
    let q = t / 64;
    let w = base + 32 * t + 8 * q;

    // Sign bit, with a refill when the buffer is empty.
    let refill = st.pos.ct_eq(&64);
    let r = st.refills + u32::from(refill.unwrap_u8());
    let sel = Choice::from((r - q as u32) as u8); // 0 or 1, see above
    // With q = 0 and no extra refill there is no refill at all; read any in-bounds window.
    let w_prev = if q == 0 { w } else { w - 8 };
    let refill_bits =
        u64::conditional_select(&le_u64(&stream[w_prev..]), &le_u64(&stream[w..]), sel);
    st.bits.conditional_assign(&refill_bits, refill);
    st.pos.conditional_assign(&0, refill);
    st.refills = r;
    let b = (st.bits & 1) as i32;
    st.bits >>= 1;
    st.pos += 1;

    // The two 16-byte draws: `cdfsampler` then `BerExp`.
    let word = |i: usize| {
        u64::conditional_select(
            &le_u64(&stream[w + 8 * i..]),
            &le_u64(&stream[w + 8 + 8 * i..]),
            sel,
        )
    };
    let (hi, lo, w0, w1) = (word(0), word(1), word(2), word(3));

    // gaussian155: bimodal candidate, then the BerExp acceptance test.
    let k0 = cdf_index(hi, lo) as i32;
    let k = ((-b) & (2 * k0)) - k0 + b;
    let mut u = 0u32;
    for (j, v) in urand.iter().enumerate() {
        u.conditional_assign(v, (j as u32).ct_eq(&st.cur));
    }
    // c = urand / 2^log2o (exact); x = ((k - c)^2 - (k - b)^2) * dss, as LaZer rounds it.
    let c = CtF64::scaled(i64::from(u), -(log2o as i32));
    let kc = CtF64::from_i64(i64::from(k)).sub(c);
    let kb = (k - b) * (k - b);
    let x = kc.mul(kc).sub(CtF64::from_i64(i64::from(kb))).mul(DSS);
    let ok = Choice::from(ber_exp(w0, w1, x) as u8);

    // Accept into slot `cur` while samples are still owed.
    let active = st.cur.ct_lt(&n);
    let accept = ok & active;
    let val = (k << log2o).wrapping_sub(u as i32);
    for (j, slot) in out.iter_mut().enumerate() {
        slot.conditional_assign(&val, accept & (j as u32).ct_eq(&st.cur));
    }
    st.cur += u32::from(accept.unwrap_u8());
    st.done_pos.conditional_assign(&st.pos, active);
    st.done_bits.conditional_assign(&st.bits, active);
    u.zeroize();
}
