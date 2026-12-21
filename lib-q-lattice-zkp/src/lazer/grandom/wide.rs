//! The corrected wide Gaussian sampler (`log2o` 24..=31) for the presentation's `p2` mask.

use alloc::vec::Vec;

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, ConstantTimeLess};
use zeroize::Zeroize;

use super::super::ctfloat::CtF64;
use super::super::rng::LazerRng;
use super::super::urandom::{LAZER_DEG, LazerSampleError};
use super::arith::{DSS, ber_exp, cdf_index, le_u64};
use super::stream::{
    EXTENSION_ITERATIONS, SamplerState, extend_stream, iteration_budget, stream_len_for,
};
use super::{GRANDOM_WIDE_MAX_LOG2O, GRANDOM_WIDE_MIN_LOG2O, GaussianSignBits, LazerGaussPolyWide};

pub(super) fn check_wide_width(log2o: u32) -> Result<(), LazerSampleError> {
    if !(GRANDOM_WIDE_MIN_LOG2O..=GRANDOM_WIDE_MAX_LOG2O).contains(&log2o) {
        return Err(LazerSampleError::UnsupportedGaussianWidth);
    }
    Ok(())
}

/// Bytes `_grandom_sample` draws for one coefficient's uniform offset.
pub(super) fn wide_nbytes(log2o: u32) -> usize {
    (log2o as usize).div_ceil(8)
}

/// One iteration of LaZer's rejection loop for a corrected wide sample.
///
/// Structurally [`step`] with `i64` values and a `u64` uniform. The stream layout after the
/// `base` uniform block is LaZer's own: an 8-byte sign refill when the buffer empties, then
/// 16 bytes for `cdfsampler` and 16 for `BerExp` per attempt.
pub(super) fn step_wide(
    st: &mut SamplerState,
    out: &mut [i64],
    urand: &[u64],
    log2o: u32,
    stream: &[u8],
    base: usize,
    t: usize,
) {
    let n = out.len() as u32;
    let q = t / 64;
    let w = base + 32 * t + 8 * q;

    let refill = st.pos.ct_eq(&64);
    let r = st.refills + u32::from(refill.unwrap_u8());
    let sel = Choice::from((r - q as u32) as u8);
    let w_prev = if q == 0 { w } else { w - 8 };
    let refill_bits =
        u64::conditional_select(&le_u64(&stream[w_prev..]), &le_u64(&stream[w..]), sel);
    st.bits.conditional_assign(&refill_bits, refill);
    st.pos.conditional_assign(&0, refill);
    st.refills = r;
    let b = (st.bits & 1) as i64;
    st.bits >>= 1;
    st.pos += 1;

    let word = |i: usize| {
        u64::conditional_select(
            &le_u64(&stream[w + 8 * i..]),
            &le_u64(&stream[w + 8 + 8 * i..]),
            sel,
        )
    };
    let (hi, lo, w0, w1) = (word(0), word(1), word(2), word(3));

    let k0 = i64::from(cdf_index(hi, lo));
    let k = ((-b) & (2 * k0)) - k0 + b;
    let mut u = 0u64;
    for (j, v) in urand.iter().enumerate() {
        u.conditional_assign(v, (j as u32).ct_eq(&st.cur));
    }
    let c = CtF64::scaled(u as i64, -(log2o as i32));
    let kc = CtF64::from_i64(k).sub(c);
    let kb = (k - b) * (k - b);
    let x = kc.mul(kc).sub(CtF64::from_i64(kb)).mul(DSS);
    let ok = Choice::from(ber_exp(w0, w1, x) as u8);

    let active = st.cur.ct_lt(&n);
    let accept = ok & active;
    let val = (k << log2o) - (u as i64);
    for (j, slot) in out.iter_mut().enumerate() {
        slot.conditional_assign(&val, accept & (j as u32).ct_eq(&st.cur));
    }
    st.cur += u32::from(accept.unwrap_u8());
    st.done_pos.conditional_assign(&st.pos, active);
    st.done_bits.conditional_assign(&st.bits, active);
    u.zeroize();
}

/// Corrected sampler for widths LaZer routes to its defective wide path.
///
/// Same distribution as LaZer's `_grandom_sample`, with the defect removed: one generator per
/// polynomial, one fresh `log2o`-bit uniform per coefficient (drawn LSB-first from the stream,
/// exactly as `_grandom_sample` masks it), and independent `gaussian155` draws after them. The
/// result is centred with width `1.55 * 2^log2o`, not a two-valued collapse.
///
/// Constant time in the samples and the sign buffer; the length and `log2o` are public. The
/// rejection loop uses `iteration_budget` and the same negligible-probability extension as
/// [`grandom_i32`].
pub fn grandom_i64_wide(
    out: &mut [i64],
    log2o: u32,
    seed: &[u8; 32],
    dom: u64,
    signs: &mut GaussianSignBits,
) -> Result<(), LazerSampleError> {
    grandom_i64_wide_with_budget(out, log2o, seed, dom, signs, iteration_budget(out.len()))
}

pub(super) fn grandom_i64_wide_with_budget(
    out: &mut [i64],
    log2o: u32,
    seed: &[u8; 32],
    dom: u64,
    signs: &mut GaussianSignBits,
    budget: usize,
) -> Result<(), LazerSampleError> {
    check_wide_width(log2o)?;
    let n = u32::try_from(out.len()).map_err(|_| LazerSampleError::MatrixTooLarge)?;
    let nbytes = wide_nbytes(log2o);
    let base = nbytes
        .checked_mul(out.len())
        .ok_or(LazerSampleError::UnsupportedGaussianWidth)?;
    let mask = 0xFFu8 >> (nbytes * 8 - log2o as usize);

    let mut rng = LazerRng::new(seed, dom);
    // One generator per polynomial, every coefficient's offset drawn before the loop, as in
    // `_grandom_sample_i32`; this is what keeps the stream offsets public.
    // Sized for the whole budget up front so no secret-bearing block is freed unwiped.
    let mut stream = Vec::with_capacity(stream_len_for(base, budget));
    stream.resize(base, 0);
    rng.fill(&mut stream);
    let mut urand: Vec<u64> = (0..out.len())
        .map(|i| {
            let mut b = [0u8; 8];
            b[..nbytes].copy_from_slice(&stream[i * nbytes..(i + 1) * nbytes]);
            b[nbytes - 1] &= mask;
            u64::from_le_bytes(b)
        })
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
        step_wide(&mut st, out, &urand, log2o, &stream, base, t);
        t += 1;
    }
    while st.cur < n {
        extend_stream(&mut rng, &mut stream, base, t + EXTENSION_ITERATIONS);
        for _ in 0..EXTENSION_ITERATIONS {
            step_wide(&mut st, out, &urand, log2o, &stream, base, t);
            t += 1;
        }
    }
    signs.pos = st.done_pos;
    signs.bits = st.done_bits;
    stream.zeroize();
    urand.zeroize();
    Ok(())
}

/// One polynomial of the corrected wide sampler; the 32-bit `dom` is widened as in
/// [`poly_grandom`].
pub fn poly_grandom_wide(
    log2o: u32,
    seed: &[u8; 32],
    dom: u32,
    signs: &mut GaussianSignBits,
) -> Result<LazerGaussPolyWide, LazerSampleError> {
    let mut p = [0i64; LAZER_DEG];
    grandom_i64_wide(&mut p, log2o, seed, u64::from(dom), signs)?;
    Ok(p)
}

/// Corrected wide counterpart of [`polyvec_grandom`]: element `i` uses the 64-bit domain
/// `(dom << 32) | (i + 1)`.
pub fn polyvec_grandom_wide(
    nelems: usize,
    log2o: u32,
    seed: &[u8; 32],
    dom: u32,
    signs: &mut GaussianSignBits,
) -> Result<Vec<LazerGaussPolyWide>, LazerSampleError> {
    check_wide_width(log2o)?;
    let mut out = Vec::with_capacity(nelems);
    for i in 0..nelems {
        let low = u32::try_from(i + 1).map_err(|_| LazerSampleError::MatrixTooLarge)?;
        let mut p = [0i64; LAZER_DEG];
        grandom_i64_wide(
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
