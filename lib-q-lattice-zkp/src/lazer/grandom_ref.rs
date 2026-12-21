//! Test-only oracle: LaZer's Gaussian sampler transcribed line for line, in hardware `f64`,
//! with LaZer's branches and its data-dependent rejection loop.
//!
//! This is the code the constant-time sampler in [`super::grandom`] replaced. It reproduces
//! the committed LaZer vector (`tests/vectors/lazer_grandom_v0.txt`) by the shortest path from
//! the C source, so the differential tests in `grandom.rs` can compare the constant-time
//! version against it on far more seeds, lengths, widths and sign-buffer states than the
//! vector holds. It is NOT constant time and is compiled only under `cfg(test)`.

use super::grandom::CDF155;
use super::rng::LazerRng;
use super::urandom::read_bits_lsb_first;

/// LaZer `gaussian155`'s function-static sign buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct RefSigns {
    pub pos: u32,
    pub bits: u64,
}

impl RefSigns {
    fn next(&mut self, rng: &mut LazerRng) -> i32 {
        if self.pos >= 64 {
            let mut b = [0u8; 8];
            rng.fill(&mut b);
            self.bits = u64::from_le_bytes(b);
            self.pos = 0;
        }
        let b = (self.bits & 1) as i32;
        self.bits >>= 1;
        self.pos += 1;
        b
    }
}

#[allow(clippy::excessive_precision)]
pub(super) fn exp_small_ref(x: f64) -> f64 {
    const C1: f64 = 1.666_666_666_666_660_190_37e-1;
    const C2: f64 = -2.777_777_777_701_559_338_42e-3;
    const C3: f64 = 6.613_756_321_437_934_361_17e-5;
    const C4: f64 = -1.653_390_220_546_525_153_90e-6;
    const C5: f64 = 4.138_136_797_057_238_460_39e-8;
    let mut t = x * x;
    t = x - t * (C1 + t * (C2 + t * (C3 + t * (C4 + t * C5))));
    1.0 - ((x * t) / (t - 2.0) - x)
}

fn read_u64_pair(rng: &mut LazerRng) -> (u64, u64) {
    let mut buf = [0u8; 16];
    rng.fill(&mut buf);
    let mut a = [0u8; 8];
    let mut b = [0u8; 8];
    a.copy_from_slice(&buf[..8]);
    b.copy_from_slice(&buf[8..]);
    (u64::from_le_bytes(a), u64::from_le_bytes(b))
}

fn cdfsampler(rng: &mut LazerRng) -> u32 {
    let (hi, lo) = read_u64_pair(rng);
    let mut z = 0usize;
    while hi <= CDF155[z].0 && (hi < CDF155[z].0 || lo < CDF155[z].1) {
        z += 1;
    }
    z as u32
}

fn ber_exp(rng: &mut LazerRng, mut x: f64) -> u32 {
    let ln2 = core::f64::consts::LN_2;
    let (w0, w1) = read_u64_pair(rng);
    let mut t = w0;
    let mut u = (x * (1.0 / ln2)) as u64;
    x -= ln2 * (u as f64);
    let over = (63u64.wrapping_sub(u) as i64 >> 63) as u64;
    u ^= (u ^ 63) & over;
    t ^= (t >> u) << u;
    let mut b = (1 - ((t | t.wrapping_neg()) >> 63)) as u32;
    let t = w1 & ((1u64 << 53) - 1);
    let u = (exp_small_ref(-x) * 9_007_199_254_740_992.0) as u64;
    b &= (t.wrapping_sub(u) >> 63) as u32;
    b
}

fn gaussian155(rng: &mut LazerRng, signs: &mut RefSigns, c: f64, iters: &mut u64) -> i32 {
    let dss = 1.0 / (2.0 * 1.55 * 1.55);
    loop {
        *iters += 1;
        let b = signs.next(rng);
        let mut k = cdfsampler(rng) as i32;
        k = ((-b) & (2 * k)) - k + b;
        let kc = k as f64 - c;
        let kb = (k - b) * (k - b);
        let x = (kc * kc - kb as f64) * dss;
        if ber_exp(rng, x) != 0 {
            return k;
        }
    }
}

/// `_grandom_sample_i32` as LaZer runs it. Returns the number of rejection-loop iterations.
pub(super) fn grandom_i32_ref(
    out: &mut [i32],
    log2o: u32,
    seed: &[u8; 32],
    dom: u64,
    signs: &mut RefSigns,
) -> u64 {
    let mut rng = LazerRng::new(seed, dom);
    let mut offsets = alloc::vec![0u8; (log2o as usize * out.len()).div_ceil(8)];
    rng.fill(&mut offsets);
    let scale = (1u32 << log2o) as f64;
    let mut iters = 0;
    for (i, slot) in out.iter_mut().enumerate() {
        let urand = read_bits_lsb_first(&offsets, i * log2o as usize, log2o as usize) as u32;
        let k = gaussian155(&mut rng, signs, urand as f64 / scale, &mut iters);
        *slot = (k << log2o).wrapping_sub(urand as i32);
    }
    iters
}

/// The corrected wide spec [`super::grandom::polyvec_grandom_wide`] implements: one generator
/// per polynomial, every coefficient's `log2o`-bit offset drawn up front, then LaZer's
/// `gaussian155` rejection loop on the same stream. Returns the rejection-loop iteration count.
pub(super) fn grandom_i64_wide_ref(
    out: &mut [i64],
    log2o: u32,
    seed: &[u8; 32],
    dom: u64,
    signs: &mut RefSigns,
) -> u64 {
    let nbytes = (log2o as usize).div_ceil(8);
    let mask = 0xFFu8 >> (nbytes * 8 - log2o as usize);
    let mut rng = LazerRng::new(seed, dom);
    let mut offsets = alloc::vec![0u8; nbytes * out.len()];
    rng.fill(&mut offsets);
    let scale = 2f64.powi(log2o as i32);
    let mut iters = 0;
    for (i, slot) in out.iter_mut().enumerate() {
        let mut b = [0u8; 8];
        b[..nbytes].copy_from_slice(&offsets[i * nbytes..(i + 1) * nbytes]);
        b[nbytes - 1] &= mask;
        let urand = u64::from_le_bytes(b);
        let k = gaussian155(&mut rng, signs, urand as f64 / scale, &mut iters) as i64;
        *slot = (k << log2o) - urand as i64;
    }
    iters
}

/// LaZer's defective wide control flow (`_grandom_sample` per coefficient, re-initialising
/// the generator with the same `(seed, dom)` every time). Test-only, to pin the defect the
/// corrected sampler removes.
pub(super) fn grandom_i64_wide_lazer_ref(
    out: &mut [i64],
    log2o: u32,
    seed: &[u8; 32],
    dom: u64,
    signs: &mut RefSigns,
) {
    let nbytes = (log2o as usize).div_ceil(8);
    let mask = 0xFFu8 >> (nbytes * 8 - log2o as usize);
    let scale = 2f64.powi(log2o as i32);
    let mut iters = 0;
    for slot in out.iter_mut() {
        let mut rng = LazerRng::new(seed, dom);
        let mut b = [0u8; 8];
        rng.fill(&mut b[..nbytes]);
        b[nbytes - 1] &= mask;
        let urand = u64::from_le_bytes(b);
        let k = gaussian155(&mut rng, signs, urand as f64 / scale, &mut iters) as i64;
        *slot = (k << log2o) - urand as i64;
    }
}
