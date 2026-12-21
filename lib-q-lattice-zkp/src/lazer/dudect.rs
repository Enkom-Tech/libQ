//! dudect-style timing-leak checks for the LaZer Gaussian sampler and ring product (test-only,
//! `#[ignore]`d).
//!
//! Run in release; the numbers mean nothing in a debug build:
//!
//! ```text
//! cargo test --release -p lib-q-lattice-zkp --features lazer-compat --lib \
//!     lazer::dudect -- --ignored --nocapture --test-threads=1
//! ```
//!
//! Two classes of secret input, shuffled at random and timed one call at a time:
//!
//! * **fixed**: one seed, `dom`, and sign-buffer state. The seed is picked as the one, among
//!   256 candidates, whose samples take LaZer the most rejection-loop attempts. That is the
//!   input a variable-time sampler is slowest on.
//! * **random**: a fresh random seed, `dom`, sign-buffer phase and sign bits per call.
//!
//! Welch's t between the two classes is reported over the raw timings and over timings cropped
//! at several percentiles (dudect's cropping, against interrupt and scheduler noise). The gate
//! is dudect's `|t| < 4.5` on every crop. The same harness on the variable-time oracle
//! [`super::grandom_ref`] is the positive control: it must exceed the threshold, which shows
//! the harness can see the leak it guards against.

extern crate std;

use std::time::Instant;
use std::vec::Vec;

use lib_q_sca_test::dudect::timing_t_statistic;

use super::grandom::{GaussianSignBits, grandom_i32, grandom_i64_wide};
use super::grandom_ref::{RefSigns, grandom_i32_ref};
use super::ring::mul_add_negacyclic;
use super::rng::LazerRng;
use super::urandom::LAZER_DEG;

/// dudect's threshold for "leak detected".
const T_THRESHOLD: f64 = 4.5;
/// Timed calls per run (both classes together).
const MEASUREMENTS: usize = 40_000;
/// Percentiles at which the combined timings are cropped, after the uncropped statistic.
const CROPS: [f64; 4] = [0.50, 0.75, 0.90, 0.99];

/// One call's secret inputs.
#[derive(Clone, Copy)]
struct Input {
    seed: [u8; 32],
    dom: u64,
    pos: u32,
    bits: u64,
}

struct Shape {
    n: usize,
    log2o: u32,
}

fn rand_u64(rng: &mut LazerRng) -> u64 {
    let mut b = [0u8; 8];
    rng.fill(&mut b);
    u64::from_le_bytes(b)
}

/// The seed among `[i; 32]`, `i < 256`, on which LaZer's sampler needs the most attempts.
fn slowest_fixed_input(shape: &Shape) -> Input {
    let mut best = (0u64, 0u8);
    let mut out = std::vec![0i32; shape.n];
    for i in 0..=255u8 {
        let mut signs = RefSigns { pos: 64, bits: 0 };
        let iters = grandom_i32_ref(&mut out, shape.log2o, &[i; 32], 0, &mut signs);
        if iters > best.0 {
            best = (iters, i);
        }
    }
    Input {
        seed: [best.1; 32],
        dom: 0,
        pos: 64,
        bits: 0,
    }
}

fn random_input(rng: &mut LazerRng) -> Input {
    let mut seed = [0u8; 32];
    rng.fill(&mut seed);
    let pos = (rand_u64(rng) % 65) as u32;
    Input {
        seed,
        dom: rand_u64(rng),
        pos,
        bits: rand_u64(rng) >> pos.min(63),
    }
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    sorted[((sorted.len() - 1) as f64 * p) as usize]
}

/// Times `call` on shuffled fixed/random inputs; returns `|t|` uncropped, then per crop.
fn leakage(shape: &Shape, call: impl FnMut(&Input, &mut [i32])) -> Vec<f64> {
    leakage_with(slowest_fixed_input(shape), shape.n, call)
}

fn leakage_with(fixed: Input, n: usize, mut call: impl FnMut(&Input, &mut [i32])) -> Vec<f64> {
    let mut rng = LazerRng::new(&[0xD0; 32], 0xDEC7);
    let mut out = std::vec![0i32; n];
    // Inputs and class labels are drawn before timing starts.
    let plan: Vec<(bool, Input)> = (0..MEASUREMENTS)
        .map(|_| {
            if rand_u64(&mut rng) & 1 == 0 {
                (true, fixed)
            } else {
                (false, random_input(&mut rng))
            }
        })
        .collect();
    for (_, input) in plan.iter().take(500) {
        call(input, &mut out); // warm-up
    }
    let mut times = Vec::with_capacity(MEASUREMENTS);
    for (class, input) in &plan {
        let start = Instant::now();
        call(input, &mut out);
        let dt = start.elapsed().as_nanos() as f64;
        core::hint::black_box(&out);
        times.push((*class, dt));
    }

    let mut sorted: Vec<f64> = times.iter().map(|&(_, t)| t).collect();
    sorted.sort_by(f64::total_cmp);
    let mut stats = Vec::new();
    for cut in core::iter::once(f64::INFINITY).chain(CROPS.iter().map(|&p| percentile(&sorted, p)))
    {
        let a: Vec<f64> = times
            .iter()
            .filter(|&&(c, t)| c && t <= cut)
            .map(|&(_, t)| t)
            .collect();
        let b: Vec<f64> = times
            .iter()
            .filter(|&&(c, t)| !c && t <= cut)
            .map(|&(_, t)| t)
            .collect();
        let t = timing_t_statistic(&a, &b).expect("both classes populated");
        stats.push(t.abs());
    }
    stats
}

fn report(label: &str, shape: &Shape, stats: &[f64]) {
    std::println!(
        "{label}: n={} log2o={} measurements={MEASUREMENTS} |t| uncropped={:.2} crop50={:.2} crop75={:.2} crop90={:.2} crop99={:.2}",
        shape.n,
        shape.log2o,
        stats[0],
        stats[1],
        stats[2],
        stats[3],
        stats[4]
    );
}

/// The widths the BLNS presentation uses: anon_cred's mask `r` (`log2o = 1`) and a mid width.
const SHAPES: [Shape; 2] = [Shape { n: 64, log2o: 1 }, Shape { n: 64, log2o: 12 }];

#[test]
#[ignore = "timing measurement: run in release with --ignored (see module docs)"]
fn constant_time_sampler_shows_no_timing_leak() {
    for shape in &SHAPES {
        let stats = leakage(shape, |inp, out| {
            let mut signs = GaussianSignBits::with_state(inp.pos, inp.bits);
            grandom_i32(out, shape.log2o, &inp.seed, inp.dom, &mut signs).expect("width");
        });
        report("constant-time grandom_i32", shape, &stats);
        for &t in &stats {
            assert!(
                t < T_THRESHOLD,
                "timing leak: |t| = {t:.2} (n={}, log2o={})",
                shape.n,
                shape.log2o
            );
        }
    }
}

/// The corrected wide sampler (the presentation's `p2` mask, `log2o` 24..=31): same fixed-vs-random
/// harness. The fixed class is the narrow oracle's slowest seed; the wide path has no oracle of its
/// own here, and its keystream offsets, sign phase and rejection count are what is being checked.
#[test]
#[ignore = "timing measurement: run in release with --ignored (see module docs)"]
fn constant_time_wide_sampler_shows_no_timing_leak() {
    let wide_shapes = [Shape { n: 64, log2o: 24 }, Shape { n: 64, log2o: 29 }];
    for shape in &wide_shapes {
        let fixed = slowest_fixed_input(&Shape {
            n: shape.n,
            log2o: 12,
        });
        let mut wide = std::vec![0i64; shape.n];
        let stats = leakage_with(fixed, shape.n, |inp, out| {
            let mut signs = GaussianSignBits::with_state(inp.pos, inp.bits);
            grandom_i64_wide(&mut wide, shape.log2o, &inp.seed, inp.dom, &mut signs)
                .expect("width");
            out[0] = wide[0] as i32;
        });
        report("constant-time grandom_i64_wide", shape, &stats);
        for &t in &stats {
            assert!(
                t < T_THRESHOLD,
                "timing leak: |t| = {t:.2} (n={}, log2o={})",
                shape.n,
                shape.log2o
            );
        }
    }
}

#[test]
#[ignore = "timing measurement: run in release with --ignored (see module docs)"]
fn positive_control_vartime_sampler_leaks() {
    for shape in &SHAPES {
        let stats = leakage(shape, |inp, out| {
            let mut signs = RefSigns {
                pos: inp.pos,
                bits: inp.bits,
            };
            grandom_i32_ref(out, shape.log2o, &inp.seed, inp.dom, &mut signs);
        });
        report("variable-time oracle (positive control)", shape, &stats);
        assert!(
            stats.iter().any(|&t| t > T_THRESHOLD),
            "the harness failed to see the variable-time sampler's leak"
        );
    }
}

/// The ring product `masked_commitment` runs on the secret mask: fixed all-zero `b` against
/// random `b` of Gaussian size (the seed bytes of each input, read as small signed values).
/// No positive control here: whether `idiv` latency varies with the operands depends on the
/// CPU, so the old `rem_euclid` code is not a reliable leaker to calibrate against.
#[test]
#[ignore = "timing measurement: run in release with --ignored (see module docs)"]
fn ring_product_shows_no_timing_leak() {
    let mut a = [0i64; LAZER_DEG];
    let mut s = 0x9E37_79B9u64;
    for c in a.iter_mut() {
        s = s.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        *c = ((s >> 33) % 12289) as i64;
    }
    let fixed = Input {
        seed: [0; 32],
        dom: 0,
        pos: 64,
        bits: 0,
    };
    let stats = leakage_with(fixed, 1, |inp, out| {
        let mut b = [0i64; LAZER_DEG];
        for (j, c) in b.iter_mut().enumerate() {
            *c = i64::from(inp.seed[j % 32] as i8) * if j < 32 { 1 } else { 37 };
        }
        let mut acc = [0i64; LAZER_DEG];
        mul_add_negacyclic(&mut acc, &a, &b, 12289);
        out[0] = acc[0] as i32;
    });
    std::println!(
        "constant-time mul_add_negacyclic: q=12289 measurements={MEASUREMENTS} |t| uncropped={:.2} crop50={:.2} crop75={:.2} crop90={:.2} crop99={:.2}",
        stats[0],
        stats[1],
        stats[2],
        stats[3],
        stats[4]
    );
    for &t in &stats {
        assert!(
            t < T_THRESHOLD,
            "timing leak in the ring product: |t| = {t:.2}"
        );
    }
}
