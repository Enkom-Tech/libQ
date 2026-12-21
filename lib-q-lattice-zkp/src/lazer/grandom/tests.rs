use super::super::ctfloat::CtF64;
use super::arith::{DSS, INV_LN2, LN2, TWO_POW_53, cdf_index, exp_small, le_u64};
use super::stream::{extend_stream, iteration_budget, stream_len_for};
use super::wide::grandom_i64_wide_with_budget;
use super::*;
#[test]
fn stream_buffer_does_not_reallocate_within_budget() {
    let base = 24;
    let budget = iteration_budget(64);
    let mut stream = Vec::with_capacity(stream_len_for(base, budget));
    stream.resize(base, 0u8);
    let (ptr, cap) = (stream.as_ptr(), stream.capacity());
    let mut rng = LazerRng::new(&[7u8; 32], 0);
    extend_stream(&mut rng, &mut stream, base, budget);
    assert_eq!(stream.len(), stream_len_for(base, budget));
    assert_eq!((stream.as_ptr(), stream.capacity()), (ptr, cap));
}
use super::super::grandom_ref::{
    RefSigns, exp_small_ref, grandom_i32_ref, grandom_i64_wide_lazer_ref, grandom_i64_wide_ref,
};

#[test]
fn wide_widths_are_refused() {
    let mut s = GaussianSignBits::fresh();
    assert_eq!(
        poly_grandom(24, &[0u8; 32], 0, &mut s),
        Err(LazerSampleError::UnsupportedGaussianWidth)
    );
    assert_eq!(
        polyvec_grandom(2, 29, &[0u8; 32], 0, &mut s),
        Err(LazerSampleError::UnsupportedGaussianWidth)
    );
    assert!(poly_grandom(GRANDOM_MAX_LOG2O, &[0u8; 32], 0, &mut s).is_ok());
}

#[test]
fn exp_small_is_close_to_exp() {
    // Not a byte-exactness check; a guard against a mistyped coefficient, on the domain
    // fdlibm's polynomial is accurate on.
    for i in 0..=100 {
        let x = -0.346_573_590_279_972_6 * (i as f64) / 100.0;
        let e = f64::from_bits(exp_small(CtF64::from_bits(x.to_bits())).to_bits());
        // e^x on [-ln2/2, 0] via its Taylor series to high order.
        let mut term = 1.0f64;
        let mut sum = 1.0f64;
        for n in 1..30 {
            term *= x / n as f64;
            sum += term;
        }
        assert!((e - sum).abs() < 1e-15, "x={x} e={e} ref={sum}");
    }
}

/// `exp_small` on `CtF64` returns LaZer's hardware-`f64` result bit for bit on the whole
/// argument range `BerExp` passes, `(-ln 2, 0]`, plus both zeros.
#[test]
fn exp_small_matches_hardware_bit_for_bit() {
    let mut rng = LazerRng::new(&[0x5E; 32], 3);
    let mut buf = [0u8; 8];
    let check = |x: f64| {
        let got = exp_small(CtF64::from_bits(x.to_bits())).to_bits();
        assert_eq!(got, exp_small_ref(x).to_bits(), "x={x:e}");
    };
    check(0.0);
    check(-0.0);
    for _ in 0..200_000 {
        rng.fill(&mut buf);
        let r = u64::from_le_bytes(buf);
        // Uniform on (-ln 2, 0], and also tiny magnitudes down to 2^-80.
        check(-core::f64::consts::LN_2 * ((r >> 11) as f64) / 2f64.powi(53));
        check(-f64::from_bits(((1023 - 80 + (r % 80)) << 52) | (r >> 12)));
    }
}

#[test]
fn cdf_index_matches_lazer_scan() {
    let mut rng = LazerRng::new(&[0x31; 32], 9);
    let mut buf = [0u8; 16];
    let check = |hi: u64, lo: u64| {
        let mut z = 0usize;
        while hi <= CDF155[z].0 && (hi < CDF155[z].0 || lo < CDF155[z].1) {
            z += 1;
        }
        assert_eq!(cdf_index(hi, lo), z as u32, "({hi}, {lo})");
    };
    for _ in 0..100_000 {
        rng.fill(&mut buf);
        let hi = le_u64(&buf[..8]);
        let lo = le_u64(&buf[8..]);
        // Shrink hi so every table row, not only the first two, is reached.
        check(hi >> (lo % 64), lo);
    }
    for &(h, l) in CDF155.iter() {
        for (dh, dl) in [
            (0u64, 0u64),
            (0, 1),
            (0, u64::MAX),
            (1, 0),
            (u64::MAX, u64::MAX),
        ] {
            check(h.wrapping_add(dh), l.wrapping_add(dl));
        }
    }
}

/// A test-parameter stream (LaZer's own generator under a fixed key).
struct Params(LazerRng);
impl Params {
    fn below(&mut self, n: u64) -> u64 {
        let mut b = [0u8; 8];
        self.0.fill(&mut b);
        u64::from_le_bytes(b) % n
    }
}

fn check_against_reference(p: &mut Params, budget: Option<usize>) {
    let mut seed = [0u8; 32];
    p.0.fill(&mut seed);
    let log2o = p.below(u64::from(GRANDOM_MAX_LOG2O) + 1) as u32;
    let n = p.below(140) as usize;
    let dom = p.below(u64::MAX);
    let pos = p.below(65) as u32;
    let bits = p.below(u64::MAX) >> (pos.min(63));

    let mut want = alloc::vec![0i32; n];
    let mut ref_signs = RefSigns { pos, bits };
    grandom_i32_ref(&mut want, log2o, &seed, dom, &mut ref_signs);

    let mut got = alloc::vec![0x5555_5555i32; n];
    let mut signs = GaussianSignBits { pos, bits };
    let budget = budget.unwrap_or_else(|| iteration_budget(n));
    grandom_i32_with_budget(&mut got, log2o, &seed, dom, &mut signs, budget).expect("width");
    assert_eq!(got, want, "log2o={log2o} n={n} pos={pos} budget={budget}");
    assert_eq!(
        (signs.pos, signs.bits),
        (ref_signs.pos, ref_signs.bits),
        "sign state, log2o={log2o} n={n} pos={pos}"
    );
}

/// The constant-time sampler equals LaZer's own control flow (the variable-time oracle in
/// `grandom_ref.rs`) on random seeds, widths, lengths and sign-buffer phases, including the
/// final sign-buffer state a following call depends on.
#[test]
fn matches_vartime_reference() {
    let mut p = Params(LazerRng::new(&[0xA7; 32], 1));
    for _ in 0..400 {
        check_against_reference(&mut p, None);
    }
}

/// The negligible-probability extension path, forced with tiny budgets, gives the same
/// output as the fixed-budget path.
#[test]
fn extension_blocks_match_reference() {
    let mut p = Params(LazerRng::new(&[0xA7; 32], 2));
    for budget in [0usize, 1, 2, 63, 64, 65, 100] {
        for _ in 0..12 {
            check_against_reference(&mut p, Some(budget));
        }
    }
}

/// `iteration_budget` leaves less than a `2^-64` chance of needing an extension block.
///
/// The per-attempt acceptance probability is computed exactly from `CDF155` for 1001
/// centres `c` in `[0, 1)` (it varies by less than `1e-12`; about 0.7953). With
/// `p = 0.78 <=` that minimum, the number of attempts for `n` samples exceeds `B` only if
/// `Binomial(B, p) < n`, which the Chernoff bound `exp(-B D((n-1)/B || p))` caps.
#[test]
fn iteration_budget_tail_is_negligible() {
    let two128 = 2f64.powi(128);
    let mut prev = two128;
    let probs: Vec<f64> = CDF155
        .iter()
        .map(|&(h, l)| {
            let v = (h as f64) * 2f64.powi(64) + l as f64;
            let pz = (prev - v) / two128;
            prev = v;
            pz
        })
        .collect();
    let s2 = 2.0 * 1.55 * 1.55;
    let p_min = (0..=1000)
        .map(|i| {
            let c = f64::from(i) / 1000.0;
            let mut acc = 0.0;
            for b in [0i32, 1] {
                for (z, pz) in probs.iter().enumerate() {
                    let z = z as i32;
                    let k = if b == 1 { z + 1 } else { -z };
                    let x = ((f64::from(k) - c).powi(2) - f64::from(z * z)) / s2;
                    acc += 0.5 * pz * (-x).exp();
                }
            }
            acc
        })
        .fold(1.0f64, f64::min);
    assert!(p_min > 0.79, "acceptance probability {p_min}");
    let p = 0.78f64;
    for n in 1usize..(1 << 16) {
        let b = iteration_budget(n) as f64;
        let a = (n as f64 - 1.0) / b;
        assert!(a < p);
        let d = if a == 0.0 {
            -(1.0 - p).ln()
        } else {
            a * (a / p).ln() + (1.0 - a) * ((1.0 - a) / (1.0 - p)).ln()
        };
        let log2_tail = -b * d / core::f64::consts::LN_2;
        assert!(log2_tail < -64.0, "n={n}: tail 2^{log2_tail}");
    }
}

/// The binary64 constants are the ones gcc folds in `src/grandom.c`.
#[test]
fn constants_are_lazers() {
    assert_eq!(LN2.to_bits(), 0x3FE6_2E42_FEFA_39EF);
    assert_eq!(
        INV_LN2.to_bits(),
        (1.0f64 / core::f64::consts::LN_2).to_bits()
    );
    assert_eq!(DSS.to_bits(), (1.0f64 / (2.0 * 1.55 * 1.55)).to_bits());
    assert_eq!(TWO_POW_53.to_bits(), 2f64.powi(53).to_bits());
}

fn distinct(v: &[i64]) -> usize {
    let mut s: Vec<i64> = v.to_vec();
    s.sort_unstable();
    s.dedup();
    s.len()
}

#[test]
fn wide_width_bounds() {
    let mut signs = GaussianSignBits::fresh();
    let mut out = [0i64; 4];
    for bad in [0u32, 23, 32, 64] {
        assert_eq!(
            grandom_i64_wide(&mut out, bad, &[0u8; 32], 0, &mut signs),
            Err(LazerSampleError::UnsupportedGaussianWidth),
            "log2o={bad}"
        );
    }
    for good in GRANDOM_WIDE_MIN_LOG2O..=GRANDOM_WIDE_MAX_LOG2O {
        assert!(grandom_i64_wide(&mut out, good, &[0u8; 32], 0, &mut signs).is_ok());
    }
}

/// LaZer's wide control flow collapses every coefficient onto one of a handful of values;
/// the corrected sampler does not. This is the regression the card's ask A names.
#[test]
fn corrected_wide_sampler_breaks_the_reseed_defect() {
    for log2o in [24u32, 29] {
        let seed = [0x5A; 32];
        let mut defective = [0i64; LAZER_DEG];
        grandom_i64_wide_lazer_ref(
            &mut defective,
            log2o,
            &seed,
            0,
            &mut RefSigns { pos: 64, bits: 0 },
        );
        let collapsed = distinct(&defective);
        assert!(collapsed <= 8, "log2o={log2o}: {collapsed} distinct");

        let mut corrected = [0i64; LAZER_DEG];
        grandom_i64_wide(
            &mut corrected,
            log2o,
            &seed,
            0,
            &mut GaussianSignBits::fresh(),
        )
        .expect("width");
        let spread = distinct(&corrected);
        assert!(spread >= 60, "log2o={log2o}: {spread} distinct");

        // The full 64-coefficient polynomial against the transcription of the spec.
        let mut want = [0i64; LAZER_DEG];
        let mut ref_signs = RefSigns { pos: 64, bits: 0 };
        grandom_i64_wide_ref(&mut want, log2o, &seed, 0, &mut ref_signs);
        assert_eq!(corrected, want, "log2o={log2o}");
    }
}

fn check_wide_against_reference(p: &mut Params, budget: Option<usize>) {
    let mut seed = [0u8; 32];
    p.0.fill(&mut seed);
    let log2o = GRANDOM_WIDE_MIN_LOG2O + p.below(8) as u32;
    let n = 1 + p.below(6) as usize;
    let dom = p.below(u64::MAX);
    let pos = p.below(65) as u32;
    let bits = p.below(u64::MAX) >> pos.min(63);

    let mut want = alloc::vec![0i64; n];
    let mut ref_signs = RefSigns { pos, bits };
    let ref_iters = grandom_i64_wide_ref(&mut want, log2o, &seed, dom, &mut ref_signs);

    let mut got = alloc::vec![0x5555_5555i64; n];
    let mut signs = GaussianSignBits { pos, bits };
    let budget = budget.unwrap_or_else(|| iteration_budget(n));
    grandom_i64_wide_with_budget(&mut got, log2o, &seed, dom, &mut signs, budget).expect("width");
    assert_eq!(got, want, "log2o={log2o} n={n} pos={pos} budget={budget}");
    assert_eq!(
        (signs.pos, signs.bits),
        (ref_signs.pos, ref_signs.bits),
        "sign state, log2o={log2o} n={n} pos={pos}"
    );
    assert!(ref_iters >= n as u64);
}

/// The corrected wide sampler matches its variable-time transcription on random seeds,
/// widths, lengths and sign-buffer phases, including the state a following call inherits.
#[test]
fn wide_matches_vartime_reference() {
    let mut p = Params(LazerRng::new(&[0xC3; 32], 5));
    for _ in 0..120 {
        check_wide_against_reference(&mut p, None);
    }
}

/// The negligible-probability extension path, forced with tiny budgets, gives the same
/// output as the fixed-budget path.
#[test]
fn wide_extension_blocks_match_reference() {
    let mut p = Params(LazerRng::new(&[0xC3; 32], 6));
    for budget in [0usize, 1, 2, 63, 64, 65] {
        for _ in 0..12 {
            check_wide_against_reference(&mut p, Some(budget));
        }
    }
}

/// A coarse distribution check: centred, and of width `1.55 * 2^log2o`.
#[test]
fn corrected_wide_has_the_right_moments() {
    let log2o = 24u32;
    let sigma = 1.55 * 2f64.powi(log2o as i32);
    let mut v = Vec::new();
    let mut signs = GaussianSignBits::fresh();
    for i in 0..16u32 {
        let p = poly_grandom_wide(log2o, &[0x77; 32], i, &mut signs).expect("width");
        v.extend(p);
    }
    let n = v.len() as f64;
    let mean = v.iter().map(|&x| x as f64).sum::<f64>() / n;
    let var = v.iter().map(|&x| (x as f64 - mean).powi(2)).sum::<f64>() / n;
    assert!(mean.abs() < 0.15 * sigma, "mean {mean} sigma {sigma}");
    let ratio = var.sqrt() / sigma;
    assert!((0.9..=1.1).contains(&ratio), "std ratio {ratio}");
}
