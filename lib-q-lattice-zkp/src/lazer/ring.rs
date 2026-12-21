//! Arithmetic in `Z_q[X]/(X^64 + 1)` for the LaZer interop layer.
//!
//! LaZer multiplies through CRT and Intel HEXL NTTs (`src/poly.c`). Both are exact, so the
//! result is the unique reduced product, and a schoolbook negacyclic product gives the same
//! value. This module computes values; it makes no claim about LaZer's internal representation.
//! It is not the crate's production ring (`lib-q-ring`, which is fixed to degree 256).
//!
//! **Constant time.** The operands are secret (anon_cred's mask `r` and message `m`), so the
//! product is computed with no branch and no hardware division on coefficient values. Every
//! reduction is a Barrett reduction by the public modulus, which needs the
//! 64x64->128-bit multiply that 64-bit targets do in constant time. The loop structure depends
//! only on the public degree.

use alloc::vec::Vec;

use super::urandom::{LAZER_DEG, LazerPoly, LazerPolyMat};

/// Largest modulus (exclusive) the reduction supports.
pub const RING_MAX_MODULUS: i64 = 1 << 31;
/// Coefficient inputs must lie strictly inside `(-RING_INPUT_BOUND, RING_INPUT_BOUND)`.
pub const RING_INPUT_BOUND: i64 = 1 << 62;

/// Constant-time reduction modulo a public `q` in `[2, 2^31)`.
#[derive(Clone, Copy)]
struct Modulus {
    q: u64,
    /// `floor(2^64 / q)`.
    barrett: u64,
    /// A multiple of `q` at least `2^62`, added to make inputs non-negative.
    offset: u64,
}

impl Modulus {
    /// # Panics
    /// If `q` is outside `[2, 2^31)` (a public parameter, not a secret).
    fn new(q: i64) -> Self {
        assert!(
            (2..RING_MAX_MODULUS).contains(&q),
            "LaZer ring modulus {q} outside [2, 2^31)"
        );
        let q = q as u64;
        Self {
            q,
            barrett: ((1u128 << 64) / u128::from(q)) as u64,
            offset: q * (RING_INPUT_BOUND as u64).div_ceil(q),
        }
    }

    /// `x mod q` in `[0, q)` for `|x| < 2^62`, without branches or division.
    #[inline(always)]
    fn reduce(&self, x: i64) -> i64 {
        debug_assert!(x > -RING_INPUT_BOUND && x < RING_INPUT_BOUND);
        // u = x + offset lies in [0, 2^63 + 2^31): non-negative and congruent to x.
        let u = (x as u64).wrapping_add(self.offset);
        // floor(u * floor(2^64/q) / 2^64) is floor(u / q) or one less, so r is in [0, 2q).
        let quot = ((u128::from(u) * u128::from(self.barrett)) >> 64) as u64;
        let r = u - quot * self.q;
        let r = r.wrapping_sub(self.q);
        r.wrapping_add(self.q & (((r as i64) >> 63) as u64)) as i64
    }
}

/// `acc += a * b` in `Z_q[X]/(X^64 + 1)`, in constant time. `q` is in `[2, 2^31)`, every
/// coefficient of `a`, `b` lies in `(-2^62, 2^62)`, and `acc` holds values in `[0, q)` and
/// stays there.
///
/// # Panics
/// If `q` is outside `[2, 2^31)`.
pub fn mul_add_negacyclic(acc: &mut LazerPoly, a: &[i64; LAZER_DEG], b: &[i64; LAZER_DEG], q: i64) {
    let md = Modulus::new(q);
    let b = b.map(|bj| md.reduce(bj));
    for (i, &ai) in a.iter().enumerate() {
        let ai = md.reduce(ai);
        for (j, &bj) in b.iter().enumerate() {
            // ai, bj < q < 2^31, so the product is below 2^62.
            let p = md.reduce(ai * bj);
            let k = i + j;
            if k < LAZER_DEG {
                acc[k] = md.reduce(acc[k] + p);
            } else {
                acc[k - LAZER_DEG] = md.reduce(acc[k - LAZER_DEG] - p);
            }
        }
    }
}

/// `acc += M * v` for a `rows x cols` matrix `M` and a vector `v` of `cols` polynomials.
///
/// # Panics
/// If `acc.len() != M.rows` or `v.len() != M.cols`.
pub fn polymat_mul_add(acc: &mut [LazerPoly], m: &LazerPolyMat, v: &[[i64; LAZER_DEG]], q: i64) {
    assert_eq!(acc.len(), m.rows, "accumulator length");
    assert_eq!(v.len(), m.cols, "vector length");
    for (i, row) in acc.iter_mut().enumerate() {
        for (j, vj) in v.iter().enumerate() {
            mul_add_negacyclic(row, m.get(i, j), vj, q);
        }
    }
}

/// The zero vector of `n` polynomials.
pub fn zero_vec(n: usize) -> Vec<LazerPoly> {
    alloc::vec![[0i64; LAZER_DEG]; n]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x_times_x63_is_minus_one() {
        let mut a = [0i64; LAZER_DEG];
        let mut b = [0i64; LAZER_DEG];
        a[1] = 1;
        b[63] = 1;
        let mut acc = [0i64; LAZER_DEG];
        mul_add_negacyclic(&mut acc, &a, &b, 12289);
        let mut want = [0i64; LAZER_DEG];
        want[0] = 12288;
        assert_eq!(acc, want);
    }

    #[test]
    fn negative_inputs_reduce() {
        let mut a = [0i64; LAZER_DEG];
        let mut b = [0i64; LAZER_DEG];
        a[0] = -1;
        b[5] = 3;
        let mut acc = [0i64; LAZER_DEG];
        mul_add_negacyclic(&mut acc, &a, &b, 12289);
        assert_eq!(acc[5], 12289 - 3);
    }

    /// The Barrett reduction equals `rem_euclid` across the whole input and modulus range.
    #[test]
    fn reduction_matches_rem_euclid() {
        let mut s = 0x0123_4567_89AB_CDEFu64;
        let mut next = || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        let edges = [
            0i64,
            1,
            -1,
            RING_INPUT_BOUND - 1,
            -(RING_INPUT_BOUND - 1),
            12288,
            12289,
            -12289,
        ];
        for q in [2i64, 3, 7681, 12289, 8_380_417, RING_MAX_MODULUS - 1] {
            let md = Modulus::new(q);
            for &x in edges.iter() {
                assert_eq!(md.reduce(x), x.rem_euclid(q), "{x} mod {q}");
            }
            for _ in 0..200_000 {
                let r = next();
                let x =
                    ((r >> (r % 62)) as i64 % RING_INPUT_BOUND) * if r & 1 == 0 { 1 } else { -1 };
                assert_eq!(md.reduce(x), x.rem_euclid(q), "{x} mod {q}");
            }
        }
    }

    #[test]
    #[should_panic(expected = "outside [2, 2^31)")]
    fn oversized_modulus_is_refused() {
        let _ = Modulus::new(RING_MAX_MODULUS);
    }
}
