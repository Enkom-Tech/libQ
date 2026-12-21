//! One-Poseidon2-round-per-row schedule over BabyBear, shared by the narrow-trace AIRs.
//!
//! A permutation occupies [`ROWS_PER_PERM`] = 22 rows. Row `phase` holds the state *before*
//! round `phase` (already passed through the initial external linear layer); rows 0..=20 each
//! carry one round (4 full, 13 partial, 4 full) and row 21 holds the permutation output. The
//! phase is a one-hot ring of 22 trace columns.
//!
//! This module only holds the per-row round machinery: the constraints that tie row `phase` to
//! row `phase + 1` and the value-level row states. What happens at the permutation boundary
//! (which block is absorbed, which register captures the output) is AIR-specific and stays in
//! the AIR that uses the schedule (`narrow_membership_baby_bear`, `narrow_credential_baby_bear`).
//!
//! RED / research. Nothing here is a soundness claim; the Poseidon2 round-count obligations of
//! the membership crate docs apply unchanged.

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;

use lib_q_poseidon::poseidon2_baby_bear::{
    PARTIAL_ROUNDS, RC_EXTERNAL_FINAL, RC_EXTERNAL_INITIAL, RC_INTERNAL, WIDTH, internal_diag,
};
use lib_q_stark_air::AirBuilder;
use lib_q_stark_baby_bear::BabyBear;
use lib_q_stark_field::PrimeCharacteristicRing;

use crate::air::poseidon2_gadget::external_linear_expr;

/// Rows per permutation.
pub const ROWS_PER_PERM: usize = 22;

#[inline]
pub(crate) fn pow7<E: PrimeCharacteristicRing + Clone>(x: E) -> E {
    let x2 = x.clone() * x.clone();
    let x4 = x2.clone() * x2.clone();
    x4 * x2 * x
}

/// The phase ring rotates by one position every row (22 transition constraints, degree 1).
pub(crate) fn ring_rotation_constraints<AB: AirBuilder<F = BabyBear>>(
    ring: &[AB::Expr],
    nring: &[AB::Expr],
) -> Vec<AB::Expr> {
    (0..ROWS_PER_PERM)
        .map(|k| nring[(k + 1) % ROWS_PER_PERM].clone() - ring[k].clone())
        .collect()
}

/// Within-permutation round constraints (phase 0..=20 -> next), gated by the phase ring.
/// Returns [`WIDTH`] transition constraints of degree 8 (gate × x⁷).
pub(crate) fn round_transition_constraints<AB: AirBuilder<F = BabyBear>>(
    ring: &[AB::Expr],
    st: &[AB::Expr],
    nst: &[AB::Expr],
) -> Vec<AB::Expr> {
    let cst = |x: BabyBear| -> AB::Expr { AB::Expr::from(x) };
    let zero = AB::Expr::ZERO;
    let mut cs: Vec<AB::Expr> = Vec::with_capacity(WIDTH);
    let mut full_gate = zero.clone();
    let mut part_gate = zero.clone();
    let mut rc_full: Vec<AB::Expr> = vec![zero.clone(); WIDTH];
    let mut rc_part = zero.clone();
    for k in 0..4 {
        full_gate = full_gate + ring[k].clone();
        full_gate = full_gate + ring[17 + k].clone();
        for i in 0..WIDTH {
            rc_full[i] = rc_full[i].clone()
                + ring[k].clone() * cst(RC_EXTERNAL_INITIAL[k][i])
                + ring[17 + k].clone() * cst(RC_EXTERNAL_FINAL[k][i]);
        }
    }
    for k in 0..PARTIAL_ROUNDS {
        part_gate = part_gate + ring[4 + k].clone();
        rc_part = rc_part + ring[4 + k].clone() * cst(RC_INTERNAL[k]);
    }
    // Full round: next = M_E(sbox(state + rc)).
    let v: Vec<AB::Expr> = (0..WIDTH)
        .map(|i| pow7(st[i].clone() + rc_full[i].clone()))
        .collect();
    let full_next = external_linear_expr(&v);
    // Partial round: sbox on lane 0 only, then M_I = diag + all-ones.
    let w0 = pow7(st[0].clone() + rc_part);
    let mut sum = w0.clone();
    for i in 1..WIDTH {
        sum = sum + st[i].clone();
    }
    let diag = internal_diag();
    for i in 0..WIDTH {
        let wi = if i == 0 { w0.clone() } else { st[i].clone() };
        let part_next = cst(diag[i]) * wi + sum.clone();
        cs.push(
            full_gate.clone() * (nst[i].clone() - full_next[i].clone())
                + part_gate.clone() * (nst[i].clone() - part_next),
        );
    }
    cs
}

// ============================= value level =============================

fn pow7_v(x: BabyBear) -> BabyBear {
    let x2 = x * x;
    let x4 = x2 * x2;
    x4 * x2 * x
}

/// The external linear layer `M_E` at value level.
pub(crate) fn me_v(s: [BabyBear; WIDTH]) -> [BabyBear; WIDTH] {
    let v = external_linear_expr::<BabyBear>(&s);
    core::array::from_fn(|i| v[i])
}

/// The 22 row-states of one permutation whose (pre-mix) input is `input`.
pub(crate) fn perm_states(input: [BabyBear; WIDTH]) -> [[BabyBear; WIDTH]; ROWS_PER_PERM] {
    let diag = internal_diag();
    let mut rows = [[BabyBear::ZERO; WIDTH]; ROWS_PER_PERM];
    let mut s = me_v(input);
    rows[0] = s;
    for p in 0..ROWS_PER_PERM - 1 {
        if !(4..17).contains(&p) {
            let rc = if p < 4 {
                &RC_EXTERNAL_INITIAL[p]
            } else {
                &RC_EXTERNAL_FINAL[p - 17]
            };
            let v: [BabyBear; WIDTH] = core::array::from_fn(|i| pow7_v(s[i] + rc[i]));
            s = me_v(v);
        } else {
            let w0 = pow7_v(s[0] + RC_INTERNAL[p - 4]);
            let mut sum = w0;
            for x in s.iter().skip(1) {
                sum = sum + *x;
            }
            let mut ns = [BabyBear::ZERO; WIDTH];
            ns[0] = diag[0] * w0 + sum;
            for i in 1..WIDTH {
                ns[i] = diag[i] * s[i] + sum;
            }
            s = ns;
        }
        rows[p + 1] = s;
    }
    rows
}

/// Permutation output (row 21 of [`perm_states`]).
pub(crate) fn perm_output(input: [BabyBear; WIDTH]) -> [BabyBear; WIDTH] {
    perm_states(input)[ROWS_PER_PERM - 1]
}

#[cfg(test)]
mod tests {
    use lib_q_poseidon::poseidon2_baby_bear::permute;

    use super::*;

    #[test]
    fn perm_output_matches_reference_permutation() {
        let mut x: u32 = 7;
        for _ in 0..8 {
            let input: [BabyBear; WIDTH] = core::array::from_fn(|_| {
                x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                BabyBear::new(x % 2_013_265_921)
            });
            assert_eq!(perm_output(input), permute(input));
        }
    }
}
