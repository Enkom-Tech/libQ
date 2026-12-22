//! Poseidon AIR Gadget - Reusable constraint system for Poseidon hash
//!
//! This module provides a reusable AIR gadget for constraining Poseidon hash
//! computations in zero-knowledge proofs. It implements full soundness by
//! constraining all intermediate round states.
//!
//! # Trace Layout
//!
//! One permutation uses `(full_rounds + partial_rounds) * state_width * 3` intermediate columns
//! (the ARC, S-box and MDS state of every round).
//!
//! # Constraints
//!
//! For each round:
//! ```text
//! 1. AddRoundConstants: state[i] + rc[r][i] = intermediate_after_arc[i]
//! 2. S-box: intermediate_after_arc[i]^5 = intermediate_after_sbox[i] (full rounds)
//!    or state[0]^5 = intermediate_after_sbox[0] (partial rounds)
//! 3. MDS: sum(mds[i][j] * intermediate_after_sbox[j]) = next_state[i]
//! ```

extern crate alloc;

use alloc::vec::Vec;

use lib_q_poseidon::{PoseidonField, PoseidonParams};
use lib_q_stark_air::{AirBuilder, WindowAccess};
use lib_q_stark_field::{BasedVectorSpace, Field};
use lib_q_stark_mersenne31::Mersenne31;

use super::{AirError, poseidon_to_field};

/// Round parameters shared across full and partial round constraints (read-only).
struct PoseidonRoundParams<'a> {
    round_constants: &'a [PoseidonField],
    mds: &'a [Vec<PoseidonField>],
    n: usize,
}

/// Reusable Poseidon AIR gadget for constraining hash computations
///
/// This gadget can be embedded in other AIRs to provide full soundness
/// for Poseidon hash operations. It constrains all intermediate states
/// of the Poseidon permutation.
#[derive(Debug, Clone)]
pub struct PoseidonGadget {
    /// Permutation parameters (width, round counts, constants).
    params: PoseidonParams,
}

impl PoseidonGadget {
    /// Create a PoseidonGadget with explicit parameters (e.g. `Poseidon256::params()`
    /// for capacity-5, wide-digest hashing). The constraint logic is width-generic over
    /// `params.state_width` / round counts.
    ///
    /// WIDE-DIGEST NOTE: a sponge's collision resistance is bounded by its capacity, not
    /// just its output width. Over `Complex<Mersenne31>` (~62-bit elements), Poseidon-128
    /// (capacity 3) caps at ~93-bit collision resistance regardless of output truncation;
    /// reaching ≥128-bit (unlinkable-membership-v0 §9) requires Poseidon-256 (capacity 5 → ~155-bit). Round
    /// counts over GF(p²) remain unverified — see the crate freeze gate.
    pub fn with_params(params: PoseidonParams) -> Self {
        Self { params }
    }

    /// Number of intermediate columns this gadget consumes for ONE permutation, for the
    /// configured parameter set: `(full_rounds + partial_rounds) * (state_width * 3)`.
    /// Poseidon-256 (width 7, 8 + 60 rounds) → 1428.
    pub fn columns_per_hash(&self) -> usize {
        (self.params.full_rounds + self.params.partial_rounds) * (self.params.state_width * 3)
    }

    /// Get the Poseidon parameters
    pub fn params(&self) -> &PoseidonParams {
        &self.params
    }

    /// Constrain one permutation of `initial_state` (exactly `state_width` elements) and bind the
    /// first `outputs.len()` elements of the final state to `outputs`. Reaching ≥128-bit
    /// collision resistance over `Complex<Mersenne31>` needs capacity ≥ 5 (i.e.
    /// `Poseidon256::params()`) AND a multi-element output (≥5 elements). `outputs.len()` must
    /// not exceed the state width.
    pub fn constrain_full_state_wide<AB: AirBuilder>(
        &self,
        builder: &mut AB,
        initial_state: &[AB::Expr],
        outputs: &[AB::Expr],
        intermediate_start_col: usize,
    ) -> Result<(), AirError>
    where
        AB::F: Field + BasedVectorSpace<Mersenne31>,
    {
        if outputs.len() > self.params.state_width {
            return Err(AirError::InvalidDimensions {
                reason: alloc::format!(
                    "wide output has {} elements, exceeds state width {}",
                    outputs.len(),
                    self.params.state_width
                ),
            });
        }
        let state = self.constrain_rounds(builder, initial_state, intermediate_start_col)?;
        for (i, out) in outputs.iter().enumerate() {
            builder.assert_eq(state[i].clone(), out.clone());
        }
        Ok(())
    }

    /// Constrain every round of one Poseidon permutation and RETURN the final-state
    /// expressions (all `state_width` of them), without binding any output.
    ///
    /// Used by multi-row sponge AIRs (M2 wide Merkle / nullifier) that need the FULL output
    /// state — not just `state[0]` — to carry the capacity into the next permutation row.
    /// `initial_state` must have exactly `self.params.state_width` elements;
    /// `intermediate_start_col` is the first trace column holding this permutation's
    /// intermediate round values ([`Self::columns_per_hash`] columns are consumed).
    pub fn constrain_permutation<AB: AirBuilder>(
        &self,
        builder: &mut AB,
        initial_state: &[AB::Expr],
        intermediate_start_col: usize,
    ) -> Result<Vec<AB::Expr>, AirError>
    where
        AB::F: Field + BasedVectorSpace<Mersenne31>,
    {
        self.constrain_rounds(builder, initial_state, intermediate_start_col)
    }

    /// Constrain every round of one permutation and return the final state expressions.
    /// Shared by [`Self::constrain_permutation`] and [`Self::constrain_full_state_wide`];
    /// width-generic over `self.params`.
    fn constrain_rounds<AB: AirBuilder>(
        &self,
        builder: &mut AB,
        initial_state: &[AB::Expr],
        intermediate_start_col: usize,
    ) -> Result<Vec<AB::Expr>, AirError>
    where
        AB::F: Field + BasedVectorSpace<Mersenne31>,
    {
        let main = builder.main();
        let local = main.current_slice();

        let full_rounds = self.params.full_rounds;
        let partial_rounds = self.params.partial_rounds;
        let full_rounds_half = full_rounds / 2;
        let n = self.params.state_width;
        if initial_state.len() != n {
            return Err(AirError::InvalidDimensions {
                reason: alloc::format!(
                    "initial_state must have {} elements, got {}",
                    n,
                    initial_state.len()
                ),
            });
        }
        let mds = &self.params.mds_matrix;
        let round_constants = &self.params.round_constants;

        let mut state: Vec<AB::Expr> = initial_state.to_vec();
        let mut round_const_idx = 0;
        let mut intermediate_col = intermediate_start_col;
        let round_params = PoseidonRoundParams {
            round_constants,
            mds,
            n,
        };

        for _ in 0..full_rounds_half {
            state = self.constrain_full_round(
                builder,
                &state,
                &round_params,
                &mut round_const_idx,
                local,
                &mut intermediate_col,
            )?;
        }
        for _ in 0..partial_rounds {
            state = self.constrain_partial_round(
                builder,
                &state,
                &round_params,
                &mut round_const_idx,
                local,
                &mut intermediate_col,
            )?;
        }
        for _ in 0..full_rounds_half {
            state = self.constrain_full_round(
                builder,
                &state,
                &round_params,
                &mut round_const_idx,
                local,
                &mut intermediate_col,
            )?;
        }

        Ok(state)
    }

    fn constrain_full_round<AB: AirBuilder>(
        &self,
        builder: &mut AB,
        state: &[AB::Expr],
        params: &PoseidonRoundParams<'_>,
        round_const_idx: &mut usize,
        local: &[AB::Var],
        intermediate_col: &mut usize,
    ) -> Result<Vec<AB::Expr>, AirError>
    where
        AB::F: Field + BasedVectorSpace<Mersenne31>,
    {
        use lib_q_stark_field::PrimeCharacteristicRing;
        let zero = AB::Expr::from(<AB::F as PrimeCharacteristicRing>::ZERO);
        let n = params.n;

        for i in 0..n {
            let rc_field =
                poseidon_to_field::<AB::F>(&params.round_constants[*round_const_idx + i]);
            let expected = state[i].clone() + AB::Expr::from(rc_field);
            builder.assert_eq(local[*intermediate_col + i].into(), expected);
        }
        *round_const_idx += n;
        *intermediate_col += n;

        for i in 0..n {
            let arc_val = local[*intermediate_col - n + i];
            let arc_sq = arc_val * arc_val;
            let arc_quad = arc_sq.clone() * arc_sq.clone();
            let expected_sbox = arc_quad * arc_val;
            builder.assert_eq(local[*intermediate_col + i].into(), expected_sbox);
        }
        *intermediate_col += n;

        let mut next_state: Vec<AB::Expr> = (0..n).map(|_| zero.clone()).collect();
        for i in 0..n {
            for j in 0..n {
                let sbox_val = local[*intermediate_col - n + j];
                let mds_field = poseidon_to_field::<AB::F>(&params.mds[i][j]);
                next_state[i] = next_state[i].clone() + AB::Expr::from(mds_field) * sbox_val;
            }
            builder.assert_eq(local[*intermediate_col + i].into(), next_state[i].clone());
        }
        *intermediate_col += n;

        Ok(next_state)
    }

    fn constrain_partial_round<AB: AirBuilder>(
        &self,
        builder: &mut AB,
        state: &[AB::Expr],
        params: &PoseidonRoundParams<'_>,
        round_const_idx: &mut usize,
        local: &[AB::Var],
        intermediate_col: &mut usize,
    ) -> Result<Vec<AB::Expr>, AirError>
    where
        AB::F: Field + BasedVectorSpace<Mersenne31>,
    {
        use lib_q_stark_field::PrimeCharacteristicRing;
        let zero = AB::Expr::from(<AB::F as PrimeCharacteristicRing>::ZERO);
        let n = params.n;

        for i in 0..n {
            let rc_field =
                poseidon_to_field::<AB::F>(&params.round_constants[*round_const_idx + i]);
            let expected = state[i].clone() + AB::Expr::from(rc_field);
            builder.assert_eq(local[*intermediate_col + i].into(), expected);
        }
        *round_const_idx += n;
        *intermediate_col += n;

        let arc_val_0 = local[*intermediate_col - n];
        let arc_sq_0 = arc_val_0 * arc_val_0;
        let arc_quad_0 = arc_sq_0.clone() * arc_sq_0.clone();
        let expected_sbox_0 = arc_quad_0 * arc_val_0;
        builder.assert_eq(local[*intermediate_col].into(), expected_sbox_0);
        for i in 1..n {
            builder.assert_eq(
                local[*intermediate_col + i].into(),
                local[*intermediate_col - n + i].into(),
            );
        }
        *intermediate_col += n;

        let mut next_state: Vec<AB::Expr> = (0..n).map(|_| zero.clone()).collect();
        for i in 0..n {
            for j in 0..n {
                let sbox_val = local[*intermediate_col - n + j];
                let mds_field = poseidon_to_field::<AB::F>(&params.mds[i][j]);
                next_state[i] = next_state[i].clone() + AB::Expr::from(mds_field) * sbox_val;
            }
            builder.assert_eq(local[*intermediate_col + i].into(), next_state[i].clone());
        }
        *intermediate_col += n;

        Ok(next_state)
    }
}
