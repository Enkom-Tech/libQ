//! Review finding F1: a hiding PCS with too few masking rows lets the verifier solve for the
//! witness. The hiding PCS commits each trace column as a polynomial `P` of degree `< 2h` whose
//! even-indexed evaluations (on the size-`2h` subgroup) are the trace and whose odd-indexed
//! evaluations are random. A column that is constant, like the secret `t`, is therefore
//! `P(X) = t + (X^h - 1) * r(X)` with `deg r < h`: `h + 1` unknowns. The verifier learns
//! `P(zeta)` and `P(zeta * g_h)` (16 base-field equations through the degree-8 extension) and one
//! value per FRI query. When the equations outnumber the unknowns the system determines `t`.
//!
//! The attack below runs on a real hiding proof of a toy AIR with `h = 8` rows (built through the
//! test-only seeded config, bypassing `require_hiding_rows`): it replays the transcript to recover
//! `zeta`, reads the opened values of the constant column from the proof object, and solves for
//! `t`. For the production height the same equation system, with the 96 query openings added at
//! their (model) positions, is shown to have rank below the number of unknowns with `t` outside the
//! row space. Query openings are modelled, not extracted: their rows depend only on the opened
//! points, so rank and row-space membership do not depend on the secret values.

use lib_q_stark::{StarkGenericConfig, prove, verify};
use lib_q_stark_air::{Air, AirBuilder, BaseAir, WindowAccess};
use lib_q_stark_baby_bear::BabyBear;
use lib_q_stark_challenger::{CanObserve, FieldChallenger};
use lib_q_stark_field::{BasedVectorSpace, Field, PrimeCharacteristicRing, TwoAdicField};
use lib_q_stark_matrix::dense::RowMajorMatrix;

use super::params::{HIDING_MARGIN, NUM_QUERIES, require_hiding_rows};
use crate::stark_baby_bear::{BbChallenge, ZkBbConfig, zk_config_bb};

type F = BabyBear;
type E = BbChallenge;

/// Column 0 is the constant secret `t`; column 1 is `a' = a^3 + t` (a degree-3 constraint, so the
/// quotient splits into several chunks as the hiding PCS requires).
struct ConstCubeAir;

impl<X: Field> BaseAir<X> for ConstCubeAir {
    fn width(&self) -> usize {
        2
    }
}

impl<AB: AirBuilder<F = BabyBear>> Air<AB> for ConstCubeAir {
    fn eval(&self, b: &mut AB) {
        let (l, n): (Vec<AB::Expr>, Vec<AB::Expr>) = {
            let main = b.main();
            let to_e = |v: &AB::Var| -> AB::Expr { (*v).into() };
            (
                main.current_slice().iter().map(to_e).collect(),
                main.next_slice().iter().map(to_e).collect(),
            )
        };
        let mut t = b.when_transition();
        t.assert_zero(n[0].clone() - l[0].clone());
        t.assert_zero(n[1].clone() - (l[1].clone() * l[1].clone() * l[1].clone() + l[0].clone()));
    }
}

fn toy_trace(t: F, h: usize) -> RowMajorMatrix<F> {
    let mut cells = Vec::with_capacity(2 * h);
    let mut a = F::new(7);
    for _ in 0..h {
        cells.push(t);
        cells.push(a);
        a = a * a * a + t;
    }
    RowMajorMatrix::new(cells, 2)
}

/// `rows` over the base field; returns `(rank, solution)` where `solution` is the unique solution
/// when the rank equals the number of unknowns and the system is consistent.
fn eliminate(mut a: Vec<Vec<F>>, mut rhs: Vec<F>, unknowns: usize) -> (usize, Option<Vec<F>>) {
    let mut rank = 0;
    for col in 0..unknowns {
        let Some(p) = (rank..a.len()).find(|&r| a[r][col] != F::ZERO) else {
            continue;
        };
        a.swap(rank, p);
        rhs.swap(rank, p);
        let inv = a[rank][col].inverse();
        for x in a[rank].iter_mut() {
            *x *= inv;
        }
        rhs[rank] *= inv;
        for r in 0..a.len() {
            if r != rank && a[r][col] != F::ZERO {
                let f = a[r][col];
                let (pivot_row, pivot_rhs) = (a[rank].clone(), rhs[rank]);
                for (x, y) in a[r].iter_mut().zip(&pivot_row) {
                    *x -= f * *y;
                }
                rhs[r] -= f * pivot_rhs;
            }
        }
        rank += 1;
    }
    let consistent = (rank..a.len()).all(|r| rhs[r] == F::ZERO);
    let sol = (rank == unknowns && consistent).then(|| rhs[..unknowns].to_vec());
    (rank, sol)
}

fn rank_of(a: &[Vec<F>], unknowns: usize) -> usize {
    eliminate(a.to_vec(), vec![F::ZERO; a.len()], unknowns).0
}

/// Unknown vector `(t, r_0, .., r_{h-1})`; the equation of one extension point `z` is
/// `t + (z^h - 1) * sum_k r_k z^k = P(z)`, split into the 8 base coordinates.
fn ext_rows(z: E, h: usize) -> Vec<Vec<F>> {
    let zh = z.exp_u64(h as u64) - E::ONE;
    let mut cols: Vec<E> = vec![E::ONE];
    let mut zk = E::ONE;
    for _ in 0..h {
        cols.push(zh * zk);
        zk *= z;
    }
    (0..8)
        .map(|m| {
            cols.iter()
                .map(|c| c.as_basis_coefficients_slice()[m])
                .collect()
        })
        .collect()
}

/// One row per base-field query point `x` of the LDE domain: `t + (x^h - 1) sum_k r_k x^k`.
fn query_row(x: F, h: usize) -> Vec<F> {
    let xh = x.exp_u64(h as u64) - F::ONE;
    let mut row = vec![F::ONE];
    let mut xk = F::ONE;
    for _ in 0..h {
        row.push(xh * xk);
        xk *= x;
    }
    row
}

/// Replay the verifier's transcript up to the out-of-domain point.
fn replay_zeta(cfg: &ZkBbConfig, proof: &lib_q_stark::Proof<ZkBbConfig>, width: usize) -> E {
    let mut ch = cfg.initialise_challenger();
    ch.observe(F::from_usize(proof.degree_bits));
    ch.observe(F::from_usize(proof.degree_bits - cfg.is_zk()));
    ch.observe(F::from_usize(0));
    ch.observe(F::from_usize(width));
    ch.observe(proof.commitments.trace.clone());
    let _alpha: E = ch.sample_algebra_element();
    ch.observe(proof.commitments.quotient_chunks.clone());
    if let Some(r) = proof.commitments.random.clone() {
        ch.observe(r);
    }
    ch.sample_algebra_element()
}

#[test]
fn under_masked_proof_leaks_the_secret_and_the_guard_refuses_it() {
    let h = 8usize;
    let secret = F::new(1_234_567_891);
    let cfg = zk_config_bb(2, NUM_QUERIES, 0, [11u8; 32], [12u8; 32]);
    let proof = prove(&cfg, &ConstCubeAir, toy_trace(secret, h), &[]).expect("prove");
    assert!(
        verify(&cfg, &ConstCubeAir, &proof, &[]).is_ok(),
        "the toy proof is valid"
    );

    // The verifier's view: two extension-field openings of column 0.
    let zeta = replay_zeta(&cfg, &proof, 2);
    let zeta_next = zeta * F::two_adic_generator(h.trailing_zeros() as usize);
    let (v0, v1) = (
        proof.opened_values.trace_local[0],
        proof.opened_values.trace_next[0],
    );
    let mut rows = ext_rows(zeta, h);
    rows.extend(ext_rows(zeta_next, h));
    let mut rhs: Vec<F> = v0.as_basis_coefficients_slice().to_vec();
    rhs.extend_from_slice(v1.as_basis_coefficients_slice());
    let (rank, sol) = eliminate(rows, rhs, h + 1);
    assert_eq!(rank, h + 1, "16 equations determine the 9 unknowns");
    let recovered = sol.expect("consistent system")[0];
    assert_eq!(
        recovered, secret,
        "attack on the unguarded configuration recovers t"
    );

    // The production prover refuses this configuration before any proof is made.
    assert!(require_hiding_rows(h).is_err());
}

#[test]
fn production_row_counts_leave_the_secret_undetermined() {
    // Equations the verifier gets per constant column: 2 OOD extension points (16) plus one per
    // FRI query. Unknowns: h + 1. The guard's floor is queries + 2*8 + margin rows.
    let floor = NUM_QUERIES + 16 + HIDING_MARGIN;
    assert!(require_hiding_rows(floor).is_ok());
    assert!(require_hiding_rows(floor - 1).is_err());
    let h = floor; // 128, the smallest height the production provers accept
    let mut rows = ext_rows(
        E::from_basis_coefficients_fn(|i| F::new(1000 + 37 * i as u32)),
        h,
    );
    let z2 = E::from_basis_coefficients_fn(|i| F::new(5000 + 91 * i as u32));
    rows.extend(ext_rows(z2, h));
    // 96 distinct query points of the LDE coset (size 2h * 2^4), off the trace subgroup.
    let log_lde = (2 * h).trailing_zeros() as usize + super::params::LOG_BLOWUP;
    let g = F::two_adic_generator(log_lde);
    for j in 0..NUM_QUERIES {
        let idx = 3 + 41 * j; // distinct, odd, below the LDE size
        rows.push(query_row(F::new(31) * g.exp_u64(idx as u64), h));
    }
    assert_eq!(rows.len(), 16 + NUM_QUERIES);
    let unknowns = h + 1;
    let rank = rank_of(&rows, unknowns);
    assert!(
        rank <= rows.len() && rank < unknowns,
        "rank {rank} must be below {unknowns}"
    );
    // `t` alone is not in the row space: adding the unit vector for `t` raises the rank, so no
    // linear combination of the verifier's equations isolates it.
    let mut with_t = rows.clone();
    let mut e_t = vec![F::ZERO; unknowns];
    e_t[0] = F::ONE;
    with_t.push(e_t);
    assert_eq!(
        rank_of(&with_t, unknowns),
        rank + 1,
        "t is outside the row space"
    );

    // Control: the same model at h = 8 with the same equations does contain `t` in the row space.
    let small = 8usize;
    let mut srows = ext_rows(
        E::from_basis_coefficients_fn(|i| F::new(1000 + 37 * i as u32)),
        small,
    );
    srows.extend(ext_rows(z2, small));
    let srank = rank_of(&srows, small + 1);
    let mut e_small = vec![F::ZERO; small + 1];
    e_small[0] = F::ONE;
    srows.push(e_small);
    assert_eq!(
        rank_of(&srows, small + 1),
        srank,
        "at h = 8 the row space contains t"
    );
}
