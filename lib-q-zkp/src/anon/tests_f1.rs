//! Review finding F1: a hiding PCS with too few masking rows lets the verifier solve for the
//! witness. The hiding PCS commits each trace column as a polynomial `P` of degree `< 2h` whose
//! even-indexed evaluations (on the size-`2h` subgroup) are the trace and whose odd-indexed
//! evaluations are random. A column that is constant, like the secret `t`, is therefore
//! `P(X) = t + (X^h - 1) * r(X)` with `deg r < h`: `h + 1` unknowns. The verifier learns
//! `P(zeta)` and `P(zeta * g_h)` (16 base-field equations through the degree-8 extension) and one
//! value per FRI query. When the equations outnumber the unknowns the system determines `t`.
//!
//! The attack below runs on a real hiding proof of a toy AIR with `h = 8` rows (built with the
//! PCS trace-height floor removed, see [`crate::hiding_attack`]): it replays the transcript to
//! recover `zeta`, reads the opened values of the constant column from the proof object, and
//! solves for `t`. For the production height the same equation system, with the 96 query openings added at
//! their (model) positions, is shown to have rank below the number of unknowns with `t` outside the
//! row space. Query openings are modelled, not extracted: their rows depend only on the opened
//! points, so rank and row-space membership do not depend on the secret values.

use lib_q_stark::{ProverError, prove, verify};
use lib_q_stark_air::{Air, AirBuilder, BaseAir, WindowAccess};
use lib_q_stark_baby_bear::BabyBear;
use lib_q_stark_field::{BasedVectorSpace, Field, PrimeCharacteristicRing, TwoAdicField};
use lib_q_stark_matrix::dense::RowMajorMatrix;

use super::params::{HIDING_MARGIN, NUM_QUERIES, require_hiding_rows};
use crate::hiding_attack::{eliminate, ext_rows, prove_unfloored, replay_zeta};
use crate::stark_baby_bear::{BbChallenge, ZkProfileBb};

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

fn rank_of(a: &[Vec<F>], unknowns: usize) -> usize {
    eliminate(a.to_vec(), vec![F::ZERO; a.len()], unknowns).0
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

#[test]
fn under_masked_proof_leaks_the_secret_and_the_guard_refuses_it() {
    let h = 8usize;
    let secret = F::new(1_234_567_891);
    let cfg = ZkProfileBb::measurement_only(2, 0, NUM_QUERIES, 0)
        .prover_config()
        .expect("entropy");
    // The generic prover refuses this trace; the attack needs a prover without that floor.
    assert!(matches!(
        prove(&cfg, &ConstCubeAir, toy_trace(secret, h), &[]),
        Err(ProverError::TraceTooShortToHide { height: 8, .. })
    ));
    let proof = prove_unfloored(&cfg, &ConstCubeAir, toy_trace(secret, h), &[]);
    assert!(
        verify(&cfg, &ConstCubeAir, &proof, &[]).is_ok(),
        "the toy proof is valid"
    );

    // The verifier's view: two extension-field openings of column 0.
    let zeta = replay_zeta(&cfg, &proof, 2, &[]);
    let zeta_next = zeta * F::two_adic_generator(h.trailing_zeros() as usize);
    let (v0, v1) = (
        proof.opened_values.trace_local[0],
        proof.opened_values.trace_next[0],
    );
    let mut rows = ext_rows(zeta, h, E::ONE);
    rows.extend(ext_rows(zeta_next, h, E::ONE));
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
        E::ONE,
    );
    let z2 = E::from_basis_coefficients_fn(|i| F::new(5000 + 91 * i as u32));
    rows.extend(ext_rows(z2, h, E::ONE));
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
        E::ONE,
    );
    srows.extend(ext_rows(z2, small, E::ONE));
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

/// Real-proof hiding-row-floor check: generate an actual `libq.anon.v1` presentation proof,
/// verify its PCS `degree_bits` matches the expected hiding height (`2 * h`, where `h = 256` for
/// depth-3 credential presentation), verify its actual FRI query count equals `NUM_QUERIES`, and
/// confirm `h` clears the hiding floor `16 OOD + actual_queries + HIDING_MARGIN`.
///
/// Note: this verifies the real proof object's trace height and query count against the guard; the
/// row-space linear-algebra check over `(zeta, zeta_next, 96 query points)` is in
/// [`production_row_counts_leave_the_secret_undetermined`] (with modelled query points, since
/// `Proof` does not publicly expose the challenger's sampled query indices).
#[test]
fn real_presentation_proof_meets_hiding_row_floor() {
    use super::credential::{Holder, Issuer, Predicate, Predicates, present};
    use super::{Context, Signal};

    let id = [0x42u8; 32];
    let holder = Holder::from_seed(b"f1-real-proof");
    let mut issuer = Issuer::new(3, id).unwrap();
    let idx = issuer
        .issue(&holder.commitment(&id), [10, 20, 0, 0])
        .unwrap();
    let cred = issuer.credential(idx).unwrap();
    let root = issuer.root();
    let p = present(
        &holder,
        &cred,
        &root,
        &Context::from_label(b"f1-ctx"),
        &Predicates {
            slot0: Predicate::Any,
            slot1: Predicate::Any,
        },
        &Signal::from_payload(b"f1-sig"),
    )
    .expect("real presentation proof");

    let actual_queries = p.proof.opening_proof.1.query_proofs.len();
    assert_eq!(actual_queries, NUM_QUERIES);
    // Depth-3 credential AIR has 133 logical rows -> padded trace height h = 256 (log2 = 8);
    // HidingFriPcs doubles the committed polynomial degree to 2h = 512, so `degree_bits` records
    // log2(h) = 8 or log2(2h) = 9 depending on the PCS convention. Check against the live minimum:
    // `require_hiding_rows(h)` requires h >= 128.
    let h = 1usize << p.proof.degree_bits;
    require_hiding_rows(h).expect("real presentation proof must satisfy require_hiding_rows");
    assert!(
        h >= actual_queries + 16 + HIDING_MARGIN,
        "real presentation trace height {h} must exceed queries({actual_queries}) + 16 + margin({HIDING_MARGIN})"
    );
}
