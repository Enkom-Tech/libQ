//! The verifier's side of review finding F1, shared by the tests that guard against it: replay the
//! transcript of a hiding BabyBear proof and solve the linear system its openings give.
//!
//! The hiding PCS commits a trace column as `P(X) = I(X) + (X^h - 1) * r(X)`, where `I`
//! interpolates the `h` trace rows and `r` (degree `< h`) is random. For a column holding one secret
//! `t` in a known pattern, `I = t * B` for a known `B`, leaving `h + 1` unknowns `(t, r)`.
//!
//! The attack needs an under-masked proof, which `lib_q_stark::prove` refuses to make.
//! [`prove_unfloored`] makes one anyway, with the same hiding PCS behind a floor of zero, so the
//! tests can show both that such a proof leaks and that the verifiers refuse it.

use lib_q_stark::{DebugConstraintBuilder, Proof, ProverConstraintFolder, StarkConfig};
use lib_q_stark::{StarkGenericConfig, SymbolicAirBuilder, prove};
use lib_q_stark_air::Air;
use lib_q_stark_baby_bear::BabyBear;
use lib_q_stark_challenger::{CanObserve, FieldChallenger};
use lib_q_stark_commit::{OpenedValues, Pcs};
use lib_q_stark_field::{BasedVectorSpace, Field, PrimeCharacteristicRing};
use lib_q_stark_matrix::dense::RowMajorMatrix;

use crate::stark_baby_bear::{BbChallenge, BbChallenger, ZkBbConfig, ZkBbPcs};

type F = BabyBear;
type E = BbChallenge;

type Inner = ZkBbPcs;
type Domain = <Inner as Pcs<E, BbChallenger>>::Domain;
type Commitment = <Inner as Pcs<E, BbChallenger>>::Commitment;
type ProverData = <Inner as Pcs<E, BbChallenger>>::ProverData;

/// The hiding PCS with its trace-height floor removed. Everything else is delegated.
pub(crate) struct Unfloored(Inner);

impl Pcs<E, BbChallenger> for Unfloored {
    type Domain = Domain;
    type Commitment = Commitment;
    type ProverData = ProverData;
    type EvaluationsOnDomain<'a> = <Inner as Pcs<E, BbChallenger>>::EvaluationsOnDomain<'a>;
    type Proof = <Inner as Pcs<E, BbChallenger>>::Proof;
    type Error = <Inner as Pcs<E, BbChallenger>>::Error;

    const ZK: bool = <Inner as Pcs<E, BbChallenger>>::ZK;

    fn min_hiding_trace_height(&self) -> usize {
        0
    }

    fn natural_domain_for_degree(&self, degree: usize) -> Domain {
        <Inner as Pcs<E, BbChallenger>>::natural_domain_for_degree(&self.0, degree)
    }

    fn try_natural_domain_for_degree(&self, degree: usize) -> Option<Domain> {
        <Inner as Pcs<E, BbChallenger>>::try_natural_domain_for_degree(&self.0, degree)
    }

    fn commit(
        &self,
        evaluations: impl IntoIterator<Item = (Domain, RowMajorMatrix<F>)>,
    ) -> (Commitment, ProverData) {
        <Inner as Pcs<E, BbChallenger>>::commit(&self.0, evaluations)
    }

    fn commit_quotient(
        &self,
        quotient_domain: Domain,
        quotient_evaluations: RowMajorMatrix<F>,
        num_chunks: usize,
    ) -> (Commitment, ProverData) {
        <Inner as Pcs<E, BbChallenger>>::commit_quotient(
            &self.0,
            quotient_domain,
            quotient_evaluations,
            num_chunks,
        )
    }

    fn get_quotient_ldes(
        &self,
        evaluations: impl IntoIterator<Item = (Domain, RowMajorMatrix<F>)>,
        num_chunks: usize,
    ) -> Vec<RowMajorMatrix<F>> {
        <Inner as Pcs<E, BbChallenger>>::get_quotient_ldes(&self.0, evaluations, num_chunks)
    }

    fn commit_ldes(&self, ldes: Vec<RowMajorMatrix<F>>) -> (Commitment, ProverData) {
        <Inner as Pcs<E, BbChallenger>>::commit_ldes(&self.0, ldes)
    }

    fn get_evaluations_on_domain<'a>(
        &self,
        prover_data: &'a ProverData,
        idx: usize,
        domain: Domain,
    ) -> Self::EvaluationsOnDomain<'a> {
        <Inner as Pcs<E, BbChallenger>>::get_evaluations_on_domain(
            &self.0,
            prover_data,
            idx,
            domain,
        )
    }

    fn open(
        &self,
        rounds: Vec<(&ProverData, Vec<Vec<E>>)>,
        challenger: &mut BbChallenger,
    ) -> (OpenedValues<E>, Self::Proof) {
        <Inner as Pcs<E, BbChallenger>>::open(&self.0, rounds, challenger)
    }

    fn verify(
        &self,
        commitments: Vec<(Commitment, Vec<(Domain, Vec<(E, Vec<E>)>)>)>,
        proof: &Self::Proof,
        challenger: &mut BbChallenger,
    ) -> Result<(), Self::Error> {
        <Inner as Pcs<E, BbChallenger>>::verify(&self.0, commitments, proof, challenger)
    }

    fn get_opt_randomization_poly_commitment(
        &self,
        domains: impl IntoIterator<Item = Domain>,
    ) -> Option<(Commitment, ProverData)> {
        <Inner as Pcs<E, BbChallenger>>::get_opt_randomization_poly_commitment(&self.0, domains)
    }
}

pub(crate) type UnflooredConfig = StarkConfig<Unfloored, E, BbChallenger>;

/// Prove with `config`'s hiding PCS but without its trace-height floor, returning the proof as a
/// proof of `config`.
pub(crate) fn prove_unfloored<A>(
    config: &ZkBbConfig,
    air: &A,
    trace: RowMajorMatrix<F>,
    public_values: &[F],
) -> Proof<ZkBbConfig>
where
    A: Air<SymbolicAirBuilder<F>>
        + for<'a> Air<ProverConstraintFolder<'a, UnflooredConfig>>
        + for<'a> Air<DebugConstraintBuilder<'a, F>>,
{
    let unfloored = StarkConfig::new(
        Unfloored(config.pcs().clone()),
        config.initialise_challenger(),
    );
    let proof = prove(&unfloored, air, trace, public_values).expect("prove without the floor");
    let bytes = postcard::to_allocvec(&proof).expect("serialize");
    postcard::from_bytes(&bytes).expect("same wire form")
}

/// Gaussian elimination over the base field; returns `(rank, solution)` where `solution` is the
/// unique solution when the rank equals the number of unknowns and the system is consistent.
pub(crate) fn eliminate(
    mut a: Vec<Vec<F>>,
    mut rhs: Vec<F>,
    unknowns: usize,
) -> (usize, Option<Vec<F>>) {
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

/// The 8 base-field equations of one extension opening `P(z)` in the unknowns
/// `(t, r_0, .., r_{h-1})`: `t * basis + (z^h - 1) * sum_k r_k z^k = P(z)`, where `basis` is `B(z)`.
pub(crate) fn ext_rows(z: E, h: usize, basis: E) -> Vec<Vec<F>> {
    let zh = z.exp_u64(h as u64) - E::ONE;
    let mut cols: Vec<E> = vec![basis];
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

/// Replay the verifier's transcript (no preprocessed trace) up to the out-of-domain point.
pub(crate) fn replay_zeta(
    cfg: &ZkBbConfig,
    proof: &Proof<ZkBbConfig>,
    width: usize,
    public_values: &[F],
) -> E {
    let mut ch = cfg.initialise_challenger();
    ch.observe(F::from_usize(proof.degree_bits));
    ch.observe(F::from_usize(proof.degree_bits - cfg.is_zk()));
    ch.observe(F::from_usize(0));
    ch.observe(F::from_usize(width));
    ch.observe(proof.commitments.trace.clone());
    ch.observe_slice(public_values);
    let _alpha: E = ch.sample_algebra_element();
    ch.observe(proof.commitments.quotient_chunks.clone());
    if let Some(r) = proof.commitments.random.clone() {
        ch.observe(r);
    }
    ch.sample_algebra_element()
}
