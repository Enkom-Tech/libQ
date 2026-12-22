//! Zero-knowledge property tests: proof randomization in ZK mode, determinism in non-ZK mode,
//! and absence of raw witness leakage in serialized proof bytes.

#![cfg(feature = "zkp")]

use std::collections::BTreeSet;

use lib_q_stark_air::{AirBuilder, BaseAir, WindowAccess};
use lib_q_stark_field::extension::Complex;
use lib_q_stark_field_testing::{assert_rejects_changed_public_inputs, each_incremented};
use lib_q_stark_matrix::dense::RowMajorMatrix;
use lib_q_stark_mersenne31::Mersenne31;
use lib_q_zkp::Air;
use lib_q_zkp::stark::{StarkProver, StarkVerifier, default_config, membership_zk_config};

type Val = Complex<Mersenne31>;

/// Smallest power-of-two height the production hiding config accepts.
const MIN_TRACE_ROWS: usize = 128;

fn zk_prover() -> StarkProver<lib_q_zkp::stark::MembershipZkConfig> {
    StarkProver::new(membership_zk_config().expect("entropy"))
}

/// `a * b = c` on every row, with the first `c` public.
struct MulAir;

impl<F> BaseAir<F> for MulAir {
    fn width(&self) -> usize {
        3
    }

    fn num_public_values(&self) -> usize {
        1
    }
}

impl<AB: AirBuilder> Air<AB> for MulAir {
    fn eval(&self, builder: &mut AB) {
        let (a, b, c) = {
            let main = builder.main();
            let row = main.current_slice();
            (row[0], row[1], row[2])
        };
        let product: AB::Expr = builder.public_values()[0].into();
        builder.assert_eq(a * b, c);
        builder.when_first_row().assert_eq(c, product);
    }
}

fn make_trace_and_pv(a: u32, b: u32) -> (RowMajorMatrix<Val>, Vec<Val>) {
    let row = [a, b, a * b].map(|x| Val::from(Mersenne31::new(x)));
    let trace = RowMajorMatrix::new(row.repeat(MIN_TRACE_ROWS), 3);
    (trace, vec![row[2]])
}

#[test]
fn test_zk_proofs_have_distinct_trace_commitments() {
    let air = MulAir;
    let (trace, pv) = make_trace_and_pv(3, 4);

    let proof1 = zk_prover().prove(&air, trace.clone(), &pv).expect("prove");
    let proof2 = zk_prover().prove(&air, trace, &pv).expect("prove");

    assert_ne!(
        proof1.commitments.trace, proof2.commitments.trace,
        "ZK proofs must have distinct trace commitments"
    );
}

#[test]
fn test_zk_proofs_have_distinct_quotient_commitments() {
    let air = MulAir;
    let (trace, pv) = make_trace_and_pv(3, 4);

    let proof1 = zk_prover().prove(&air, trace.clone(), &pv).expect("prove");
    let proof2 = zk_prover().prove(&air, trace, &pv).expect("prove");

    assert_ne!(
        proof1.commitments.quotient_chunks, proof2.commitments.quotient_chunks,
        "ZK proofs must have distinct quotient commitments"
    );
}

#[test]
fn test_non_zk_proofs_are_deterministic() {
    let air = MulAir;
    let (trace, pv) = make_trace_and_pv(3, 4);

    let proof1 = StarkProver::new(default_config())
        .prove(&air, trace.clone(), &pv)
        .expect("prove");
    let proof2 = StarkProver::new(default_config())
        .prove(&air, trace, &pv)
        .expect("prove");

    assert_eq!(
        proof1.commitments.trace, proof2.commitments.trace,
        "non-ZK proofs must be deterministic"
    );
}

#[test]
fn stark_prover_rejects_changed_public_inputs() {
    let (trace, pv) = make_trace_and_pv(3, 4);
    let proof = StarkProver::new(default_config())
        .prove(&MulAir, trace, &pv)
        .expect("prove");
    let verifier = StarkVerifier::new(default_config());
    assert_rejects_changed_public_inputs(&pv, each_incremented(&pv), |p| {
        verifier.verify(&MulAir, &proof, p).is_ok()
    });
}

#[test]
fn test_zk_degree_bits_are_extended() {
    let air = MulAir;
    let (trace, pv) = make_trace_and_pv(3, 4);

    let nozk = StarkProver::new(default_config())
        .prove(&air, trace.clone(), &pv)
        .expect("prove");
    let zk = zk_prover().prove(&air, trace, &pv).expect("prove");

    assert_eq!(
        zk.degree_bits,
        nozk.degree_bits + 1,
        "ZK mode must use one extra degree bit for randomization"
    );
}

#[test]
fn test_zk_mode_all_5_proofs_verify() {
    let air = MulAir;
    let (trace, pv) = make_trace_and_pv(3, 4);
    let verifier = StarkVerifier::new(membership_zk_config().expect("entropy"));

    for _ in 0..5 {
        let proof = zk_prover().prove(&air, trace.clone(), &pv).expect("prove");
        assert!(
            verifier.verify(&air, &proof, &pv).is_ok(),
            "each ZK proof must verify"
        );
    }
}

/// How many independent ZK proofs we check for distinct trace commitments.
/// Full STARK proving is expensive; a modest sample still catches broken ZK randomization.
const STATISTICAL_ZK_DISTINCT_COMMITMENT_SAMPLES: usize = 24;

#[test]
fn test_statistical_zk_no_repeated_commitments_many_proofs() {
    let air = MulAir;
    let (trace, pv) = make_trace_and_pv(3, 4);
    let n = STATISTICAL_ZK_DISTINCT_COMMITMENT_SAMPLES;

    let hashes: BTreeSet<[u8; 32]> = (0u64..n as u64)
        .map(|_| {
            let proof = zk_prover().prove(&air, trace.clone(), &pv).expect("prove");
            let bytes: [u8; 32] = proof.commitments.trace.into();
            bytes
        })
        .collect();

    assert_eq!(
        hashes.len(),
        n,
        "each ZK proof must yield a distinct trace commitment (ZK randomization)"
    );
}

#[test]
fn test_zk_proof_bytes_do_not_contain_raw_witness_value() {
    let air = MulAir;
    let sentinel = 0x5EAD_BEEFu32;
    let (trace, pv) = make_trace_and_pv(sentinel, 1);

    let proof = zk_prover().prove(&air, trace, &pv).expect("prove");
    let bytes = postcard::to_allocvec(&proof).unwrap();

    let pattern = sentinel.to_le_bytes();
    assert!(
        !bytes.windows(4).any(|w| w == pattern),
        "serialized proof must not contain raw witness value 0x5EADBEEF"
    );
}
