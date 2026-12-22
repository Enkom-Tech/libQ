//! Round-trip test: prove_batch then verify_batch with a simple Fibonacci AIR (no lookups).

#![allow(clippy::clone_on_copy)]
#![allow(clippy::cloned_ref_to_slice_refs)]

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;

use lib_q_plonky_batch_stark::{ProverData, StarkInstance, prove_batch, verify_batch};
use lib_q_plonky_uni_stark::{
    ProverError, StarkConfig, prove_with_preprocessed, verify_with_preprocessed,
};
use lib_q_random::DeterministicRng;
use lib_q_stark_air::{Air, BaseAir, WindowAccess};
use lib_q_stark_challenger::{
    CanObserve, CanSample, CanSampleBits, FieldChallenger, GrindingChallenger, Shake256Challenger32,
};
use lib_q_stark_commit::ExtensionMmcs;
use lib_q_stark_field::extension::Complex;
use lib_q_stark_field::integers::QuotientMap;
use lib_q_stark_field::{BasedVectorSpace, Field, PrimeCharacteristicRing, PrimeField32};
use lib_q_stark_field_testing::assert_rejects_changed_public_inputs;
use lib_q_stark_fri::{HidingFriPcs, TwoAdicFriPcs, create_test_fri_params};
use lib_q_stark_matrix::dense::RowMajorMatrix;
use lib_q_stark_merkle::{MerkleTreeHidingMmcs, MerkleTreeMmcs};
use lib_q_stark_mersenne31::{Mersenne31, Mersenne31ComplexRadix2Dit};
use lib_q_stark_shake256::Shake256Hash;
use lib_q_stark_symmetric::{CompressionFunctionFromHasher, Hash, SerializingHasher};

type Val = Complex<Mersenne31>;
type Challenge = Val;
type MyHash = SerializingHasher<Shake256Hash>;
type MyCompress = CompressionFunctionFromHasher<Shake256Hash, 2, 32>;
type ValMmcs = MerkleTreeMmcs<<Val as Field>::Packing, u8, MyHash, MyCompress, 32>;
type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;
type Dft = Mersenne31ComplexRadix2Dit;
type MyPcs = TwoAdicFriPcs<Val, Dft, ValMmcs, ChallengeMmcs>;

/// Wrapper challenger that implements FieldChallenger<Complex<Mersenne31>>
/// by delegating to a base field challenger.
#[derive(Clone)]
struct ComplexFieldChallenger<BaseChallenger> {
    base: BaseChallenger,
}

impl<BaseChallenger> ComplexFieldChallenger<BaseChallenger> {
    fn new(base: BaseChallenger) -> Self {
        Self { base }
    }
}

impl<BaseChallenger> CanObserve<Complex<Mersenne31>> for ComplexFieldChallenger<BaseChallenger>
where
    BaseChallenger: FieldChallenger<Mersenne31>,
{
    fn observe(&mut self, value: Complex<Mersenne31>) {
        self.base.observe_algebra_element(value);
    }

    fn observe_slice(&mut self, values: &[Complex<Mersenne31>])
    where
        Complex<Mersenne31>: Clone,
    {
        for value in values {
            self.observe(*value);
        }
    }
}

impl<BaseChallenger> CanSample<Complex<Mersenne31>> for ComplexFieldChallenger<BaseChallenger>
where
    BaseChallenger: FieldChallenger<Mersenne31>,
    Complex<Mersenne31>: BasedVectorSpace<Mersenne31>,
{
    fn sample(&mut self) -> Complex<Mersenne31> {
        self.base.sample_algebra_element()
    }

    fn sample_array<const N: usize>(&mut self) -> [Complex<Mersenne31>; N] {
        core::array::from_fn(|_| self.sample())
    }

    fn sample_vec(&mut self, n: usize) -> Vec<Complex<Mersenne31>> {
        (0..n).map(|_| self.sample()).collect()
    }
}

impl<BaseChallenger> CanSampleBits<usize> for ComplexFieldChallenger<BaseChallenger>
where
    BaseChallenger: FieldChallenger<Mersenne31>,
{
    fn sample_bits(&mut self, bits: usize) -> usize {
        self.base.sample_bits(bits)
    }
}

impl<BaseChallenger> FieldChallenger<Complex<Mersenne31>> for ComplexFieldChallenger<BaseChallenger>
where
    BaseChallenger: FieldChallenger<Mersenne31> + Clone + Send + Sync,
    Complex<Mersenne31>: BasedVectorSpace<Mersenne31>,
{
}

impl<BaseChallenger> GrindingChallenger for ComplexFieldChallenger<BaseChallenger>
where
    BaseChallenger: GrindingChallenger<Witness = Mersenne31>
        + FieldChallenger<Mersenne31>
        + Clone
        + Send
        + Sync,
{
    type Witness = Complex<Mersenne31>;

    fn grind(&mut self, bits: usize) -> Self::Witness {
        assert!(bits < (usize::BITS as usize));
        assert!((1 << bits) < Mersenne31::ORDER_U32 as usize);
        let witness = (0..Mersenne31::ORDER_U32)
            .find(|&i| {
                let w = Complex::<Mersenne31>::from(Mersenne31::from_int(i));
                self.clone().check_witness(bits, w)
            })
            .map(|i| Complex::<Mersenne31>::from(Mersenne31::from_int(i)))
            .expect("failed to find witness");
        assert!(self.check_witness(bits, witness));
        witness
    }

    fn check_witness(&mut self, bits: usize, witness: Self::Witness) -> bool {
        self.observe(witness);
        self.sample_bits(bits) == 0
    }
}

impl<BaseChallenger, F, const DIGEST_ELEMS: usize> CanObserve<Hash<F, u8, DIGEST_ELEMS>>
    for ComplexFieldChallenger<BaseChallenger>
where
    BaseChallenger: CanObserve<Hash<Mersenne31, u8, DIGEST_ELEMS>>,
{
    fn observe(&mut self, value: Hash<F, u8, DIGEST_ELEMS>) {
        let array: [u8; DIGEST_ELEMS] = value.into();
        let mersenne_hash = Hash::<Mersenne31, u8, DIGEST_ELEMS>::from(array);
        self.base.observe(mersenne_hash);
    }

    fn observe_slice(&mut self, values: &[Hash<F, u8, DIGEST_ELEMS>])
    where
        Hash<F, u8, DIGEST_ELEMS>: Clone,
    {
        for value in values {
            self.observe(value.clone());
        }
    }
}

type BaseChallenger = Shake256Challenger32<Mersenne31>;
type Challenger = ComplexFieldChallenger<BaseChallenger>;

#[derive(Clone)]
struct FibAir;

impl BaseAir<Val> for FibAir {
    fn width(&self) -> usize {
        2
    }
    fn num_public_values(&self) -> usize {
        3
    }
}

impl<AB: lib_q_stark_air::AirBuilder<F = Val>> Air<AB> for FibAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let is_first = builder.is_first_row();
        let is_last = builder.is_last_row();
        let is_trans = builder.is_transition_window(2);
        let pv0 = builder.public_values()[0].clone();
        let pv1 = builder.public_values()[1].clone();
        let pv2 = builder.public_values()[2].clone();
        let c0 = main.current_slice()[0].clone();
        let c1 = main.current_slice()[1].clone();
        let n0 = main.next_slice()[0].clone();
        let n1 = main.next_slice()[1].clone();
        builder.assert_zero((c0.clone().into() - pv0.into()) * is_first.clone());
        builder.assert_zero((c1.clone().into() - pv1.into()) * is_first);
        builder.assert_zero((c1.clone() - n0) * is_trans.clone());
        builder.assert_zero((c0 + c1 - n1) * is_trans);
        builder.assert_zero((c1.into() - pv2.into()) * is_last);
    }
}

fn generate_fib_trace(a: u64, b: u64, n: usize) -> RowMajorMatrix<Val> {
    let mut values = Vec::with_capacity(n * 2);
    let mut left = Val::from_u64(a);
    let mut right = Val::from_u64(b);
    values.push(left);
    values.push(right);
    for _ in 1..n {
        let (new_left, new_right) = (right, left + right);
        left = new_left;
        right = new_right;
        values.push(left);
        values.push(right);
    }
    RowMajorMatrix::new(values, 2)
}

#[test]
fn batch_prover_round_trip() {
    let shake256 = Shake256Hash {};
    let hash = MyHash::new(shake256);
    let compress = MyCompress::new(shake256);
    let val_mmcs = ValMmcs::new(hash, compress);
    let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());
    let dft = Dft::default();
    let fri_params = create_test_fri_params(challenge_mmcs, 2);
    let pcs = MyPcs::new(dft, val_mmcs, fri_params);
    let base_challenger = BaseChallenger::from_hasher(Vec::new(), Shake256Hash);
    let challenger = Challenger::new(base_challenger);
    let config = StarkConfig::new(pcs, challenger);

    let n = 1 << 4; // 16 rows
    let trace = generate_fib_trace(0, 1, n);
    let x = 987u64; // fib(16) = last row's right column
    let public_values = vec![Val::from_u64(0), Val::from_u64(1), Val::from_u64(x)];

    let air = FibAir;
    let airs: Vec<FibAir> = vec![FibAir];
    let prover_data = ProverData::empty(1);
    let instance = StarkInstance {
        air: &air,
        trace: &trace,
        public_values: public_values.clone(),
        lookups: Vec::new(),
    };

    let proof = prove_batch(&config, &[instance], &prover_data).expect("prove_batch");
    verify_batch(
        &config,
        &airs,
        &proof,
        &[public_values.clone()],
        &prover_data.common,
    )
    .expect("verify_batch");
}

#[test]
fn batch_prover_rejects_changed_public_inputs() {
    let shake256 = Shake256Hash {};
    let hash = MyHash::new(shake256);
    let compress = MyCompress::new(shake256);
    let val_mmcs = ValMmcs::new(hash, compress);
    let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());
    let dft = Dft::default();
    let fri_params = create_test_fri_params(challenge_mmcs, 2);
    let pcs = MyPcs::new(dft, val_mmcs, fri_params);
    let base_challenger = BaseChallenger::from_hasher(Vec::new(), Shake256Hash);
    let challenger = Challenger::new(base_challenger);
    let config = StarkConfig::new(pcs, challenger);

    // Two instances, so that every public value of every instance is changed in turn.
    let traces = [
        generate_fib_trace(0, 1, 1 << 4),
        generate_fib_trace(0, 1, 1 << 5),
    ];
    let pis: Vec<Vec<Val>> = [987, 2_178_309]
        .map(|x| vec![Val::from_u64(0), Val::from_u64(1), Val::from_u64(x)])
        .to_vec();
    let airs = vec![FibAir, FibAir];
    let prover_data = ProverData::empty(2);
    let instances: Vec<_> = airs
        .iter()
        .zip(&traces)
        .zip(&pis)
        .map(|((air, trace), pv)| StarkInstance {
            air,
            trace,
            public_values: pv.clone(),
            lookups: Vec::new(),
        })
        .collect();

    let proof = prove_batch(&config, &instances, &prover_data).expect("prove_batch");
    let changed = (0..2).flat_map(|instance| {
        let pis = &pis;
        (0..3).map(move |i| {
            let mut changed = pis.clone();
            changed[instance][i] += Val::ONE;
            ((instance, i), changed)
        })
    });
    assert_rejects_changed_public_inputs(&pis, changed, |pis| {
        verify_batch(&config, &airs, &proof, pis, &prover_data.common).is_ok()
    });
}

/// One instance below the hiding floor refuses the whole batch, however long the others are.
#[test]
fn batch_hiding_prover_refuses_a_short_instance() {
    type HidingValMmcs = MerkleTreeHidingMmcs<
        <Val as Field>::Packing,
        u8,
        MyHash,
        MyCompress,
        DeterministicRng,
        32,
        32,
    >;
    type HidingPcs = HidingFriPcs<
        Val,
        Dft,
        HidingValMmcs,
        ExtensionMmcs<Val, Challenge, HidingValMmcs>,
        DeterministicRng,
    >;

    let shake256 = Shake256Hash {};
    let val_mmcs = HidingValMmcs::new(
        MyHash::new(shake256),
        MyCompress::new(shake256),
        DeterministicRng::seed_from_u64(1),
    );
    let fri_params = create_test_fri_params(ExtensionMmcs::new(val_mmcs.clone()), 2);
    let pcs = HidingPcs::new(
        Dft::default(),
        val_mmcs,
        fri_params,
        4,
        DeterministicRng::seed_from_u64(2),
    );
    let challenger = Challenger::new(BaseChallenger::from_hasher(Vec::new(), Shake256Hash));
    let config = StarkConfig::<HidingPcs, Challenge, Challenger>::new(pcs, challenger);

    let long = generate_fib_trace(0, 1, 1 << 5);
    let short = generate_fib_trace(0, 1, 1 << 4);
    let air = FibAir;
    let instances = [(&long, 2_178_309), (&short, 987)].map(|(trace, x)| StarkInstance {
        air: &air,
        trace,
        public_values: vec![Val::from_u64(0), Val::from_u64(1), Val::from_u64(x)],
        lookups: Vec::new(),
    });

    // Two queries over a degree-1 challenge field need 20 rows.
    assert!(matches!(
        prove_batch(&config, &instances, &ProverData::empty(2)),
        Err(ProverError::TraceTooShortToHide {
            height: 16,
            min: 20
        })
    ));
}

/// A width-1 AIR with NO algebraic constraints of its own — its single column is constrained
/// only by a self-balancing `Kind::Global` LogUp lookup (Send `[c]` then Receive `[c]`, net zero
/// per row). Used to regression-test the batch prover's LogUp path end-to-end.
#[derive(Clone)]
struct SelfLookupAir;

impl BaseAir<Val> for SelfLookupAir {
    fn width(&self) -> usize {
        1
    }
    fn num_public_values(&self) -> usize {
        0
    }
}

impl<AB: lib_q_stark_air::AirBuilder<F = Val>> Air<AB> for SelfLookupAir {
    fn eval(&self, _builder: &mut AB) {
        // No AIR constraints; the lookup argument is the only thing constraining this trace.
    }
}

/// The self-balancing Global lookup for [`SelfLookupAir`]: one lookup that both Sends and Receives
/// `[column 0]` with multiplicity 1, so every row contributes `-1/(α-c) + 1/(α-c) = 0` and the
/// running sum (and the global cumulative) stay zero — a balanced, verifying instance.
///
/// This exercises the Global-lookup `when_last_row` constraint, whose degree is `1 + inner`
/// (`inner` = degree of the running-sum update). Before the `LogUpGadget::constraint_degree`
/// selector-degree fix, the quotient domain was sized for `inner` instead of `inner + 1`, so this
/// round-trip failed with `OodEvaluationMismatch`. It is the regression guard for that fix.
fn self_lookup() -> lib_q_plonky_lookup::lookup_traits::Lookup<Val> {
    use lib_q_plonky_lookup::lookup_traits::{Direction, Kind, Lookup};
    use lib_q_stark_air::symbolic::{BaseEntry, SymbolicExpression, SymbolicVariable};

    let col0 = SymbolicExpression::from(SymbolicVariable::<Val>::new(
        BaseEntry::Main { offset: 0 },
        0,
    ));
    let one = SymbolicExpression::from(Val::ONE);
    Lookup::new(
        Kind::Global("batch.selftest.v0".into()),
        alloc::vec![alloc::vec![col0.clone()], alloc::vec![col0]],
        alloc::vec![
            Direction::Send.multiplicity(one.clone()),
            Direction::Receive.multiplicity(one),
        ],
        alloc::vec![0],
    )
}

/// Regression guard: a `Kind::Global` LogUp lookup driven end-to-end through
/// `prove_batch`/`verify_batch`. Balanced → must verify. This is the first end-to-end exercise of
/// the batch LogUp path; it pins the `constraint_degree` selector-degree fix (without it, the
/// quotient domain is undersized and verification fails with `OodEvaluationMismatch`).
#[test]
fn batch_prover_global_lookup_round_trip() {
    use lib_q_plonky_batch_stark::{CommonData, ProverOnlyData};

    let shake256 = Shake256Hash {};
    let hash = MyHash::new(shake256);
    let compress = MyCompress::new(shake256);
    let val_mmcs = ValMmcs::new(hash, compress);
    let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());
    let dft = Dft::default();
    let fri_params = create_test_fri_params(challenge_mmcs, 2);
    let pcs = MyPcs::new(dft, val_mmcs, fri_params);
    let base_challenger = BaseChallenger::from_hasher(Vec::new(), Shake256Hash);
    let challenger = Challenger::new(base_challenger);
    let config = StarkConfig::new(pcs, challenger);

    // Arbitrary width-1 trace (no AIR constraints to satisfy); height a power of two, large enough
    // for the test FRI params (log_final_poly_len + log_blowup) once the degree-4 Global lookup
    // splits the quotient into multiple chunks.
    let trace = RowMajorMatrix::new((0..64).map(Val::from_u64).collect::<Vec<_>>(), 1);

    let air = SelfLookupAir;
    let airs = vec![SelfLookupAir];
    let lookup = self_lookup();
    let common = CommonData::new(None, vec![vec![lookup.clone()]]);
    let prover_data = ProverData {
        common,
        prover_only: ProverOnlyData::empty(),
    };
    let instance = StarkInstance {
        air: &air,
        trace: &trace,
        public_values: Vec::new(),
        lookups: vec![lookup],
    };

    let proof = prove_batch(&config, &[instance], &prover_data).expect("prove_batch with lookup");
    verify_batch(&config, &airs, &proof, &[Vec::new()], &prover_data.common)
        .expect("balanced Global lookup must verify");
}

/// Single-instance round-trip via uni-stark to validate AIR and config.
#[test]
fn uni_stark_round_trip() {
    let shake256 = Shake256Hash {};
    let hash = MyHash::new(shake256);
    let compress = MyCompress::new(shake256);
    let val_mmcs = ValMmcs::new(hash, compress);
    let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());
    let dft = Dft::default();
    let fri_params = create_test_fri_params(challenge_mmcs, 2);
    let pcs = MyPcs::new(dft, val_mmcs, fri_params);
    let base_challenger = BaseChallenger::from_hasher(Vec::new(), Shake256Hash);
    let challenger = Challenger::new(base_challenger);
    let config = StarkConfig::new(pcs, challenger);

    let n = 1 << 4;
    let trace = generate_fib_trace(0, 1, n);
    let x = 987u64; // fib(16)
    let public_values = vec![Val::from_u64(0), Val::from_u64(1), Val::from_u64(x)];

    let air = FibAir;
    let proof =
        prove_with_preprocessed(&config, &air, trace.clone(), &public_values, None).expect("prove");
    verify_with_preprocessed(&config, &air, &proof, &public_values, None).expect("verify");
}

/// An AIR whose hinted constraint degree forces `log_num_quotient_chunks = 9`, so a `degree_bits`
/// still inside `MAX_DEGREE_BITS` (24) pushes this instance's quotient domain past the field's
/// two-adicity (`Complex<Mersenne31>`: 32). Same width/public-value count as `FibAir` so a real
/// `FibAir` proof can be re-verified against it.
#[derive(Clone)]
struct HighDegreeAir;

impl BaseAir<Val> for HighDegreeAir {
    fn width(&self) -> usize {
        2
    }
    fn num_public_values(&self) -> usize {
        3
    }
    fn max_constraint_degree(&self) -> Option<usize> {
        Some(513) // log2_ceil(513 - 1) == 9
    }
}

impl<AB: lib_q_stark_air::AirBuilder<F = Val>> Air<AB> for HighDegreeAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let c0 = main.current_slice()[0].clone();
        builder.assert_zero(c0.into() * builder.is_first_row());
    }
}

/// F3 regression: the per-instance `degree_bits` in a `BatchProof` is attacker-controlled, and the
/// existing `MAX_DEGREE_BITS` (24) cap is field-independent. With an instance needing 9
/// quotient-chunk bits, `24 + 9 = 33` exceeds `Complex<Mersenne31>::TWO_ADICITY` (32) and the
/// *infallible* `natural_domain_for_degree` / `create_disjoint_domain` used to panic inside
/// `verify_batch`. It must return `Err` instead.
///
/// The proof is a real `FibAir` proof (so the length checks, the `MAX_DEGREE_BITS` cap and the
/// zk-offset check all pass) with only `degree_bits[0]` rewritten; the per-instance shape
/// validation runs after the domains are built, so control really does reach them.
#[test]
fn batch_verify_rejects_degree_bits_exceeding_two_adicity() {
    let shake256 = Shake256Hash {};
    let hash = MyHash::new(shake256);
    let compress = MyCompress::new(shake256);
    let val_mmcs = ValMmcs::new(hash, compress);
    let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());
    let dft = Dft::default();
    let fri_params = create_test_fri_params(challenge_mmcs, 2);
    let pcs = MyPcs::new(dft, val_mmcs, fri_params);
    let base_challenger = BaseChallenger::from_hasher(Vec::new(), Shake256Hash);
    let challenger = Challenger::new(base_challenger);
    let config = StarkConfig::new(pcs, challenger);

    let trace = generate_fib_trace(0, 1, 1 << 4);
    let public_values = vec![Val::from_u64(0), Val::from_u64(1), Val::from_u64(987)];

    let air = FibAir;
    let prover_data = ProverData::empty(1);
    let instance = StarkInstance {
        air: &air,
        trace: &trace,
        public_values: public_values.clone(),
        lookups: Vec::new(),
    };
    let mut proof = prove_batch(&config, &[instance], &prover_data).expect("prove_batch");
    proof.degree_bits[0] = 24; // == MAX_DEGREE_BITS, so the existing cap accepts it

    // Re-shape the opened values to what `HighDegreeAir` expects, so the per-instance shape
    // validation (which runs BEFORE the domains are built) passes and control reaches the
    // domain construction that is the subject of this test: 2^9 quotient chunks.
    {
        let base = &mut proof.opened_values.instances[0].base_opened_values;
        let chunk = base.quotient_chunks[0].clone();
        base.quotient_chunks = vec![chunk; 1 << 9];
    }

    let airs: Vec<HighDegreeAir> = vec![HighDegreeAir];
    let res = verify_batch(
        &config,
        &airs,
        &proof,
        &[public_values],
        &prover_data.common,
    );
    assert!(
        res.is_err(),
        "degree_bits past the field's two-adicity must be rejected, not panic"
    );
}
