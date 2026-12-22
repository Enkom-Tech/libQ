//! zk-STARK implementation
//!
//! This module provides a high-level interface to lib-Q's zk-STARK implementation.
//!
//! The STARK implementation is based on Plonky3, adapted for lib-Q's requirements:
//! - Uses SHAKE256 (NIST-approved post-quantum hash) instead of non-NIST hashes
//! - Supports `Complex<Mersenne31>` field for efficient arithmetic (TWO_ADICITY = 32)
//! - Implements the ethSTARK protocol for strong security guarantees

extern crate alloc;
use alloc::vec::Vec;
use core::result::Result;

use lib_q_stark::{
    Proof as StarkProof, ProverError, StarkConfig, StarkGenericConfig, SymbolicAirBuilder, Val,
    VerificationError, prove, verify,
};
use lib_q_stark_air::Air;
use lib_q_stark_challenger::{ComplexFieldChallenger, Shake256Challenger32};
use lib_q_stark_commit::ExtensionMmcs;
use lib_q_stark_field::TwoAdicField;
use lib_q_stark_field::extension::{BinomialExtensionField, Complex};
use lib_q_stark_fri::TwoAdicFriPcs;
use lib_q_stark_matrix::dense::RowMajorMatrix;
use lib_q_stark_merkle::MerkleTreeMmcs;
use lib_q_stark_mersenne31::{Mersenne31, Mersenne31ComplexRadix2Dit};
use lib_q_stark_shake256::Shake256Hash;
use lib_q_stark_symmetric::{CompressionFunctionFromHasher, SerializingHasher};

// Concrete config type aliases (used as return types for config factory functions).
// Public so that pub type DefaultConfig/MembershipZkConfig satisfy private_interfaces.
pub type ConfigVal = Complex<Mersenne31>;
/// FRI **challenge field**: the degree-3 extension over `Complex<Mersenne31>`, i.e. `GF(p^6)`
/// (~186 bits). Upgraded from using the value field itself (`Complex<Mersenne31>` = `GF(p^2)`,
/// ~62 bits) as the challenge field — ~62 bits was a hard ceiling on Fiat–Shamir/DEEP soundness far
/// below 128. Constants are Sage-verified in `lib-q-stark-mersenne31/src/extension.rs`
/// (`HasComplexBinomialExtension<3>`: `y^3 - 5i`). See `membership-arm-a-soundness-params.md`.
pub type ConfigChallenge = BinomialExtensionField<ConfigVal, 3>;
pub type ConfigDft = Mersenne31ComplexRadix2Dit;
pub type DefaultValMmcs = MerkleTreeMmcs<
    <ConfigVal as lib_q_stark_field::Field>::Packing,
    u8,
    SerializingHasher<Shake256Hash>,
    CompressionFunctionFromHasher<Shake256Hash, 2, 32>,
    32,
>;
pub type DefaultChallengeMmcs = ExtensionMmcs<ConfigVal, ConfigVal, DefaultValMmcs>;
pub type DefaultPcs = TwoAdicFriPcs<ConfigVal, ConfigDft, DefaultValMmcs, DefaultChallengeMmcs>;
pub type DefaultConfig =
    StarkConfig<DefaultPcs, ConfigVal, ComplexFieldChallenger<Shake256Challenger32<Mersenne31>>>;

use lib_q_stark_fri::HidingFriPcs;
use lib_q_stark_merkle::MerkleTreeHidingMmcs;
pub type ZkValMmcs = MerkleTreeHidingMmcs<
    <ConfigVal as lib_q_stark_field::Field>::Packing,
    u8,
    SerializingHasher<Shake256Hash>,
    CompressionFunctionFromHasher<Shake256Hash, 2, 32>,
    lib_q_random::Kt128Rng,
    32,
    4,
>;

/// The hiding (ZK) config over `Complex<Mersenne31>`: salted SHAKE256 commitments, blinded trace
/// and the degree-3 challenge field [`ConfigChallenge`] (`GF(p^6)`, ~186 bits). Used by the
/// unlinkable-membership statement; get one from [`membership_zk_config`].
pub type MembershipZkChallengeMmcs = ExtensionMmcs<ConfigVal, ConfigChallenge, ZkValMmcs>;
pub type MembershipZkPcs = HidingFriPcs<
    ConfigVal,
    ConfigDft,
    ZkValMmcs,
    MembershipZkChallengeMmcs,
    lib_q_random::Kt128Rng,
>;
pub type MembershipZkConfig = StarkConfig<
    MembershipZkPcs,
    ConfigChallenge,
    ComplexFieldChallenger<Shake256Challenger32<Mersenne31>>,
>;

/// zk-STARK prover
///
/// This is a high-level wrapper around the STARK proving functionality.
/// It provides a convenient interface for generating STARK proofs with a given configuration.
///
/// # Example
///
/// ```rust,ignore
/// use lib_q_zkp::stark::{StarkProver, default_config};
/// use Complex;
/// use Mersenne31;
///
/// type Val = Complex<Mersenne31>;
///
/// let config = default_config();
/// let prover = StarkProver::new(config);
/// // air: implements Air trait
/// // trace: RowMajorMatrix<Val>
/// // public_values: &[Val]
/// let proof = prover.prove(&air, trace, &public_values);
/// ```
pub struct StarkProver<C: StarkGenericConfig> {
    config: C,
}

impl<C: StarkGenericConfig> StarkProver<C> {
    /// Create a new zk-STARK prover with the given configuration
    pub fn new(config: C) -> Self {
        Self { config }
    }

    /// Generate a STARK proof for the given AIR, trace, and public values
    ///
    /// # Arguments
    ///
    /// * `air` - The Algebraic Intermediate Representation defining the constraints
    /// * `trace` - The witness trace matrix (contains secret data)
    /// * `public_values` - Public values known to both prover and verifier
    ///
    /// # Returns
    ///
    /// A STARK proof that can be verified without revealing the witness trace
    #[cfg(not(debug_assertions))]
    pub fn prove<A>(
        &self,
        air: &A,
        trace: RowMajorMatrix<Val<C>>,
        public_values: &[Val<C>],
    ) -> Result<StarkProof<C>, ProverError>
    where
        A: Air<SymbolicAirBuilder<Val<C>>>
            + for<'a> Air<lib_q_stark::ProverConstraintFolder<'a, C>>,
    {
        prove(&self.config, air, trace, public_values)
    }

    #[cfg(debug_assertions)]
    pub fn prove<A>(
        &self,
        air: &A,
        trace: RowMajorMatrix<Val<C>>,
        public_values: &[Val<C>],
    ) -> Result<StarkProof<C>, ProverError>
    where
        A: Air<SymbolicAirBuilder<Val<C>>>
            + for<'a> Air<lib_q_stark::ProverConstraintFolder<'a, C>>
            + for<'a> Air<lib_q_stark::DebugConstraintBuilder<'a, Val<C>>>,
    {
        prove(&self.config, air, trace, public_values)
    }

    /// Get a reference to the underlying configuration
    pub fn config(&self) -> &C {
        &self.config
    }
}

/// zk-STARK verifier
///
/// This is a high-level wrapper around the STARK verification functionality.
/// It provides a convenient interface for verifying STARK proofs with a given configuration.
///
/// # Example
///
/// ```rust,ignore
/// use lib_q_zkp::stark::{StarkVerifier, default_config};
/// use Complex;
/// use Mersenne31;
///
/// type Val = Complex<Mersenne31>;
///
/// let config = default_config();
/// let verifier = StarkVerifier::new(config);
/// // air: implements Air trait (same as used in proof generation)
/// // proof: StarkProof<Config>
/// // public_values: &[Val]
/// verifier.verify(&air, &proof, &public_values)?;
/// ```
pub struct StarkVerifier<C: StarkGenericConfig> {
    config: C,
}

impl<C: StarkGenericConfig> StarkVerifier<C> {
    /// Create a new zk-STARK verifier with the given configuration
    pub fn new(config: C) -> Self {
        Self { config }
    }

    /// Verify a STARK proof for the given AIR and public values
    ///
    /// # Arguments
    ///
    /// * `air` - The Algebraic Intermediate Representation that was used to generate the proof
    /// * `proof` - The STARK proof to verify
    /// * `public_values` - Public values that were used during proof generation
    ///
    /// # Returns
    ///
    /// `Ok(())` if the proof is valid, `Err(VerificationError)` otherwise
    pub fn verify<A>(
        &self,
        air: &A,
        proof: &StarkProof<C>,
        public_values: &[Val<C>],
    ) -> Result<(), VerificationError<lib_q_stark::PcsError<C>>>
    where
        Val<C>: TwoAdicField,
        A: Air<SymbolicAirBuilder<Val<C>>>
            + for<'a> Air<lib_q_stark::VerifierConstraintFolder<'a, C>>,
    {
        verify(&self.config, air, proof, public_values)
    }

    /// Get a reference to the underlying configuration
    pub fn config(&self) -> &C {
        &self.config
    }
}

/// The default **transparent** STARK configuration.
///
/// **Not zero-knowledge:** a proof made with it opens trace values, so it must not be used with a
/// secret witness. Use a hiding config for that.
///
/// This configuration uses:
/// - **SHAKE256** for all hash operations
/// - **`Complex<Mersenne31>`** field (TWO_ADICITY = 32)
/// - FRI `log_blowup = 2`, 100 queries, 16 proof-of-work bits
///
/// Its FRI challenge field is the value field (`GF(p^2)`, ~62 bits), so Fiat–Shamir soundness is
/// bounded near 62 bits: it is not a 128-bit configuration.
///
/// # Example
///
/// ```rust,ignore
/// use lib_q_zkp::stark::{default_config, StarkProver, StarkVerifier};
///
/// let config = default_config();
/// let prover = StarkProver::new(config.clone());
/// let verifier = StarkVerifier::new(config);
/// ```
pub fn default_config() -> DefaultConfig {
    use lib_q_stark_fri::FriParameters;

    type ValMmcs = DefaultValMmcs;
    type ChallengeMmcs = DefaultChallengeMmcs;
    type Dft = ConfigDft;
    type Pcs = DefaultPcs;
    type MyHash = SerializingHasher<Shake256Hash>;
    type MyCompress = CompressionFunctionFromHasher<Shake256Hash, 2, 32>;
    type BaseChallenger = Shake256Challenger32<Mersenne31>;
    type Challenger = ComplexFieldChallenger<BaseChallenger>;

    let shake256 = Shake256Hash {};
    let hash = MyHash::new(shake256);
    let compress = MyCompress::new(shake256);
    let val_mmcs = ValMmcs::new(hash, compress);
    let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());
    let dft = Dft::default();
    let fri_params = FriParameters {
        log_blowup: 2,
        log_final_poly_len: 0,
        num_queries: 100,
        proof_of_work_bits: 16,
        mmcs: challenge_mmcs,
    };
    let pcs = Pcs::new(dft, val_mmcs, fri_params);
    let base_challenger = BaseChallenger::from_hasher(Vec::new(), Shake256Hash);
    let challenger = Challenger::new(base_challenger);

    StarkConfig::new(pcs, challenger)
}

/// STARK configuration for this crate's unit tests.
///
/// Same construction as [`default_config`], but FRI uses
/// [`lib_q_stark_fri::create_test_fri_params`] (2 queries, 1 proof-of-work bit) so proving
/// and verification complete quickly. Its proofs are not sound.
///
/// Soundness is far below production; do not use this config to assert that verification
/// **rejects** wrong public inputs (e.g. wrong Merkle root). For those negative tests, use
/// [`default_config`] on prover and verifier.
#[cfg(test)]
pub(crate) fn fast_proof_config() -> DefaultConfig {
    use lib_q_stark_fri::create_test_fri_params;

    type ValMmcs = DefaultValMmcs;
    type ChallengeMmcs = DefaultChallengeMmcs;
    type Dft = ConfigDft;
    type Pcs = DefaultPcs;
    type MyHash = SerializingHasher<Shake256Hash>;
    type MyCompress = CompressionFunctionFromHasher<Shake256Hash, 2, 32>;
    type BaseChallenger = Shake256Challenger32<Mersenne31>;
    type Challenger = ComplexFieldChallenger<BaseChallenger>;

    let shake256 = Shake256Hash {};
    let hash = MyHash::new(shake256);
    let compress = MyCompress::new(shake256);
    let val_mmcs = ValMmcs::new(hash, compress);
    let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());
    let dft = Dft::default();
    let fri_params = create_test_fri_params(challenge_mmcs, 0);
    let pcs = Pcs::new(dft, val_mmcs, fri_params);
    let base_challenger = BaseChallenger::from_hasher(Vec::new(), Shake256Hash);
    let challenger = Challenger::new(base_challenger);

    StarkConfig::new(pcs, challenger)
}

/// Default FRI parameters used by `default_config()` (for security parameter tests).
/// Returns (log_blowup, num_queries, proof_of_work_bits).
#[doc(hidden)]
pub const fn default_fri_params_for_tests() -> (usize, usize, usize) {
    (2, 100, 16)
}

// Production FRI parameters of the hiding config: 128-bit post-quantum (degree-3 challenge field
// over `Complex<Mersenne31>`, ~186 bits; the binding term is the SHAKE256 commitment at 128 bits).
// `log_blowup` MUST be >= 3: under the hiding PCS the committed trace is randomized to ~2x its
// degree, so a degree-5 S-box quotient needs a large LDE (the hiding PCS has no out-of-LDE
// extrapolation fallback). At log_blowup 3 / q 96 the query phase clears 128-bit on the
// conjectured (288) and Johnson (144) bounds; PoW 20 grinds (Grover-halved to 10 under quantum).
const ZK_LOG_BLOWUP: usize = 3;
pub(crate) const ZK_NUM_QUERIES: usize = 96;
const ZK_POW_BITS: usize = 20;

/// The production hiding config (FRI `log_blowup 3`, 96 queries, 20 grinding bits), its two
/// blinding seeds (commitment salts and FRI blinding polynomials) drawn independently from the OS
/// CSPRNG. Use one config per proof: a clone repeats the masks. Callers cannot supply seeds.
///
/// The prover refuses a trace too short to hide ([`ProverError::TraceTooShortToHide`], fewer
/// than 118 rows, so at least 128).
///
/// # Errors
///
/// [`ProverError::NoEntropy`] without an OS entropy source; there is no fallback.
pub fn membership_zk_config() -> Result<MembershipZkConfig, ProverError> {
    let (mut val_seed, mut pcs_seed) = ([0u8; 32], [0u8; 32]);
    for seed in [&mut val_seed, &mut pcs_seed] {
        lib_q_random::fill_entropy(seed).map_err(|_| ProverError::NoEntropy)?;
    }
    Ok(membership_zk_config_with_seed_bytes(
        ZK_LOG_BLOWUP,
        ZK_NUM_QUERIES,
        ZK_POW_BITS,
        val_seed,
        pcs_seed,
    ))
}

/// The verifier's config of [`membership_zk_config`]; verification uses no prover randomness.
/// Crate-private: proving with it would use public masks.
pub(crate) fn membership_zk_verifier_config() -> MembershipZkConfig {
    membership_zk_config_with_seed_bytes(
        ZK_LOG_BLOWUP,
        ZK_NUM_QUERIES,
        ZK_POW_BITS,
        [0u8; 32],
        [1u8; 32],
    )
}

/// The hiding config from explicit FRI parameters and seeds. Crate-private: whoever can predict
/// the seeds, or sees two proofs made with one pair, can solve for the witness.
pub(crate) fn membership_zk_config_with_seed_bytes(
    log_blowup: usize,
    num_queries: usize,
    proof_of_work_bits: usize,
    val_seed: [u8; 32],
    pcs_seed: [u8; 32],
) -> MembershipZkConfig {
    use lib_q_stark_fri::FriParameters;

    let shake256 = Shake256Hash {};
    let hash = SerializingHasher::<Shake256Hash>::new(shake256);
    let compress = CompressionFunctionFromHasher::<Shake256Hash, 2, 32>::new(shake256);
    let val_mmcs = ZkValMmcs::new(
        hash,
        compress,
        lib_q_random::Kt128Rng::from_seed_bytes(val_seed),
    );
    let challenge_mmcs = MembershipZkChallengeMmcs::new(val_mmcs.clone());
    let dft = ConfigDft::default();
    let fri_params = FriParameters {
        log_blowup,
        log_final_poly_len: 0,
        num_queries,
        proof_of_work_bits,
        mmcs: challenge_mmcs,
    };
    let pcs = MembershipZkPcs::new(
        dft,
        val_mmcs,
        fri_params,
        4,
        lib_q_random::Kt128Rng::from_seed_bytes(pcs_seed),
    );
    let base_challenger = Shake256Challenger32::<Mersenne31>::from_hasher(Vec::new(), Shake256Hash);
    let challenger = ComplexFieldChallenger::new(base_challenger);
    StarkConfig::new(pcs, challenger)
}

#[cfg(test)]
mod tests {
    extern crate alloc;
    use alloc::vec;

    use lib_q_stark_air::{AirBuilder, BaseAir, WindowAccess};
    use lib_q_stark_field::PrimeCharacteristicRing;

    use super::*;

    /// Toy AIR for the wrapper tests: `a * b = c` on every row, with the first `c` public.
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

    fn sample_proof() -> (MulAir, StarkProof<DefaultConfig>, Vec<ConfigVal>) {
        let [a, b] = [2u32, 3].map(|x| ConfigVal::from(Mersenne31::new(x)));
        let trace = RowMajorMatrix::new([a, b, a * b].repeat(8), 3);
        let public_values = vec![a * b];
        let proof = StarkProver::new(default_config())
            .prove(&MulAir, trace, &public_values)
            .expect("proof generation");
        (MulAir, proof, public_values)
    }

    #[test]
    fn test_stark_prover_creation() {
        let config = default_config();
        let _prover = StarkProver::new(config);
        // Just verify that creation doesn't panic
    }

    #[test]
    fn test_stark_verifier_creation() {
        let config = default_config();
        let _verifier = StarkVerifier::new(config);
        // Just verify that creation doesn't panic
    }

    #[test]
    fn test_default_config() {
        let _config = default_config();
        // Just verify that config creation doesn't panic
    }

    #[test]
    fn test_default_fri_params_for_tests_values() {
        let (log_blowup, num_queries, proof_of_work_bits) = default_fri_params_for_tests();
        assert_eq!(log_blowup, 2);
        assert_eq!(num_queries, 100);
        assert_eq!(proof_of_work_bits, 16);
    }

    #[test]
    fn test_zk_configs_are_hiding() {
        let prover = membership_zk_config().expect("entropy");
        assert_eq!(prover.is_zk(), 1);
        assert_eq!(membership_zk_verifier_config().is_zk(), 1);
    }

    #[test]
    fn test_prover_and_verifier_config_accessors() {
        let prover = StarkProver::new(default_config());
        let verifier = StarkVerifier::new(default_config());
        assert_eq!(prover.config().is_zk(), 0);
        assert_eq!(verifier.config().is_zk(), 0);
    }

    #[test]
    fn test_stark_prove_and_verify_roundtrip() {
        let (air, proof, public_values) = sample_proof();
        let verifier = StarkVerifier::new(default_config());
        verifier
            .verify(&air, &proof, &public_values)
            .expect("proof should verify");
        assert!(
            verifier
                .verify(&air, &proof, &[public_values[0] + ConfigVal::ONE])
                .is_err()
        );
    }

    #[test]
    fn test_verify_rejects_invalid_trace_local_shape() {
        let (air, mut proof, public_values) = sample_proof();
        let verifier = StarkVerifier::new(default_config());
        let _ = proof.opened_values.trace_local.pop();
        let result = verifier.verify(&air, &proof, &public_values);
        assert!(matches!(result, Err(VerificationError::InvalidProofShape)));
    }

    #[test]
    fn test_verify_rejects_invalid_trace_next_shape() {
        let (air, mut proof, public_values) = sample_proof();
        let verifier = StarkVerifier::new(default_config());
        let _ = proof.opened_values.trace_next.pop();
        let result = verifier.verify(&air, &proof, &public_values);
        assert!(matches!(result, Err(VerificationError::InvalidProofShape)));
    }

    #[test]
    fn test_verify_rejects_invalid_quotient_chunk_shape() {
        let (air, mut proof, public_values) = sample_proof();
        let verifier = StarkVerifier::new(default_config());
        proof.opened_values.quotient_chunks.clear();
        let result = verifier.verify(&air, &proof, &public_values);
        assert!(matches!(result, Err(VerificationError::InvalidProofShape)));
    }

    #[test]
    fn test_verify_rejects_random_commitment_mismatch() {
        let (air, mut proof, public_values) = sample_proof();
        let verifier = StarkVerifier::new(default_config());
        proof.commitments.random = Some(proof.commitments.trace.clone());
        let result = verifier.verify(&air, &proof, &public_values);
        assert!(matches!(result, Err(VerificationError::RandomizationError)));
    }

    #[test]
    fn test_verify_rejects_random_values_mismatch() {
        let (air, mut proof, public_values) = sample_proof();
        let verifier = StarkVerifier::new(default_config());
        proof.opened_values.random = Some(vec![ConfigVal::ZERO]);
        let result = verifier.verify(&air, &proof, &public_values);
        assert!(matches!(result, Err(VerificationError::RandomizationError)));
    }
}
