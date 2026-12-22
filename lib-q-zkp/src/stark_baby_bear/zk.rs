//! The hiding (zero-knowledge) Arm B config and membership prover / verifier.
//!
//! The hiding PCS derives its masks from two 32-byte seeds. Whoever can predict them, or sees two
//! proofs made with the same pair, can solve for the witness, so no public function here takes a
//! seed: every config a caller can obtain from this module draws both from the OS CSPRNG.

use alloc::vec::Vec;

use lib_q_random::Kt128Rng;
use lib_q_stark::{Proof as StarkProof, ProverError, StarkConfig, prove, verify};
use lib_q_stark_baby_bear::{BabyBear, BabyBearDft};
use lib_q_stark_commit::ExtensionMmcs;
use lib_q_stark_field::BasedVectorSpace;
use lib_q_stark_fri::{FriParameters, HidingFriPcs, min_hiding_rows};
use lib_q_stark_merkle::MerkleTreeHidingMmcs;
use lib_q_stark_shake256::Shake256Hash;
use lib_q_stark_symmetric::{CompressionFunctionFromHasher, SerializingHasher};

use super::{BbChallenge, BbChallenger};
use crate::air::unlinkable_membership_baby_bear::{
    CTX_ELEMS, SECRET_T_ELEMS, UnlinkableMembershipBbAir, generate_membership_trace_bb,
    membership_nullifier_bb, membership_public_values_bb,
};
use crate::air::wide_merkle_path_baby_bear::WideDigestBb;
use crate::stark_phone_profile::{
    PHONE_LOG_BLOWUP, PHONE_LOG_FINAL_POLY_LEN, PHONE_NUM_QUERIES, PHONE_POW_BITS,
};

/// Hiding (ZK) main-trace Merkle commitment: salts each leaf with a `Kt128Rng` so the proof
/// reveals nothing about the witness trace.
///
/// The leaf type is the **scalar** `BabyBear`, not `<BabyBear as Field>::Packing`: under
/// `+avx2`/`+neon`, `Packing` is a SIMD vector which is not a `Field`, so `SerializingHasher` does
/// not apply to it. SHAKE256 is a serial sponge with no SIMD-vectorized hashing, so packed leaves
/// would buy nothing, and the commitment does not depend on the leaf-packing width.
pub type ZkBbValMmcs = MerkleTreeHidingMmcs<
    BabyBear,
    u8,
    SerializingHasher<Shake256Hash>,
    CompressionFunctionFromHasher<Shake256Hash, 2, 32>,
    Kt128Rng,
    32,
    4,
>;
/// Hiding challenge-field commitment.
pub type ZkBbChallengeMmcs = ExtensionMmcs<BabyBear, BbChallenge, ZkBbValMmcs>;
/// Hiding FRI PCS (randomized openings + blinded trace).
pub type ZkBbPcs = HidingFriPcs<BabyBear, BabyBearDft, ZkBbValMmcs, ZkBbChallengeMmcs, Kt128Rng>;
/// Zero-knowledge BabyBear STARK config.
pub type ZkBbConfig = StarkConfig<ZkBbPcs, BbChallenge, BbChallenger>;

/// `[BbChallenge : BabyBear]`.
const BB_CHALLENGE_DEGREE: usize = <BbChallenge as BasedVectorSpace<BabyBear>>::DIMENSION;

/// Smallest tree depth (trace rows) a [`ZkProfileBb::DEFAULT`] membership proof can hide: the
/// hiding PCS masks each column with as many random rows as the trace has, and the verifier sees
/// 96 query evaluations plus two degree-8 out-of-domain openings.
pub const MIN_ZK_DEPTH: usize = ZkProfileBb::DEFAULT.min_rows();

/// FRI parameters of a hiding BabyBear proof. Prover and verifier must use the same profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZkProfileBb {
    log_blowup: usize,
    log_final_poly_len: usize,
    num_queries: usize,
    proof_of_work_bits: usize,
}

impl ZkProfileBb {
    /// **128-bit-PQ** parameters: blowup 16, 96 queries, 20 grinding bits.
    pub const DEFAULT: Self = Self {
        log_blowup: 4,
        log_final_poly_len: 0,
        num_queries: 96,
        proof_of_work_bits: 20,
    };
    /// Smaller proofs for phones, see [`crate::stark_phone_profile`].
    pub const PHONE: Self = Self {
        log_blowup: PHONE_LOG_BLOWUP,
        log_final_poly_len: PHONE_LOG_FINAL_POLY_LEN,
        num_queries: PHONE_NUM_QUERIES,
        proof_of_work_bits: PHONE_POW_BITS,
    };

    /// Arbitrary FRI parameters for proof-size and timing sweeps. **Nothing prices their
    /// soundness**; use [`Self::DEFAULT`] or [`Self::PHONE`] for anything else. Seeds are still
    /// drawn from the OS. Only built with the `unpriced-fri-sweeps` feature (the unpublished
    /// phone benchmark) or in this crate's tests.
    #[cfg(any(test, feature = "unpriced-fri-sweeps"))]
    pub const fn measurement_only(
        log_blowup: usize,
        log_final_poly_len: usize,
        num_queries: usize,
        proof_of_work_bits: usize,
    ) -> Self {
        Self {
            log_blowup,
            log_final_poly_len,
            num_queries,
            proof_of_work_bits,
        }
    }

    /// Smallest trace height (a power of two) this profile proves in zero knowledge: more masking
    /// rows than evaluations revealed, and at least as many rows as FRI's final polynomial has
    /// coefficients (the FRI prover needs one folding round).
    pub const fn min_rows(self) -> usize {
        let hiding = min_hiding_rows(self.num_queries, BB_CHALLENGE_DEGREE).next_power_of_two();
        let fri = 1usize << self.log_final_poly_len;
        if hiding > fri { hiding } else { fri }
    }

    /// Whether a proof's trace is at least [`Self::min_rows`] tall.
    pub(crate) fn accepts_degree_bits(self, degree_bits: usize) -> bool {
        // The hiding PCS commits twice the trace height.
        degree_bits > self.min_rows().trailing_zeros() as usize
    }

    /// A hiding config with two fresh seeds from the OS CSPRNG, for AIRs that have no dedicated
    /// hiding prover (narrow-trace membership). Use one config per proof (a clone repeats the
    /// masks) and keep the trace at least [`Self::min_rows`] tall.
    ///
    /// # Errors
    ///
    /// [`ProverError::NoEntropy`] without an OS entropy source; there is no fallback.
    pub fn prover_config(self) -> Result<ZkBbConfig, ProverError> {
        let (mut val_seed, mut pcs_seed) = ([0u8; 32], [0u8; 32]);
        for seed in [&mut val_seed, &mut pcs_seed] {
            lib_q_random::fill_entropy(seed).map_err(|_| ProverError::NoEntropy)?;
        }
        Ok(self.config(val_seed, pcs_seed))
    }

    /// The verifier's config; verification uses no prover randomness. Private: proving with it
    /// would use public masks.
    pub(crate) fn verifier_config(self) -> ZkBbConfig {
        self.config([0u8; 32], [1u8; 32])
    }

    fn config(self, val_seed: [u8; 32], pcs_seed: [u8; 32]) -> ZkBbConfig {
        let shake = Shake256Hash {};
        let hash = SerializingHasher::new(shake);
        let compress = CompressionFunctionFromHasher::new(shake);
        let val_mmcs = ZkBbValMmcs::new(hash, compress, Kt128Rng::from_seed_bytes(val_seed));
        let challenge_mmcs = ZkBbChallengeMmcs::new(val_mmcs.clone());
        // An early-stopped FRI ends at a final polynomial of `2^log_final_poly_len`
        // coefficients that the proof carries in the clear; the verifier checks its degree.
        let fri_params = FriParameters {
            log_blowup: self.log_blowup,
            log_final_poly_len: self.log_final_poly_len,
            num_queries: self.num_queries,
            proof_of_work_bits: self.proof_of_work_bits,
            mmcs: challenge_mmcs,
        };
        let pcs = ZkBbPcs::new(
            BabyBearDft::default(),
            val_mmcs,
            fri_params,
            4,
            Kt128Rng::from_seed_bytes(pcs_seed),
        );
        let challenger = BbChallenger::from_hasher(Vec::new(), Shake256Hash {});
        StarkConfig::new(pcs, challenger)
    }
}

/// Prove an unlinkable-membership statement in zero knowledge, with masks seeded from the OS
/// CSPRNG. `path_bits.len()` (the trace height) must be a power of two, at least
/// [`ZkProfileBb::min_rows`]; pad a shallower tree with further siblings and prove against the
/// resulting root.
///
/// # Errors
///
/// [`ProverError::TraceTooShortToHide`] if the trace is too short, [`ProverError::NoEntropy`]
/// without an OS entropy source.
pub fn prove_membership_bb_zk(
    profile: ZkProfileBb,
    t: &[BabyBear; SECRET_T_ELEMS],
    ctx: &[BabyBear; CTX_ELEMS],
    path_bits: &[bool],
    siblings: &[WideDigestBb],
    root: &WideDigestBb,
) -> Result<(WideDigestBb, StarkProof<ZkBbConfig>), ProverError> {
    if path_bits.len() < profile.min_rows() {
        return Err(ProverError::TraceTooShortToHide {
            height: path_bits.len(),
            min: profile.min_rows(),
        });
    }
    let config = profile.prover_config()?;
    let trace = generate_membership_trace_bb(t, ctx, path_bits, siblings);
    let nullifier = membership_nullifier_bb(t, ctx);
    let pubs = membership_public_values_bb(root, ctx, &nullifier);
    let proof = prove(&config, &UnlinkableMembershipBbAir, trace, &pubs)?;
    Ok((nullifier, proof))
}

/// Verify a ZK unlinkable-membership proof made under `profile`. A proof whose trace is below the
/// profile's hiding floor is refused.
pub fn verify_membership_bb_zk(
    profile: ZkProfileBb,
    proof: &StarkProof<ZkBbConfig>,
    root: &WideDigestBb,
    ctx: &[BabyBear; CTX_ELEMS],
    nullifier: &WideDigestBb,
) -> bool {
    let pubs = membership_public_values_bb(root, ctx, nullifier);
    profile.accepts_degree_bits(proof.degree_bits)
        && verify(
            &profile.verifier_config(),
            &UnlinkableMembershipBbAir,
            proof,
            &pubs,
        )
        .is_ok()
}
