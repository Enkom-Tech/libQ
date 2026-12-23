//! Proof-system parameters of `libq.anon.v1` and the security level computed from them.
//!
//! Every anonymous-credential proof uses the hiding BabyBear config: FRI `log_blowup = 4`,
//! 96 queries, 20 grinding bits, a degree-8 extension challenge field, SHAKE256 Merkle commitments
//! and Fiat–Shamir. [`security_bits`] recomputes the soundness terms from those constants with the
//! formulas of `lib-q-zkp/tools/fri_soundness.py` (BCIKS20 Thm 8.3 / Lemma 8.2 with `m = 3`,
//! BCGM Lemma 9.3, DEEP-ALI Schwartz–Zippel); nothing here is a copied number.

use lib_q_poseidon::poseidon2_baby_bear::{HALF_FULL_ROUNDS, PARTIAL_ROUNDS, SBOX_DEGREE, WIDTH};

use alloc::vec::Vec;

use lib_q_random::Kt128Rng;
use lib_q_stark::StarkConfig;
use lib_q_stark_baby_bear::BabyBearDft;
use lib_q_stark_fri::FriParameters;
use lib_q_stark_shake256::Shake256Hash;
use lib_q_stark_symmetric::{CompressionFunctionFromHasher, SerializingHasher};

use super::{AnonError, Result};
use crate::air::wide_sponge_baby_bear::{CAPACITY, RATE, WIDE_DIGEST_ELEMS};
use crate::stark_baby_bear::{BbChallenger, ZkBbChallengeMmcs, ZkBbConfig, ZkBbPcs, ZkBbValMmcs};

pub use lib_q_stark_fri::HIDING_MARGIN;

/// The statement a proof belongs to; part of the Fiat–Shamir domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Statement {
    /// Credential presentation.
    Credential = 1,
    /// Proof of personhood (membership + nullifier).
    Membership = 2,
    /// Rate-limited token spend.
    Token = 3,
    /// Blind-issuance request (no tree: depth 0).
    Issuance = 4,
}

/// Fiat–Shamir domain tag: `"libq.anon.v1.fs" ‖ statement ‖ depth ‖ log_blowup ‖ queries(u16) ‖
/// pow ‖ ext_degree`. Every transcript starts with it, so a proof cannot be replayed under another
/// statement, tree depth or parameter set.
fn transcript_tag(stmt: Statement, depth: u8) -> Vec<u8> {
    let mut tag = b"libq.anon.v1.fs".to_vec();
    tag.push(stmt as u8);
    tag.push(depth);
    tag.push(LOG_BLOWUP as u8);
    tag.extend_from_slice(&(NUM_QUERIES as u16).to_le_bytes());
    tag.push(POW_BITS as u8);
    tag.push(CHALLENGE_EXT_DEGREE as u8);
    tag
}

/// The hiding prover needs `h >= queries + 2·[EF:F] + margin` random rows (`h` = trace height):
/// each column reveals one evaluation per query plus two out-of-domain extension points, and fewer
/// masking rows than evaluations lets a verifier solve for the witness (review finding F1).
pub fn require_hiding_rows(trace_height: usize) -> Result<()> {
    if trace_height < lib_q_stark_fri::min_hiding_rows(NUM_QUERIES, CHALLENGE_EXT_DEGREE) {
        return Err(AnonError::InvalidParameter(
            "trace too short to hide the witness",
        ));
    }
    Ok(())
}

/// FRI `log2(blowup)`; the AIRs have constraint degree 8 (`x^7` S-box times a selector gate), so
/// the quotient needs `>= 3`.
pub const LOG_BLOWUP: usize = 4;
/// FRI queries.
pub const NUM_QUERIES: usize = 96;
/// Grinding bits (halved against a quantum adversary).
pub const POW_BITS: usize = 20;
/// Degree of the challenge extension `BinomialExtensionField<BabyBear, 8>`.
pub const CHALLENGE_EXT_DEGREE: usize = 8;
/// Maximum AIR constraint degree: the `x^7` S-box times one selector gate.
pub const MAX_CONSTRAINT_DEGREE: usize = SBOX_DEGREE as usize + 1;
/// Output bits of the Merkle / transcript hash (SHAKE256 at 32 bytes).
pub const MERKLE_HASH_BITS: usize = 256;
/// BabyBear modulus.
pub const BABY_BEAR_P: u64 = 2_013_265_921;
/// BCIKS20 / BCGM `m`.
const M: f64 = 3.0;

/// Seeds used to build the verifier config. The verifier needs no prover entropy; these only
/// satisfy the constructor.
const VERIFIER_VAL_SEED: [u8; 32] = [0u8; 32];
const VERIFIER_PCS_SEED: [u8; 32] = [1u8; 32];

fn build_config(stmt: Statement, depth: u8, val_seed: [u8; 32], pcs_seed: [u8; 32]) -> ZkBbConfig {
    let shake = Shake256Hash {};
    let hash = SerializingHasher::new(shake);
    let compress = CompressionFunctionFromHasher::new(shake);
    let val_mmcs = ZkBbValMmcs::new(hash, compress, Kt128Rng::from_seed_bytes(val_seed));
    let challenge_mmcs = ZkBbChallengeMmcs::new(val_mmcs.clone());
    let fri_params = FriParameters {
        log_blowup: LOG_BLOWUP,
        log_final_poly_len: 0,
        num_queries: NUM_QUERIES,
        proof_of_work_bits: POW_BITS,
        mmcs: challenge_mmcs,
    };
    let pcs = ZkBbPcs::new(
        BabyBearDft::default(),
        val_mmcs,
        fri_params,
        4,
        Kt128Rng::from_seed_bytes(pcs_seed),
    );
    let challenger = BbChallenger::from_hasher(transcript_tag(stmt, depth), Shake256Hash {});
    StarkConfig::new(pcs, challenger)
}

/// The pinned verifier config for `stmt` over a tree of `depth` levels (fixed dummy seeds; they do
/// not affect verification). The caller never supplies FRI parameters.
pub(crate) fn verifier_config(stmt: Statement, depth: u8) -> ZkBbConfig {
    build_config(stmt, depth, VERIFIER_VAL_SEED, VERIFIER_PCS_SEED)
}

/// Prover config with two independent, fresh 32-byte seeds from the OS CSPRNG.
pub(crate) fn prover_config(stmt: Statement, depth: u8) -> Result<ZkBbConfig> {
    let (mut val, mut pcs) = ([0u8; 32], [0u8; 32]);
    lib_q_random::fill_entropy(&mut val).map_err(|_| AnonError::Entropy)?;
    lib_q_random::fill_entropy(&mut pcs).map_err(|_| AnonError::Entropy)?;
    Ok(build_config(stmt, depth, val, pcs))
}

/// Prover config from explicit seeds. Reusing or predicting a seed voids zero knowledge, so this
/// exists for known-answer tests only.
#[cfg(test)]
pub(crate) fn prover_config_with_seeds(
    stmt: Statement,
    depth: u8,
    val_seed: [u8; 32],
    pcs_seed: [u8; 32],
) -> ZkBbConfig {
    build_config(stmt, depth, val_seed, pcs_seed)
}

/// Soundness terms in bits for one proof shape.
#[derive(Debug, Clone, PartialEq)]
pub struct SecurityBits {
    /// `log2 |F_{p^8}|`.
    pub challenge_field: f64,
    /// DEEP-ALI Schwartz–Zippel term.
    pub deep_ali: f64,
    /// BCGM Lemma 9.3 `eps_MCA`.
    pub eps_mca: f64,
    /// BCIKS20 Lemma 8.2 `eps_C`.
    pub eps_c: f64,
    /// BCIKS20 Thm 8.3 query term with grinding Grover-halved (post-quantum, proven).
    pub query_proven_pq: f64,
    /// `-log2(2^-eps_mca + 2^-eps_c + 2^-query)` post-quantum.
    pub eps_fri_proven_pq: f64,
    /// Capacity-conjecture query term with grinding halved (post-quantum, conjectured).
    pub query_conjectured_pq: f64,
    /// Merkle/transcript hash collision bits.
    pub hash_collision: f64,
    /// Poseidon2 sponge capacity collision bits (`CAPACITY` cells).
    pub sponge_collision: f64,
    /// `min(deep_ali, eps_fri_proven_pq, hash_collision, sponge_collision)` (standard IOP Fiat–Shamir
    /// model, NIST Category 2 hash collision).
    pub overall_proven_pq: f64,
    /// `min(deep_ali, query_conjectured_pq, hash_collision, sponge_collision)` (standard IOP model).
    pub overall_conjectured_pq: f64,
    /// Conservative BHT quantum collision bound on SHAKE256-256 (`MERKLE_HASH_BITS / 3`).
    pub bht_hash_collision: f64,
    /// Conservative BHT quantum collision bound on the Poseidon2 sponge capacity
    /// (`CAPACITY * log2(p) / 3`).
    pub bht_sponge_collision: f64,
    /// Conservative square-root QROM heuristic on the proven IOP soundness
    /// (`min(deep_ali/2, eps_fri_proven_pq/2, bht_hash_collision, bht_sponge_collision)`).
    /// Note: halving exponents captures quadratic Fiat–Shamir loss only; it is not a full CMS19
    /// reduction accounting for per-round RO query factors.
    pub qrom_sqrt_proven_pq: f64,
    /// Conservative square-root QROM heuristic on the conjectured IOP soundness, still strictly
    /// capped by generic quantum collision bounds (`bht_hash_collision`, `bht_sponge_collision`).
    pub qrom_sqrt_conjectured_pq: f64,
}

fn log2(x: f64) -> f64 {
    x.log2()
}

/// Compute the soundness terms for a proof whose `degree_bits` is `degree_bits` and whose opened
/// values number `batched` (`trace_local + trace_next + quotient chunks + random`; count it with
/// [`opened_count`]). The FRI domain priced is `2^(degree_bits + LOG_BLOWUP)`.
pub fn security_bits(degree_bits: usize, batched: usize) -> SecurityBits {
    let rho = 2f64.powi(-(LOG_BLOWUP as i32));
    let lde_log2 = (degree_bits + LOG_BLOWUP) as i32;
    let n = 2f64.powi(lde_log2);
    let field_bits = CHALLENGE_EXT_DEGREE as f64 * log2(BABY_BEAR_P as f64);
    let d = batched as f64 - 1.0;
    let rounds = f64::from(lde_log2) - LOG_BLOWUP as f64;
    let mca = (M + 0.5).powi(7) * d * n * n / (3.0 * rho.powf(1.5));
    let lemma = (M + 0.5).powi(7) * n * n / (2.0 * rho.powf(1.5))
        + (2.0 * M + 1.0) * (n + 1.0) * (2.0 * rounds) / rho.sqrt();
    let eps_mca = field_bits - log2(mca);
    let eps_c = field_bits - log2(lemma);
    let pq_pow = POW_BITS as f64 / 2.0;
    let query_proven_pq =
        -(NUM_QUERIES as f64) * log2(rho.sqrt() * (1.0 + 1.0 / (2.0 * M))) + pq_pow;
    let eps_fri_proven_pq =
        -log2(2f64.powf(-eps_mca) + 2f64.powf(-eps_c) + 2f64.powf(-query_proven_pq));
    let query_conjectured_pq = (NUM_QUERIES * LOG_BLOWUP) as f64 + pq_pow;
    let deep_ali = field_bits - log2(MAX_CONSTRAINT_DEGREE as f64 * n);
    let hash_collision = MERKLE_HASH_BITS as f64 / 2.0;
    let sponge_collision = (CAPACITY as f64) * log2(BABY_BEAR_P as f64) / 2.0;
    let floor = hash_collision.min(sponge_collision);
    let bht_hash_collision = MERKLE_HASH_BITS as f64 / 3.0;
    let bht_sponge_collision = (CAPACITY as f64) * log2(BABY_BEAR_P as f64) / 3.0;
    let bht_floor = bht_hash_collision.min(bht_sponge_collision);
    let qrom_sqrt_proven_pq = (deep_ali / 2.0).min(eps_fri_proven_pq / 2.0).min(bht_floor);
    let qrom_sqrt_conjectured_pq = (deep_ali / 2.0)
        .min(query_conjectured_pq / 2.0)
        .min(bht_floor);
    SecurityBits {
        challenge_field: field_bits,
        deep_ali,
        eps_mca,
        eps_c,
        query_proven_pq,
        eps_fri_proven_pq,
        query_conjectured_pq,
        hash_collision,
        sponge_collision,
        overall_proven_pq: deep_ali.min(eps_fri_proven_pq).min(floor),
        overall_conjectured_pq: deep_ali.min(query_conjectured_pq).min(floor),
        bht_hash_collision,
        bht_sponge_collision,
        qrom_sqrt_proven_pq,
        qrom_sqrt_conjectured_pq,
    }
}

/// Number of opened evaluations FRI batches for `proof` (the `l` of the soundness accounting).
pub fn opened_count<SC: lib_q_stark::StarkGenericConfig>(proof: &lib_q_stark::Proof<SC>) -> usize {
    let o = &proof.opened_values;
    o.trace_local.len()
        + o.trace_next.len()
        + o.quotient_chunks.iter().map(|c| c.len()).sum::<usize>()
        + o.random.as_ref().map_or(0, |r| r.len())
}

/// The Poseidon2 permutation shape the hash uses (no security claim attached: round-count
/// adequacy is the inherited O1/O4 obligation of `membership-arm-b-obligation-packet.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Poseidon2Shape {
    /// State width in BabyBear cells.
    pub width: usize,
    /// Full rounds `R_F`.
    pub full_rounds: usize,
    /// Partial rounds `R_P`.
    pub partial_rounds: usize,
    /// S-box exponent.
    pub sbox_degree: u64,
    /// Sponge rate in cells.
    pub rate: usize,
    /// Sponge capacity in cells.
    pub capacity: usize,
    /// Digest cells.
    pub digest_cells: usize,
}

/// The shape of the Poseidon2 instance behind every hash of this module.
pub const POSEIDON2: Poseidon2Shape = Poseidon2Shape {
    width: WIDTH,
    full_rounds: 2 * HALF_FULL_ROUNDS,
    partial_rounds: PARTIAL_ROUNDS,
    sbox_degree: SBOX_DEGREE,
    rate: RATE,
    capacity: CAPACITY,
    digest_cells: WIDE_DIGEST_ELEMS,
};

#[cfg(test)]
mod tests {
    use super::*;

    /// The computed terms agree with `tools/fri_soundness.py` for the Arm-B zk row
    /// (`lde_log2 = 27`, `l = 3534`): 128 overall, SHAKE256 binding.
    #[test]
    fn reproduces_the_reference_calculator_row() {
        let s = security_bits(27 - LOG_BLOWUP, 3_534);
        assert!(
            (s.challenge_field - 247.26).abs() < 0.01,
            "{}",
            s.challenge_field
        );
        assert!(
            (s.query_proven_pq - 180.65).abs() < 0.1,
            "{}",
            s.query_proven_pq
        );
        assert!(
            (s.sponge_collision - 139.08).abs() < 0.05,
            "{}",
            s.sponge_collision
        );
        assert_eq!(s.overall_proven_pq, 128.0);
        assert_eq!(s.overall_conjectured_pq, 128.0);
        assert!((s.bht_hash_collision - 256.0 / 3.0).abs() < 1e-9);
        assert!((s.bht_sponge_collision - 92.72).abs() < 0.1);
        assert!((s.qrom_sqrt_proven_pq - s.eps_fri_proven_pq / 2.0).abs() < 1e-9);
        assert!(s.qrom_sqrt_proven_pq <= s.bht_hash_collision);
        assert_eq!(s.qrom_sqrt_conjectured_pq, s.bht_hash_collision);
        assert!(s.qrom_sqrt_conjectured_pq <= s.bht_sponge_collision);
    }

    #[test]
    fn smaller_priced_domain_only_helps_and_degree_bits_follow_height() {
        let wide = security_bits(27 - LOG_BLOWUP, 3_534);
        let narrow = security_bits(12, 3_534);
        assert!(narrow.eps_fri_proven_pq > wide.eps_fri_proven_pq);
        assert!(narrow.deep_ali > wide.deep_ali);
        assert_eq!(POSEIDON2.capacity, 9);
    }
}
