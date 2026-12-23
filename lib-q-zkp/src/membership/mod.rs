//! Public API for unlinkable set-membership proofs — `libq.zkfri.membership.v0`.
//!
//! Proves the Semaphore/Tornado statement
//!
//! ```text
//! ∃ (secret t, path):  MerkleVerify(root, L = H(t), path)  ∧  N = H(domain ‖ t ‖ ctx)
//!                       ∧  signal bound as a public input
//! reveal only (root, ctx, N, signal);  L and t stay private.
//! ```
//!
//! over the Poseidon-256 wide-digest Merkle tree ([`crate::merkle::WidePoseidonMerkleTree`]),
//! using the [`crate::air::UnlinkableMembershipAir`] circuit and the **hiding** FRI/STARK
//! prover. The single secret trapdoor `t` produces both the Merkle leaf `L` and the
//! context-scoped nullifier `N`, so a member proves admission while the verifier learns only
//! an unlinkable nullifier (double-use under one `ctx` collides on `N`).
//!
//! # Payload binding (`signal`)
//!
//! Every proof binds a `signal`: a wide digest of the payload the proof accompanies (for
//! e-voting, the ballot ciphertext — derive it with [`membership_signal`]). The verifier MUST
//! recompute `signal` from the payload it actually received and pass that, never a value taken
//! from the submitter. `N` does not depend on `signal`, so one member's re-submissions under the
//! same `ctx` share `N` (the last one counts) while each binds its own payload; a captured
//! `(N, proof)` re-posted next to a different payload fails verification.
//!
//! # Power-of-two trace height (path padding)
//!
//! The FRI prover requires a power-of-two trace height, but a tree's path depth `d` is rarely
//! itself a power of two. The path is therefore padded to `D = next_pow2(d)` levels with zero
//! siblings (`dir = left`), so the proof's public root is the deterministic **padded root**
//! `root_D = H(…H(real_root ‖ 0)…)` (`D − d` zero-hashings of the canonical root). The verifier
//! derives `root_D` from the canonical root identically (`d` is carried in the proof metadata),
//! so this is transparent and does not change soundness or unlinkability.
//!
//! RED: Poseidon-256 round counts are NOT verified for GF(p²) (`crate::air::wide_hash`); the
//! whole tier is gated behind the membership freeze review and is NOT proven sound / ZK yet.

extern crate alloc;

use alloc::string::ToString;
use alloc::vec::Vec;

use lib_q_core::{Error, Result};
use lib_q_poseidon::PoseidonField;
use lib_q_stark::StarkGenericConfig;
use lib_q_stark_field::BasedVectorSpace;
use lib_q_stark_fri::min_hiding_rows;

use crate::air::next_power_of_two;
pub use crate::air::unlinkable_membership::MEMBERSHIP_DOMAIN_STR;
use crate::air::unlinkable_membership::{
    CTX_ELEMS, SECRET_T_ELEMS, UnlinkableMembershipAir, generate_membership_trace, membership_leaf,
    membership_nullifier, membership_public_values,
};
use crate::air::wide_hash::{WIDE_DIGEST_ELEMS, WideDigest};
use crate::merkle::wide_node_hash;
use crate::stark::{
    ConfigChallenge, ConfigVal, MembershipZkConfig, StarkProver, StarkVerifier, ZK_NUM_QUERIES,
    membership_zk_config, membership_zk_verifier_config,
};
use crate::{ProofMetadata, ProofType, ZkpProof};

/// Maximum supported tree depth (matches the wide Merkle tree).
pub const MAX_DEPTH: usize = 64;
/// Bytes per wide digest: [`WIDE_DIGEST_ELEMS`] × 8 (each `Complex<Mersenne31>` is 8 bytes).
pub const WIDE_DIGEST_BYTES: usize = WIDE_DIGEST_ELEMS * 8; // 40
/// Bytes for a serialized `ctx`.
pub const CTX_BYTES: usize = CTX_ELEMS * 8; // 16
/// Bytes for a serialized `signal` (one wide digest).
pub const SIGNAL_BYTES: usize = WIDE_DIGEST_BYTES; // 40
/// Bytes of the public statement `root ‖ ctx ‖ N ‖ signal`.
pub const PUBLIC_STATEMENT_BYTES: usize =
    WIDE_DIGEST_BYTES + CTX_BYTES + WIDE_DIGEST_BYTES + SIGNAL_BYTES; // 136

/// Padded path depth of the production hiding (zero-knowledge) prover, and so its trace height.
/// The hiding PCS masks each column with as many random rows as the trace has; the verifier sees
/// one evaluation per FRI query and two out-of-domain extension points, so a shorter trace lets
/// it solve for the witness. Shallower trees are padded up to this with zero siblings.
pub const MIN_ZK_DEPTH: usize =
    min_hiding_rows(ZK_NUM_QUERIES, CHALLENGE_EXT_DEGREE).next_power_of_two();

/// Degree of the challenge extension over the trace value field.
const CHALLENGE_EXT_DEGREE: usize = <ConfigChallenge as BasedVectorSpace<ConfigVal>>::DIMENSION;

/// Padded path depth for a hiding proof of a `depth`-level tree under `config`.
fn zk_padded_depth(depth: usize, config: &MembershipZkConfig) -> usize {
    let hiding = min_hiding_rows(config.pcs().num_queries(), CHALLENGE_EXT_DEGREE);
    core::cmp::max(next_power_of_two(depth), hiding.next_power_of_two())
}

/// The statement domain separator string (`libq.zkfri.membership.v0`).
pub fn statement_domain() -> &'static str {
    MEMBERSHIP_DOMAIN_STR
}

/// Prover inputs for an unlinkable membership proof.
#[derive(Clone)]
pub struct MembershipWitness {
    /// Secret trapdoor `t` (leaf is `L = H(t)`).
    pub t: [PoseidonField; SECRET_T_ELEMS],
    /// Public context the nullifier is scoped to.
    pub ctx: [PoseidonField; CTX_ELEMS],
    /// Public digest of the payload this proof accompanies ([`membership_signal`]). Not an
    /// input to the nullifier.
    pub signal: WideDigest,
    /// Authentication-path direction bits (`true` = running digest is the right child).
    pub path_bits: Vec<bool>,
    /// Authentication-path sibling digests (one per level).
    pub siblings: Vec<WideDigest>,
}

/// The trapdoor and the path (which says who the member is) are wiped; `ctx` and `signal` are
/// public.
impl Drop for MembershipWitness {
    fn drop(&mut self) {
        crate::air::anon_v1_trace::scrub_cells(&mut self.t);
        for s in &mut self.siblings {
            crate::air::anon_v1_trace::scrub_cells(s);
        }
        zeroize::Zeroize::zeroize(&mut self.path_bits);
    }
}

impl zeroize::ZeroizeOnDrop for MembershipWitness {}

mod signal;
mod wire;
pub use signal::*;
pub use wire::*;

// ---------------------------------------------------------------------------
// Path folding / padding
// ---------------------------------------------------------------------------

/// Fold a leaf up an authentication path to the (real) root.
fn fold_path(leaf: &WideDigest, path_bits: &[bool], siblings: &[WideDigest]) -> WideDigest {
    let mut cur = *leaf;
    for (bit, sib) in path_bits.iter().zip(siblings.iter()) {
        cur = if *bit {
            wide_node_hash(sib, &cur)
        } else {
            wide_node_hash(&cur, sib)
        };
    }
    cur
}

/// Extend a root by `extra` zero-sibling levels (`dir = left`) — the padded root.
fn pad_root(root: &WideDigest, extra: usize) -> WideDigest {
    let zero = [PoseidonField::default(); WIDE_DIGEST_ELEMS];
    let mut cur = *root;
    for _ in 0..extra {
        cur = wide_node_hash(&cur, &zero);
    }
    cur
}

/// `Some(1 << bits)` when the shift is representable in a `usize`, `None` otherwise.
///
/// Used on `degree_bits` values taken straight off the wire: a bare `1usize << bits` panics
/// ("attempt to shift left with overflow") under `overflow-checks` and silently wraps in a plain
/// release build, both before any verifier-side bound on `degree_bits` has run.
fn pow2_checked(bits: usize) -> Option<usize> {
    u32::try_from(bits).ok().and_then(|b| 1usize.checked_shl(b))
}

// ---------------------------------------------------------------------------
// Prove / verify
// ---------------------------------------------------------------------------

/// Prove unlinkable membership with the **hiding (zero-knowledge)** prover: the witness (`t`,
/// leaf `L`, path) is hidden by the hiding FRI PCS (salted trace commitments + blinding
/// polynomials). There is no transparent prover.
///
/// Returns `(nullifier, proof)`. The verifier checks the proof against the **canonical** tree
/// root (it re-derives the padded root internally).
///
/// The two blinding seeds (commitment salts and FRI blinding polynomials) are drawn
/// independently from the OS CSPRNG on every call; callers cannot supply or reuse them. The tree
/// path is padded to [`MIN_ZK_DEPTH`] rows.
///
/// RED / freeze-gate O4: the hiding PCS is wired with a cryptographic RNG and the proof
/// verifies, but the formal ZK / simulator argument over GF(p²) is **pending cryptographer
/// sign-off** — do not rely on the privacy claim until then.
///
/// # Errors
///
/// Returns an error if the witness is malformed or no OS entropy source is available (e.g. a
/// bare-metal `no_std` target); it never falls back to weak seeds.
pub fn prove_unlinkable_membership_zk(
    witness: &MembershipWitness,
) -> Result<(WideDigest, ZkpProof)> {
    let config = membership_zk_config().map_err(|e| Error::InternalError {
        operation: "prove_unlinkable_membership_zk".into(),
        details: e.to_string(),
    })?;
    prove_unlinkable_membership_zk_with_config(witness, config)
}

/// Hiding membership proof with an explicit ZK config (the config carries the blinding entropy
/// and FRI params). Crate-private so that only [`prove_unlinkable_membership_zk`] chooses seeds;
/// tests use fast query params. The config's `log_blowup` MUST be >= 3 for the degree-5 AIR.
pub(crate) fn prove_unlinkable_membership_zk_with_config(
    witness: &MembershipWitness,
    config: MembershipZkConfig,
) -> Result<(WideDigest, ZkpProof)> {
    let depth = witness.path_bits.len();
    if depth == 0 || depth > MAX_DEPTH {
        return Err(Error::InvalidState {
            operation: "prove_unlinkable_membership_zk".into(),
            reason: alloc::format!("tree depth {depth} must be in 1..={MAX_DEPTH}"),
        });
    }
    if witness.siblings.len() != depth {
        return Err(Error::InvalidState {
            operation: "prove_unlinkable_membership_zk".into(),
            reason: alloc::format!(
                "siblings length {} != path_bits length {depth}",
                witness.siblings.len()
            ),
        });
    }

    // Pad to a power-of-two height tall enough to hide the witness.
    let padded = zk_padded_depth(depth, &config);
    let zero = [PoseidonField::default(); WIDE_DIGEST_ELEMS];
    let mut bits = witness.path_bits.clone();
    let mut sibs = witness.siblings.clone();
    for _ in depth..padded {
        bits.push(false);
        sibs.push(zero);
    }

    let leaf = membership_leaf(&witness.t);
    let root = fold_path(&leaf, &bits, &sibs);
    let nullifier = membership_nullifier(&witness.t, &witness.ctx);

    let trace = generate_membership_trace(&witness.t, &witness.ctx, &witness.signal, &bits, &sibs);
    let public_values = membership_public_values(&root, &witness.ctx, &nullifier, &witness.signal);

    let proof = StarkProver::new(config)
        .prove(&UnlinkableMembershipAir, trace, &public_values)
        .map_err(|e| Error::InternalError {
            operation: "unlinkable membership zk prove".into(),
            details: e.to_string(),
        })?;

    let zkp = ZkpProof::from_stark_proof(
        &proof,
        ProofMetadata::UnlinkableMembership {
            tree_depth: depth as u8,
            digest_width: WIDE_DIGEST_ELEMS as u8,
        },
    )?;
    Ok((nullifier, zkp))
}

/// Verify a hiding unlinkable membership proof against the **canonical** tree root. `signal`
/// MUST be recomputed by the verifier from the payload it received (see [`membership_signal`]);
/// a proof made for a different payload is rejected.
///
/// The verifier needs only the (public) FRI parameters, NOT the prover's blinding seeds.
pub fn verify_unlinkable_membership_zk(
    proof: &ZkpProof,
    root: &WideDigest,
    ctx: &[PoseidonField; CTX_ELEMS],
    nullifier: &WideDigest,
    signal: &WideDigest,
) -> Result<bool> {
    let config = membership_zk_verifier_config();
    verify_unlinkable_membership_zk_with_config(proof, root, ctx, nullifier, signal, config)
}

/// Verify a hiding membership proof with an explicit ZK config (FRI params must match the
/// prover's; the blinding seeds need not — the verifier does not use the prover's randomness).
/// Crate-private: the public verifier pins the production parameters.
pub(crate) fn verify_unlinkable_membership_zk_with_config(
    proof: &ZkpProof,
    root: &WideDigest,
    ctx: &[PoseidonField; CTX_ELEMS],
    nullifier: &WideDigest,
    signal: &WideDigest,
    config: MembershipZkConfig,
) -> Result<bool> {
    if proof.proof_type != ProofType::Stark || proof.data.is_empty() {
        return Ok(false);
    }
    let depth = match &proof.metadata {
        ProofMetadata::UnlinkableMembership {
            tree_depth,
            digest_width,
        } => {
            if *digest_width as usize != WIDE_DIGEST_ELEMS {
                return Ok(false);
            }
            *tree_depth as usize
        }
        _ => return Ok(false),
    };
    if depth == 0 || depth > MAX_DEPTH {
        return Ok(false);
    }

    // Re-derive the padded root (same padding the ZK prover used).
    let padded = zk_padded_depth(depth, &config);
    let padded_root = pad_root(root, padded - depth);
    let public_values = membership_public_values(&padded_root, ctx, nullifier, signal);

    let stark_proof = proof.to_stark_proof::<MembershipZkConfig>()?;

    // Depth-confusion guard (freeze-gate O5): the proof's actual STARK trace height must equal
    // the padded depth implied by the declared `tree_depth`, so the metadata cannot relabel it.
    // The hiding prover uses ONE extra degree bit for randomization, so the proof's trace degree
    // is `padded * 2`.
    //
    // Checked shift: `degree_bits` is an unvalidated postcard field and this compare runs
    // upstream of `StarkVerifier::verify`'s own `degree_bits` guards, so a bare `1usize << bits`
    // would panic under `overflow-checks` and silently wrap otherwise.
    if pow2_checked(stark_proof.degree_bits) != Some(padded * 2) {
        return Ok(false);
    }

    match StarkVerifier::new(config).verify(&UnlinkableMembershipAir, &stark_proof, &public_values)
    {
        Ok(()) => Ok(true),
        Err(_) => Ok(false),
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use lib_q_stark_field::extension::Complex;
    use lib_q_stark_mersenne31::Mersenne31;

    use super::*;
    use crate::merkle::WidePoseidonMerkleTree;
    pub(crate) use crate::stark::membership_zk_config_with_seed_bytes;

    pub(crate) fn fe(x: u32) -> PoseidonField {
        Complex::<Mersenne31>::from(Mersenne31::new(x))
    }
    pub(crate) fn secret(seed: u32) -> [PoseidonField; SECRET_T_ELEMS] {
        core::array::from_fn(|i| fe(seed * 7 + i as u32 + 1))
    }
    pub(crate) fn ctx_of(seed: u32) -> [PoseidonField; CTX_ELEMS] {
        core::array::from_fn(|i| fe(seed * 13 + i as u32 + 100))
    }
    /// The signal of a stand-in ballot ciphertext numbered `seed`.
    pub(crate) fn ballot_signal(seed: u32) -> WideDigest {
        membership_signal(alloc::format!("ballot ciphertext #{seed}").as_bytes())
    }

    /// Hiding config with test FRI parameters (2 queries, 1 PoW bit) and fixed seeds.
    pub(crate) fn fast_zk_config() -> MembershipZkConfig {
        membership_zk_config_with_seed_bytes(3, 2, 1, [11u8; 32], [22u8; 32])
    }

    /// Build a tree with `n` members (non-pow2 depth on purpose) and return it + secrets.
    pub(crate) fn build(n: u32) -> (WidePoseidonMerkleTree, Vec<[PoseidonField; SECRET_T_ELEMS]>) {
        let secrets: Vec<_> = (0..n).map(secret).collect();
        let leaves: Vec<WideDigest> = secrets.iter().map(membership_leaf).collect();
        let tree = WidePoseidonMerkleTree::from_leaf_digests(&leaves).expect("tree");
        (tree, secrets)
    }

    pub(crate) fn witness_for(
        tree: &WidePoseidonMerkleTree,
        secrets: &[[PoseidonField; SECRET_T_ELEMS]],
        index: usize,
        ctx_seed: u32,
    ) -> MembershipWitness {
        let (path_bits, siblings) = tree.path(index).expect("path");
        MembershipWitness {
            t: secrets[index],
            ctx: ctx_of(ctx_seed),
            signal: ballot_signal(1),
            path_bits,
            siblings,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use super::*;

    #[test]
    fn prove_verify_round_trip_nonpow2_depth() {
        // 6 members → padded to 8 leaves → depth 3 (NOT a power of two ⇒ exercises padding).
        let (tree, secrets) = build(6);
        assert_eq!(tree.depth(), 3);
        let w = witness_for(&tree, &secrets, 4, 2);
        let (nullifier, proof) =
            prove_unlinkable_membership_zk_with_config(&w, fast_zk_config()).expect("prove");

        assert_eq!(proof.merkle_tree_depth(), Some(3));
        assert!(
            verify_unlinkable_membership_zk_with_config(
                &proof,
                &tree.root(),
                &w.ctx,
                &nullifier,
                &w.signal,
                fast_zk_config()
            )
            .expect("verify"),
            "valid proof must verify against the canonical root"
        );
    }

    #[test]
    fn verify_rejects_wrong_root_ctx_nullifier() {
        let (tree, secrets) = build(6);
        let w = witness_for(&tree, &secrets, 1, 7);
        let (nullifier, proof) =
            prove_unlinkable_membership_zk_with_config(&w, fast_zk_config()).expect("prove");
        let verify = |root: &WideDigest, ctx: &[PoseidonField; CTX_ELEMS], n: &WideDigest| {
            verify_unlinkable_membership_zk_with_config(
                &proof,
                root,
                ctx,
                n,
                &w.signal,
                fast_zk_config(),
            )
            .unwrap()
        };

        assert!(!verify(&membership_leaf(&secret(999)), &w.ctx, &nullifier));
        assert!(!verify(&tree.root(), &ctx_of(8), &nullifier));
        let mut bad_n = nullifier;
        bad_n[0] += fe(1);
        assert!(!verify(&tree.root(), &w.ctx, &bad_n));
    }

    #[test]
    fn nullifier_unlinkable_across_ctx() {
        let t = secret(3);
        let n1 = membership_nullifier(&t, &ctx_of(1));
        let n2 = membership_nullifier(&t, &ctx_of(2));
        assert_ne!(n1, n2);
        assert_eq!(statement_domain(), "libq.zkfri.membership.v0");
    }

    /// O4: the verifier needs only the FRI params (not the prover's blinding seeds), fresh
    /// blinding entropy yields DISTINCT proof bytes (the randomization is real) and the
    /// nullifier is independent of blinding. Uses fast ZK query params (`log_blowup=3` is
    /// mandatory for the degree-5 AIR). Depth 3 is padded to the hiding floor.
    #[test]
    fn zk_round_trip_and_distinct_proofs() {
        let (tree, secrets) = build(6);
        let w = witness_for(&tree, &secrets, 4, 2);

        // Cryptographic ([u8;32] KT128-seeded) hiding path with fast query params.
        let (n1, p1) = prove_unlinkable_membership_zk_with_config(
            &w,
            membership_zk_config_with_seed_bytes(3, 2, 1, [11u8; 32], [22u8; 32]),
        )
        .expect("zk prove 1");
        let (n2, p2) = prove_unlinkable_membership_zk_with_config(
            &w,
            membership_zk_config_with_seed_bytes(3, 2, 1, [33u8; 32], [44u8; 32]),
        )
        .expect("zk prove 2");

        assert_eq!(
            n1, n2,
            "nullifier depends only on (t, ctx), not on blinding"
        );
        assert_ne!(
            p1.data, p2.data,
            "fresh blinding entropy ⇒ distinct ZK proof bytes"
        );
        assert_eq!(p1.merkle_tree_depth(), Some(3));

        // Verifier succeeds with seeds unrelated to either prover's.
        for p in [&p1, &p2] {
            assert!(
                verify_unlinkable_membership_zk_with_config(
                    p,
                    &tree.root(),
                    &w.ctx,
                    &n1,
                    &w.signal,
                    membership_zk_config_with_seed_bytes(3, 2, 1, [0u8; 32], [1u8; 32])
                )
                .expect("zk verify")
            );
        }
        // A different payload's signal is rejected under the hiding verifier.
        assert!(
            !verify_unlinkable_membership_zk_with_config(
                &p1,
                &tree.root(),
                &w.ctx,
                &n1,
                &ballot_signal(2),
                membership_zk_config_with_seed_bytes(3, 2, 1, [0u8; 32], [1u8; 32])
            )
            .unwrap()
        );
        // Wrong root rejected.
        assert!(
            !verify_unlinkable_membership_zk_with_config(
                &p1,
                &membership_leaf(&secret(999)),
                &w.ctx,
                &n1,
                &w.signal,
                membership_zk_config_with_seed_bytes(3, 2, 1, [0u8; 32], [1u8; 32])
            )
            .unwrap()
        );
    }

    #[test]
    fn auto_prover_entropy_source_is_available_and_nondegenerate() {
        // The foolproof auto-prover draws its blinding seeds from the OS CSPRNG. Confirm that
        // source is present and non-degenerate here (independent draws differ, never all-zero).
        // The full auto prove uses production FRI params and is covered by the `_with_config`
        // round-trip + the underlying explicit-seed prover.
        let mut a = [0u8; 32];
        if lib_q_random::fill_entropy(&mut a).is_ok() {
            let mut b = [0u8; 32];
            lib_q_random::fill_entropy(&mut b).expect("second entropy draw");
            assert_ne!(a, b, "independent OS entropy draws must differ");
            assert_ne!(a, [0u8; 32], "entropy must not be all-zero");
        }
        // If getrandom is unavailable, the auto prover returns an error rather than weak seeds.
    }

    /// F1 regression: `degree_bits` is attacker-controlled (it is just a postcard field) and the
    /// depth-confusion guard shifts by it BEFORE `StarkVerifier::verify`'s own bounds run. A
    /// `degree_bits >= usize::BITS` must be rejected as "not the declared depth", never shifted.
    ///
    /// The crafted proof is a REAL proof whose `degree_bits` field is rewritten, so every earlier
    /// check (proof_type, metadata, depth, postcard decode) passes and control actually reaches
    /// the shift.
    #[test]
    fn verify_zk_rejects_out_of_range_degree_bits_without_shift_overflow() {
        let (tree, secrets) = build(6);
        let w = witness_for(&tree, &secrets, 4, 2);
        let (nullifier, proof) =
            prove_unlinkable_membership_zk_with_config(&w, fast_zk_config()).expect("zk prove");

        let mut stark_proof = proof
            .to_stark_proof::<MembershipZkConfig>()
            .expect("decode real zk proof");
        stark_proof.degree_bits = usize::MAX;
        let tampered = ZkpProof::from_stark_proof(&stark_proof, proof.metadata.clone())
            .expect("re-serialize tampered zk proof");

        assert!(
            !verify_unlinkable_membership_zk_with_config(
                &tampered,
                &tree.root(),
                &w.ctx,
                &nullifier,
                &w.signal,
                membership_zk_config_with_seed_bytes(3, 2, 1, [0u8; 32], [1u8; 32])
            )
            .expect("verify must return, not panic"),
            "out-of-range degree_bits must be rejected"
        );
    }
}
