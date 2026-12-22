//! Integration tests for the public unlinkable membership API
//! (`lib_q_zkp::membership`, `libq.zkfri.membership.v0`).
//!
//! Exercises the prove/verify contract, the nullifier properties (determinism, context
//! unlinkability, double-use linkability), verifier negatives, input validation / DoS limits,
//! and the wire serialization — all through the crate's public surface, as an external
//! consumer would. Every proof uses the production hiding parameters, so the tests that only
//! need a valid proof share one.
//!
//! RED: the membership tier is gated behind the membership freeze review (Poseidon-256 round
//! counts unverified for GF(p²)); these tests pin behaviour, not a soundness sign-off.

use std::sync::LazyLock;

use lib_q_stark_field::extension::Complex;
use lib_q_stark_field_testing::assert_rejects_changed_public_inputs;
use lib_q_stark_mersenne31::Mersenne31;
use lib_q_zkp::air::{
    CTX_ELEMS, SECRET_T_ELEMS, WideDigest, membership_leaf, membership_nullifier,
};
use lib_q_zkp::membership::{
    CTX_BYTES, MAX_DEPTH, MembershipWitness, PUBLIC_STATEMENT_BYTES, SIGNAL_BYTES,
    WIDE_DIGEST_BYTES, decode_public_statement, membership_signal, prove_unlinkable_membership_zk,
    public_statement_bytes, statement_domain, verify_unlinkable_membership_bytes,
    verify_unlinkable_membership_zk, wide_digest_from_bytes, wide_digest_to_bytes,
};
use lib_q_zkp::merkle::WidePoseidonMerkleTree;
use lib_q_zkp::{ProofMetadata, ZkpProof};

type Fe = Complex<Mersenne31>;

fn fe(x: u32) -> Fe {
    Complex::<Mersenne31>::from(Mersenne31::new(x))
}
fn secret(seed: u32) -> [Fe; SECRET_T_ELEMS] {
    core::array::from_fn(|i| fe(seed * 7 + i as u32 + 1))
}
fn ctx_of(seed: u32) -> [Fe; CTX_ELEMS] {
    core::array::from_fn(|i| fe(seed * 13 + i as u32 + 100))
}

/// The signal of a stand-in ballot ciphertext numbered `seed`.
fn ballot_signal(seed: u32) -> WideDigest {
    membership_signal(format!("ballot ciphertext #{seed}").as_bytes())
}

fn build(n: u32) -> (WidePoseidonMerkleTree, Vec<[Fe; SECRET_T_ELEMS]>) {
    let secrets: Vec<_> = (0..n).map(secret).collect();
    let leaves: Vec<WideDigest> = secrets.iter().map(membership_leaf).collect();
    let tree = WidePoseidonMerkleTree::from_leaf_digests(&leaves).expect("tree");
    (tree, secrets)
}

fn witness(
    tree: &WidePoseidonMerkleTree,
    secrets: &[[Fe; SECRET_T_ELEMS]],
    index: usize,
    ctx_seed: u32,
) -> MembershipWitness {
    let (path_bits, siblings) = tree.path(index).expect("path");
    MembershipWitness {
        t: secrets[index],
        ctx: ctx_of(ctx_seed),
        signal: ballot_signal(ctx_seed),
        path_bits,
        siblings,
    }
}

struct Ballot {
    root: WideDigest,
    secrets: Vec<[Fe; SECRET_T_ELEMS]>,
    witness: MembershipWitness,
    nullifier: WideDigest,
    proof: ZkpProof,
}

/// Member 4 of 6 (depth 3, padded internally) voting in election 2.
static BALLOT: LazyLock<Ballot> = LazyLock::new(|| {
    let (tree, secrets) = build(6);
    let witness = witness(&tree, &secrets, 4, 2);
    let (nullifier, proof) = prove_unlinkable_membership_zk(&witness).expect("prove");
    Ballot {
        root: tree.root(),
        secrets,
        witness,
        nullifier,
        proof,
    }
});

fn verifies(
    proof: &ZkpProof,
    root: &WideDigest,
    ctx: &[Fe; CTX_ELEMS],
    nullifier: &WideDigest,
    signal: &WideDigest,
) -> bool {
    verify_unlinkable_membership_zk(proof, root, ctx, nullifier, signal).expect("verify")
}

#[test]
fn round_trip_verifies_against_the_canonical_root() {
    let b = &*BALLOT;
    assert_eq!(b.proof.merkle_tree_depth(), Some(3));
    assert_eq!(
        b.nullifier,
        membership_nullifier(&b.secrets[4], &b.witness.ctx)
    );
    assert!(verifies(
        &b.proof,
        &b.root,
        &b.witness.ctx,
        &b.nullifier,
        &b.witness.signal
    ));
}

#[test]
fn verify_rejects_wrong_public_inputs() {
    let (tree, secrets) = build(6);
    let w = witness(&tree, &secrets, 4, 2);
    let (nullifier, proof) = prove_unlinkable_membership_zk(&w).expect("prove");
    // (root, ctx, nullifier, signal)
    let honest = (tree.root(), w.ctx, nullifier, w.signal);
    let mut changed = Vec::new();
    for i in 0..honest.0.len() {
        let (mut root, mut nullifier, mut signal) = (honest, honest, honest);
        root.0[i] += fe(1);
        nullifier.2[i] += fe(1);
        signal.3[i] += fe(1);
        changed.extend([
            (("root", i), root),
            (("nullifier", i), nullifier),
            (("signal", i), signal),
        ]);
    }
    for i in 0..CTX_ELEMS {
        let mut ctx = honest;
        ctx.1[i] += fe(1);
        changed.push((("ctx", i), ctx));
    }
    // Even with the nullifier the voter WOULD have in another election, it fails.
    let other = ctx_of(22);
    let elsewhere = membership_nullifier(&secrets[4], &other);
    changed.push((("election", 22), (honest.0, other, elsewhere, honest.3)));
    assert_rejects_changed_public_inputs(&honest, changed, |(root, ctx, nullifier, signal)| {
        verifies(&proof, root, ctx, nullifier, signal)
    });
}

/// Freeze-gate O5: the declared `tree_depth` fixes how many zero levels pad the canonical root,
/// so relabelling it is rejected.
#[test]
fn rejects_relabelled_tree_depth() {
    let b = &*BALLOT;
    let mut proof = b.proof.clone();
    proof.metadata = ProofMetadata::UnlinkableMembership {
        tree_depth: 5,
        digest_width: 5,
    };
    assert!(!verifies(
        &proof,
        &b.root,
        &b.witness.ctx,
        &b.nullifier,
        &b.witness.signal
    ));
}

#[test]
fn non_member_secret_does_not_verify_against_tree_root() {
    // A non-member presents a real member's authentication path with their own secret. The
    // prover folds a DIFFERENT root, so verification against the canonical tree root fails.
    let (tree, secrets) = build(8);
    let real = witness(&tree, &secrets, 4, 2);
    let forged = MembershipWitness {
        t: secret(123_456), // not in the tree
        ..real
    };
    let (nullifier, proof) = prove_unlinkable_membership_zk(&forged).expect("prove");
    assert!(!verifies(
        &proof,
        &tree.root(),
        &forged.ctx,
        &nullifier,
        &forged.signal
    ));
}

#[test]
fn input_validation_and_dos_limits() {
    let zero_sib: WideDigest = [fe(0); 5];

    // Depth 0 (empty path) is rejected.
    let empty = MembershipWitness {
        t: secret(1),
        ctx: ctx_of(1),
        signal: ballot_signal(1),
        path_bits: vec![],
        siblings: vec![],
    };
    assert!(prove_unlinkable_membership_zk(&empty).is_err());

    // Depth > MAX_DEPTH is rejected (fast: validated before proving).
    let too_deep = MembershipWitness {
        path_bits: vec![false; MAX_DEPTH + 1],
        siblings: vec![zero_sib; MAX_DEPTH + 1],
        ..empty.clone()
    };
    assert!(prove_unlinkable_membership_zk(&too_deep).is_err());

    // path_bits / siblings length mismatch is rejected.
    let mismatch = MembershipWitness {
        path_bits: vec![false, true, false],
        siblings: vec![zero_sib, zero_sib],
        ..empty
    };
    assert!(prove_unlinkable_membership_zk(&mismatch).is_err());
}

#[test]
fn serialization_round_trips() {
    let (tree, secrets) = build(8);
    let w_ctx = ctx_of(7);
    let nullifier = membership_nullifier(&secrets[3], &w_ctx);

    // Wide digest round-trip.
    let root = tree.root();
    let root_bytes = wide_digest_to_bytes(&root);
    assert_eq!(root_bytes.len(), WIDE_DIGEST_BYTES);
    assert_eq!(wide_digest_from_bytes(&root_bytes).unwrap(), root);

    // Public-statement encoding `root ‖ ctx ‖ N ‖ signal`.
    let signal = ballot_signal(7);
    let stmt = public_statement_bytes(&root, &w_ctx, &nullifier, &signal);
    assert_eq!(stmt.len(), PUBLIC_STATEMENT_BYTES);
    assert_eq!(
        decode_public_statement(&stmt).unwrap(),
        (root, w_ctx, nullifier, signal)
    );
    assert_eq!(
        wide_digest_from_bytes(&stmt[..WIDE_DIGEST_BYTES]).unwrap(),
        root
    );
    assert_eq!(
        wide_digest_from_bytes(&stmt[WIDE_DIGEST_BYTES + CTX_BYTES..]).unwrap(),
        nullifier
    );
    assert_eq!(
        wide_digest_from_bytes(&stmt[PUBLIC_STATEMENT_BYTES - SIGNAL_BYTES..]).unwrap(),
        signal
    );

    // Too-short buffers are rejected, not truncated.
    assert!(wide_digest_from_bytes(&root_bytes[..WIDE_DIGEST_BYTES - 1]).is_err());
}

#[test]
fn statement_domain_is_pinned() {
    assert_eq!(statement_domain(), "libq.zkfri.membership.v0");
}

// ---------------------------------------------------------------------------------------------
// Ballot binding: the `signal` public input. In the e-voting model `ctx` is the election, `N` the
// voter's per-election nullifier and `signal = membership_signal(kem_ciphertext)`.
// ---------------------------------------------------------------------------------------------

/// Known-answer vector for the 136-byte public statement of a fixed witness.
///
/// Provenance: self-generated by this code. The `signal` (last 40 bytes of the statement) was
/// cross-checked against an independent from-scratch cSHAKE256 implementation; the root and `N`
/// are Poseidon-256 outputs with no external reference. A change to the pin is a wire change and
/// must be reviewed as one.
#[test]
fn kat_public_statement_with_bound_ballot_digest() {
    let (tree, secrets) = build(8);
    let ctx = ctx_of(3);
    let stmt = public_statement_bytes(
        &tree.root(),
        &ctx,
        &membership_nullifier(&secrets[5], &ctx),
        &membership_signal(b"KAT ballot ciphertext"),
    );
    assert_eq!(hex::encode(&stmt), KAT_STATEMENT_HEX);
}

const KAT_STATEMENT_HEX: &str = "7a79e038d5d95e4a70ad040fb37b7255ab0cde78cdea2e251ffa5401c574544f5038f3625be2ff7c8b000000000000008c0000000000000085753f2fdb546e39b23d3f51d456f9137bf5317daa5c8d783682ce0690f9e309dc84fb38c439e328506aaf273221c53b8c0fb910c3f3d268293f261214777d7cb6e68076cc6d4a3773cea3012d4c5e47";

/// Ballot substitution: a captured `(N, proof)` re-posted next to a different ciphertext does
/// not verify.
#[test]
fn substituted_ballot_is_rejected() {
    let b = &*BALLOT;
    for payload in [&b"ballot ciphertext #3"[..], b""] {
        assert!(!verifies(
            &b.proof,
            &b.root,
            &b.witness.ctx,
            &b.nullifier,
            &membership_signal(payload)
        ));
    }
}

/// A signal-less statement (the old 96-byte `root ‖ ctx ‖ N`) is a typed error from the byte
/// verifier, never a verification against a missing digest.
#[test]
fn statement_without_ballot_digest_is_a_typed_error() {
    let b = &*BALLOT;
    let full = public_statement_bytes(&b.root, &b.witness.ctx, &b.nullifier, &b.witness.signal);
    let without_signal = &full[..PUBLIC_STATEMENT_BYTES - SIGNAL_BYTES];

    for stmt in [without_signal, &full[..PUBLIC_STATEMENT_BYTES - 1], &[][..]] {
        assert!(
            matches!(
                verify_unlinkable_membership_bytes(&b.proof, stmt),
                Err(lib_q_core::Error::InvalidState { .. })
            ),
            "{}-byte statement must be a typed error",
            stmt.len()
        );
    }
}

/// Re-vote: one voter, one election, a second ballot. The new proof carries the SAME nullifier
/// (so the board's "last one per nullifier counts" rule sees a collision), verifies only for its
/// own ballot, and a different election or member gives a different nullifier.
#[test]
fn revote_nullifier_collides_and_each_ballot_binds() {
    let b = &*BALLOT;
    let mut second = b.witness.clone();
    second.signal = membership_signal(b"second ballot");
    let (n2, p2) = prove_unlinkable_membership_zk(&second).expect("prove");
    assert_eq!(
        b.nullifier, n2,
        "re-votes under one election must collide on N"
    );
    assert_ne!(
        b.proof.data, p2.data,
        "each proof draws fresh blinding randomness"
    );
    let ctx = &b.witness.ctx;
    assert!(verifies(&p2, &b.root, ctx, &n2, &second.signal));
    assert!(!verifies(&p2, &b.root, ctx, &n2, &b.witness.signal));
    assert!(!verifies(&b.proof, &b.root, ctx, &n2, &second.signal));

    assert_ne!(n2, membership_nullifier(&b.secrets[4], &ctx_of(6)));
    assert_ne!(n2, membership_nullifier(&b.secrets[3], ctx));
}
