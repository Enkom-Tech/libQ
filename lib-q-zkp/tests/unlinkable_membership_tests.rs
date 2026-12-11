//! Integration tests for the public unlinkable membership API
//! (`lib_q_zkp::membership`, `libq.zkfri.membership.v0`).
//!
//! Exercises the prove/verify contract, the nullifier properties (determinism, context
//! unlinkability, double-use linkability), verifier negatives, input validation / DoS limits,
//! and the wire serialization — all through the crate's public surface, as an external
//! consumer would. Uses [`fast_proof_config`] so the real STARK prover stays fast.
//!
//! RED: the membership tier is gated behind the membership freeze review (Poseidon-256 round
//! counts unverified for GF(p²)); these tests pin behaviour, not a soundness sign-off.

use lib_q_stark_field::extension::Complex;
use lib_q_stark_mersenne31::Mersenne31;
use lib_q_zkp::air::{
    CTX_ELEMS, SECRET_T_ELEMS, WideDigest, membership_leaf, membership_nullifier,
};
use lib_q_zkp::membership::{
    CTX_BYTES, MAX_DEPTH, MembershipWitness, PUBLIC_STATEMENT_BYTES, SIGNAL_BYTES,
    WIDE_DIGEST_BYTES, decode_public_statement, membership_signal,
    prove_unlinkable_membership_with_config, public_statement_bytes, statement_domain,
    verify_unlinkable_membership_bytes, verify_unlinkable_membership_with_config,
    wide_digest_from_bytes, wide_digest_to_bytes,
};
use lib_q_zkp::merkle::WidePoseidonMerkleTree;
use lib_q_zkp::stark::membership_fast_config;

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

#[test]
fn round_trip_every_member() {
    // 6 members → depth 3 (padded to height 4 internally).
    let (tree, secrets) = build(6);
    let cfg = membership_fast_config();
    for index in 0..6usize {
        let w = witness(&tree, &secrets, index, index as u32);
        let (nullifier, proof) =
            prove_unlinkable_membership_with_config(&w, cfg.clone()).expect("prove");
        assert!(
            verify_unlinkable_membership_with_config(
                &proof,
                &tree.root(),
                &w.ctx,
                &nullifier,
                &w.signal,
                cfg.clone()
            )
            .expect("verify"),
            "member {index} must verify against the canonical root"
        );
    }
}

#[test]
fn round_trip_power_of_two_depth() {
    // 16 members → depth 4 (already a power of two ⇒ no padding).
    let (tree, secrets) = build(16);
    assert_eq!(tree.depth(), 4);
    let cfg = membership_fast_config();
    let w = witness(&tree, &secrets, 13, 1);
    let (nullifier, proof) =
        prove_unlinkable_membership_with_config(&w, cfg.clone()).expect("prove");
    assert!(
        verify_unlinkable_membership_with_config(
            &proof,
            &tree.root(),
            &w.ctx,
            &nullifier,
            &w.signal,
            cfg
        )
        .expect("verify")
    );
}

#[test]
fn nullifier_determinism_and_unlinkability() {
    let (tree, secrets) = build(8);
    let cfg = membership_fast_config();

    // Same member + same ctx ⇒ identical nullifier (double-use is detectable).
    let w1 = witness(&tree, &secrets, 2, 5);
    let (n1, _p1) = prove_unlinkable_membership_with_config(&w1, cfg.clone()).expect("prove");
    let (n1b, _p1b) = prove_unlinkable_membership_with_config(&w1, cfg.clone()).expect("prove");
    assert_eq!(
        n1, n1b,
        "same (t, ctx) ⇒ same nullifier (linkable double-use)"
    );
    assert_eq!(n1, membership_nullifier(&secrets[2], &ctx_of(5)));

    // Same member, different ctx ⇒ unlinkable nullifier.
    let w2 = witness(&tree, &secrets, 2, 6);
    let (n2, _p2) = prove_unlinkable_membership_with_config(&w2, cfg.clone()).expect("prove");
    assert_ne!(n1, n2, "different ctx ⇒ unlinkable nullifier");

    // Different member, same ctx ⇒ different nullifier.
    let w3 = witness(&tree, &secrets, 3, 5);
    let (n3, _p3) = prove_unlinkable_membership_with_config(&w3, cfg).expect("prove");
    assert_ne!(n1, n3, "distinct members ⇒ distinct nullifiers");
}

#[test]
fn verify_rejects_wrong_public_inputs() {
    let (tree, secrets) = build(8);
    let cfg = membership_fast_config();
    let w = witness(&tree, &secrets, 1, 9);
    let (nullifier, proof) =
        prove_unlinkable_membership_with_config(&w, cfg.clone()).expect("prove");

    // Wrong root.
    assert!(
        !verify_unlinkable_membership_with_config(
            &proof,
            &membership_leaf(&secret(4242)),
            &w.ctx,
            &nullifier,
            &w.signal,
            cfg.clone()
        )
        .unwrap()
    );
    // Wrong ctx.
    assert!(
        !verify_unlinkable_membership_with_config(
            &proof,
            &tree.root(),
            &ctx_of(99),
            &nullifier,
            &w.signal,
            cfg.clone()
        )
        .unwrap()
    );
    // Wrong nullifier.
    let mut bad_n = nullifier;
    bad_n[2] += fe(1);
    assert!(
        !verify_unlinkable_membership_with_config(
            &proof,
            &tree.root(),
            &w.ctx,
            &bad_n,
            &w.signal,
            cfg
        )
        .unwrap()
    );
}

#[test]
fn non_member_secret_does_not_verify_against_tree_root() {
    // A non-member presents a real member's authentication path with their own secret. The
    // prover folds a DIFFERENT root, so verification against the canonical tree root fails.
    let (tree, secrets) = build(8);
    let cfg = membership_fast_config();
    let real = witness(&tree, &secrets, 4, 2);

    let forged = MembershipWitness {
        t: secret(123_456), // not in the tree
        ctx: ctx_of(2),
        signal: ballot_signal(2),
        path_bits: real.path_bits.clone(),
        siblings: real.siblings.clone(),
    };
    let (nullifier, proof) =
        prove_unlinkable_membership_with_config(&forged, cfg.clone()).expect("prove");
    assert!(
        !verify_unlinkable_membership_with_config(
            &proof,
            &tree.root(),
            &forged.ctx,
            &nullifier,
            &forged.signal,
            cfg
        )
        .unwrap(),
        "non-member must not verify against the canonical tree root"
    );
}

#[test]
fn input_validation_and_dos_limits() {
    let cfg = membership_fast_config();
    let zero_sib: WideDigest = [fe(0); 5];

    // Depth 0 (empty path) is rejected.
    let empty = MembershipWitness {
        t: secret(1),
        ctx: ctx_of(1),
        signal: ballot_signal(1),
        path_bits: vec![],
        siblings: vec![],
    };
    assert!(prove_unlinkable_membership_with_config(&empty, cfg.clone()).is_err());

    // Depth > MAX_DEPTH is rejected (fast: validated before proving).
    let too_deep = MembershipWitness {
        t: secret(1),
        ctx: ctx_of(1),
        signal: ballot_signal(1),
        path_bits: vec![false; MAX_DEPTH + 1],
        siblings: vec![zero_sib; MAX_DEPTH + 1],
    };
    assert!(prove_unlinkable_membership_with_config(&too_deep, cfg.clone()).is_err());

    // path_bits / siblings length mismatch is rejected.
    let mismatch = MembershipWitness {
        t: secret(1),
        ctx: ctx_of(1),
        signal: ballot_signal(1),
        path_bits: vec![false, true, false],
        siblings: vec![zero_sib, zero_sib],
    };
    assert!(prove_unlinkable_membership_with_config(&mismatch, cfg).is_err());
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
fn rejects_mismatched_declared_depth() {
    // Freeze-gate O5: the declared tree_depth is authenticated against the proof's actual STARK
    // trace height; relabelling it (so next_pow2(depth) != height) must be rejected.
    use lib_q_zkp::ProofMetadata;
    let (tree, secrets) = build(6); // 6 members → depth 3 → padded height 4
    let cfg = membership_fast_config();
    let w = witness(&tree, &secrets, 2, 1);
    let (nullifier, mut proof) =
        prove_unlinkable_membership_with_config(&w, cfg.clone()).expect("prove");

    // Honest proof verifies.
    assert!(
        verify_unlinkable_membership_with_config(
            &proof,
            &tree.root(),
            &w.ctx,
            &nullifier,
            &w.signal,
            cfg.clone()
        )
        .unwrap()
    );

    // Relabel declared depth to 5: next_pow2(5) == 8 != trace height 4 → guard rejects.
    proof.metadata = ProofMetadata::UnlinkableMembership {
        tree_depth: 5,
        digest_width: 5,
        zk: false,
    };
    assert!(
        !verify_unlinkable_membership_with_config(
            &proof,
            &tree.root(),
            &w.ctx,
            &nullifier,
            &w.signal,
            cfg
        )
        .unwrap(),
        "depth-confusion guard must reject a relabelled tree_depth"
    );
}

#[test]
fn statement_domain_is_pinned() {
    assert_eq!(statement_domain(), "libq.zkfri.membership.v0");
}

// ---------------------------------------------------------------------------------------------
// Ballot binding: the `signal` public input. In the e-voting model `ctx` is the election, `N` the
// voter's per-election nullifier and `signal = membership_signal(kem_ciphertext)`.
// ---------------------------------------------------------------------------------------------

/// Known-answer vector for a fixed proof with a bound ballot digest (fast test config): the
/// 136-byte public statement, and the SHA3-256 of the deterministic transparent proof body.
///
/// Provenance: self-generated by this code. The `signal` (last 40 bytes of the statement) was
/// cross-checked against an independent from-scratch cSHAKE256 implementation; the root and `N`
/// are Poseidon-256 outputs with no external reference. A change to either pin is a wire or
/// prover change and must be reviewed as one.
#[test]
fn kat_proof_with_bound_ballot_digest() {
    let (tree, secrets) = build(8);
    let cfg = membership_fast_config();
    let (path_bits, siblings) = tree.path(5).expect("path");
    let w = MembershipWitness {
        t: secrets[5],
        ctx: ctx_of(3),
        signal: membership_signal(b"KAT ballot ciphertext"),
        path_bits,
        siblings,
    };
    let (nullifier, proof) =
        prove_unlinkable_membership_with_config(&w, cfg.clone()).expect("prove");
    let stmt = public_statement_bytes(&tree.root(), &w.ctx, &nullifier, &w.signal);
    assert_eq!(hex::encode(&stmt), KAT_STATEMENT_HEX);

    // Proving is deterministic for fixed inputs (transparent prover).
    let (_, again) = prove_unlinkable_membership_with_config(&w, cfg.clone()).expect("prove");
    assert_eq!(
        again.data, proof.data,
        "transparent proving must be deterministic"
    );
    let digest = {
        use lib_q_sha3::Digest;
        hex::encode(lib_q_sha3::Sha3_256::digest(&proof.data))
    };
    assert_eq!(digest, KAT_PROOF_SHA3_256_HEX);

    assert!(
        verify_unlinkable_membership_with_config(
            &proof,
            &tree.root(),
            &w.ctx,
            &nullifier,
            &w.signal,
            cfg
        )
        .unwrap()
    );
}

const KAT_STATEMENT_HEX: &str = "7a79e038d5d95e4a70ad040fb37b7255ab0cde78cdea2e251ffa5401c574544f5038f3625be2ff7c8b000000000000008c0000000000000085753f2fdb546e39b23d3f51d456f9137bf5317daa5c8d783682ce0690f9e309dc84fb38c439e328506aaf273221c53b8c0fb910c3f3d268293f261214777d7cb6e68076cc6d4a3773cea3012d4c5e47";
const KAT_PROOF_SHA3_256_HEX: &str =
    "15f4661300806969066098287acd270597e4b681e24cf50b7cd213681869b54f";

/// Ballot substitution: a captured `(N, proof)` re-posted next to a different ciphertext does
/// not verify, while it still verifies for the ciphertext it was made for.
#[test]
fn substituted_ballot_is_rejected() {
    let (tree, secrets) = build(8);
    let cfg = membership_fast_config();
    let mut w = witness(&tree, &secrets, 2, 11);
    w.signal = membership_signal(b"voter 2 ballot: candidate A");
    let (nullifier, proof) =
        prove_unlinkable_membership_with_config(&w, cfg.clone()).expect("prove");

    let verify_for = |payload: &[u8]| {
        verify_unlinkable_membership_with_config(
            &proof,
            &tree.root(),
            &w.ctx,
            &nullifier,
            &membership_signal(payload),
            cfg.clone(),
        )
        .unwrap()
    };
    assert!(verify_for(b"voter 2 ballot: candidate A"));
    assert!(
        !verify_for(b"voter 2 ballot: candidate B"),
        "substituted ballot must fail"
    );
    assert!(!verify_for(b""), "empty payload must fail");
}

/// A signal-less statement (the old 96-byte `root ‖ ctx ‖ N`) is a typed error from the byte
/// verifier and from the generic `ZkpVerifier`, never a verification against a missing digest.
#[test]
fn statement_without_ballot_digest_is_a_typed_error() {
    let (tree, secrets) = build(8);
    let w = witness(&tree, &secrets, 6, 4);
    let (nullifier, proof) =
        prove_unlinkable_membership_with_config(&w, membership_fast_config()).expect("prove");
    let full = public_statement_bytes(&tree.root(), &w.ctx, &nullifier, &w.signal);
    let without_signal = &full[..PUBLIC_STATEMENT_BYTES - SIGNAL_BYTES];

    for stmt in [without_signal, &full[..PUBLIC_STATEMENT_BYTES - 1], &[][..]] {
        assert!(
            matches!(
                verify_unlinkable_membership_bytes(&proof, stmt),
                Err(lib_q_core::Error::InvalidState { .. })
            ),
            "{}-byte statement must be a typed error",
            stmt.len()
        );
        assert!(
            lib_q_zkp::ZkpVerifier::new()
                .verify(proof.clone(), stmt)
                .is_err()
        );
    }
}

/// Wrong election: a proof for one election (`ctx`) does not verify under another.
#[test]
fn wrong_election_is_rejected() {
    let (tree, secrets) = build(8);
    let cfg = membership_fast_config();
    let w = witness(&tree, &secrets, 7, 21);
    let (nullifier, proof) =
        prove_unlinkable_membership_with_config(&w, cfg.clone()).expect("prove");

    let other_election = ctx_of(22);
    assert!(
        !verify_unlinkable_membership_with_config(
            &proof,
            &tree.root(),
            &other_election,
            &nullifier,
            &w.signal,
            cfg.clone()
        )
        .unwrap()
    );
    // Even with the nullifier the voter WOULD have in the other election, it fails.
    assert!(
        !verify_unlinkable_membership_with_config(
            &proof,
            &tree.root(),
            &other_election,
            &membership_nullifier(&secrets[7], &other_election),
            &w.signal,
            cfg
        )
        .unwrap()
    );
}

/// Re-vote: one voter, one election, two different ballots. Both proofs carry the SAME
/// nullifier (so the board's "last one per nullifier counts" rule sees a collision), each
/// verifies only for its own ballot, and the signal never perturbs the nullifier.
#[test]
fn revote_nullifier_collides_and_each_ballot_binds() {
    let (tree, secrets) = build(8);
    let cfg = membership_fast_config();
    let mut first = witness(&tree, &secrets, 4, 30);
    first.signal = membership_signal(b"first ballot");
    let mut second = first.clone();
    second.signal = membership_signal(b"second ballot");

    let (n1, p1) = prove_unlinkable_membership_with_config(&first, cfg.clone()).expect("prove");
    let (n2, p2) = prove_unlinkable_membership_with_config(&second, cfg.clone()).expect("prove");
    assert_eq!(n1, n2, "re-votes under one election must collide on N");
    assert_eq!(n1, membership_nullifier(&secrets[4], &first.ctx));

    let ok = |p, s: &WideDigest| {
        verify_unlinkable_membership_with_config(p, &tree.root(), &first.ctx, &n1, s, cfg.clone())
            .unwrap()
    };
    assert!(ok(&p1, &first.signal));
    assert!(ok(&p2, &second.signal));
    assert!(
        !ok(&p1, &second.signal),
        "first proof must not carry the second ballot"
    );
    assert!(
        !ok(&p2, &first.signal),
        "second proof must not carry the first ballot"
    );
}
