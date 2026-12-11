//! Measurement probe for `tools/beep_soundness.py`: where the bytes of a production-config
//! membership proof go. Not compiled by the workspace. To run it, place it in the crate's
//! auto-discovered `tests/` directory of a disposable checkout:
//!
//! ```text
//! cp lib-q-zkp/tools/proof_bytes_probe.rs lib-q-zkp/tests/
//! cargo test --release -p lib-q-zkp --test proof_bytes_probe -- --nocapture --test-threads 1 \
//!     | grep '^PROOF_BYTES,' > lib-q-zkp/tools/proof_bytes.csv
//! rm lib-q-zkp/tests/proof_bytes_probe.rs
//! ```
//!
//! Every size is `postcard::to_allocvec(part).len()`. The parts must add up to the whole proof
//! (asserted), and every proof must verify (asserted).

#![cfg(feature = "zkp")]

use lib_q_stark_baby_bear::BabyBear;
use lib_q_stark_field::extension::Complex;
use lib_q_stark_mersenne31::Mersenne31;
use lib_q_zkp::air::unlinkable_membership_baby_bear::{
    CTX_ELEMS as BB_CTX_ELEMS, SECRET_T_ELEMS as BB_SECRET_T_ELEMS, membership_leaf_bb,
};
use lib_q_zkp::air::wide_merkle_path_baby_bear::WideDigestBb;
use lib_q_zkp::air::{CTX_ELEMS, SECRET_T_ELEMS, WideDigest, membership_leaf};
use lib_q_zkp::membership::{
    MembershipWitness, membership_signal, prove_unlinkable_membership,
    prove_unlinkable_membership_zk, verify_unlinkable_membership, verify_unlinkable_membership_zk,
};
use lib_q_zkp::merkle::wide_node_hash;
use lib_q_zkp::merkle_baby_bear::wide_node_hash_bb;
use lib_q_zkp::stark::{MembershipConfig, MembershipZkConfig};
use lib_q_zkp::stark_baby_bear::{
    default_config_bb, default_zk_config_bb, prove_membership_bb, prove_membership_bb_zk,
    verify_membership_bb, verify_membership_bb_zk,
};

/// Tree depths measured: one trace row per level, so these are the trace heights.
const DEPTHS: [usize; 2] = [8, 32];

fn bytes<T: serde::Serialize>(part: &T) -> usize {
    postcard::to_allocvec(part).expect("serialize").len()
}

/// Prints one CSV row and asserts that the parts are the whole proof.
///
/// `$fri` is the FRI proof, `$hiding` the bytes of the hiding PCS's own opened values (0 for the
/// transparent PCS). Postcard writes a struct or tuple as its fields, so the parts are exhaustive.
macro_rules! report {
    ($arm:expr, $depth:expr, $proof:expr, $fri:expr, $hiding:expr) => {{
        let proof = $proof;
        let fri = $fri;
        let total = bytes(proof);
        let commitments = bytes(&proof.commitments);
        let opened = bytes(&proof.opened_values) + $hiding;
        let degree_bits = bytes(&proof.degree_bits);
        let commit_phase = bytes(&fri.commit_phase_commits);
        let final_poly = bytes(&fri.final_poly);
        let pow = bytes(&fri.pow_witness);
        let queries = bytes(&fri.query_proofs);
        let query_inputs: usize = fri.query_proofs.iter().map(|q| bytes(&q.input_proof)).sum();
        let query_folds: usize = fri
            .query_proofs
            .iter()
            .map(|q| bytes(&q.commit_phase_openings))
            .sum();
        let query_len_prefix = queries - query_inputs - query_folds;
        assert_eq!(
            total,
            commitments + opened + degree_bits + commit_phase + final_poly + pow + queries,
            "the parts do not add up to the proof"
        );
        println!(
            "PROOF_BYTES,{},{},{},{},{},{},{},{},{},{},{},{},{}",
            $arm,
            $depth,
            total,
            commitments + degree_bits,
            opened,
            commit_phase + final_poly + pow,
            fri.commit_phase_commits.len(),
            fri.query_proofs.len(),
            query_inputs,
            query_folds,
            query_len_prefix,
            bytes(&fri.final_poly[0]),
            bytes(&proof.opened_values.trace_local[0]),
        );
    }};
}

fn arm_a_witness(depth: usize) -> (MembershipWitness, WideDigest) {
    let fe = |x: u32| Complex::<Mersenne31>::from(Mersenne31::new(x));
    let t: [Complex<Mersenne31>; SECRET_T_ELEMS] = core::array::from_fn(|i| fe(7 + i as u32));
    let mut running = membership_leaf(&t);
    let (mut path_bits, mut siblings) = (Vec::new(), Vec::new());
    for level in 0..depth {
        let sib: WideDigest = core::array::from_fn(|i| fe(1_000 + 17 * level as u32 + i as u32));
        let dir = level % 3 == 1;
        running = if dir {
            wide_node_hash(&sib, &running)
        } else {
            wide_node_hash(&running, &sib)
        };
        path_bits.push(dir);
        siblings.push(sib);
    }
    let witness = MembershipWitness {
        t,
        ctx: core::array::from_fn::<_, CTX_ELEMS, _>(|i| fe(100 + i as u32)),
        signal: membership_signal(b"proof-bytes probe"),
        path_bits,
        siblings,
    };
    (witness, running)
}

struct ArmBWitness {
    t: [BabyBear; BB_SECRET_T_ELEMS],
    ctx: [BabyBear; BB_CTX_ELEMS],
    bits: Vec<bool>,
    sibs: Vec<WideDigestBb>,
    root: WideDigestBb,
}

fn arm_b_witness(depth: usize) -> ArmBWitness {
    let t: [BabyBear; BB_SECRET_T_ELEMS] =
        core::array::from_fn(|i| BabyBear::new(31 * i as u32 + 5));
    let mut running = membership_leaf_bb(&t);
    let (mut bits, mut sibs) = (Vec::new(), Vec::new());
    for level in 0..depth {
        let sib: WideDigestBb =
            core::array::from_fn(|i| BabyBear::new(1_000 + 17 * level as u32 + i as u32));
        let dir = level % 3 == 1;
        running = if dir {
            wide_node_hash_bb(&sib, &running)
        } else {
            wide_node_hash_bb(&running, &sib)
        };
        bits.push(dir);
        sibs.push(sib);
    }
    ArmBWitness {
        t,
        ctx: core::array::from_fn(|i| BabyBear::new(100 + i as u32)),
        bits,
        sibs,
        root: running,
    }
}

#[test]
fn proof_bytes_by_part() {
    // The harness prints "test <name> ... " without a newline first.
    println!();
    println!(
        "PROOF_BYTES,arm,depth,total,commitments,opened_values,fri_commit_phase,fold_rounds,\
         queries,query_input_bytes,query_fold_bytes,query_len_prefix,challenge_elem_bytes,\
         opened_elem_bytes"
    );
    for depth in DEPTHS {
        let (witness, root) = arm_a_witness(depth);

        let (nullifier, zkp) = prove_unlinkable_membership(&witness).expect("prove arm A");
        let verified =
            verify_unlinkable_membership(&zkp, &root, &witness.ctx, &nullifier, &witness.signal);
        assert!(verified.expect("verify arm A"));
        let proof = zkp.to_stark_proof::<MembershipConfig>().expect("decode");
        assert_eq!(
            bytes(&proof),
            zkp.data.len(),
            "wire payload is not the STARK proof"
        );
        report!("arm_a", depth, &proof, &proof.opening_proof, 0);

        let (nullifier, zkp) =
            prove_unlinkable_membership_zk(&witness, [1; 32], [2; 32]).expect("prove arm A zk");
        let verified =
            verify_unlinkable_membership_zk(&zkp, &root, &witness.ctx, &nullifier, &witness.signal);
        assert!(verified.expect("verify arm A zk"));
        let proof = zkp.to_stark_proof::<MembershipZkConfig>().expect("decode");
        assert_eq!(
            bytes(&proof),
            zkp.data.len(),
            "wire payload is not the STARK proof"
        );
        let (hiding, fri) = &proof.opening_proof;
        report!("arm_a_zk", depth, &proof, fri, bytes(hiding));

        let w = arm_b_witness(depth);

        let config = default_config_bb();
        let (nullifier, proof) =
            prove_membership_bb(&config, &w.t, &w.ctx, &w.bits, &w.sibs, &w.root).expect("prove");
        assert!(verify_membership_bb(
            &config, &proof, &w.root, &w.ctx, &nullifier
        ));
        report!("arm_b", depth, &proof, &proof.opening_proof, 0);

        let config = default_zk_config_bb([1; 32], [2; 32]);
        let (nullifier, proof) =
            prove_membership_bb_zk(&config, &w.t, &w.ctx, &w.bits, &w.sibs, &w.root)
                .expect("prove zk");
        assert!(verify_membership_bb_zk(
            &config, &proof, &w.root, &w.ctx, &nullifier
        ));
        let (hiding, fri) = &proof.opening_proof;
        report!("arm_b_zk", depth, &proof, fri, bytes(hiding));
    }
}
