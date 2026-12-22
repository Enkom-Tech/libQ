//! Review finding F1 against the wide membership arms: their trace has one row per tree level, so
//! a short tree meant fewer masking rows than opened evaluations and a verifier could solve for
//! the holder secret `t`. The attack is run on a real proof of the Arm B membership AIR, and both
//! arms' provers (and the Arm B verifier) are held to the hiding floor.

use lib_q_stark::{ProverError, verify};
use lib_q_stark_baby_bear::BabyBear;
use lib_q_stark_field::{BasedVectorSpace, Field, PrimeCharacteristicRing, TwoAdicField};
use lib_q_stark_fri::min_hiding_rows;

use super::*;
use crate::air::unlinkable_membership_baby_bear::{
    MEMBERSHIP_ROW_WIDTH, SECRET_T_ELEMS, T_START, UnlinkableMembershipBbAir,
    generate_membership_trace_bb, membership_leaf_bb, membership_nullifier_bb,
    membership_public_values_bb,
};
use crate::air::wide_merkle_path_baby_bear::compress_bb;
use crate::hiding_attack::{eliminate, ext_rows, prove_unfloored, replay_zeta};

type Path = (Vec<bool>, Vec<WideDigestBb>, WideDigestBb);

fn secret() -> [BabyBear; SECRET_T_ELEMS] {
    core::array::from_fn(|i| BabyBear::new(1_234_567 + 7_654_321 * i as u32))
}

fn context() -> [BabyBear; CTX_ELEMS] {
    core::array::from_fn(|i| BabyBear::new(100 + i as u32))
}

fn zero_path(height: usize) -> Path {
    let siblings = vec![[BabyBear::ZERO; WIDE_DIGEST_ELEMS]; height];
    let root = siblings
        .iter()
        .fold(membership_leaf_bb(&secret()), |node, sib| {
            compress_bb(&node, sib)
        });
    (vec![false; height], siblings, root)
}

#[test]
fn under_masked_membership_proof_leaks_t_and_is_refused_by_both_sides() {
    let h = 8usize;
    let (t, ctx) = (secret(), context());
    let (bits, sibs, root) = zero_path(h);

    // What the unguarded prover did: prove the 8-row trace with the hiding PCS.
    let cfg = ZkProfileBb::DEFAULT.prover_config().expect("entropy");
    let trace = generate_membership_trace_bb(&t, &ctx, &bits, &sibs);
    let nullifier = membership_nullifier_bb(&t, &ctx);
    let pubs = membership_public_values_bb(&root, &ctx, &nullifier);
    let proof = prove_unfloored(&cfg, &UnlinkableMembershipBbAir, trace, &pubs);
    assert!(verify(&cfg, &UnlinkableMembershipBbAir, &proof, &pubs).is_ok());

    // `t` sits on row 0 only, so its column interpolates to `t * L_0` with
    // `L_0(z) = (z^h - 1) / (h (z - 1))`.
    let zeta = replay_zeta(&cfg, &proof, MEMBERSHIP_ROW_WIDTH, &pubs);
    let zeta_next = zeta * BabyBear::two_adic_generator(h.trailing_zeros() as usize);
    let lagrange0 = |z: BbChallenge| {
        (z.exp_u64(h as u64) - BbChallenge::ONE)
            * ((z - BbChallenge::ONE) * BabyBear::from_usize(h)).inverse()
    };
    let mut rows = ext_rows(zeta, h, lagrange0(zeta));
    rows.extend(ext_rows(zeta_next, h, lagrange0(zeta_next)));
    for (limb, &expected) in t.iter().enumerate() {
        let opened = &proof.opened_values;
        let mut rhs: Vec<BabyBear> = opened.trace_local[T_START + limb]
            .as_basis_coefficients_slice()
            .to_vec();
        let next = opened.trace_next[T_START + limb];
        rhs.extend_from_slice(next.as_basis_coefficients_slice());
        let (_, solution) = eliminate(rows.clone(), rhs, h + 1);
        assert_eq!(
            solution.expect("16 equations determine 9 unknowns")[0],
            expected,
            "the attack recovers limb {limb} of t from an under-masked proof"
        );
    }

    // The public verifier refuses that valid proof, also through the wire envelope.
    assert!(!verify_membership_bb_zk(
        ZkProfileBb::DEFAULT,
        &proof,
        &root,
        &ctx,
        &nullifier
    ));
    let statement = membership_statement_bytes_bb(&root, &ctx, &nullifier);
    let envelope = encode_membership_envelope_bb_zk(&proof, h as u8);
    assert!(!verify_membership_envelope_bb(&statement, &envelope));
}

#[test]
fn arm_b_prover_refuses_heights_below_the_profile_floor() {
    assert_eq!(ZkProfileBb::DEFAULT.min_rows(), 128);
    // Phone: 67 queries need 99 masking rows, and FRI needs more rows than its final polynomial
    // has coefficients (256).
    assert_eq!(ZkProfileBb::PHONE.min_rows(), 256);
    for (profile, short) in [
        (ZkProfileBb::DEFAULT, 8),
        (ZkProfileBb::DEFAULT, 64),
        (ZkProfileBb::PHONE, 128),
    ] {
        let (bits, sibs, root) = zero_path(short);
        let got = prove_membership_bb_zk(profile, &secret(), &context(), &bits, &sibs, &root);
        assert!(
            matches!(
                got,
                Err(ProverError::TraceTooShortToHide { height, min })
                    if height == short && min == profile.min_rows()
            ),
            "height {short} must be refused"
        );
    }
}

#[test]
fn arm_b_phone_profile_proves_at_its_floor() {
    let profile = ZkProfileBb::PHONE;
    let (bits, sibs, root) = zero_path(profile.min_rows());
    let (nullifier, proof) =
        prove_membership_bb_zk(profile, &secret(), &context(), &bits, &sibs, &root).expect("prove");
    assert!(verify_membership_bb_zk(
        profile,
        &proof,
        &root,
        &context(),
        &nullifier
    ));
    // A verifier expecting the default profile does not accept it.
    assert!(!verify_membership_bb_zk(
        ZkProfileBb::DEFAULT,
        &proof,
        &root,
        &context(),
        &nullifier
    ));
}

#[test]
fn arm_a_hiding_proof_of_a_shallow_tree_is_padded_to_the_hiding_floor() {
    use crate::membership::{
        MIN_ZK_DEPTH, MembershipWitness, membership_signal, prove_unlinkable_membership_zk,
    };
    use crate::stark::{ConfigChallenge, ConfigVal, MembershipZkConfig};

    let t = core::array::from_fn(|i| ConfigVal::from_usize(i + 1));
    let witness = MembershipWitness {
        t,
        ctx: core::array::from_fn(|i| ConfigVal::from_usize(100 + i)),
        signal: membership_signal(b"ballot"),
        path_bits: vec![false; 2],
        siblings: vec![Default::default(); 2],
    };
    let (_, zkp) = prove_unlinkable_membership_zk(&witness).expect("prove");
    let proof = zkp.to_stark_proof::<MembershipZkConfig>().expect("decode");
    // The hiding PCS commits twice the padded height; every masked column then has `rows`
    // random coefficients against the 96 query and 2 extension-point evaluations revealed.
    let rows = 1usize << (proof.degree_bits - 1);
    let extension = <ConfigChallenge as BasedVectorSpace<ConfigVal>>::DIMENSION;
    assert!(rows >= min_hiding_rows(96, extension), "{rows} rows");
    assert_eq!(rows, MIN_ZK_DEPTH);
}
