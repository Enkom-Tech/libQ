use lib_q_stark_field::PrimeCharacteristicRing;
use lib_q_stark_field_testing::assert_rejects_changed_public_inputs;

use super::*;
use crate::air::unlinkable_membership_baby_bear::{
    SECRET_T_ELEMS, membership_leaf_bb, membership_nullifier_bb,
};
use crate::air::wide_merkle_path_baby_bear::compress_bb;

const P: u32 = 2_013_265_921;

fn t_from_seed(seed: u32) -> [BabyBear; SECRET_T_ELEMS] {
    let mut x = seed.wrapping_mul(40_503).wrapping_add(11);
    core::array::from_fn(|_| {
        x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        BabyBear::new(x % P)
    })
}
fn ctx_from_seed(seed: u32) -> [BabyBear; CTX_ELEMS] {
    let mut x = seed.wrapping_mul(2_246_822_519).wrapping_add(5);
    core::array::from_fn(|_| {
        x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        BabyBear::new(x % P)
    })
}
fn digest_from_seed(seed: u32) -> WideDigestBb {
    let mut x = seed.wrapping_mul(2_654_435_761).wrapping_add(7);
    core::array::from_fn(|_| {
        x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        BabyBear::new(x % P)
    })
}
/// Synthesize a depth-`depth` authentication path directly (no full `2^depth` tree — that would
/// OOM at depth 32): pick arbitrary sibling digests and direction bits, hash the leaf up to a
/// root. The membership statement only needs a consistent leaf→root path. `seed` varies the
/// siblings/directions.
fn path_for(
    leaf: WideDigestBb,
    depth: usize,
    seed: usize,
) -> (Vec<bool>, Vec<WideDigestBb>, WideDigestBb) {
    let (mut bits, mut sibs) = (Vec::new(), Vec::new());
    let mut running = leaf;
    for level in 0..depth {
        let sib = digest_from_seed((seed as u32).wrapping_mul(1009) + level as u32 + 1);
        let dir = ((seed + level) & 1) == 1;
        bits.push(dir);
        sibs.push(sib);
        let (l, r) = if dir { (sib, running) } else { (running, sib) };
        running = compress_bb(&l, &r);
    }
    (bits, sibs, running)
}

struct Proved {
    t: [BabyBear; SECRET_T_ELEMS],
    ctx: [BabyBear; CTX_ELEMS],
    bits: Vec<bool>,
    sibs: Vec<WideDigestBb>,
    root: WideDigestBb,
    nullifier: WideDigestBb,
    proof: StarkProof<ZkBbConfig>,
}

/// One honest hiding proof at the default profile's floor.
fn prove_seeded(seed: u32) -> Proved {
    let t = t_from_seed(seed);
    let ctx = ctx_from_seed(seed + 1);
    let (bits, sibs, root) = path_for(membership_leaf_bb(&t), MIN_ZK_DEPTH, seed as usize);
    let (nullifier, proof) =
        prove_membership_bb_zk(ZkProfileBb::DEFAULT, &t, &ctx, &bits, &sibs, &root).expect("prove");
    Proved {
        t,
        ctx,
        bits,
        sibs,
        root,
        nullifier,
        proof,
    }
}

fn verifies(
    proof: &StarkProof<ZkBbConfig>,
    root: &WideDigestBb,
    ctx: &[BabyBear; CTX_ELEMS],
    nullifier: &WideDigestBb,
) -> bool {
    verify_membership_bb_zk(ZkProfileBb::DEFAULT, proof, root, ctx, nullifier)
}

#[test]
fn statement_bytes_roundtrip_and_canonical_decode() {
    let t = t_from_seed(77);
    let ctx = ctx_from_seed(88);
    let root = membership_leaf_bb(&t); // any 9-cell digest works for the codec test
    let null = membership_nullifier_bb(&t, &ctx);

    let bytes = membership_statement_bytes_bb(&root, &ctx, &null);
    assert_eq!(bytes.len(), BB_PUBLIC_STATEMENT_BYTES);
    assert_eq!(bytes.len(), 88);
    let (r2, c2, n2) = membership_statement_from_bytes_bb(&bytes).expect("decode");
    assert_eq!(r2, root);
    assert_eq!(c2, ctx);
    assert_eq!(n2, null);

    // Non-canonical limb (== p) is rejected (injective decode).
    let mut bad = bytes.clone();
    bad[0..4].copy_from_slice(&0x7800_0001u32.to_le_bytes());
    assert!(
        membership_statement_from_bytes_bb(&bad).is_none(),
        "limb == p rejected"
    );
    // 0xFFFFFFFF (>> p) rejected.
    let mut bad2 = bytes.clone();
    bad2[4..8].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    assert!(
        membership_statement_from_bytes_bb(&bad2).is_none(),
        "limb 0xFFFFFFFF rejected"
    );
    // Wrong length rejected.
    assert!(
        membership_statement_from_bytes_bb(&bytes[..87]).is_none(),
        "short rejected"
    );
}

/// An honest proof verifies and is rejected against any change of a root, ctx or nullifier cell.
#[test]
fn every_public_input_cell_is_bound() {
    let t = t_from_seed(31);
    let ctx = ctx_from_seed(32);
    let (bits, sibs, root) = path_for(membership_leaf_bb(&t), MIN_ZK_DEPTH, 31);
    let (nullifier, proof) =
        prove_membership_bb_zk(ZkProfileBb::DEFAULT, &t, &ctx, &bits, &sibs, &root).expect("prove");
    let honest = (root, ctx, nullifier);
    let mut changed = Vec::new();
    for i in 0..WIDE_DIGEST_ELEMS {
        let (mut root, mut nullifier) = (honest, honest);
        root.0[i] += BabyBear::ONE;
        nullifier.2[i] += BabyBear::ONE;
        changed.extend([(("root", i), root), (("nullifier", i), nullifier)]);
    }
    for i in 0..CTX_ELEMS {
        let mut ctx = honest;
        ctx.1[i] += BabyBear::ONE;
        changed.push((("ctx", i), ctx));
    }
    assert_rejects_changed_public_inputs(&honest, changed, |(root, ctx, nullifier)| {
        verifies(&proof, root, ctx, nullifier)
    });
}

/// Byte-only encode → verify, plus the malformed-input rejections (wrong instantiation tag,
/// tampered statement, length mismatch, any flags byte but the hiding one).
#[test]
fn envelope_roundtrip_and_tamper_bb() {
    let p = prove_seeded(41);
    let stmt = membership_statement_bytes_bb(&p.root, &p.ctx, &p.nullifier);
    let env = encode_membership_envelope_bb_zk(&p.proof, p.bits.len() as u8);
    assert_eq!(env[0], BB_ENVELOPE_VERSION, "instantiation tag 0x02");
    assert_eq!(env[2] as usize, WIDE_DIGEST_ELEMS, "digest_width = 9");
    assert_eq!(env[3], BB_ENVELOPE_FLAG_ZK);
    assert!(
        verify_membership_envelope_bb(&stmt, &env),
        "honest envelope verifies"
    );

    let mut bad_ver = env.clone();
    bad_ver[0] = 0x01;
    assert!(
        !verify_membership_envelope_bb(&stmt, &bad_ver),
        "Arm A's tag rejected"
    );
    let mut bad_stmt = stmt.clone();
    bad_stmt[0] ^= 0x01;
    assert!(
        !verify_membership_envelope_bb(&bad_stmt, &env),
        "tampered statement rejected"
    );
    assert!(
        !verify_membership_envelope_bb(&stmt, &env[..env.len() - 1]),
        "short envelope rejected"
    );
    for flags in [0, BB_ENVELOPE_FLAG_ZK | 0x02] {
        let mut bad_flag = env.clone();
        bad_flag[3] = flags;
        assert!(
            !verify_membership_envelope_bb(&stmt, &bad_flag),
            "flags {flags:#x} rejected"
        );
    }
}

/// A root inconsistent with the authentication path is unprovable: the prover refuses, or yields
/// a proof that fails to verify. Never a false accept.
#[test]
fn forged_root_is_unprovable() {
    let t = t_from_seed(7);
    let ctx = ctx_from_seed(8);
    let (bits, sibs, _real_root) = path_for(membership_leaf_bb(&t), MIN_ZK_DEPTH, 5);
    let forged_root = digest_from_seed(424_242); // not the path's actual root
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        prove_membership_bb_zk(ZkProfileBb::DEFAULT, &t, &ctx, &bits, &sibs, &forged_root)
    }));
    if let Ok(Ok((null, proof))) = res {
        assert!(
            !verifies(&proof, &forged_root, &ctx, &null),
            "forged-root proof must not verify"
        );
    }
    // Err(_) (prover panicked in a debug constraint check) or Ok(Err(_)) ⇒ also unprovable.
}

/// Flipping a single byte of the serialized proof must cause rejection (or a clean decode
/// failure) — never a false accept.
#[test]
fn tampered_proof_bytes_are_rejected() {
    let p = prove_seeded(11);
    let mut tampered = postcard::to_allocvec(&p.proof).unwrap();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 0x01;
    if let Ok(proof) = postcard::from_bytes::<StarkProof<ZkBbConfig>>(&tampered) {
        assert!(!verifies(&proof, &p.root, &p.ctx, &p.nullifier));
    }
}

/// Proof bytes carry one encoding per field element: an out-of-range limb of a challenge
/// element is refused, and the internal second zero of Mersenne31 is written as 0.
#[test]
fn proof_field_encodings_are_canonical() {
    use lib_q_stark_mersenne31::Mersenne31;

    let mut limbs = [0u32; 8];
    limbs[7] = P - 1;
    let ok = postcard::to_allocvec(&limbs).unwrap();
    assert!(postcard::from_bytes::<BbChallenge>(&ok).is_ok());
    for bad in [P, u32::MAX] {
        limbs[7] = bad;
        let bytes = postcard::to_allocvec(&limbs).unwrap();
        assert!(
            postcard::from_bytes::<BbChallenge>(&bytes).is_err(),
            "limb {bad} accepted"
        );
    }
    let second_zero = Mersenne31::new((1 << 31) - 1);
    assert_eq!(postcard::to_allocvec(&second_zero).unwrap(), [0]);
}

/// Every hiding proof draws fresh masks: the same statement proved twice gives different trace
/// commitments, and both proofs verify.
#[test]
fn zk_proofs_of_one_statement_use_fresh_masks() {
    let p = prove_seeded(70);
    let (_, again) = prove_membership_bb_zk(
        ZkProfileBb::DEFAULT,
        &p.t,
        &p.ctx,
        &p.bits,
        &p.sibs,
        &p.root,
    )
    .unwrap();
    assert_ne!(
        postcard::to_allocvec(&p.proof.commitments.trace).unwrap(),
        postcard::to_allocvec(&again.commitments.trace).unwrap(),
    );
    assert!(verifies(&p.proof, &p.root, &p.ctx, &p.nullifier));
    assert!(verifies(&again, &p.root, &p.ctx, &p.nullifier));
}

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

/// Measurement harness for Arm B (run: `cargo test -p lib-q-zkp --release --lib
/// stark_baby_bear::tests::measure_arm_b -- --ignored --nocapture`). Prints prove/verify
/// wall-clock and serialized proof size at several depths.
#[test]
#[ignore]
fn measure_arm_b() {
    use std::time::Instant;

    use crate::air::unlinkable_membership_baby_bear::MEMBERSHIP_ROW_WIDTH;

    let reps = 5usize;
    println!(
        "ARM_B,mode,depth,trace_w,trace_h,total_cells,prove_ms_median,verify_ms_median,proof_bytes"
    );
    for depth in [MIN_ZK_DEPTH, 2 * MIN_ZK_DEPTH] {
        let profile = ZkProfileBb::DEFAULT;
        let t = t_from_seed(depth as u32 + 50);
        let ctx = ctx_from_seed(depth as u32 + 60);
        let (bits, sibs, root) = path_for(membership_leaf_bb(&t), depth, depth / 3);
        let (mut pv, mut vv) = (Vec::new(), Vec::new());
        let mut bytes = 0usize;
        for _ in 0..reps {
            let t0 = Instant::now();
            let (null, proof) =
                prove_membership_bb_zk(profile, &t, &ctx, &bits, &sibs, &root).unwrap();
            pv.push(t0.elapsed().as_secs_f64() * 1e3);
            bytes = postcard::to_allocvec(&proof).unwrap().len();
            let t1 = Instant::now();
            assert!(verify_membership_bb_zk(profile, &proof, &root, &ctx, &null));
            vv.push(t1.elapsed().as_secs_f64() * 1e3);
        }
        println!(
            "ARM_B,zk,{depth},{},{depth},{},{:.1},{:.1},{bytes}",
            MEMBERSHIP_ROW_WIDTH,
            MEMBERSHIP_ROW_WIDTH * depth,
            median(pv),
            median(vv)
        );
    }
}

/// Arm A measurement (run: `cargo test -p lib-q-zkp --release --lib
/// stark_baby_bear::tests::measure_arm_a -- --ignored --nocapture`). Times prove/verify of the
/// Arm A hiding membership proof.
#[test]
#[ignore]
fn measure_arm_a() {
    use std::time::Instant;

    use lib_q_poseidon::PoseidonField;
    use lib_q_stark_field::extension::Complex;
    use lib_q_stark_mersenne31::Mersenne31;

    use crate::air::unlinkable_membership::{CTX_ELEMS as A_CTX, SECRET_T_ELEMS as A_T};
    use crate::air::wide_hash::WideDigest as AWideDigest;
    use crate::membership::{
        MembershipWitness, membership_signal, prove_unlinkable_membership_zk,
        verify_unlinkable_membership_zk,
    };
    use crate::merkle::wide_node_hash;

    let stream = |mut x: u32| {
        move || {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            Complex::<Mersenne31>::from(Mersenne31::new(x % 2_147_483_647))
        }
    };
    let reps = 5usize;
    let trace_w = 17_152usize;
    println!(
        "ARM_A,mode,depth,trace_w,trace_h,total_cells,prove_ms_median,verify_ms_median,proof_bytes"
    );

    // Depths 8, 16, 32, each padded to the Arm A hiding floor. A synthesized path gives the same
    // trace shape as a tree-derived one.
    for depth in [8usize, 16, 32] {
        let mut secret = stream(depth as u32 + 51);
        let t: [PoseidonField; A_T] = core::array::from_fn(|_| secret());
        let mut context = stream(depth as u32 + 159);
        let ctx: [PoseidonField; A_CTX] = core::array::from_fn(|_| context());
        let mut running = crate::air::unlinkable_membership::membership_leaf(&t);
        let (mut path_bits, mut siblings) = (Vec::new(), Vec::new());
        for level in 0..depth {
            let mut digest = stream(depth as u32 * 13_117 + level as u32 + 7);
            let sibling: AWideDigest = core::array::from_fn(|_| digest());
            let dir = level & 1 == 1;
            running = if dir {
                wide_node_hash(&sibling, &running)
            } else {
                wide_node_hash(&running, &sibling)
            };
            path_bits.push(dir);
            siblings.push(sibling);
        }
        let witness = MembershipWitness {
            t,
            ctx,
            signal: membership_signal(b"measurement ballot"),
            path_bits,
            siblings,
        };

        let (mut pv, mut vv) = (Vec::new(), Vec::new());
        let mut bytes = 0usize;
        for _ in 0..reps {
            let t0 = Instant::now();
            let (null, proof) = prove_unlinkable_membership_zk(&witness).expect("arm A prove");
            pv.push(t0.elapsed().as_secs_f64() * 1e3);
            bytes = proof.data.len();
            let t1 = Instant::now();
            assert!(
                verify_unlinkable_membership_zk(&proof, &running, &ctx, &null, &witness.signal)
                    .unwrap(),
                "Arm A depth {depth} must verify"
            );
            vv.push(t1.elapsed().as_secs_f64() * 1e3);
        }
        println!(
            "ARM_A,zk,{depth},{trace_w},{depth},{},{:.1},{:.1},{bytes}",
            trace_w * depth,
            median(pv),
            median(vv)
        );
    }
}
