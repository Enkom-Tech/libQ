//! `libq.anon.v1` registry-membership AIR (v1 of the S1 statement).
//!
//! Public: `root(9) ‖ ctx(4) ‖ N(9) ‖ issuer(4) ‖ signal(8)` (34 cells). The prover knows `t`
//! (9 cells) and a Merkle path with
//!
//! * `leaf = H_commit(dom ‖ issuer ‖ t)` a leaf under `root`;
//! * `N = H_member_null(dom ‖ issuer ‖ t ‖ ctx)`;
//! * `signal` bound through the Fiat-Shamir transcript.
//!
//! Only the hiding prover exists. See `lib-q-zkp/docs/anon-cred-v1-airs.md`.
#![cfg_attr(not(feature = "anon"), allow(dead_code))]

extern crate alloc;

use alloc::vec::Vec;

use lib_q_stark_baby_bear::BabyBear;
use lib_q_stark_matrix::dense::RowMajorMatrix;

use crate::air::anon_hash_v1::{CTX_CELLS_V1, ISSUER_CELLS_V1, T_CELLS_V1};
use crate::air::anon_v1_engine::{V1Air, V1Kind, trace_height};
pub use crate::air::anon_v1_trace::V1Error;
use crate::air::anon_v1_trace::{V1Witness, generate_trace, prove_zk, verify_zk};
use crate::air::wide_merkle_path_baby_bear::WideDigestBb;
use crate::stark_baby_bear::ZkBbConfig;

/// Signal cells.
pub const MEMBER_V1_SIGNAL_ELEMS: usize = 8;

/// Membership witness: secret, path.
#[derive(Clone)]
pub struct MembershipWitnessV1 {
    /// Holder secret.
    pub t: [BabyBear; T_CELLS_V1],
    /// Direction bits, leaf to root.
    pub path_bits: Vec<bool>,
    /// Siblings, leaf to root.
    pub siblings: Vec<WideDigestBb>,
}

impl Drop for MembershipWitnessV1 {
    fn drop(&mut self) {
        crate::air::anon_v1_trace::scrub_cells(&mut self.t);
        for s in &mut self.siblings {
            crate::air::anon_v1_trace::scrub_cells(s);
        }
        zeroize::Zeroize::zeroize(&mut self.path_bits);
    }
}

impl core::fmt::Debug for MembershipWitnessV1 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MembershipWitnessV1(<redacted>)")
    }
}

/// Public statement of a v1 membership proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MembershipStatementV1 {
    /// Registry root.
    pub root: WideDigestBb,
    /// Context.
    pub ctx: [BabyBear; CTX_CELLS_V1],
    /// Nullifier.
    pub nullifier: WideDigestBb,
    /// Issuer / registry identity cells.
    pub issuer: [BabyBear; ISSUER_CELLS_V1],
    /// Signal.
    pub signal: [BabyBear; MEMBER_V1_SIGNAL_ELEMS],
}

/// Public values in AIR order.
pub fn membership_public_values_v1(st: &MembershipStatementV1) -> Vec<BabyBear> {
    let mut out = Vec::with_capacity(V1Kind::Membership.layout().num);
    out.extend_from_slice(&st.root);
    out.extend_from_slice(&st.ctx);
    out.extend_from_slice(&st.nullifier);
    out.extend_from_slice(&st.issuer);
    out.extend_from_slice(&st.signal);
    out
}

/// Trace height for `depth` levels.
pub fn membership_trace_height_v1(depth: usize) -> usize {
    trace_height(V1Kind::Membership, depth)
}

/// The AIR for `depth` levels.
pub fn membership_air_v1(depth: usize) -> V1Air {
    V1Air {
        kind: V1Kind::Membership,
        depth,
    }
}

/// Trace plus statement (no proof).
pub fn membership_trace_v1(
    w: &MembershipWitnessV1,
    issuer: &[BabyBear; ISSUER_CELLS_V1],
    ctx: &[BabyBear; CTX_CELLS_V1],
    signal: &[BabyBear; MEMBER_V1_SIGNAL_ELEMS],
) -> Result<(RowMajorMatrix<BabyBear>, MembershipStatementV1), V1Error> {
    let vw = V1Witness {
        t: w.t,
        attrs: [BabyBear::new(0); 4],
        ctr: 0,
        path_bits: w.path_bits.clone(),
        siblings: w.siblings.clone(),
    };
    let (trace, nullifier, root) = generate_trace(V1Kind::Membership, &vw, issuer, ctx, &[])?;
    let st = MembershipStatementV1 {
        root: root.ok_or(V1Error::BadPath)?,
        ctx: *ctx,
        nullifier,
        issuer: *issuer,
        signal: *signal,
    };
    Ok((trace, st))
}

/// Prove membership with the hiding config.
pub(crate) fn prove_membership_v1_zk(
    config: &ZkBbConfig,
    w: &MembershipWitnessV1,
    issuer: &[BabyBear; ISSUER_CELLS_V1],
    ctx: &[BabyBear; CTX_CELLS_V1],
    signal: &[BabyBear; MEMBER_V1_SIGNAL_ELEMS],
) -> Result<(MembershipStatementV1, lib_q_stark::Proof<ZkBbConfig>), V1Error> {
    let (trace, st) = membership_trace_v1(w, issuer, ctx, signal)?;
    let air = membership_air_v1(w.path_bits.len());
    let proof = prove_zk(config, &air, trace, &membership_public_values_v1(&st))?;
    Ok((st, proof))
}

/// Verify a hiding membership proof for `depth` levels (`depth = 0` is refused).
pub(crate) fn verify_membership_v1_zk(
    config: &ZkBbConfig,
    depth: usize,
    proof: &lib_q_stark::Proof<ZkBbConfig>,
    st: &MembershipStatementV1,
) -> bool {
    verify_zk(
        config,
        &membership_air_v1(depth),
        proof,
        &membership_public_values_v1(st),
    )
}

#[cfg(test)]
mod tests {
    use lib_q_stark_matrix::Matrix;

    use super::*;
    use crate::air::anon_hash_v1::{commitment_v1, membership_null_v1, nullifier_v1};
    use crate::air::anon_v1_trace::testutil::*;
    use crate::check_constraints;
    use crate::stark_baby_bear::ZkProfileBb;
    use lib_q_stark_field::PrimeCharacteristicRing;

    fn witness(depth: usize, seed: u32) -> (MembershipWitnessV1, [BabyBear; 6], WideDigestBb) {
        let t = cells::<9>(seed);
        let iss = cells::<6>(seed + 50);
        let (path_bits, siblings, root) = build_path(&commitment_v1(&iss, &t), depth, seed);
        (
            MembershipWitnessV1 {
                t,
                path_bits,
                siblings,
            },
            iss,
            root,
        )
    }

    #[test]
    fn honest_trace_satisfies_constraints_and_pins_nullifier_domain() {
        for depth in [1usize, 3] {
            let (w, iss, root) = witness(depth, 7 + depth as u32);
            let ctx = cells::<4>(8);
            let (trace, st) = membership_trace_v1(&w, &iss, &ctx, &cells::<8>(9)).unwrap();
            assert_eq!(st.root, root);
            assert_eq!(st.nullifier, membership_null_v1(&iss, &w.t, &ctx));
            assert_ne!(
                st.nullifier,
                nullifier_v1(&iss, &w.t, &ctx),
                "domain separated from S2"
            );
            assert_eq!(trace.height(), membership_trace_height_v1(depth));
            check_constraints(
                &membership_air_v1(depth),
                &trace,
                &membership_public_values_v1(&st),
            );
        }
    }

    #[test]
    fn public_cells_are_bound_and_wrong_domain_rejected() {
        let (w, iss, _) = witness(2, 5);
        let ctx = cells::<4>(6);
        let (trace, st) = membership_trace_v1(&w, &iss, &ctx, &cells::<8>(7)).unwrap();
        let air = membership_air_v1(2);
        let pubs = membership_public_values_v1(&st);
        // Every cell of root, ctx, N and issuer (the signal, after them, is transcript-bound
        // only).
        let signal_start = V1Kind::Membership.layout().signal;
        assert_public_bound(&air, &trace, &pubs, &(0..signal_start).collect::<Vec<_>>());
        let s = MembershipStatementV1 {
            nullifier: nullifier_v1(&iss, &w.t, &ctx),
            ..st
        };
        assert!(
            rejects(&air, &trace, &membership_public_values_v1(&s)),
            "wrong domain"
        );
        assert!(rejects(&membership_air_v1(3), &trace, &pubs), "depth bound");
    }

    #[test]
    fn empty_path_is_refused() {
        let (mut w, iss, _) = witness(1, 4);
        w.path_bits.clear();
        w.siblings.clear();
        assert!(matches!(
            membership_trace_v1(&w, &iss, &cells::<4>(1), &cells::<8>(2)),
            Err(V1Error::BadPath)
        ));
    }

    #[test]
    fn corruption_of_any_cell_is_rejected() {
        let (w, iss, _) = witness(2, 9);
        let (trace, st) = membership_trace_v1(&w, &iss, &cells::<4>(3), &cells::<8>(4)).unwrap();
        let h = trace.height();
        assert_corruption_rejected(
            &membership_air_v1(2),
            &trace,
            &membership_public_values_v1(&st),
            &[3, 40, 22 * 2 + 4, 22 * 5 + 3, h - 2],
        );
    }

    #[test]
    fn zk_roundtrip_binding_and_tamper() {
        let cfg = ZkProfileBb::DEFAULT.prover_config().expect("entropy");
        let depth = 3;
        let (w, iss, _) = witness(depth, 21);
        let (st, proof) = prove_membership_v1_zk(&cfg, &w, &iss, &cells::<4>(22), &cells::<8>(23))
            .expect("prove");
        assert!(verify_membership_v1_zk(&cfg, depth, &proof, &st));
        let mut s = st.clone();
        s.signal[0] += BabyBear::ONE;
        assert!(!verify_membership_v1_zk(&cfg, depth, &proof, &s));
        let mut s = st.clone();
        s.issuer[3] += BabyBear::ONE;
        assert!(!verify_membership_v1_zk(&cfg, depth, &proof, &s));
        assert!(!verify_membership_v1_zk(&cfg, 0, &proof, &st));
        assert!(!verify_membership_v1_zk(&cfg, depth + 1, &proof, &st));
    }
}
