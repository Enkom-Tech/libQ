//! `libq.anon.v1` credential presentation AIR (v1 of the S2 statement).
//!
//! Public: `root(9) ‖ ctx(4) ‖ issuer(6) ‖ N(9) ‖ lo0 hi0 lo1 hi1 ‖ signal(8)` (40 cells).
//! The prover knows `t` (9 cells), `attrs` (4) and a Merkle path with
//!
//! * `C = H_commit(dom ‖ issuer ‖ t)`, `L = H_leaf(dom ‖ C ‖ attrs)` a leaf under `root`;
//! * `N = H_null(dom ‖ issuer ‖ t ‖ ctx)`;
//! * `lo0 ≤ attrs[0] ≤ hi0`, `lo1 ≤ attrs[1] ≤ hi1` (29-bit range checks; the verifier refuses any
//!   bound `≥ 2^29`);
//! * `signal` bound through the Fiat-Shamir transcript.
//!
//! Hashes are the injective fixed-length hashes of [`crate::air::anon_hash_v1`]. Only the hiding
//! prover exists. See `lib-q-zkp/docs/anon-cred-v1-airs.md`.
#![cfg_attr(not(feature = "anon"), allow(dead_code))]

extern crate alloc;

use alloc::vec::Vec;

use lib_q_stark_baby_bear::BabyBear;

use crate::air::anon_hash_v1::{CTX_CELLS_V1, ISSUER_CELLS_V1};
use crate::air::anon_v1_engine::{V1Air, V1Kind, trace_height};
pub use crate::air::anon_v1_trace::{V1Error, V1Witness};
use crate::air::anon_v1_trace::{generate_trace, predicate_dvals, prove_zk, verify_zk};
pub use crate::air::narrow_credential_baby_bear::CredentialBounds;
use crate::air::wide_merkle_path_baby_bear::WideDigestBb;
use crate::stark_baby_bear::ZkBbConfig;

/// Signal cells.
pub const CRED_V1_SIGNAL_ELEMS: usize = 8;

/// Public statement of a v1 credential presentation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialStatementV1 {
    /// Issuer tree root.
    pub root: WideDigestBb,
    /// Presentation context.
    pub ctx: [BabyBear; CTX_CELLS_V1],
    /// Issuer identity cells.
    pub issuer: [BabyBear; ISSUER_CELLS_V1],
    /// Nullifier.
    pub nullifier: WideDigestBb,
    /// Predicate bounds.
    pub bounds: CredentialBounds,
    /// Presentation signal.
    pub signal: [BabyBear; CRED_V1_SIGNAL_ELEMS],
}

/// Public values in AIR order.
pub fn credential_public_values_v1(st: &CredentialStatementV1) -> Vec<BabyBear> {
    let mut out = Vec::with_capacity(V1Kind::Credential.layout().num);
    out.extend_from_slice(&st.root);
    out.extend_from_slice(&st.ctx);
    out.extend_from_slice(&st.issuer);
    out.extend_from_slice(&st.nullifier);
    out.extend([st.bounds.lo0, st.bounds.hi0, st.bounds.lo1, st.bounds.hi1].map(BabyBear::new));
    out.extend_from_slice(&st.signal);
    out
}

/// Trace height for `depth` levels.
pub fn credential_trace_height_v1(depth: usize) -> usize {
    trace_height(V1Kind::Credential, depth)
}

/// The AIR for `depth` levels.
pub fn credential_air_v1(depth: usize) -> V1Air {
    V1Air {
        kind: V1Kind::Credential,
        depth,
    }
}

/// Trace plus statement (no proof); `ctr` of the witness is ignored.
pub fn credential_trace_v1(
    w: &V1Witness,
    issuer: &[BabyBear; ISSUER_CELLS_V1],
    ctx: &[BabyBear; CTX_CELLS_V1],
    bounds: &CredentialBounds,
    signal: &[BabyBear; CRED_V1_SIGNAL_ELEMS],
) -> Result<
    (
        lib_q_stark_matrix::dense::RowMajorMatrix<BabyBear>,
        CredentialStatementV1,
    ),
    V1Error,
> {
    let mut w = w.clone();
    w.ctr = 0;
    let dv = predicate_dvals(&w.attrs, bounds)?;
    let (trace, nullifier, root) = generate_trace(V1Kind::Credential, &w, issuer, ctx, &dv)?;
    let st = CredentialStatementV1 {
        root: root.ok_or(V1Error::BadPath)?,
        ctx: *ctx,
        issuer: *issuer,
        nullifier,
        bounds: *bounds,
        signal: *signal,
    };
    Ok((trace, st))
}

/// Prove a credential presentation with the hiding config (masks must be entropy-drawn by the
/// caller's config). Returns the statement the path reaches.
pub(crate) fn prove_credential_v1_zk(
    config: &ZkBbConfig,
    w: &V1Witness,
    issuer: &[BabyBear; ISSUER_CELLS_V1],
    ctx: &[BabyBear; CTX_CELLS_V1],
    bounds: &CredentialBounds,
    signal: &[BabyBear; CRED_V1_SIGNAL_ELEMS],
) -> Result<(CredentialStatementV1, lib_q_stark::Proof<ZkBbConfig>), V1Error> {
    let (trace, st) = credential_trace_v1(w, issuer, ctx, bounds, signal)?;
    let air = credential_air_v1(w.path_bits.len());
    let proof = prove_zk(config, &air, trace, &credential_public_values_v1(&st))?;
    Ok((st, proof))
}

/// Verify a hiding credential proof for `depth` levels. Refuses `depth = 0`, out-of-range
/// bounds and a `degree_bits` other than the honest one.
pub(crate) fn verify_credential_v1_zk(
    config: &ZkBbConfig,
    depth: usize,
    proof: &lib_q_stark::Proof<ZkBbConfig>,
    st: &CredentialStatementV1,
) -> bool {
    st.bounds.is_valid()
        && verify_zk(
            config,
            &credential_air_v1(depth),
            proof,
            &credential_public_values_v1(st),
        )
}

#[cfg(test)]
mod tests {
    use lib_q_stark_matrix::Matrix;

    use super::*;
    use crate::air::anon_hash_v1::{commitment_v1, leaf_v1, nullifier_v1};
    use crate::air::anon_v1_trace::testutil::*;
    use crate::air::narrow_credential_baby_bear::{RANGE_BITS, RANGE_LIMIT};
    use crate::check_constraints;
    use crate::stark_baby_bear::ZkProfileBb;
    use lib_q_stark_field::{PrimeCharacteristicRing, PrimeField32};

    const BOUNDS: CredentialBounds = CredentialBounds {
        lo0: 0,
        hi0: 12_000,
        lo1: 20_000,
        hi1: RANGE_LIMIT - 1,
    };

    fn witness(depth: usize, seed: u32) -> (V1Witness, [BabyBear; 6], WideDigestBb) {
        let t = cells::<9>(seed);
        let issuer = cells::<6>(seed + 50);
        let o = lcg(seed + 2, 2);
        let attrs = [BabyBear::new(9000), BabyBear::new(21_000), o[0], o[1]];
        let leaf = leaf_v1(&commitment_v1(&issuer, &t), &attrs);
        let (path_bits, siblings, root) = build_path(&leaf, depth, seed);
        let w = V1Witness {
            t,
            attrs,
            ctr: 0,
            path_bits,
            siblings,
        };
        (w, issuer, root)
    }

    fn good(depth: usize, seed: u32) -> (RowMajorMat, CredentialStatementV1, V1Witness) {
        let (w, iss, root) = witness(depth, seed);
        let (trace, st) = credential_trace_v1(
            &w,
            &iss,
            &cells::<4>(seed + 1),
            &BOUNDS,
            &cells::<8>(seed + 5),
        )
        .unwrap();
        assert_eq!(st.root, root);
        assert_eq!(st.nullifier, nullifier_v1(&iss, &w.t, &st.ctx));
        (trace, st, w)
    }

    type RowMajorMat = lib_q_stark_matrix::dense::RowMajorMatrix<BabyBear>;

    #[test]
    fn honest_trace_satisfies_constraints() {
        for depth in [1usize, 3] {
            let (trace, st, _) = good(depth, 10 + depth as u32);
            assert_eq!(trace.height(), credential_trace_height_v1(depth));
            check_constraints(
                &credential_air_v1(depth),
                &trace,
                &credential_public_values_v1(&st),
            );
        }
    }

    #[test]
    fn public_cells_are_bound() {
        let (trace, st, _) = good(2, 5);
        let air = credential_air_v1(2);
        let pubs = credential_public_values_v1(&st);
        // Every cell of root, ctx, issuer, N and the four bounds (the signal, after them, is
        // transcript-bound only).
        let signal_start = pubs.len() - CRED_V1_SIGNAL_ELEMS;
        assert_public_bound(&air, &trace, &pubs, &(0..signal_start).collect::<Vec<_>>());
        assert!(rejects(&credential_air_v1(3), &trace, &pubs), "depth bound");
    }

    #[test]
    fn false_predicates_and_bad_bounds_are_refused() {
        let (w, iss, _) = witness(2, 3);
        let (ctx, sig) = (cells::<4>(4), cells::<8>(8));
        for bad in [
            CredentialBounds {
                hi0: 8_999,
                ..BOUNDS
            },
            CredentialBounds {
                lo0: 9_001,
                ..BOUNDS
            },
            CredentialBounds {
                lo1: 21_001,
                ..BOUNDS
            },
            CredentialBounds {
                hi1: 20_999,
                ..BOUNDS
            },
        ] {
            assert!(matches!(
                credential_trace_v1(&w, &iss, &ctx, &bad, &sig),
                Err(V1Error::PredicateFalse)
            ));
        }
        assert!(matches!(
            credential_trace_v1(
                &w,
                &iss,
                &ctx,
                &CredentialBounds {
                    hi1: RANGE_LIMIT,
                    ..BOUNDS
                },
                &sig
            ),
            Err(V1Error::InvalidBounds)
        ));
        let tight = CredentialBounds {
            lo0: 9_000,
            hi0: 9_000,
            lo1: 21_000,
            hi1: 21_000,
        };
        assert!(credential_trace_v1(&w, &iss, &ctx, &tight, &sig).is_ok());
    }

    /// An honest trace must not satisfy statements whose bounds the attributes violate.
    #[test]
    fn violated_bounds_in_statement_are_rejected() {
        let (trace, st, _) = good(2, 12);
        let air = credential_air_v1(2);
        for bad in [
            CredentialBounds {
                hi0: 8_999,
                ..BOUNDS
            },
            CredentialBounds {
                lo1: 21_001,
                ..BOUNDS
            },
        ] {
            let s = CredentialStatementV1 {
                bounds: bad,
                ..st.clone()
            };
            assert!(rejects(&air, &trace, &credential_public_values_v1(&s)));
        }
    }

    #[test]
    fn forged_range_bits_are_rejected() {
        let (w, iss, _) = witness(2, 13);
        let ctx = cells::<4>(14);
        let open = CredentialBounds::OPEN;
        let (mut trace, st) = credential_trace_v1(&w, &iss, &ctx, &open, &cells::<8>(15)).unwrap();
        let wrapped = (BabyBear::new(8_000) - w.attrs[0]).as_canonical_u32();
        let forged = wrapped & (RANGE_LIMIT - 1);
        let width = trace.width;
        let (bit_col, acc_col) = (width - 8 + 1, width - 4 + 1);
        let mut acc = 0u32;
        for row in 0..RANGE_BITS {
            let bit = (forged >> (RANGE_BITS - 1 - row)) & 1;
            acc = 2 * acc + bit;
            trace.values[row * width + bit_col] = BabyBear::new(bit);
            trace.values[row * width + acc_col] = BabyBear::new(acc);
        }
        for row in RANGE_BITS..trace.height() {
            trace.values[row * width + acc_col] = BabyBear::new(acc);
        }
        let s = CredentialStatementV1 {
            bounds: CredentialBounds { hi0: 8_000, ..open },
            ..st
        };
        assert!(rejects(
            &credential_air_v1(2),
            &trace,
            &credential_public_values_v1(&s)
        ));
    }

    #[test]
    fn corruption_of_any_cell_is_rejected() {
        let (trace, st, _) = good(2, 9);
        let h = trace.height();
        assert_corruption_rejected(
            &credential_air_v1(2),
            &trace,
            &credential_public_values_v1(&st),
            &[3, 28, 50, 22 * 4 + 4, 22 * 8 + 3, h - 2],
        );
    }

    #[test]
    fn zk_roundtrip_binding_and_tamper() {
        let cfg = ZkProfileBb::DEFAULT.prover_config().expect("entropy");
        let depth = 3;
        let (w, iss, root) = witness(depth, 21);
        let (st, proof) =
            prove_credential_v1_zk(&cfg, &w, &iss, &cells::<4>(22), &BOUNDS, &cells::<8>(23))
                .expect("prove");
        assert_eq!(st.root, root);
        assert!(verify_credential_v1_zk(&cfg, depth, &proof, &st));
        let one = BabyBear::ONE;
        let mut s = st.clone();
        s.signal[7] += one;
        assert!(!verify_credential_v1_zk(&cfg, depth, &proof, &s), "signal");
        let mut s = st.clone();
        s.issuer[0] += one;
        assert!(!verify_credential_v1_zk(&cfg, depth, &proof, &s), "issuer");
        let mut s = st.clone();
        s.nullifier[0] += one;
        assert!(
            !verify_credential_v1_zk(&cfg, depth, &proof, &s),
            "nullifier"
        );
        let mut s = st.clone();
        s.bounds.hi1 = RANGE_LIMIT;
        assert!(
            !verify_credential_v1_zk(&cfg, depth, &proof, &s),
            "bound gate"
        );
        assert!(!verify_credential_v1_zk(&cfg, depth + 1, &proof, &st));
        assert!(!verify_credential_v1_zk(&cfg, 0, &proof, &st), "depth 0");
    }
}
