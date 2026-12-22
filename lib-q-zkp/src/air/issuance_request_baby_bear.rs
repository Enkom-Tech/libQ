//! Blind-issuance request AIR (`libq.anon.v1`).
//!
//! Public: `L(9) ‖ lo0 hi0 lo1 hi1 ‖ issuer(4) ‖ signal(8)` (25 cells). The prover knows `t`
//! (9 cells) and `attrs` (4) with
//!
//! * `C = H_commit(dom ‖ issuer ‖ t)` and `L = H_leaf(dom ‖ C ‖ attrs)` (the credential leaf, so
//!   the issuer can insert `L` into the tree credential and token statements later prove
//!   membership of);
//! * `lo0 ≤ attrs[0] ≤ hi0`, `lo1 ≤ attrs[1] ≤ hi1` (the issuer's policy; the verifier refuses
//!   any bound `≥ 2^29`);
//! * `signal` bound through the Fiat-Shamir transcript.
//!
//! The issuer learns `L` and the policy bounds, neither `t` nor any attribute. Only the hiding
//! prover exists. See `lib-q-zkp/docs/anon-cred-v1-airs.md`.
#![cfg_attr(not(feature = "anon"), allow(dead_code))]

extern crate alloc;

use alloc::vec::Vec;

use lib_q_stark_baby_bear::BabyBear;
use lib_q_stark_matrix::dense::RowMajorMatrix;

use crate::air::anon_hash_v1::{ATTR_CELLS_V1, ISSUER_CELLS_V1, T_CELLS_V1};
use crate::air::anon_v1_engine::{V1Air, V1Kind, trace_height};
pub use crate::air::anon_v1_trace::V1Error;
use crate::air::anon_v1_trace::{V1Witness, generate_trace, predicate_dvals, prove_zk, verify_zk};
pub use crate::air::narrow_credential_baby_bear::CredentialBounds;
use crate::air::wide_merkle_path_baby_bear::WideDigestBb;
use crate::stark_baby_bear::ZkBbConfig;

/// Signal cells.
pub const ISSUANCE_SIGNAL_ELEMS: usize = 8;

/// The holder's secret witness.
#[derive(Clone)]
pub struct IssuanceWitness {
    /// Holder secret.
    pub t: [BabyBear; T_CELLS_V1],
    /// Requested attributes.
    pub attrs: [BabyBear; ATTR_CELLS_V1],
}

impl Drop for IssuanceWitness {
    fn drop(&mut self) {
        crate::air::anon_v1_trace::scrub_cells(&mut self.t);
        crate::air::anon_v1_trace::scrub_cells(&mut self.attrs);
    }
}

impl core::fmt::Debug for IssuanceWitness {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("IssuanceWitness(<redacted>)")
    }
}

/// Public statement of an issuance request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuanceStatement {
    /// The leaf the issuer will insert.
    pub leaf: WideDigestBb,
    /// Issuer policy bounds on `attrs[0]`, `attrs[1]`.
    pub bounds: CredentialBounds,
    /// Issuer identity cells.
    pub issuer: [BabyBear; ISSUER_CELLS_V1],
    /// Request signal.
    pub signal: [BabyBear; ISSUANCE_SIGNAL_ELEMS],
}

/// Public values in AIR order.
pub fn issuance_public_values(st: &IssuanceStatement) -> Vec<BabyBear> {
    let mut out = Vec::with_capacity(V1Kind::Issuance.layout().num);
    out.extend_from_slice(&st.leaf);
    out.extend([st.bounds.lo0, st.bounds.hi0, st.bounds.lo1, st.bounds.hi1].map(BabyBear::new));
    out.extend_from_slice(&st.issuer);
    out.extend_from_slice(&st.signal);
    out
}

/// Trace height (no Merkle path).
pub fn issuance_trace_height() -> usize {
    trace_height(V1Kind::Issuance, 0)
}

/// The AIR.
pub const ISSUANCE_AIR: V1Air = V1Air {
    kind: V1Kind::Issuance,
    depth: 0,
};

/// Trace plus statement (no proof). Refuses invalid bounds and a false predicate.
pub fn issuance_trace(
    w: &IssuanceWitness,
    issuer: &[BabyBear; ISSUER_CELLS_V1],
    bounds: &CredentialBounds,
    signal: &[BabyBear; ISSUANCE_SIGNAL_ELEMS],
) -> Result<(RowMajorMatrix<BabyBear>, IssuanceStatement), V1Error> {
    let dv = predicate_dvals(&w.attrs, bounds)?;
    let vw = V1Witness {
        t: w.t,
        attrs: w.attrs,
        ctr: 0,
        path_bits: Vec::new(),
        siblings: Vec::new(),
    };
    let (trace, leaf, _) =
        generate_trace(V1Kind::Issuance, &vw, issuer, &[BabyBear::new(0); 4], &dv)?;
    let st = IssuanceStatement {
        leaf,
        bounds: *bounds,
        issuer: *issuer,
        signal: *signal,
    };
    Ok((trace, st))
}

/// Prove an issuance request with the hiding config.
pub(crate) fn prove_issuance_zk(
    config: &ZkBbConfig,
    w: &IssuanceWitness,
    issuer: &[BabyBear; ISSUER_CELLS_V1],
    bounds: &CredentialBounds,
    signal: &[BabyBear; ISSUANCE_SIGNAL_ELEMS],
) -> Result<(IssuanceStatement, lib_q_stark::Proof<ZkBbConfig>), V1Error> {
    let (trace, st) = issuance_trace(w, issuer, bounds, signal)?;
    let proof = prove_zk(config, &ISSUANCE_AIR, trace, &issuance_public_values(&st))?;
    Ok((st, proof))
}

/// Verify a hiding issuance request. Refuses out-of-range bounds.
pub(crate) fn verify_issuance_zk(
    config: &ZkBbConfig,
    proof: &lib_q_stark::Proof<ZkBbConfig>,
    st: &IssuanceStatement,
) -> bool {
    st.bounds.is_valid() && verify_zk(config, &ISSUANCE_AIR, proof, &issuance_public_values(st))
}

#[cfg(test)]
mod tests {
    use lib_q_stark_matrix::Matrix;

    use super::*;
    use crate::air::anon_hash_v1::{commitment_v1, leaf_v1};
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

    fn witness(seed: u32) -> IssuanceWitness {
        let o = lcg(seed + 2, 2);
        IssuanceWitness {
            t: cells::<9>(seed),
            attrs: [BabyBear::new(9000), BabyBear::new(21_000), o[0], o[1]],
        }
    }

    fn good(
        seed: u32,
    ) -> (
        IssuanceWitness,
        [BabyBear; 6],
        RowMajorMatrix<BabyBear>,
        IssuanceStatement,
    ) {
        let (w, iss) = (witness(seed), cells::<6>(seed + 50));
        let (trace, st) = issuance_trace(&w, &iss, &BOUNDS, &cells::<8>(seed + 5)).unwrap();
        (w, iss, trace, st)
    }

    #[test]
    fn honest_trace_matches_credential_leaf_and_satisfies_constraints() {
        let (w, iss, trace, st) = good(10);
        assert_eq!(st.leaf, leaf_v1(&commitment_v1(&iss, &w.t), &w.attrs));
        assert_eq!(trace.height(), issuance_trace_height());
        check_constraints(&ISSUANCE_AIR, &trace, &issuance_public_values(&st));
    }

    #[test]
    fn public_cells_are_bound() {
        let (_, _, trace, st) = good(11);
        // Every cell of L, the four bounds and the issuer (the signal, after them, is
        // transcript-bound only).
        let signal_start = V1Kind::Issuance.layout().signal;
        assert_public_bound(
            &ISSUANCE_AIR,
            &trace,
            &issuance_public_values(&st),
            &(0..signal_start).collect::<Vec<_>>(),
        );
    }

    #[test]
    fn attribute_outside_bounds_is_refused_and_rejected() {
        let (w, iss, trace, st) = good(12);
        let sig = cells::<8>(1);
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
                issuance_trace(&w, &iss, &bad, &sig),
                Err(V1Error::PredicateFalse)
            ));
            let s = IssuanceStatement {
                bounds: bad,
                ..st.clone()
            };
            assert!(rejects(&ISSUANCE_AIR, &trace, &issuance_public_values(&s)));
        }
        let tight = CredentialBounds {
            lo0: 9_000,
            hi0: 9_000,
            lo1: 21_000,
            hi1: 21_000,
        };
        assert!(issuance_trace(&w, &iss, &tight, &sig).is_ok());
        assert!(matches!(
            issuance_trace(
                &w,
                &iss,
                &CredentialBounds {
                    hi1: RANGE_LIMIT,
                    ..BOUNDS
                },
                &sig
            ),
            Err(V1Error::InvalidBounds)
        ));
    }

    #[test]
    fn forged_range_bits_are_rejected() {
        let (w, iss) = (witness(13), cells::<6>(63));
        let open = CredentialBounds::OPEN;
        let (mut trace, st) = issuance_trace(&w, &iss, &open, &cells::<8>(1)).unwrap();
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
        let s = IssuanceStatement {
            bounds: CredentialBounds { hi0: 8_000, ..open },
            ..st
        };
        assert!(rejects(&ISSUANCE_AIR, &trace, &issuance_public_values(&s)));
    }

    #[test]
    fn corruption_of_any_cell_is_rejected() {
        let (_, _, trace, st) = good(9);
        let h = trace.height();
        assert_corruption_rejected(
            &ISSUANCE_AIR,
            &trace,
            &issuance_public_values(&st),
            &[3, 28, 50, 22 * 3 + 4, 22 * 5 + 1, h - 2],
        );
    }

    #[test]
    fn zk_roundtrip_binding_and_tamper() {
        let cfg = ZkProfileBb::DEFAULT.prover_config().expect("entropy");
        let (w, iss) = (witness(22), cells::<6>(72));
        let (st, proof) =
            prove_issuance_zk(&cfg, &w, &iss, &BOUNDS, &cells::<8>(23)).expect("prove");
        assert!(verify_issuance_zk(&cfg, &proof, &st));
        let one = BabyBear::ONE;
        let mut s = st.clone();
        s.signal[7] += one;
        assert!(!verify_issuance_zk(&cfg, &proof, &s), "signal");
        let mut s = st.clone();
        s.issuer[0] += one;
        assert!(!verify_issuance_zk(&cfg, &proof, &s), "issuer");
        let mut s = st.clone();
        s.leaf[0] += one;
        assert!(!verify_issuance_zk(&cfg, &proof, &s), "leaf");
        let mut s = st;
        s.bounds.hi1 = RANGE_LIMIT;
        assert!(!verify_issuance_zk(&cfg, &proof, &s), "bound gate");
    }
}
