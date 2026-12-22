//! Rate-limited anonymous token AIR (`libq.anon.v1`).
//!
//! Public: `root(9) ‖ scope(4) ‖ issuer(6) ‖ N(9) ‖ k ‖ signal(8)` (37 cells). The prover knows
//! `t` (9 cells), `attrs` (4), a counter `j` and a Merkle path with
//!
//! * `C = H_commit(dom ‖ issuer ‖ t)`, `L = H_leaf(dom ‖ C ‖ attrs)` a leaf under `root` (the
//!   credential leaf shape; the anon API keeps tokens in their own tree, published under
//!   its own root purpose);
//! * `N = H_token(dom ‖ issuer ‖ t ‖ scope ‖ j)`, a domain distinct from every other statement;
//! * `0 ≤ j < k` with `1 ≤ k ≤ 2^16` (the verifier refuses any other `k`);
//! * `signal` bound through the Fiat-Shamir transcript.
//!
//! A holder owns at most `k` distinct nullifiers per `scope` (the caller hashes
//! scope ‖ epoch to 4 cells). Counter range argument: `d0 = j` and `d1 = k - 1 - j` are 29-bit
//! decomposed, so `j + d1 < 2^30 < p` and `j + d1 ≡ k - 1` is an integer equality once
//! `k - 1 < 2^16`; hence `j ≤ k - 1`.
//!
//! Only the hiding prover exists. See `lib-q-zkp/docs/anon-cred-v1-airs.md`.
#![cfg_attr(not(feature = "anon"), allow(dead_code))]

extern crate alloc;

use alloc::vec::Vec;

use lib_q_stark_baby_bear::BabyBear;
use lib_q_stark_matrix::dense::RowMajorMatrix;

use crate::air::anon_hash_v1::{CTX_CELLS_V1, ISSUER_CELLS_V1};
use crate::air::anon_v1_engine::{V1Air, V1Kind, trace_height};
pub use crate::air::anon_v1_trace::{V1Error, V1Witness};
use crate::air::anon_v1_trace::{generate_trace, prove_zk, verify_zk};
use crate::air::wide_merkle_path_baby_bear::WideDigestBb;
use crate::stark_baby_bear::ZkBbConfig;

/// Signal cells.
pub const TOKEN_SIGNAL_ELEMS: usize = 8;
/// Largest admissible budget `k`.
pub const TOKEN_MAX_K: u32 = 1 << 16;

/// Public statement of a token presentation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenStatement {
    /// Issuer tree root.
    pub root: WideDigestBb,
    /// Scope (scope ‖ epoch hashed to 4 cells by the caller).
    pub scope: [BabyBear; CTX_CELLS_V1],
    /// Issuer identity cells.
    pub issuer: [BabyBear; ISSUER_CELLS_V1],
    /// Token nullifier.
    pub nullifier: WideDigestBb,
    /// Budget: counters are in `0..k`.
    pub k: u32,
    /// Signal.
    pub signal: [BabyBear; TOKEN_SIGNAL_ELEMS],
}

/// `true` iff `1 ≤ k ≤ 2^16`.
pub const fn token_budget_is_valid(k: u32) -> bool {
    k >= 1 && k <= TOKEN_MAX_K
}

/// Public values in AIR order.
pub fn token_public_values(st: &TokenStatement) -> Vec<BabyBear> {
    let mut out = Vec::with_capacity(V1Kind::Token.layout().num);
    out.extend_from_slice(&st.root);
    out.extend_from_slice(&st.scope);
    out.extend_from_slice(&st.issuer);
    out.extend_from_slice(&st.nullifier);
    out.push(BabyBear::new(st.k));
    out.extend_from_slice(&st.signal);
    out
}

/// Trace height for `depth` levels.
pub fn token_trace_height(depth: usize) -> usize {
    trace_height(V1Kind::Token, depth)
}

/// The AIR for `depth` levels.
pub fn token_air(depth: usize) -> V1Air {
    V1Air {
        kind: V1Kind::Token,
        depth,
    }
}

/// Trace plus statement (no proof). `w.ctr` is the counter `j`.
pub fn token_trace(
    w: &V1Witness,
    issuer: &[BabyBear; ISSUER_CELLS_V1],
    scope: &[BabyBear; CTX_CELLS_V1],
    k: u32,
    signal: &[BabyBear; TOKEN_SIGNAL_ELEMS],
) -> Result<(RowMajorMatrix<BabyBear>, TokenStatement), V1Error> {
    if !token_budget_is_valid(k) {
        return Err(V1Error::InvalidBudget);
    }
    if w.ctr >= k {
        return Err(V1Error::CounterOutOfRange);
    }
    let dv = [w.ctr, k - 1 - w.ctr];
    let (trace, nullifier, root) = generate_trace(V1Kind::Token, w, issuer, scope, &dv)?;
    let st = TokenStatement {
        root: root.ok_or(V1Error::BadPath)?,
        scope: *scope,
        issuer: *issuer,
        nullifier,
        k,
        signal: *signal,
    };
    Ok((trace, st))
}

/// Prove a token presentation with the hiding config.
pub(crate) fn prove_token_zk(
    config: &ZkBbConfig,
    w: &V1Witness,
    issuer: &[BabyBear; ISSUER_CELLS_V1],
    scope: &[BabyBear; CTX_CELLS_V1],
    k: u32,
    signal: &[BabyBear; TOKEN_SIGNAL_ELEMS],
) -> Result<(TokenStatement, lib_q_stark::Proof<ZkBbConfig>), V1Error> {
    let (trace, st) = token_trace(w, issuer, scope, k, signal)?;
    let proof = prove_zk(
        config,
        &token_air(w.path_bits.len()),
        trace,
        &token_public_values(&st),
    )?;
    Ok((st, proof))
}

/// Verify a hiding token proof for `depth` levels. Refuses `k` outside `1..=2^16`.
pub(crate) fn verify_token_zk(
    config: &ZkBbConfig,
    depth: usize,
    proof: &lib_q_stark::Proof<ZkBbConfig>,
    st: &TokenStatement,
) -> bool {
    token_budget_is_valid(st.k)
        && verify_zk(config, &token_air(depth), proof, &token_public_values(st))
}

#[cfg(test)]
mod tests {
    use lib_q_stark_matrix::Matrix;

    use super::*;
    use crate::air::anon_hash_v1::{
        DOM_COMMIT_STR, DOM_LEAF_STR, DOM_MEMBER_STR, DOM_NULL_STR, DOM_TOKEN_STR, ROLE_TOKEN_NULL,
        commitment_v1, dom_v1, hash_v1, leaf_v1, token_null_v1,
    };
    use crate::air::anon_v1_trace::testutil::*;
    use crate::air::narrow_credential_baby_bear::{RANGE_BITS, RANGE_LIMIT};
    use crate::check_constraints;
    use crate::stark_baby_bear::ZkProfileBb;
    use lib_q_stark_field::{PrimeCharacteristicRing, PrimeField32};

    const K: u32 = 5;

    fn witness(depth: usize, seed: u32, ctr: u32) -> (V1Witness, [BabyBear; 6], WideDigestBb) {
        let t = cells::<9>(seed);
        let iss = cells::<6>(seed + 50);
        let attrs = cells::<4>(seed + 2);
        let leaf = leaf_v1(&commitment_v1(&iss, &t), &attrs);
        let (path_bits, siblings, root) = build_path(&leaf, depth, seed);
        (
            V1Witness {
                t,
                attrs,
                ctr,
                path_bits,
                siblings,
            },
            iss,
            root,
        )
    }

    fn trace_for(
        w: &V1Witness,
        iss: &[BabyBear; 6],
        k: u32,
        seed: u32,
    ) -> (RowMajorMatrix<BabyBear>, TokenStatement) {
        token_trace(w, iss, &cells::<4>(seed + 1), k, &cells::<8>(seed + 5)).unwrap()
    }

    #[test]
    fn honest_trace_satisfies_constraints_for_all_counters() {
        for (depth, ctr) in [(1usize, 0u32), (2, 1), (3, K - 1)] {
            let (w, iss, root) = witness(depth, 10 + ctr, ctr);
            let (trace, st) = trace_for(&w, &iss, K, 10 + ctr);
            assert_eq!(st.root, root);
            assert_eq!(st.nullifier, token_null_v1(&iss, &w.t, &st.scope, ctr));
            assert_eq!(trace.height(), token_trace_height(depth));
            check_constraints(&token_air(depth), &trace, &token_public_values(&st));
        }
    }

    #[test]
    fn maximal_budget_boundary() {
        let (w, iss, _) = witness(2, 31, TOKEN_MAX_K - 1);
        let (trace, st) = trace_for(&w, &iss, TOKEN_MAX_K, 31);
        check_constraints(&token_air(2), &trace, &token_public_values(&st));
        assert!(token_budget_is_valid(TOKEN_MAX_K));
        assert!(!token_budget_is_valid(TOKEN_MAX_K + 1));
        assert!(!token_budget_is_valid(0));
    }

    #[test]
    fn token_domain_is_distinct_from_every_other_domain() {
        let d = dom_v1(DOM_TOKEN_STR);
        for other in [DOM_COMMIT_STR, DOM_LEAF_STR, DOM_NULL_STR, DOM_MEMBER_STR] {
            assert_ne!(d, dom_v1(other));
        }
    }

    #[test]
    fn nullifiers_differ_per_counter_and_scope() {
        let (w, iss, _) = witness(1, 40, 0);
        let sc = cells::<4>(40);
        let n0 = token_null_v1(&iss, &w.t, &sc, 0);
        assert_ne!(n0, token_null_v1(&iss, &w.t, &sc, 1));
        assert_ne!(n0, token_null_v1(&iss, &w.t, &cells::<4>(41), 0));
    }

    #[test]
    fn generator_refuses_counter_at_or_above_budget() {
        let sc = cells::<4>(3);
        for (ctr, k) in [(K, K), (K + 1, K)] {
            let (w, iss, _) = witness(2, 3, ctr);
            assert!(matches!(
                token_trace(&w, &iss, &sc, k, &cells::<8>(1)),
                Err(V1Error::CounterOutOfRange)
            ));
        }
        let (w, iss, _) = witness(2, 3, 0);
        for k in [0, TOKEN_MAX_K + 1] {
            assert!(matches!(
                token_trace(&w, &iss, &sc, k, &cells::<8>(1)),
                Err(V1Error::InvalidBudget)
            ));
        }
    }

    /// A trace built for a larger budget must not satisfy a smaller public `k`.
    #[test]
    fn counter_equal_or_above_public_budget_is_rejected() {
        for (ctr, big_k) in [(K, K + 1), (K + 3, K + 10), (K + 3, TOKEN_MAX_K)] {
            let (w, iss, _) = witness(2, 12, ctr);
            let (trace, st) = trace_for(&w, &iss, big_k, 12);
            let air = token_air(2);
            check_constraints(&air, &trace, &token_public_values(&st));
            let small = TokenStatement { k: K, ..st };
            assert!(
                rejects(&air, &trace, &token_public_values(&small)),
                "j={ctr} k={K}"
            );
        }
    }

    #[test]
    fn forged_range_bits_for_counter_above_budget_are_rejected() {
        let (w, iss, _) = witness(2, 13, K);
        let (mut trace, st) = trace_for(&w, &iss, K + 1, 13);
        let wrapped = (BabyBear::new(K - 1) - BabyBear::new(K)).as_canonical_u32();
        let forged = wrapped & (RANGE_LIMIT - 1);
        let width = trace.width;
        let (bit_col, acc_col) = (width - 4 + 1, width - 2 + 1);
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
        let small = TokenStatement { k: K, ..st };
        assert!(rejects(&token_air(2), &trace, &token_public_values(&small)));
    }

    #[test]
    fn wrong_domain_nullifier_is_rejected() {
        let (w, iss, _) = witness(2, 14, 2);
        let (trace, st) = trace_for(&w, &iss, K, 14);
        let mut input = Vec::new();
        input.extend_from_slice(&dom_v1(DOM_NULL_STR));
        input.extend_from_slice(&iss);
        input.extend_from_slice(&w.t);
        input.extend_from_slice(&st.scope);
        input.push(BabyBear::new(2));
        let wrong = TokenStatement {
            nullifier: hash_v1(ROLE_TOKEN_NULL, &input),
            ..st
        };
        assert!(rejects(&token_air(2), &trace, &token_public_values(&wrong)));
    }

    #[test]
    fn public_cells_are_bound() {
        let (w, iss, _) = witness(3, 5, 3);
        let (trace, st) = trace_for(&w, &iss, K, 5);
        let pubs = token_public_values(&st);
        // Every cell of root, scope, issuer, N and k (the signal, after them, is transcript-bound
        // only).
        let signal_start = V1Kind::Token.layout().signal;
        assert_public_bound(
            &token_air(3),
            &trace,
            &pubs,
            &(0..signal_start).collect::<Vec<_>>(),
        );
        assert!(rejects(&token_air(4), &trace, &pubs));
    }

    #[test]
    fn corruption_of_any_cell_is_rejected() {
        let (w, iss, _) = witness(2, 9, 4);
        let (trace, st) = trace_for(&w, &iss, K, 9);
        let h = trace.height();
        assert_corruption_rejected(
            &token_air(2),
            &trace,
            &token_public_values(&st),
            &[3, 28, 50, 22 * 7 + 4, 22 * 10 + 3, h - 2],
        );
    }

    #[test]
    fn zk_roundtrip_binding_and_tamper() {
        let cfg = ZkProfileBb::DEFAULT.prover_config().expect("entropy");
        let depth = 3;
        let (w, iss, _) = witness(depth, 21, 2);
        let (st, proof) =
            prove_token_zk(&cfg, &w, &iss, &cells::<4>(22), K, &cells::<8>(23)).expect("prove");
        assert!(verify_token_zk(&cfg, depth, &proof, &st));
        let one = BabyBear::ONE;
        let mut s = st.clone();
        s.signal[7] += one;
        assert!(!verify_token_zk(&cfg, depth, &proof, &s), "signal");
        let mut s = st.clone();
        s.k = 2;
        assert!(!verify_token_zk(&cfg, depth, &proof, &s), "k");
        let mut s = st.clone();
        s.root[0] += one;
        assert!(!verify_token_zk(&cfg, depth, &proof, &s), "root");
        let mut s = st.clone();
        s.issuer[1] += one;
        assert!(!verify_token_zk(&cfg, depth, &proof, &s), "issuer");
        for k in [0, TOKEN_MAX_K + 1] {
            s = st.clone();
            s.k = k;
            assert!(!verify_token_zk(&cfg, depth, &proof, &s));
        }
        assert!(!verify_token_zk(&cfg, depth + 1, &proof, &st));
        assert!(!verify_token_zk(&cfg, 0, &proof, &st));
    }
}
