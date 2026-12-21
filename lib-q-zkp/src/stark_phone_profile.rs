//! Phone profile of the hiding BabyBear STARK config (S1/S2 credential and membership proofs).
//!
//! Same field, hash, hiding PCS and challenge field as [`default_zk_config_bb`]; only the FRI
//! parameters differ:
//!
//! | | default | phone profile |
//! |---|---|---|
//! | `log_blowup` | 4 | 4 |
//! | `log_final_poly_len` | 0 | 8 (the final polynomial, 256 coefficients, is sent in the clear and its degree is checked directly by the verifier) |
//! | `num_queries` | 96 | 67 |
//! | `proof_of_work_bits` | 20 | 20 |
//!
//! Security, FRI query term only (BCIKS20 Thm 8.3 at `m = 3`, the model of
//! `docs/membership-arm-b-soundness-params.md`; grinding Grover-halved post-quantum):
//! default 180.7 bits PQ / 190.7 classical, phone profile 129.1 PQ / 139.1 classical. The other
//! terms of that document do not depend on the query count, and the overall 128-bit level is
//! still set by the SHAKE256 Merkle collision, so the headline is unchanged, but **the margin of
//! the query term over 128 drops from 52.7 to 1.1 bits PQ**. Do not lower `PHONE_NUM_QUERIES`
//! without repricing (see the unit test).

use crate::stark_baby_bear::{ZkBbConfig, zk_config_bb_tuned};

/// `log2` of the FRI blowup.
pub const PHONE_LOG_BLOWUP: usize = 4;
/// `log2` of the final polynomial length (sent in clear).
pub const PHONE_LOG_FINAL_POLY_LEN: usize = 8;
/// FRI queries.
pub const PHONE_NUM_QUERIES: usize = 67;
/// Proof-of-work bits.
pub const PHONE_POW_BITS: usize = 20;

/// Hiding BabyBear config with the phone-profile FRI parameters. `val_seed` and `pcs_seed`
/// MUST be independent 32-byte CSPRNG seeds in production, as for `default_zk_config_bb`.
pub fn phone_zk_config_bb(val_seed: [u8; 32], pcs_seed: [u8; 32]) -> ZkBbConfig {
    zk_config_bb_tuned(
        PHONE_LOG_BLOWUP,
        PHONE_LOG_FINAL_POLY_LEN,
        PHONE_NUM_QUERIES,
        PHONE_POW_BITS,
        val_seed,
        pcs_seed,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// BCIKS20 Thm 8.3 query term in bits: `s * -log2(sqrt(rho) * (1 + 1/(2m)))`, `m = 3`,
    /// plus the proof-of-work bits (halved post-quantum).
    fn proven_query_bits(log_blowup: usize, queries: usize, pow: usize, post_quantum: bool) -> f64 {
        let rho_sqrt = 2f64.powf(-(log_blowup as f64) / 2.0);
        let per_query = -(rho_sqrt * (1.0 + 1.0 / 6.0)).log2();
        let pow = if post_quantum {
            pow as f64 / 2.0
        } else {
            pow as f64
        };
        queries as f64 * per_query + pow
    }

    #[test]
    fn phone_profile_keeps_the_proven_query_term_above_128_bits() {
        let pq = proven_query_bits(PHONE_LOG_BLOWUP, PHONE_NUM_QUERIES, PHONE_POW_BITS, true);
        let cl = proven_query_bits(PHONE_LOG_BLOWUP, PHONE_NUM_QUERIES, PHONE_POW_BITS, false);
        assert!((128.0..129.5).contains(&pq), "PQ query term {pq}");
        assert!(cl >= 139.0, "classical query term {cl}");
        // One query fewer would drop below the documented 128-bit level.
        let one_less = proven_query_bits(
            PHONE_LOG_BLOWUP,
            PHONE_NUM_QUERIES - 1,
            PHONE_POW_BITS,
            true,
        );
        assert!(one_less < 128.0, "{one_less}");
        // The shipped default for comparison.
        let default = proven_query_bits(4, 96, 20, true);
        assert!((default - 180.7).abs() < 0.1, "{default}");
    }
}
