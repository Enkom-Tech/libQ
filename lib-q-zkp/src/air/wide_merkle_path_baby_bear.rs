//! Wide-digest Merkle node compression over Poseidon2-BabyBear (Arm B).
//!
//! A node compresses two 9-cell children (18 inputs) into a 9-cell parent with the shared wide
//! sponge. The Arm B membership AIRs constrain exactly this function level by level.

use lib_q_stark_baby_bear::BabyBear;
use lib_q_stark_field::PrimeCharacteristicRing;

use crate::air::wide_sponge_baby_bear::{WIDE_DIGEST_ELEMS, poseidon2_wide_hash_bb};

/// A wide digest: `WIDE_DIGEST_ELEMS` BabyBear cells.
pub type WideDigestBb = [BabyBear; WIDE_DIGEST_ELEMS];

/// A node hashes `left ‖ right` = 18 inputs.
pub const NODE_INPUT_LEN: usize = 2 * WIDE_DIGEST_ELEMS;

/// Value-level 2-to-1 compression: `parent = H(left ‖ right)`.
pub fn compress_bb(left: &WideDigestBb, right: &WideDigestBb) -> WideDigestBb {
    let mut input = [BabyBear::ZERO; NODE_INPUT_LEN];
    input[..WIDE_DIGEST_ELEMS].copy_from_slice(left);
    input[WIDE_DIGEST_ELEMS..].copy_from_slice(right);
    poseidon2_wide_hash_bb(&input)
}
