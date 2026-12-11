//! Constant-time comparison and selection for the decapsulation implicit-rejection step.
//!
//! Every comparison or select whose operands or outcome depend on secret data goes through
//! `subtle` here, so the decapsulation paths share a single implementation. `subtle` routes each
//! per-byte result through an optimisation barrier (`Choice::from`), which a hand-written
//! `x ^ y`-and-mask compare does not have: nothing stops the compiler from turning one of those
//! into an early-exit branch.

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

use crate::util::B32;

/// Constant-time equality of two ML-KEM ciphertext byte arrays.
///
/// Every byte is compared. A length mismatch (lengths are public) yields "not equal".
pub(crate) fn ciphertexts_equal_ct(a: &[u8], b: &[u8]) -> Choice {
    debug_assert_eq!(a.len(), b.len());
    a.ct_eq(b)
}

/// Select `lhs` when `eq` is set and `rhs` otherwise, per byte (implicit rejection mux).
pub(crate) fn select_shared_key_bytes_ct(eq: Choice, lhs: &B32, rhs: &B32) -> B32 {
    let mut out = B32::default();
    for i in 0..32 {
        out[i] = u8::conditional_select(&rhs[i], &lhs[i], eq);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equal_slices_compare_equal() {
        let a = [0x5Au8; 1088];
        assert!(bool::from(ciphertexts_equal_ct(&a, &a)));
    }

    #[test]
    fn every_single_byte_and_bit_difference_is_detected() {
        let a = [0x5Au8; 64];
        for i in 0..a.len() {
            for bit in 0..8 {
                let mut b = a;
                b[i] ^= 1 << bit;
                assert!(
                    !bool::from(ciphertexts_equal_ct(&a, &b)),
                    "byte {i} bit {bit} not compared"
                );
            }
        }
    }

    #[test]
    fn select_picks_lhs_on_equal_and_rhs_otherwise() {
        let mut lhs = B32::default();
        let mut rhs = B32::default();
        for i in 0..32 {
            lhs[i] = u8::try_from(i).unwrap();
            rhs[i] = 0xFF - u8::try_from(i).unwrap();
        }
        assert_eq!(select_shared_key_bytes_ct(Choice::from(1), &lhs, &rhs), lhs);
        assert_eq!(select_shared_key_bytes_ct(Choice::from(0), &lhs, &rhs), rhs);
    }
}
