//! Constant-time operations for cryptographic security
//!
//! Every helper here is a thin wrapper over `subtle` (`ConstantTimeEq`, `ConditionallySelectable`),
//! whose `Choice` values pass through an optimisation barrier, so the compiler cannot turn a
//! comparison or a mask-select into a branch. This is the crate's single implementation;
//! [`super::side_channel_protection`] delegates to it.

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

/// Constant-time equality comparison
///
/// This function performs a constant-time comparison of two byte slices
/// to prevent timing attacks. It returns true if the slices are equal,
/// false otherwise. Lengths are public: a length mismatch returns false.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

/// Constant-time selection
///
/// Returns a if choice is 1, b if choice is 0.
/// Choice must be 0 or 1, otherwise behavior is undefined.
pub fn constant_time_select(choice: u8, a: u8, b: u8) -> u8 {
    u8::conditional_select(&b, &a, Choice::from(choice))
}

/// Constant-time conditional copy
///
/// If choice is 1, copies src to dst. If choice is 0, leaves dst unchanged.
/// Choice must be 0 or 1, otherwise behavior is undefined.
pub fn constant_time_copy(choice: u8, dst: &mut [u8], src: &[u8]) {
    if dst.len() != src.len() {
        return;
    }

    let choice = Choice::from(choice);
    for (d, s) in dst.iter_mut().zip(src.iter()) {
        d.conditional_assign(s, choice);
    }
}

/// Constant-time conditional swap
///
/// If choice is 1, swaps a and b. If choice is 0, leaves them unchanged.
/// Choice must be 0 or 1, otherwise behavior is undefined.
pub fn constant_time_swap(choice: u8, a: &mut [u8], b: &mut [u8]) {
    if a.len() != b.len() {
        return;
    }

    let choice = Choice::from(choice);
    for (a_elem, b_elem) in a.iter_mut().zip(b.iter_mut()) {
        u8::conditional_swap(a_elem, b_elem, choice);
    }
}

/// Constant-time conditional zero
///
/// If choice is 1, zeros out the slice. If choice is 0, leaves it unchanged.
/// Choice must be 0 or 1, otherwise behavior is undefined.
pub fn constant_time_zero(choice: u8, data: &mut [u8]) {
    let choice = Choice::from(choice);
    for byte in data.iter_mut() {
        byte.conditional_assign(&0, choice);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_constant_time_eq() {
        let a = b"hello";
        let b = b"hello";
        let c = b"world";
        let d = b"hell";

        assert!(constant_time_eq(a, b));
        assert!(!constant_time_eq(a, c));
        assert!(!constant_time_eq(a, d));
        assert!(!constant_time_eq(b"", b"a"));
    }

    /// A compare that skips any byte, or any bit of a byte, must fail here: the two inputs have
    /// the same length and differ in exactly one bit, for every bit position in turn. The sizes
    /// cover the public key and commitment lengths this function guards, plus short and odd ones.
    #[test]
    fn eq_rejects_every_single_bit_change() {
        let mut full = [0u8; 1184];
        for (i, byte) in full.iter_mut().enumerate() {
            *byte = (i * 131 + 7) as u8;
        }
        for len in [1usize, 2, 31, 32, 33, 64, 1184] {
            let a = &full[..len];
            let mut changed = full;
            assert!(
                constant_time_eq(a, &changed[..len]),
                "len {len}: equal inputs"
            );
            for byte in 0..len {
                for bit in 0..8 {
                    changed[byte] ^= 1 << bit;
                    assert!(
                        !constant_time_eq(a, &changed[..len]),
                        "len {len}: change at byte {byte} bit {bit} was accepted"
                    );
                    assert!(
                        !constant_time_eq(&changed[..len], a),
                        "len {len}: change at byte {byte} bit {bit} was accepted (swapped)"
                    );
                    changed[byte] ^= 1 << bit;
                }
            }
        }
    }

    #[test]
    fn test_constant_time_select() {
        assert_eq!(constant_time_select(1, 0xFF, 0x00), 0xFF);
        assert_eq!(constant_time_select(0, 0xFF, 0x00), 0x00);
    }

    #[test]
    fn test_constant_time_copy() {
        let mut dst = [0u8; 4];
        let src = [1u8, 2u8, 3u8, 4u8];

        constant_time_copy(1, &mut dst, &src);
        assert_eq!(dst, src);

        constant_time_copy(0, &mut dst, &[5u8, 6u8, 7u8, 8u8]);
        assert_eq!(dst, src); // Should be unchanged
    }

    #[test]
    fn test_constant_time_swap() {
        let mut a = [1u8, 2u8, 3u8, 4u8];
        let mut b = [5u8, 6u8, 7u8, 8u8];
        let a_orig = a;
        let b_orig = b;

        constant_time_swap(1, &mut a, &mut b);
        assert_eq!(a, b_orig);
        assert_eq!(b, a_orig);

        constant_time_swap(0, &mut a, &mut b);
        assert_eq!(a, b_orig); // Should be unchanged
        assert_eq!(b, a_orig); // Should be unchanged
    }

    #[test]
    fn test_constant_time_zero() {
        let mut data = [1u8, 2u8, 3u8, 4u8];

        constant_time_zero(1, &mut data);
        assert_eq!(data, [0u8, 0u8, 0u8, 0u8]);

        data = [1u8, 2u8, 3u8, 4u8];
        constant_time_zero(0, &mut data);
        assert_eq!(data, [1u8, 2u8, 3u8, 4u8]); // Should be unchanged
    }
}
