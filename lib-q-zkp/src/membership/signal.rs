//! Derivation of the membership `signal` (the bound payload digest) from payload bytes.
//!
//! The circuit binds `signal` as a public input but does not hash the payload in-circuit: the
//! prover and the verifier each compute `signal = membership_signal(payload)` outside the proof,
//! and the verifier checks the proof against the digest of the payload it actually received
//! (Semaphore's off-circuit `signalHash`). A proof made for one payload therefore fails for any
//! other, which is what stops a captured `(N, proof)` from being re-attached to a substituted
//! ballot.
//!
//! The digest is cSHAKE256 under the customization string [`MEMBERSHIP_SIGNAL_CUSTOMIZATION`],
//! squeezed into [`SIGNAL_ELEMS`] `GF(p²)` elements by rejection sampling: each limb takes 31 bits
//! of a little-endian `u32` from the XOF and the one non-canonical value `2³¹−1` is skipped, so
//! every limb is uniform over the canonical range `[0, 2³¹−2]` and the result round-trips through
//! the canonical-checked wire decoder. cSHAKE256 is used rather than the in-circuit Poseidon-256
//! so that payload binding does not depend on the open Poseidon round-count obligation.

use digest::{ExtendableOutput, Update, XofReader};
use lib_q_poseidon::PoseidonField;
use lib_q_sha3::CShake256;
use lib_q_stark_field::extension::Complex;
use lib_q_stark_mersenne31::Mersenne31;

use crate::air::unlinkable_membership::SIGNAL_ELEMS;
use crate::air::wide_hash::WideDigest;

/// cSHAKE256 customization string for [`membership_signal`].
pub const MEMBERSHIP_SIGNAL_CUSTOMIZATION: &[u8] = b"libq.zkfri.membership.v0.signal";

/// `2³¹ − 1`: the Mersenne31 modulus, the single 31-bit value that is not a canonical limb.
const M31_MODULUS: u32 = 0x7FFF_FFFF;

/// Digest `payload` (e.g. a ballot ciphertext) into the membership `signal` public input.
///
/// Deterministic: the same payload always yields the same signal, so a verifier recomputes it
/// from the bytes it received. Any change to the payload changes the signal.
pub fn membership_signal(payload: &[u8]) -> WideDigest {
    let mut hasher = CShake256::new_with_function_name(&[], MEMBERSHIP_SIGNAL_CUSTOMIZATION);
    hasher.update(payload);
    let mut reader = hasher.finalize_xof();

    let mut limbs = [0u32; 2 * SIGNAL_ELEMS];
    let mut filled = 0;
    while filled < limbs.len() {
        let mut word = [0u8; 4];
        reader.read(&mut word);
        let limb = u32::from_le_bytes(word) & M31_MODULUS;
        if limb != M31_MODULUS {
            limbs[filled] = limb;
            filled += 1;
        }
    }
    let digest: [PoseidonField; SIGNAL_ELEMS] = core::array::from_fn(|i| {
        Complex::new_complex(
            Mersenne31::new(limbs[2 * i]),
            Mersenne31::new(limbs[2 * i + 1]),
        )
    });
    digest
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::membership::{wide_digest_from_bytes, wide_digest_to_bytes};

    #[test]
    fn deterministic_and_payload_sensitive() {
        let a = membership_signal(b"ballot ciphertext A");
        assert_eq!(a, membership_signal(b"ballot ciphertext A"));
        assert_ne!(a, membership_signal(b"ballot ciphertext B"));
        // A one-bit flip and a one-byte extension both change the signal.
        assert_ne!(a, membership_signal(b"ballot ciphertext @"));
        assert_ne!(a, membership_signal(b"ballot ciphertext A\0"));
        assert_ne!(membership_signal(b""), membership_signal(b"\0"));
    }

    #[test]
    fn signal_encodes_canonically() {
        for payload in [&b""[..], b"x", &[0xFFu8; 1088][..]] {
            let s = membership_signal(payload);
            let bytes = wide_digest_to_bytes(&s);
            assert_eq!(wide_digest_from_bytes(&bytes).expect("canonical"), s);
        }
    }

    /// Known-answer vector: pins the customization string, the XOF-to-limb mapping and the limb
    /// order. A change here is a wire change for every consumer that binds a payload.
    #[test]
    fn known_answer_vector() {
        let s = membership_signal(b"libq membership signal KAT");
        assert_eq!(
            hex::encode(wide_digest_to_bytes(&s)),
            "2a9e1a19b63a4511ea4ca25978e970116cbe2a34c87f1b4cc601f123f5b5064cb39563609705f05e"
        );
    }
}
