//! Byte encodings of the membership public statement and the frozen wire envelope
//! (`libq.zkfri.membership.v0`): canonical-checked field decode, wide-digest / `ctx` codecs,
//! the generic byte-statement verifier, and the byte-oriented FFI verify entry point.

extern crate alloc;

use alloc::vec::Vec;

use lib_q_core::{Error, Result};
use lib_q_poseidon::PoseidonField;

use super::{
    CTX_BYTES, MAX_DEPTH, PUBLIC_STATEMENT_BYTES, SIGNAL_BYTES, WIDE_DIGEST_BYTES,
    verify_unlinkable_membership, verify_unlinkable_membership_zk,
};
use crate::air::poseidon_field_to_bytes;
use crate::air::unlinkable_membership::CTX_ELEMS;
use crate::air::wide_hash::{WIDE_DIGEST_ELEMS, WideDigest};
use crate::{ProofMetadata, ProofType, ZkpProof};

// ---------------------------------------------------------------------------
// Wide-digest serialization
// ---------------------------------------------------------------------------

/// Decode one `Complex<Mersenne31>` from 8 little-endian bytes, REJECTING non-canonical limbs
/// (`>= 2³¹−1`) so the public-statement byte encoding is injective (freeze-gate O6). Both limbs
/// are validated; the reducing `from_int` path (used by the legacy single-element decoder) is
/// deliberately NOT used here.
fn field_from_canonical_le(bytes: &[u8]) -> Result<PoseidonField> {
    use lib_q_stark_field::extension::Complex;
    use lib_q_stark_field::integers::QuotientMap;
    use lib_q_stark_mersenne31::Mersenne31;

    if bytes.len() < 8 {
        return Err(Error::InvalidState {
            operation: "field_from_canonical_le".into(),
            reason: alloc::format!("need 8 bytes, got {}", bytes.len()),
        });
    }
    let mut real_b = [0u8; 4];
    let mut imag_b = [0u8; 4];
    real_b.copy_from_slice(&bytes[0..4]);
    imag_b.copy_from_slice(&bytes[4..8]);
    let real = Mersenne31::from_canonical_checked(u32::from_le_bytes(real_b)).ok_or_else(|| {
        Error::InvalidState {
            operation: "field_from_canonical_le".into(),
            reason: "non-canonical real limb (>= 2^31-1)".into(),
        }
    })?;
    let imag = Mersenne31::from_canonical_checked(u32::from_le_bytes(imag_b)).ok_or_else(|| {
        Error::InvalidState {
            operation: "field_from_canonical_le".into(),
            reason: "non-canonical imag limb (>= 2^31-1)".into(),
        }
    })?;
    Ok(Complex::new_complex(real, imag))
}

/// Serialize a wide digest to [`WIDE_DIGEST_BYTES`] bytes (5 × 8-byte `Complex<Mersenne31>`).
pub fn wide_digest_to_bytes(digest: &WideDigest) -> [u8; WIDE_DIGEST_BYTES] {
    let v = poseidon_field_to_bytes(digest);
    let mut out = [0u8; WIDE_DIGEST_BYTES];
    let n = core::cmp::min(v.len(), WIDE_DIGEST_BYTES);
    out[..n].copy_from_slice(&v[..n]);
    out
}

/// Deserialize a wide digest from at least [`WIDE_DIGEST_BYTES`] bytes.
pub fn wide_digest_from_bytes(bytes: &[u8]) -> Result<WideDigest> {
    if bytes.len() < WIDE_DIGEST_BYTES {
        return Err(Error::InvalidState {
            operation: "wide_digest_from_bytes".into(),
            reason: alloc::format!("need {} bytes, got {}", WIDE_DIGEST_BYTES, bytes.len()),
        });
    }
    let mut d = [PoseidonField::default(); WIDE_DIGEST_ELEMS];
    for (i, slot) in d.iter_mut().enumerate() {
        *slot = field_from_canonical_le(&bytes[i * 8..])?;
    }
    Ok(d)
}

fn ctx_from_bytes(bytes: &[u8]) -> Result<[PoseidonField; CTX_ELEMS]> {
    if bytes.len() < CTX_BYTES {
        return Err(Error::InvalidState {
            operation: "ctx_from_bytes".into(),
            reason: alloc::format!("need {} bytes, got {}", CTX_BYTES, bytes.len()),
        });
    }
    let mut c = [PoseidonField::default(); CTX_ELEMS];
    for (i, slot) in c.iter_mut().enumerate() {
        *slot = field_from_canonical_le(&bytes[i * 8..])?;
    }
    Ok(c)
}

/// Build the generic public statement bytes `root ‖ ctx ‖ N ‖ signal`
/// ([`PUBLIC_STATEMENT_BYTES`]).
pub fn public_statement_bytes(
    root: &WideDigest,
    ctx: &[PoseidonField; CTX_ELEMS],
    nullifier: &WideDigest,
    signal: &WideDigest,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(PUBLIC_STATEMENT_BYTES);
    out.extend_from_slice(&wide_digest_to_bytes(root));
    out.extend_from_slice(&poseidon_field_to_bytes(ctx));
    out.extend_from_slice(&wide_digest_to_bytes(nullifier));
    out.extend_from_slice(&wide_digest_to_bytes(signal));
    out
}

/// The decoded public statement `(root, ctx, N, signal)`.
type DecodedStatement = (
    WideDigest,
    [PoseidonField; CTX_ELEMS],
    WideDigest,
    WideDigest,
);

/// Decode a public statement of EXACTLY [`PUBLIC_STATEMENT_BYTES`] bytes. Any other length —
/// in particular a `root ‖ ctx ‖ N` statement without the `signal` — is an
/// [`Error::InvalidState`] naming the expected and actual length; there is no fallback to a
/// signal-less statement. Non-canonical limbs are rejected by the field decoder.
pub fn decode_public_statement(public_statement: &[u8]) -> Result<DecodedStatement> {
    if public_statement.len() != PUBLIC_STATEMENT_BYTES {
        return Err(Error::InvalidState {
            operation: "decode_public_statement".into(),
            reason: alloc::format!(
                "public statement must be {PUBLIC_STATEMENT_BYTES} bytes \
                 (root ‖ ctx ‖ N ‖ signal), got {}",
                public_statement.len()
            ),
        });
    }
    const CTX_OFF: usize = WIDE_DIGEST_BYTES;
    const NULL_OFF: usize = CTX_OFF + CTX_BYTES;
    const SIGNAL_OFF: usize = NULL_OFF + WIDE_DIGEST_BYTES;
    let root = wide_digest_from_bytes(&public_statement[..CTX_OFF])?;
    let ctx = ctx_from_bytes(&public_statement[CTX_OFF..NULL_OFF])?;
    let nullifier = wide_digest_from_bytes(&public_statement[NULL_OFF..SIGNAL_OFF])?;
    let signal = wide_digest_from_bytes(&public_statement[SIGNAL_OFF..SIGNAL_OFF + SIGNAL_BYTES])?;
    Ok((root, ctx, nullifier, signal))
}

/// Verify from a byte-encoded public statement `root ‖ ctx ‖ N ‖ signal` (used by the generic
/// [`crate::ZkpVerifier`] dispatch). Routes to the transparent or hiding verifier by the proof's
/// `zk` metadata flag. Uses the production config.
///
/// # Errors
///
/// A statement that is not exactly [`PUBLIC_STATEMENT_BYTES`] long (e.g. one missing the
/// `signal`) or carries a non-canonical limb is an error, see [`decode_public_statement`]. A
/// well-formed statement the proof does not verify against (wrong root, `ctx`, `N` or `signal`)
/// is `Ok(false)`.
pub fn verify_unlinkable_membership_bytes(
    proof: &ZkpProof,
    public_statement: &[u8],
) -> Result<bool> {
    let (root, ctx, nullifier, signal) = decode_public_statement(public_statement)?;

    let is_zk = matches!(
        &proof.metadata,
        ProofMetadata::UnlinkableMembership { zk: true, .. }
    );
    if is_zk {
        verify_unlinkable_membership_zk(proof, &root, &ctx, &nullifier, &signal)
    } else {
        verify_unlinkable_membership(proof, &root, &ctx, &nullifier, &signal)
    }
}

// ---------------------------------------------------------------------------
// Frozen wire envelope (`libq.zkfri.membership.v0`) — byte-oriented FFI verify
// ---------------------------------------------------------------------------
//
// FROZEN as of wire v0 (see `docs/membership-wire-v0-FROZEN.md`). The *public statement*
// (`PUBLIC_STATEMENT_BYTES` = 136) and the *envelope header* (8 bytes below) are frozen; the
// opaque FRI proof body is NOT frozen (its math/length is a parameter of the proof system,
// per unlinkable-membership-v0 §7). The envelope exists because the raw
// `postcard(StarkProof)` bytes carry neither the public statement nor the
// `ProofMetadata{tree_depth, digest_width, zk}` the verifier needs to reconstruct the AIR —
// so a byte-only (FFI) consumer would otherwise be unable to verify.

/// Version byte of the frozen membership proof envelope (`ZkMembershipV0`). `0x00` is reserved.
pub const MEMBERSHIP_ENVELOPE_VERSION: u8 = 0x01;
/// Fixed envelope header size: `version(1) ‖ tree_depth(1) ‖ digest_width(1) ‖ flags(1) ‖ proof_len(u32 LE)`.
pub const MEMBERSHIP_ENVELOPE_HEADER_BYTES: usize = 8;
/// `flags` bit 0: set iff the proof was produced with the hiding (zero-knowledge) PCS.
pub const MEMBERSHIP_ENVELOPE_FLAG_ZK: u8 = 0x01;

/// Encode a membership [`ZkpProof`] into the frozen wire envelope so a byte-only consumer (an
/// FFI caller) can carry the metadata the verifier needs alongside the opaque FRI proof bytes.
///
/// Layout (little-endian; see `docs/membership-wire-v0-FROZEN.md`):
///
/// ```text
/// off 0: u8   envelope_version   (= MEMBERSHIP_ENVELOPE_VERSION = 0x01)
/// off 1: u8   tree_depth         (real Merkle depth, 1..=MAX_DEPTH)
/// off 2: u8   digest_width       (= WIDE_DIGEST_ELEMS = 5)
/// off 3: u8   flags              (bit0 = zk/hiding; bits 1..7 reserved = 0)
/// off 4: u32  proof_len          (= proof_bytes.len(), little-endian)
/// off 8: [u8; proof_len]         postcard(StarkProof) — opaque, length NOT frozen
/// ```
pub fn encode_membership_envelope(proof: &ZkpProof) -> Result<Vec<u8>> {
    let (tree_depth, digest_width, zk) = match &proof.metadata {
        ProofMetadata::UnlinkableMembership {
            tree_depth,
            digest_width,
            zk,
        } => (*tree_depth, *digest_width, *zk),
        _ => {
            return Err(Error::InvalidState {
                operation: "encode_membership_envelope".into(),
                reason: "proof metadata is not UnlinkableMembership".into(),
            });
        }
    };
    if proof.proof_type != ProofType::Stark {
        return Err(Error::InvalidState {
            operation: "encode_membership_envelope".into(),
            reason: "proof_type is not Stark".into(),
        });
    }
    let proof_len: u32 = proof
        .data
        .len()
        .try_into()
        .map_err(|_| Error::InvalidState {
            operation: "encode_membership_envelope".into(),
            reason: "proof body exceeds u32::MAX bytes".into(),
        })?;
    let mut out = Vec::with_capacity(MEMBERSHIP_ENVELOPE_HEADER_BYTES + proof.data.len());
    out.push(MEMBERSHIP_ENVELOPE_VERSION);
    out.push(tree_depth);
    out.push(digest_width);
    out.push(if zk { MEMBERSHIP_ENVELOPE_FLAG_ZK } else { 0 });
    out.extend_from_slice(&proof_len.to_le_bytes());
    out.extend_from_slice(&proof.data);
    Ok(out)
}

/// Decode a frozen membership envelope back into a [`ZkpProof`]. Rejects an unknown version, a
/// reserved flag bit, a zero / over-`MAX_DEPTH` depth, a wrong `digest_width`, or a body whose
/// length does not match the declared `proof_len` (no trailing slack, no truncation).
pub fn decode_membership_envelope(envelope: &[u8]) -> Result<ZkpProof> {
    if envelope.len() < MEMBERSHIP_ENVELOPE_HEADER_BYTES {
        return Err(Error::InvalidState {
            operation: "decode_membership_envelope".into(),
            reason: alloc::format!(
                "envelope shorter than {MEMBERSHIP_ENVELOPE_HEADER_BYTES}-byte header"
            ),
        });
    }
    if envelope[0] != MEMBERSHIP_ENVELOPE_VERSION {
        return Err(Error::InvalidState {
            operation: "decode_membership_envelope".into(),
            reason: alloc::format!("unknown envelope version {:#x}", envelope[0]),
        });
    }
    let tree_depth = envelope[1];
    let digest_width = envelope[2];
    let flags = envelope[3];
    if flags & !MEMBERSHIP_ENVELOPE_FLAG_ZK != 0 {
        return Err(Error::InvalidState {
            operation: "decode_membership_envelope".into(),
            reason: "reserved envelope flag bit set".into(),
        });
    }
    let zk = flags & MEMBERSHIP_ENVELOPE_FLAG_ZK != 0;
    if tree_depth == 0 || tree_depth as usize > MAX_DEPTH {
        return Err(Error::InvalidState {
            operation: "decode_membership_envelope".into(),
            reason: alloc::format!("tree_depth {tree_depth} out of 1..={MAX_DEPTH}"),
        });
    }
    if digest_width as usize != WIDE_DIGEST_ELEMS {
        return Err(Error::InvalidState {
            operation: "decode_membership_envelope".into(),
            reason: alloc::format!("digest_width {digest_width} != {WIDE_DIGEST_ELEMS}"),
        });
    }
    let mut len_b = [0u8; 4];
    len_b.copy_from_slice(&envelope[4..8]);
    let proof_len = u32::from_le_bytes(len_b) as usize;
    let expected = MEMBERSHIP_ENVELOPE_HEADER_BYTES
        .checked_add(proof_len)
        .ok_or_else(|| Error::InvalidState {
            operation: "decode_membership_envelope".into(),
            reason: "proof_len overflow".into(),
        })?;
    if envelope.len() != expected {
        return Err(Error::InvalidState {
            operation: "decode_membership_envelope".into(),
            reason: alloc::format!(
                "envelope length {} != header + proof_len ({expected})",
                envelope.len()
            ),
        });
    }
    Ok(ZkpProof {
        data: envelope[MEMBERSHIP_ENVELOPE_HEADER_BYTES..].to_vec(),
        proof_type: ProofType::Stark,
        security_level: 1,
        metadata: ProofMetadata::UnlinkableMembership {
            tree_depth,
            digest_width,
            zk,
        },
    })
}

/// **Byte-oriented FFI verify.** Verifies a membership proof from frozen wire bytes alone — a
/// 136-byte public statement (`root(40) ‖ ctx(16) ‖ N(40) ‖ signal(40)`, see
/// [`PUBLIC_STATEMENT_BYTES`]) and a proof envelope ([`encode_membership_envelope`]). Returns
/// `true` iff the proof verifies against the canonical root and the `signal` encoded in the
/// statement. **Never panics**; any malformed input (including a statement of any other length,
/// such as a signal-less 96-byte one) → `false`.
///
/// The caller MUST build `signal` itself from the payload it received
/// ([`super::membership_signal`]), never copy it from the submitter.
///
/// This is the single entry point a consumer's `Verify(root, ctx, nullifier, signal, proof)` FFI seam needs: it
/// takes only `&[u8]` and the envelope carries the `ProofMetadata{tree_depth, digest_width, zk}`
/// (the raw `postcard(StarkProof)` body does not). Uses the production STARK config; a proof must
/// have been produced with the production prover (`prove_unlinkable_membership[_zk_auto]`).
///
/// RED / freeze-gate: the underlying soundness/ZK claims are PENDING HUMAN SIGN-OFF (O1–O4).
pub fn verify_membership_envelope(
    public_statement_bytes: &[u8],
    proof_envelope_bytes: &[u8],
) -> bool {
    let proof = match decode_membership_envelope(proof_envelope_bytes) {
        Ok(p) => p,
        Err(_) => return false,
    };
    verify_unlinkable_membership_bytes(&proof, public_statement_bytes).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::air::unlinkable_membership::membership_leaf;
    use crate::membership::test_support::*;
    use crate::membership::{
        prove_unlinkable_membership_with_config, prove_unlinkable_membership_zk_with_config,
    };
    use crate::stark::{
        membership_config, membership_fast_config, membership_zk_config_with_seed_bytes,
    };

    #[test]
    fn wide_digest_byte_round_trip() {
        let d = membership_leaf(&secret(5));
        let bytes = wide_digest_to_bytes(&d);
        assert_eq!(bytes.len(), WIDE_DIGEST_BYTES);
        assert_eq!(wide_digest_from_bytes(&bytes).unwrap(), d);
    }

    #[test]
    fn rejects_non_canonical_digest_bytes() {
        // Freeze-gate O6: a limb >= 2^31-1 must be REJECTED, not silently reduced.
        let d = membership_leaf(&secret(2));
        let mut bytes = wide_digest_to_bytes(&d).to_vec();
        // p == 2^31-1 (non-canonical: would reduce to 0).
        bytes[0..4].copy_from_slice(&0x7FFF_FFFFu32.to_le_bytes());
        assert!(wide_digest_from_bytes(&bytes).is_err());
        // Clearly out-of-range word.
        bytes[0..4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        assert!(wide_digest_from_bytes(&bytes).is_err());
    }

    #[test]
    fn generic_bytes_dispatch_round_trip() {
        let (tree, secrets) = build(6);
        let w = witness_for(&tree, &secrets, 5, 3);
        let cfg = membership_fast_config();
        let (nullifier, proof) = prove_unlinkable_membership_with_config(&w, cfg).expect("prove");

        // NOTE: the byte dispatch path uses the production config, so it can only be exercised
        // for consistency of the statement encoding here (encode → decode).
        let stmt = public_statement_bytes(&tree.root(), &w.ctx, &nullifier, &w.signal);
        assert_eq!(stmt.len(), PUBLIC_STATEMENT_BYTES);
        let (root, ctx, n, signal) = decode_public_statement(&stmt).unwrap();
        assert_eq!(root, tree.root());
        assert_eq!(ctx, w.ctx);
        assert_eq!(n, nullifier);
        assert_eq!(signal, w.signal);
        let _ = proof;
    }

    #[test]
    fn envelope_round_trips_metadata_and_body() {
        let (tree, secrets) = build(6);
        let w = witness_for(&tree, &secrets, 4, 2);
        let (_n, proof) =
            prove_unlinkable_membership_with_config(&w, membership_fast_config()).expect("prove");
        let env = encode_membership_envelope(&proof).expect("encode");
        assert_eq!(
            env.len(),
            MEMBERSHIP_ENVELOPE_HEADER_BYTES + proof.data.len()
        );
        assert_eq!(env[0], MEMBERSHIP_ENVELOPE_VERSION);
        assert_eq!(env[1], 3, "tree_depth");
        assert_eq!(env[2], WIDE_DIGEST_ELEMS as u8, "digest_width");
        assert_eq!(env[3], 0, "transparent ⇒ zk flag clear");
        let decoded = decode_membership_envelope(&env).expect("decode");
        assert_eq!(decoded.data, proof.data);
        assert_eq!(decoded.metadata, proof.metadata);
        assert_eq!(decoded.proof_type, ProofType::Stark);
    }

    #[test]
    fn envelope_zk_flag_set_for_hiding_proof() {
        let (tree, secrets) = build(6);
        let w = witness_for(&tree, &secrets, 1, 5);
        let (_n, proof) = prove_unlinkable_membership_zk_with_config(
            &w,
            membership_zk_config_with_seed_bytes(3, 2, 1, [7u8; 32], [9u8; 32]),
        )
        .expect("zk prove");
        let env = encode_membership_envelope(&proof).expect("encode");
        assert_eq!(
            env[3] & MEMBERSHIP_ENVELOPE_FLAG_ZK,
            MEMBERSHIP_ENVELOPE_FLAG_ZK
        );
        let decoded = decode_membership_envelope(&env).expect("decode");
        assert!(matches!(
            decoded.metadata,
            ProofMetadata::UnlinkableMembership { zk: true, .. }
        ));
    }

    #[test]
    fn envelope_rejects_malformed() {
        let (tree, secrets) = build(6);
        let w = witness_for(&tree, &secrets, 2, 3);
        let (nullifier, proof) =
            prove_unlinkable_membership_with_config(&w, membership_fast_config()).expect("prove");
        let good = encode_membership_envelope(&proof).expect("encode");
        let stmt = public_statement_bytes(&tree.root(), &w.ctx, &nullifier, &w.signal);

        // Truncated header.
        assert!(decode_membership_envelope(&good[..4]).is_err());
        assert!(!verify_membership_envelope(&stmt, &good[..4]));
        // Unknown version.
        let mut bad = good.clone();
        bad[0] = 0xFF;
        assert!(decode_membership_envelope(&bad).is_err());
        assert!(!verify_membership_envelope(&stmt, &bad));
        // Reserved flag bit set.
        let mut bad = good.clone();
        bad[3] |= 0x02;
        assert!(decode_membership_envelope(&bad).is_err());
        // Wrong digest_width.
        let mut bad = good.clone();
        bad[2] = WIDE_DIGEST_ELEMS as u8 + 1;
        assert!(decode_membership_envelope(&bad).is_err());
        // Zero depth.
        let mut bad = good.clone();
        bad[1] = 0;
        assert!(decode_membership_envelope(&bad).is_err());
        // Trailing slack (length mismatch).
        let mut bad = good.clone();
        bad.push(0u8);
        assert!(decode_membership_envelope(&bad).is_err());
        // Short public statement.
        assert!(!verify_membership_envelope(
            &stmt[..PUBLIC_STATEMENT_BYTES - 1],
            &good
        ));
        // Trailing bytes after the statement are not ignored.
        let mut long = stmt.clone();
        long.push(0);
        assert!(!verify_membership_envelope(&long, &good));
    }

    /// Fail closed on a statement WITHOUT the bound digest: the 96-byte `root ‖ ctx ‖ N` shape
    /// is a typed error from the `Result` API and `false` from the FFI entry point, never
    /// verified against a signal-less statement.
    #[test]
    fn statement_missing_signal_is_a_typed_error() {
        let (tree, secrets) = build(6);
        let w = witness_for(&tree, &secrets, 3, 4);
        let (nullifier, proof) =
            prove_unlinkable_membership_with_config(&w, membership_config()).expect("prove");
        let env = encode_membership_envelope(&proof).expect("encode");
        let full = public_statement_bytes(&tree.root(), &w.ctx, &nullifier, &w.signal);
        let missing = &full[..PUBLIC_STATEMENT_BYTES - SIGNAL_BYTES];
        assert_eq!(missing.len(), 96);

        match verify_unlinkable_membership_bytes(&proof, missing) {
            Err(Error::InvalidState { operation, reason }) => {
                assert_eq!(operation, "decode_public_statement");
                assert!(reason.contains("136") && reason.contains("96"), "{reason}");
            }
            other => panic!("expected a typed statement-length error, got {other:?}"),
        }
        assert!(
            crate::ZkpVerifier::new()
                .verify(proof.clone(), missing)
                .is_err()
        );
        assert!(!verify_membership_envelope(missing, &env));
        // The same proof with its signal present verifies (the error above is the length,
        // not the proof).
        assert!(verify_membership_envelope(&full, &env));
    }

    /// Full byte-only FFI path on the **production** config (the config
    /// [`verify_membership_envelope`] uses internally): prove → encode envelope →
    /// verify from `&[u8]` alone. A tampered public statement must fail.
    #[test]
    fn ffi_verify_membership_envelope_end_to_end() {
        let (tree, secrets) = build(6);
        let w = witness_for(&tree, &secrets, 4, 2);
        let (nullifier, proof) =
            prove_unlinkable_membership_with_config(&w, membership_config()).expect("prove");
        let env = encode_membership_envelope(&proof).expect("encode");
        let stmt = public_statement_bytes(&tree.root(), &w.ctx, &nullifier, &w.signal);
        assert_eq!(stmt.len(), PUBLIC_STATEMENT_BYTES);
        assert!(
            verify_membership_envelope(&stmt, &env),
            "valid envelope must verify from bytes alone"
        );

        // Tampered statement (flip a low bit of root) must fail.
        let mut bad_stmt = stmt.clone();
        bad_stmt[0] ^= 0x01;
        assert!(
            !verify_membership_envelope(&bad_stmt, &env),
            "wrong root must not verify"
        );

        // Substituted ballot: the captured envelope next to a different ciphertext's signal.
        let substituted =
            public_statement_bytes(&tree.root(), &w.ctx, &nullifier, &ballot_signal(2));
        assert!(
            !verify_membership_envelope(&substituted, &env),
            "a proof must not verify for a different payload"
        );
    }
}
