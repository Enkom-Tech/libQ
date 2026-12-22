//! BabyBear STARK config and membership prover/verifier (Arm B, build-spec step 6) — the BabyBear
//! analogue of `stark.rs` (which uses `ConfigVal = Complex<Mersenne31>`).
//!
//! Only hiding (zero-knowledge) configs exist here: every Arm B statement has a secret witness.
//!
//! Key structural difference from Arm A: BabyBear (31 bits) is far too small to double as the FRI
//! challenge field, so the challenge field is the **degree-8 extension**
//! `BinomialExtensionField<BabyBear, 8>` = `GF(q^8)` (~248 bits) — chosen so the Fiat–Shamir/DEEP
//! soundness clears **128-bit post-quantum** (see `docs/membership-arm-b-soundness-params.md`). And
//! because BabyBear *is* `PrimeField32` (unlike Arm A's complex field), the challenger is
//! `Shake256Challenger32<BabyBear>` directly — no `ComplexFieldChallenger` wrapper.
//!
//! The default profile ([`ZkProfileBb::DEFAULT`]) uses FRI `log_blowup = 4` (blowup 16, rate
//! ρ = 1/16): the degree-7 Poseidon2 S-box gives quotient degree 6 (needs blowup ≥ 8), and blowup
//! 16 clears 128-bit on the provable list-decoding bound too; `num_queries = 96`,
//! `proof_of_work_bits = 20`. (Arm A's membership config uses log_blowup 3 for its degree-5 S-box;
//! both bind on the SHAKE256 commitment at 128.)
//!
//! Tier RED: a passing prove→verify roundtrip shows the construction is a WORKING STARK; it does
//! NOT establish the parameters' cryptographic soundness (obligation packet).

extern crate alloc;

use alloc::vec::Vec;

use lib_q_stark::Proof as StarkProof;
use lib_q_stark_baby_bear::BabyBear;
use lib_q_stark_challenger::Shake256Challenger32;
use lib_q_stark_field::extension::BinomialExtensionField;
use lib_q_stark_field::{PrimeCharacteristicRing, PrimeField32};

use crate::air::unlinkable_membership_baby_bear::CTX_ELEMS;
use crate::air::wide_merkle_path_baby_bear::WideDigestBb;
use crate::air::wide_sponge_baby_bear::WIDE_DIGEST_ELEMS;

mod zk;

pub use zk::{
    MIN_ZK_DEPTH, ZkBbChallengeMmcs, ZkBbConfig, ZkBbPcs, ZkBbValMmcs, ZkProfileBb,
    prove_membership_bb_zk, verify_membership_bb_zk,
};

/// STARK value (trace) field.
pub type BbVal = BabyBear;
/// FRI challenge field: the degree-**8** extension `F_{p^8}` (~248 bits). Upgraded from degree-5
/// (~155 bits) so the field-size term of the PROVEN (Johnson / BCIKS proximity-gaps) bound clears
/// **128-bit** with margin, not only the conjectured one (the degree-4 field capped at ~116-bit
/// conjectured / ~99-bit provable). See `docs/membership-arm-b-soundness-params.md`.
pub type BbChallenge = BinomialExtensionField<BabyBear, 8>;
/// Fiat–Shamir challenger (SHAKE256 over BabyBear; samples the degree-8 challenge field).
pub type BbChallenger = Shake256Challenger32<BabyBear>;

// ===================== Wire / FFI statement-bytes codec (tag 0x02) =====================
//
// The Arm B public statement serializes as `root ‖ ctx ‖ N`, each BabyBear cell as its canonical
// little-endian `u32` (4 bytes). The 1-byte instantiation tag (`0x02`; Arm A = `0x01`) lives in
// the CONSUMING envelope, not here — this module exposes the statement bytes + a byte-decoding
// verify entry (the FFI surface). Decode is **canonical-checked** (rejects any limb ≥ p), so the
// 36‖16‖36-byte fields are injective — avoiding the non-canonical `from_int` hazard the membership freeze
// review flagged in Arm A's legacy single-element decoder.

/// BabyBear cell byte width (canonical LE `u32`).
pub const BB_CELL_BYTES: usize = 4;
/// A wide digest = 9 cells = 36 bytes.
pub const BB_WIDE_DIGEST_BYTES: usize = WIDE_DIGEST_ELEMS * BB_CELL_BYTES; // 36
/// `ctx` = 4 cells = 16 bytes.
pub const BB_CTX_BYTES: usize = CTX_ELEMS * BB_CELL_BYTES; // 16
/// Full public statement `root(36) ‖ ctx(16) ‖ N(36)` = 88 bytes.
pub const BB_PUBLIC_STATEMENT_BYTES: usize = 2 * BB_WIDE_DIGEST_BYTES + BB_CTX_BYTES; // 88

#[inline]
fn bb_cell_to_bytes(x: BabyBear, out: &mut Vec<u8>) {
    out.extend_from_slice(&x.as_canonical_u32().to_le_bytes());
}

/// Canonical-checked decode of one BabyBear cell from 4 LE bytes: rejects any value ≥ p
/// (`0x78000001`) so the encoding is injective (no silent modular reduction).
#[inline]
fn bb_cell_from_bytes(b: &[u8]) -> Option<BabyBear> {
    let v = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    // BabyBear p = 2^31 - 2^27 + 1 = 0x78000001.
    if v < 0x7800_0001 {
        Some(BabyBear::new(v))
    } else {
        None
    }
}

fn bb_decode_cells<const N: usize>(bytes: &[u8]) -> Option<[BabyBear; N]> {
    if bytes.len() < N * BB_CELL_BYTES {
        return None;
    }
    let mut out = [BabyBear::ZERO; N];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = bb_cell_from_bytes(&bytes[i * BB_CELL_BYTES..(i + 1) * BB_CELL_BYTES])?;
    }
    Some(out)
}

/// Serialize the Arm B public statement `root ‖ ctx ‖ N` to its 88 canonical bytes.
pub fn membership_statement_bytes_bb(
    root: &WideDigestBb,
    ctx: &[BabyBear; CTX_ELEMS],
    nullifier: &WideDigestBb,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(BB_PUBLIC_STATEMENT_BYTES);
    for &c in root.iter().chain(ctx.iter()).chain(nullifier.iter()) {
        bb_cell_to_bytes(c, &mut out);
    }
    out
}

/// Canonical-checked decode of `(root, ctx, N)` from the 88-byte statement. Returns `None` if the
/// length is wrong or any limb is ≥ p (non-canonical) — the injective-decode guarantee.
#[allow(clippy::type_complexity)]
pub fn membership_statement_from_bytes_bb(
    bytes: &[u8],
) -> Option<(WideDigestBb, [BabyBear; CTX_ELEMS], WideDigestBb)> {
    if bytes.len() != BB_PUBLIC_STATEMENT_BYTES {
        return None;
    }
    let root: WideDigestBb = bb_decode_cells::<WIDE_DIGEST_ELEMS>(&bytes[..BB_WIDE_DIGEST_BYTES])?;
    let ctx: [BabyBear; CTX_ELEMS] = bb_decode_cells::<CTX_ELEMS>(
        &bytes[BB_WIDE_DIGEST_BYTES..BB_WIDE_DIGEST_BYTES + BB_CTX_BYTES],
    )?;
    let nullifier: WideDigestBb =
        bb_decode_cells::<WIDE_DIGEST_ELEMS>(&bytes[BB_WIDE_DIGEST_BYTES + BB_CTX_BYTES..])?;
    Some((root, ctx, nullifier))
}

// ============================ Arm B wire envelope (tag 0x02) ============================
//
// The Arm A analogue lives in `membership.rs` (`MEMBERSHIP_ENVELOPE_*`, tag 0x01). Arm B's proofs
// are bare `StarkProof<…>` (no metadata-carrying `ZkpProof` wrapper), so this envelope transports
// the `(tree_depth, digest_width, flags)` a byte-only consumer needs, with the **instantiation tag
// `0x02`** in the version byte that distinguishes Arm B from Arm A on the wire (the downgrade guard).

/// Version / instantiation-tag byte of the Arm B membership envelope (`0x02`; Arm A = `0x01`).
pub const BB_ENVELOPE_VERSION: u8 = 0x02;
/// Fixed header: `version(1) ‖ tree_depth(1) ‖ digest_width(1) ‖ flags(1) ‖ proof_len(u32 LE)`.
pub const BB_ENVELOPE_HEADER_BYTES: usize = 8;
/// `flags` bit 0: the proof uses the hiding (zero-knowledge) PCS. Every accepted envelope has it
/// set; there is no transparent membership proof.
pub const BB_ENVELOPE_FLAG_ZK: u8 = 0x01;

/// Encode an Arm B membership proof into the 0x02 wire envelope (header ‖ `postcard(proof)`).
/// `tree_depth` is `path_bits.len()` (carried so the consumer can size things).
pub fn encode_membership_envelope_bb_zk(proof: &StarkProof<ZkBbConfig>, tree_depth: u8) -> Vec<u8> {
    let body = postcard::to_allocvec(proof).unwrap_or_default();
    let mut out = Vec::with_capacity(BB_ENVELOPE_HEADER_BYTES + body.len());
    out.push(BB_ENVELOPE_VERSION);
    out.push(tree_depth);
    out.push(WIDE_DIGEST_ELEMS as u8); // 9
    out.push(BB_ENVELOPE_FLAG_ZK);
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    out
}

/// **Byte-only FFI verify.** Verify an Arm B membership proof from frozen wire bytes alone — the
/// 88-byte public statement (`root(36) ‖ ctx(16) ‖ N(36)`, [`membership_statement_bytes_bb`]) and a
/// 0x02 envelope. Returns `true` iff the proof verifies against the canonical root in the statement.
/// **Never panics**; any malformed input (wrong tag, any flags byte but [`BB_ENVELOPE_FLAG_ZK`],
/// wrong digest width, length mismatch, undecodable proof, non-canonical statement) → `false`. This
/// includes a `degree_bits` field decoded from the envelope that is well-formed (a small, in-range
/// `usize`) but would otherwise drive the STARK verifier's internal domain construction past
/// BabyBear's two-adicity — `lib_q_stark::verifier` rejects that with `Err(InvalidProofShape)`
/// (mapped to `false` here). Wire proofs are pinned to the default profile; the verifier needs no
/// prover entropy. RED — underlying soundness/ZK claims pending human sign-off.
pub fn verify_membership_envelope_bb(statement_bytes: &[u8], envelope: &[u8]) -> bool {
    if envelope.len() < BB_ENVELOPE_HEADER_BYTES || envelope[0] != BB_ENVELOPE_VERSION {
        return false;
    }
    let digest_width = envelope[2];
    let flags = envelope[3];
    if flags != BB_ENVELOPE_FLAG_ZK || digest_width as usize != WIDE_DIGEST_ELEMS {
        return false;
    }
    let mut len_b = [0u8; 4];
    len_b.copy_from_slice(&envelope[4..8]);
    let proof_len = u32::from_le_bytes(len_b) as usize;
    let Some(expected) = BB_ENVELOPE_HEADER_BYTES.checked_add(proof_len) else {
        return false;
    };
    if envelope.len() != expected {
        return false;
    }
    let Some((root, ctx, nullifier)) = membership_statement_from_bytes_bb(statement_bytes) else {
        return false;
    };
    match postcard::from_bytes::<StarkProof<ZkBbConfig>>(&envelope[BB_ENVELOPE_HEADER_BYTES..]) {
        Ok(proof) => verify_membership_bb_zk(ZkProfileBb::DEFAULT, &proof, &root, &ctx, &nullifier),
        Err(_) => false,
    }
}

#[cfg(test)]
mod hiding_tests;

#[cfg(test)]
mod tests;
