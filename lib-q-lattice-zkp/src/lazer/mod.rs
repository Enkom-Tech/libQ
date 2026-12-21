//! Byte-exact ports of LaZer building blocks (BLNS presentation L4).
//!
//! Target: LaZer <https://github.com/lazer-crypto/lazer> at commit
//! `10eafeca4cd53ff4fc54193dce904dbd0026fefd`, the commit the LaZer README names for the
//! CCS 2024 paper and the one the L1 reproduction (`docs/lazer-blns-parameter-note.md`) pinned.
//!
//! **Scope so far.** Of LaZer's BLNS anonymous-credential demo (`python/anon_cred/anon_cred.py`):
//! the AES-256-CTR generator, uniform polynomial-matrix sampling and the expansion of the
//! blind-signature matrices `AR`, `AM`, `ATAU` (slice 1, `tests/lazer_anon_cred_pp_kat.rs`);
//! the discrete-Gaussian sampler for widths `log2o < 24`, constant time in its secrets, and the
//! user's masked message
//! `t = AR*r + AM*m` (slice 2, `tests/lazer_grandom_kat.rs`); the wire coder `src/coder.c` and
//! with it the byte formats of the masked message `t` and of the blind signature `(tau, s1, s2)`
//! (slice 3, `tests/lazer_coder_kat.rs`); the corrected wide Gaussian sampler for widths
//! `log2o >= 24` that LaZer's own defective path cannot provide (slice 4 prerequisite, not
//! byte-equal to LaZer); and the LNP22 proof box `(tB, h, tA1, c, hint, z1, z21, z3, z4)` with
//! the sparse-hint coder, decoded and re-encoded but not verified (slice 4,
//! `tests/lazer_proof_kat.rs`). All except the corrected sampler are checked against vectors that
//! LaZer's own C code produced; the corrected sampler is checked against a transcription of
//! its spec in `grandom_ref`.
//!
//! Not here, and required before anything can be called a BLNS presentation: the linear-relation
//! prover (`lin-proofs.c`), ABDLOP commitments (`abdlop.c`), the proof algebra and verifier
//! (`lnp-tbox.c`, `lnp-quad*.c`), rejection sampling (`rejection.c`) and the Falcon-based issuer.
//! Nothing in this module proves or verifies anything; it is RED and awaits human cryptographic
//! review like the rest of the crate.
//!
//! **Timing evidence scope.** The constant-time claims for the sampler and the ring product
//! rest on dudect measurements taken on x86_64 only (`dudect.rs`, run weekly by
//! `.github/workflows/lazer-dudect-scheduled.yml`). On 32-bit targets and wasm32 the
//! 64x64->128-bit multiplies in the Barrett reduction and in the integer-only binary64 (`ctfloat`)
//! compile to compiler intrinsics or library calls whose timing has not been measured; do not
//! assume constant time there.
//!
//! Gated behind the opt-in `lazer-compat` feature because LaZer's generator is AES-256-CTR
//! (`config.h`: `RNG RNG_AES256CTR`), and libQ admits AES-256 only inside reviewed
//! implementations that need it for interoperability (`docs/security.md`).

pub mod anon_cred;
pub mod coder;
mod ctfloat;
#[cfg(all(test, feature = "std", not(target_arch = "wasm32")))]
mod dudect;
pub mod grandom;
#[cfg(test)]
mod grandom_ref;
pub mod proof;
pub mod ring;
pub mod rng;
pub mod urandom;

pub use anon_cred::{
    AnonCredPublicParams, BlindSignature, MaskRandomness, anon_cred_public_params,
    decode_blind_signature, decode_masked_message, encode_blind_signature, encode_masked_message,
    mask_randomness, masked_commitment, message_polys,
};
pub use coder::{LazerCoderError, LazerDecoder, LazerEncoder};
pub use grandom::{
    GRANDOM_MAX_LOG2O, GRANDOM_WIDE_MAX_LOG2O, GRANDOM_WIDE_MIN_LOG2O, GaussianSignBits,
    LazerGaussPoly, LazerGaussPolyWide, poly_grandom, poly_grandom_wide, polyvec_grandom,
    polyvec_grandom_wide,
};
pub use proof::{LnpProof, LnpProofParams, P1_PROOF_PARAMS, P2_PROOF_PARAMS};
pub use rng::LazerRng;
pub use urandom::{
    LAZER_DEG, LazerPoly, LazerPolyMat, LazerSampleError, log2mod_of, polymat_urandom, urandom_i64,
};
