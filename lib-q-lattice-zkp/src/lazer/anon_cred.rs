//! Public parameters of LaZer's BLNS anonymous-credential demo.
//!
//! Reference: LaZer `python/anon_cred/anon_cred.py` lines 14-27 and
//! `python/anon_cred/anon_cred_p1_params.py` (`mod = 12289`, `deg = 64`) at commit
//! `10eafeca4cd53ff4fc54193dce904dbd0026fefd`:
//!
//! ```text
//! BLINDSIGPP = SHAKE128(0x00).digest(32)
//! P1PP       = SHAKE128(0x01).digest(32)
//! P2PP       = SHAKE128(0x02).digest(32)
//! AR   = polymat_t.urandom_static(RING, 8, 16, mod, BLINDSIGPP, 1)
//! AM   = polymat_t.urandom_static(RING, 8,  8, mod, BLINDSIGPP, 2)
//! ATAU = polymat_t.urandom_static(RING, 8,  8, mod, BLINDSIGPP, 3)
//! ```
//!
//! `B1` (the 8x8 identity) is not materialised. `B2` is the issuer's Falcon public key and is
//! not part of this slice.
//!
//! The user's first step, `user_t.maskmsg` (`anon_cred.py` lines 49-55), is reproduced up to
//! the masked message `t = AR*r + AM*m`: [`message_polys`], [`mask_randomness`],
//! [`masked_commitment`]. Its encoding (`coder.enc_urandom(mod, t)`, `anon_cred.py` lines
//! 69-72) is [`encode_masked_message`]. The proof of knowledge of `(r, m)` that `maskmsg` appends
//! after it is not here.
//!
//! The blind signature's wire format (`signer_t.sign`, `coder.enc_bytes(tau_)`,
//! `coder.enc_grandom(165, s1)`, `coder.enc_grandom(165, s2)`, lines 156-161, and the user's
//! decoder at lines 83-90) is [`encode_blind_signature`] / [`decode_blind_signature`]. The
//! Falcon preimage sampling that produces `s1`, `s2` is not here.

use alloc::vec::Vec;

use lib_q_sha3::{ExtendableOutput, Shake128, Update, XofReader};
use zeroize::Zeroize;

use super::coder::{LazerCoderError, LazerDecoder, LazerEncoder};
use super::grandom::{GaussianSignBits, LazerGaussPoly, l2sqr, polyvec_grandom};
use super::ring::{polymat_mul_add, zero_vec};
use super::urandom::{
    LAZER_DEG, LazerPoly, LazerPolyMat, LazerSampleError, log2mod_of, polymat_urandom,
};

/// `anon_cred_p1_params.py`: `mod`, the blind-signature ring modulus.
pub const ANON_CRED_MOD: i64 = 12289;

/// `SHAKE128(tag).digest(32)`, as `anon_cred.py` derives its three public seeds.
pub fn anon_cred_seed(tag: u8) -> [u8; 32] {
    let mut h = Shake128::default();
    h.update(&[tag]);
    let mut out = [0u8; 32];
    h.finalize_xof().read(&mut out);
    out
}

/// The expanded public parameters of the blind signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnonCredPublicParams {
    pub blindsig_seed: [u8; 32],
    pub p1_seed: [u8; 32],
    pub p2_seed: [u8; 32],
    /// 8 x 16
    pub ar: LazerPolyMat,
    /// 8 x 8
    pub am: LazerPolyMat,
    /// 8 x 8
    pub atau: LazerPolyMat,
}

/// Recompute `BLINDSIGPP`, `P1PP`, `P2PP`, `AR`, `AM`, `ATAU` exactly as LaZer does.
pub fn anon_cred_public_params() -> Result<AnonCredPublicParams, LazerSampleError> {
    let blindsig_seed = anon_cred_seed(0x00);
    let log2mod = log2mod_of(ANON_CRED_MOD);
    let ar = polymat_urandom(8, 16, ANON_CRED_MOD, log2mod, &blindsig_seed, 1)?;
    let am = polymat_urandom(8, 8, ANON_CRED_MOD, log2mod, &blindsig_seed, 2)?;
    let atau = polymat_urandom(8, 8, ANON_CRED_MOD, log2mod, &blindsig_seed, 3)?;
    Ok(AnonCredPublicParams {
        blindsig_seed,
        p1_seed: anon_cred_seed(0x01),
        p2_seed: anon_cred_seed(0x02),
        ar,
        am,
        atau,
    })
}

/// `user_t.maskmsg`: `logsigma = 1`, i.e. `r` has width `1.55 * 2`.
pub const MASK_R_LOG2O: u32 = 1;
/// `user_t.maskmsg`: `l2sqr_bnd = wl2[0] * wl2[0]` with `wl2 = [109, 0]`
/// (`anon_cred_p1_params.py`).
pub const MASK_R_L2SQR_BOUND: i64 = 109 * 109;
/// `r` has 16 polynomials (`polyvec_t.grandom_static(RING, 16, ...)`).
pub const MASK_R_LEN: usize = 16;
/// The message is 8 binary polynomials (`polyvec_t(RING, 8, msg)`), i.e. 64 bytes.
pub const MSG_POLYS: usize = 8;
/// Message length in bytes, 8 per polynomial.
pub const MSG_BYTES: usize = MSG_POLYS * LAZER_DEG / 8;

/// `polyvec_t(RING, 8, msg)`: byte `8*i .. 8*i+8` becomes polynomial `i`, and LaZer's
/// `poly_t(ring, bytes)` puts bit `63 - k` of `int.from_bytes(bytes, "big")`, i.e. bit
/// `7 - k % 8` of byte `k / 8`, into coefficient `k`.
pub fn message_polys(msg: &[u8; MSG_BYTES]) -> Vec<LazerPoly> {
    msg.as_chunks::<{ LAZER_DEG / 8 }>()
        .0
        .iter()
        .map(|bytes| {
            let mut p = [0i64; LAZER_DEG];
            for (k, c) in p.iter_mut().enumerate() {
                *c = i64::from((bytes[k / 8] >> (7 - k % 8)) & 1);
            }
            p
        })
        .collect()
}

/// The masking randomness `r` of `user_t.maskmsg` and the domain that produced it.
pub struct MaskRandomness {
    /// 16 Gaussian polynomials.
    pub r: Vec<LazerGaussPoly>,
    /// The `dom` LaZer's Python wrapper had reached when `l2sqr(r) <= bound` first held.
    pub dom: u32,
}

impl Drop for MaskRandomness {
    fn drop(&mut self) {
        for p in self.r.iter_mut() {
            p.zeroize();
        }
    }
}

/// `polyvec_t.grandom_static(RING, 16, 1, seed, 0, 0, l2bound)`: sample with `dom = 0`, and
/// while `l2sqr(r) > l2bound` increment `dom` and sample again (`python/lazer.py`
/// `polyvec_t.grandom`). `anon_cred.py` passes [`MASK_R_L2SQR_BOUND`].
pub fn mask_randomness(
    seed: &[u8; 32],
    l2bound: i64,
    signs: &mut GaussianSignBits,
) -> Result<MaskRandomness, LazerSampleError> {
    let mut dom = 0u32;
    let mut out = MaskRandomness {
        r: polyvec_grandom(MASK_R_LEN, MASK_R_LOG2O, seed, dom, signs)?,
        dom,
    };
    while l2sqr(&out.r) > l2bound {
        dom = dom.checked_add(1).ok_or(LazerSampleError::MatrixTooLarge)?;
        let next = polyvec_grandom(MASK_R_LEN, MASK_R_LOG2O, seed, dom, signs)?;
        for (old, new) in out.r.iter_mut().zip(next.iter()) {
            *old = *new;
        }
        let mut next = next;
        for p in next.iter_mut() {
            p.zeroize();
        }
        out.dom = dom;
    }
    Ok(out)
}

/// `t = AR*r + AM*m` in `Z_12289[X]/(X^64 + 1)`, coefficients in `[0, 12289)`: the masked
/// message `user_t.maskmsg` commits to before proving knowledge of `(r, m)`.
pub fn masked_commitment(
    pp: &AnonCredPublicParams,
    r: &[LazerGaussPoly],
    m: &[LazerPoly],
) -> Vec<LazerPoly> {
    let mut r64: Vec<[i64; LAZER_DEG]> = r.iter().map(|p| p.map(i64::from)).collect();
    let mut t = zero_vec(pp.ar.rows);
    polymat_mul_add(&mut t, &pp.ar, &r64, ANON_CRED_MOD);
    polymat_mul_add(&mut t, &pp.am, m, ANON_CRED_MOD);
    for p in r64.iter_mut() {
        p.zeroize();
    }
    t
}

/// `t` has 8 polynomials (the rows of `AR`).
pub const MASKED_MSG_POLYS: usize = 8;

/// `coder.enc_urandom(mod, t)` then `coder.enc_end()`: the first `897` bytes `maskmsg` returns
/// (`tenc`; the proof follows). Coefficients must already be in `[0, 12289)`, which
/// [`masked_commitment`] guarantees.
pub fn encode_masked_message(t: &[LazerPoly]) -> Result<Vec<u8>, LazerCoderError> {
    if t.len() != MASKED_MSG_POLYS {
        return Err(LazerCoderError::UnsupportedParameter);
    }
    let mut e = LazerEncoder::new();
    e.urandom_vec(t, ANON_CRED_MOD)?;
    Ok(e.finish())
}

/// `signer_t.sign`'s decoder: `coder.dec_urandom(mod, t)`, `tlen = coder.dec_end()`. Returns
/// `t` in `[0, 12289)` (LaZer then centres it with `redc`, which does not change it as an element
/// of the ring) and `tlen`; the signer reads the proof from `masked_msg[tlen..]`.
pub fn decode_masked_message(buf: &[u8]) -> Result<(Vec<LazerPoly>, usize), LazerCoderError> {
    let mut d = LazerDecoder::new(buf);
    let t = d.urandom_vec(MASKED_MSG_POLYS, ANON_CRED_MOD)?;
    let tlen = d.finish()?;
    Ok((t, tlen))
}

/// `signer_t.sign`: `tau_ = secrets.token_bytes(64)`.
pub const BLINDSIG_TAU_BYTES: usize = 64;
/// `signer_t.sign`: `coder.enc_grandom(165, s)`; `coder_t.enc_grandom` turns the standard
/// deviation into `log2o = ceil(log2(165 / 1.55)) = 7`.
pub const BLINDSIG_SIGMA: u32 = 165;
/// See [`BLINDSIG_SIGMA`].
pub const BLINDSIG_LOG2O: u32 = 7;
/// `s1` and `s2` have 8 polynomials each.
pub const BLINDSIG_S_POLYS: usize = 8;

/// A blind signature `(tau, s1, s2)` as the signer encodes it. Zeroised on drop: after
/// issuance it is the user's credential secret.
#[derive(Clone, PartialEq, Eq)]
pub struct BlindSignature {
    pub tau: [u8; BLINDSIG_TAU_BYTES],
    pub s1: Vec<[i64; LAZER_DEG]>,
    pub s2: Vec<[i64; LAZER_DEG]>,
}

impl core::fmt::Debug for BlindSignature {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("BlindSignature(..)")
    }
}

impl Drop for BlindSignature {
    fn drop(&mut self) {
        self.tau.zeroize();
        for p in self.s1.iter_mut().chain(self.s2.iter_mut()) {
            p.zeroize();
        }
    }
}

/// `signer_t.sign`'s encoder: `enc_bytes(tau_)`, `enc_grandom(165, s1)`, `enc_grandom(165, s2)`,
/// `enc_end()`.
pub fn encode_blind_signature(sig: &BlindSignature) -> Result<Vec<u8>, LazerCoderError> {
    if sig.s1.len() != BLINDSIG_S_POLYS || sig.s2.len() != BLINDSIG_S_POLYS {
        return Err(LazerCoderError::UnsupportedParameter);
    }
    let mut e = LazerEncoder::new();
    e.bytes(&sig.tau)?;
    e.grandom_vec(&sig.s1, BLINDSIG_LOG2O)?;
    e.grandom_vec(&sig.s2, BLINDSIG_LOG2O)?;
    Ok(e.finish())
}

/// `user_t.sign`'s decoder (`anon_cred.py` lines 83-90). LaZer checks the padding and ignores
/// any bytes after it, and so does this.
pub fn decode_blind_signature(buf: &[u8]) -> Result<BlindSignature, LazerCoderError> {
    let mut d = LazerDecoder::new(buf);
    let mut sig = BlindSignature {
        tau: [0u8; BLINDSIG_TAU_BYTES],
        s1: Vec::new(),
        s2: Vec::new(),
    };
    d.bytes(&mut sig.tau)?;
    sig.s1 = d.grandom_vec(BLINDSIG_S_POLYS, BLINDSIG_LOG2O)?;
    sig.s2 = d.grandom_vec(BLINDSIG_S_POLYS, BLINDSIG_LOG2O)?;
    d.finish()?;
    Ok(sig)
}
