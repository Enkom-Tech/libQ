//! LaZer's LNP22 proof wire format (`lnp_tbox_encproof` / `lnp_tbox_decproof`).
//!
//! Reference: LaZer `src/lin-proofs.c` lines 4081-4230 and `src/coder.c`
//! (`coder_enc_ghint` / `coder_dec_ghint`) at commit
//! `10eafeca4cd53ff4fc54193dce904dbd0026fefd`.
//!
//! This module decodes and re-encodes the proof box of the two `anon_cred` parameter sets. It
//! does not verify the proof and does not sample the witness: the algebra (`lnp_quad_many_verify`,
//! ABDLOP commitments, rejection sampling) is not here. What it pins is the exact field order and
//! the variable-length `grandom`/`ghint` encodings, so a proof produced by LaZer can be carried
//! through this crate byte for byte.
//!
//! The field order is:
//!
//! ```text
//! tB      l+lext polynomials, uniform in [0, q),      log2q bits each
//! h       lambda/2 polynomials, uniform in [0, q),    log2q bits each
//! tA1     kmsis polynomials, uniform in [0, 2^(log2q-D)), log2q-D bits each
//! c       one polynomial, coefficients in [0, 2*omega+1)
//! hint    kmsis polynomials, coder_enc_ghint
//! z1      m1 polynomials, coder_enc_grandom(log2stdev1)
//! z21     m2-kmsis polynomials, coder_enc_grandom(log2stdev2)
//! z3      256/d polynomials, coder_enc_grandom(log2stdev3)
//! z4      256/d polynomials, coder_enc_grandom(log2stdev4)
//! ```
//!
//! The `grandom` fields are variable length, which is why `prooflen` in the parameter tables is an
//! upper bound (p1: 20186 bytes; the vector in `tests/vectors/lazer_p1_proof_v0.txt` is 19521).
//!
//! `z1` is `tbox->m1` polynomials; that count already includes `Z` (the prover allocates
//! `state->z1` with `tbox->m1` at `lin-proofs.c:3832`, and `lnp-tbox.c` sets its local
//! `m1 = tbox->m1 - Z` before asserting `z1 == m1 + Z`).

use alloc::vec::Vec;

use super::coder::{LazerCoderError, LazerDecoder, LazerEncoder};
use super::urandom::{LAZER_DEG, LazerPoly};

/// The dimensions and widths of one LNP22 parameter set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LnpProofParams {
    /// `q` of the proof ring (`tbox->ring->q`).
    pub q: i64,
    /// `log2q` of the proof ring.
    pub log2q: u32,
    /// `D` of the commitment compression (`tbox->dcompress->D`).
    pub d_compress: u32,
    /// `omega` of the challenge space.
    pub omega: i64,
    /// `log2omega`.
    pub log2omega: u32,
    /// `tbox->l + tbox->lext`.
    pub tb_len: usize,
    /// `quad_eval->lambda / 2`.
    pub h_len: usize,
    /// `tbox->kmsis`.
    pub kmsis: usize,
    /// `tbox->m1`, the length of the prover's `z1` vector (includes `Z`).
    pub z1_len: usize,
    /// `tbox->m2 - tbox->kmsis`.
    pub z21_len: usize,
    /// `256 / d`, the extension length.
    pub z3_len: usize,
    /// `256 / d`, the preimage length.
    pub z4_len: usize,
    /// `quad_eval->quad_many->log2stdev1`.
    pub log2stdev1: u32,
    /// `quad_eval->quad_many->log2stdev2`.
    pub log2stdev2: u32,
    /// `tbox->log2stdev3`.
    pub log2stdev3: u32,
    /// `tbox->log2stdev4`.
    pub log2stdev4: u32,
}

impl LnpProofParams {
    /// `2^(log2q - D)`, the bound of the compressed `tA1` fields.
    pub fn ta1_bound(&self) -> Result<i64, LazerCoderError> {
        let bits = self
            .log2q
            .checked_sub(self.d_compress)
            .ok_or(LazerCoderError::UnsupportedParameter)?;
        if bits >= 63 {
            return Err(LazerCoderError::UnsupportedParameter);
        }
        Ok(1i64 << bits)
    }

    /// `log2q - D`, the explicit field width `lnp_tbox_encproof` passes for `tA1`. It is one
    /// less than `ta1_bound().bit_length()`, because the bound is a power of two.
    pub fn ta1_mbits(&self) -> Result<u32, LazerCoderError> {
        self.log2q
            .checked_sub(self.d_compress)
            .filter(|&b| b > 0 && b < 63)
            .ok_or(LazerCoderError::UnsupportedParameter)
    }
}

/// `python/anon_cred/anon_cred_p1_params.py`, as expanded into `anon_cred_params.h`.
///
/// `_p1_param`: `tbox` (m1=25, m2=55, l=0, lext=12, kmsis=17), `quad_many` (log2stdev1=17,
/// log2stdev2=12), `lambda=4`, `nprime=8`, `Z=1`, `nex=25`, `log2stdev3=13`, `log2stdev4=20`.
/// The proof ring is `q=2199023255717` (log2q=42), `D=7`.
pub const P1_PROOF_PARAMS: LnpProofParams = LnpProofParams {
    q: 2_199_023_255_717,
    log2q: 42,
    d_compress: 7,
    omega: 8,
    log2omega: 5,
    tb_len: 12,
    h_len: 2,
    kmsis: 17,
    z1_len: 25,
    z21_len: 38,
    z3_len: 4,
    z4_len: 4,
    log2stdev1: 17,
    log2stdev2: 12,
    log2stdev3: 13,
    log2stdev4: 20,
};

/// `python/anon_cred/anon_cred_p2_params.py`, as expanded into `anon_cred_params.h`.
///
/// `_p2_param`: `tbox` (m1=50, m2=64, l=0, lext=12, kmsis=20), `quad_many` (log2stdev1=23,
/// log2stdev2=12), `lambda=4`, `nprime=8`, `Z=2`, `nex=50`, `log2stdev3=18`, `log2stdev4=29`.
/// The proof ring is `q=1125899906843221` (log2q=51), `D=15`.
pub const P2_PROOF_PARAMS: LnpProofParams = LnpProofParams {
    q: 1_125_899_906_843_221,
    log2q: 51,
    d_compress: 15,
    omega: 8,
    log2omega: 5,
    tb_len: 12,
    h_len: 2,
    kmsis: 20,
    z1_len: 50,
    z21_len: 44,
    z3_len: 4,
    z4_len: 4,
    log2stdev1: 23,
    log2stdev2: 12,
    log2stdev3: 18,
    log2stdev4: 29,
};

/// The proof box `(tB, h, tA1, c, hint, z1, z21, z3, z4)`.
///
/// `c` is a polynomial of `Rq`, but only its 64 coefficients are encoded, each in
/// `[0, 2*omega+1)`; the coefficients are kept unreduced, as `coder_enc_urandom` sees them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LnpProof {
    pub tb: Vec<LazerPoly>,
    pub h: Vec<LazerPoly>,
    pub ta1: Vec<LazerPoly>,
    pub c: LazerPoly,
    pub hint: Vec<[i64; LAZER_DEG]>,
    pub z1: Vec<[i64; LAZER_DEG]>,
    pub z21: Vec<[i64; LAZER_DEG]>,
    pub z3: Vec<[i64; LAZER_DEG]>,
    pub z4: Vec<[i64; LAZER_DEG]>,
}

fn check_len(got: usize, want: usize) -> Result<(), LazerCoderError> {
    if got == want {
        Ok(())
    } else {
        Err(LazerCoderError::UnsupportedParameter)
    }
}

impl LnpProof {
    /// `lnp_tbox_decproof`. Returns the proof and the number of bytes it occupied; bytes after
    /// that are not read, as in LaZer (the masked message carries its proof after `tenc`).
    pub fn decode(buf: &[u8], p: &LnpProofParams) -> Result<(Self, usize), LazerCoderError> {
        let mut d = LazerDecoder::new(buf);
        let tb = d.urandom_vec_bits(p.tb_len, p.q, p.log2q)?;
        let h = d.urandom_vec_bits(p.h_len, p.q, p.log2q)?;
        let ta1 = d.urandom_vec_bits(p.kmsis, p.ta1_bound()?, p.ta1_mbits()?)?;
        let c = d.urandom_bits(2 * p.omega + 1, p.log2omega)?;
        let hint = d.ghint_vec(p.kmsis)?;
        let z1 = d.grandom_vec(p.z1_len, p.log2stdev1)?;
        let z21 = d.grandom_vec(p.z21_len, p.log2stdev2)?;
        let z3 = d.grandom_vec(p.z3_len, p.log2stdev3)?;
        let z4 = d.grandom_vec(p.z4_len, p.log2stdev4)?;
        let len = d.finish()?;
        Ok((
            Self {
                tb,
                h,
                ta1,
                c,
                hint,
                z1,
                z21,
                z3,
                z4,
            },
            len,
        ))
    }

    /// `lnp_tbox_encproof`, including `coder_enc_end`'s one bit and zero padding.
    pub fn encode(&self, p: &LnpProofParams) -> Result<Vec<u8>, LazerCoderError> {
        check_len(self.tb.len(), p.tb_len)?;
        check_len(self.h.len(), p.h_len)?;
        check_len(self.ta1.len(), p.kmsis)?;
        check_len(self.hint.len(), p.kmsis)?;
        check_len(self.z1.len(), p.z1_len)?;
        check_len(self.z21.len(), p.z21_len)?;
        check_len(self.z3.len(), p.z3_len)?;
        check_len(self.z4.len(), p.z4_len)?;
        let mut e = LazerEncoder::new();
        e.urandom_vec_bits(&self.tb, p.q, p.log2q)?;
        e.urandom_vec_bits(&self.h, p.q, p.log2q)?;
        e.urandom_vec_bits(&self.ta1, p.ta1_bound()?, p.ta1_mbits()?)?;
        e.urandom_bits(&self.c, 2 * p.omega + 1, p.log2omega)?;
        e.ghint_vec(&self.hint)?;
        e.grandom_vec(&self.z1, p.log2stdev1)?;
        e.grandom_vec(&self.z21, p.log2stdev2)?;
        e.grandom_vec(&self.z3, p.log2stdev3)?;
        e.grandom_vec(&self.z4, p.log2stdev4)?;
        Ok(e.finish())
    }
}
