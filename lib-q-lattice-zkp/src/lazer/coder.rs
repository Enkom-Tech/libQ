//! LaZer's wire coder: the byte format of everything `anon_cred.py` sends.
//!
//! Reference: LaZer `src/coder.c` (`coder_enc_bytes`, `coder_enc_urandom`, `coder_enc_grandom`,
//! `coder_enc_end` and their decoders) and `python/lazer.py` `coder_t` at commit
//! `10eafeca4cd53ff4fc54193dce904dbd0026fefd`. The polynomial calls (`coder_enc_urandom2`/`3`,
//! `coder_enc_grandom2`/`3`) loop over 64 coefficients per polynomial, which is the granularity
//! exposed here.
//!
//! Bits are packed least-significant first into each byte (the same order as
//! [`read_bits_lsb_first`]).
//! - `bytes`: copied verbatim; only allowed at a byte boundary.
//! - `urandom(bnd)`: every coefficient, in `[0, bnd)`, as `bnd.bit_length()` bits.
//! - `grandom(log2o)`: with `a = 2^(log2o + 1)`, every coefficient `z` is split as
//!   `z = a*z1 + z0` with `z0` in `[-a/2, a/2)`. `z1` is written in unary (`2|z1|` ones for
//!   `z1 <= 0`, `2 z1 - 1` ones for `z1 > 0`, then a zero), and `z0` as `log2o + 1` bits of
//!   two's complement.
//! - end: a single one bit, then zeros up to the next byte boundary.
//!
//! Where this port deliberately differs from LaZer (every difference is a refusal of input
//! LaZer handles unsafely; on everything LaZer handles safely the output is identical, see
//! `tests/lazer_coder_kat.rs`):
//! - LaZer's unary decoder (`coder_dec_grandom`) has no bound and reads past the buffer on a run
//!   of one bits, and `coder_dec_end` reads one byte past the last decoded bit unchecked. Here,
//!   running out of input is [`LazerCoderError::Truncated`].
//! - `coder_enc_bytes` at a non-byte boundary is an `ASSERT_ERR` that LaZer compiles out
//!   (`config.h`: `ASSERT_DISABLED`), after which it overwrites the partial byte.
//!   `coder_dec_bytes` returns 1 there, and `python/lazer.py` ignores that return value. Both are
//!   [`LazerCoderError::Misaligned`] here.
//! - A decoded `z = a*z1 + z0` that overflows 64 bits is undefined behaviour in LaZer (`long`);
//!   here it is [`LazerCoderError::Overflow`].
//!
//! Timing: the coder handles wire data. `t` is public. The blind signature `(tau, s1, s2)` is
//! secret to the user afterwards, but it reaches the user as these bytes, and the unary code
//! makes the encoding length itself depend on the coefficients. Neither direction is constant
//! time in the coefficient values, and none of it should be applied to a value whose encoding is
//! not already sent in the clear.

use alloc::vec::Vec;

use super::urandom::{LAZER_DEG, LazerPoly, read_bits_lsb_first};

/// Why a LaZer encoding or decoding was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LazerCoderError {
    /// `bytes` at a position that is not a byte boundary.
    Misaligned,
    /// `bnd < 1`, or `log2o > GRANDOM_CODER_MAX_LOG2O`.
    UnsupportedParameter,
    /// A coefficient to encode lies outside `[0, bnd)`, or its unary part does not fit LaZer's
    /// 32-bit run counter.
    ValueOutOfRange,
    /// A decoded uniform coefficient is `>= bnd` (LaZer: `_udecode` fails).
    DecodedOutOfRange,
    /// The input ends before the decoder finishes.
    Truncated,
    /// The final byte is not a one bit followed by zeros (LaZer: `coder_dec_end` returns 0).
    BadPadding,
    /// A decoded Gaussian coefficient does not fit 64 bits.
    Overflow,
}

/// Largest `log2o` this coder accepts. LaZer computes in `long`; keeping `a = 2^(log2o + 1)`
/// at or below `2^62` leaves every intermediate inside `i64`.
pub const GRANDOM_CODER_MAX_LOG2O: u32 = 61;

/// `bnd.bit_length()`, the field width `coder_t.enc_urandom(bnd, x)` passes to LaZer.
pub fn urandom_field_bits(bnd: i64) -> Result<u32, LazerCoderError> {
    if bnd < 1 {
        return Err(LazerCoderError::UnsupportedParameter);
    }
    Ok(64 - (bnd as u64).leading_zeros())
}

fn check_log2o(log2o: u32) -> Result<u32, LazerCoderError> {
    if log2o > GRANDOM_CODER_MAX_LOG2O {
        return Err(LazerCoderError::UnsupportedParameter);
    }
    Ok(log2o + 1)
}

/// `(z1, z0)` with `z = 2^log2ao * z1 + z0` and `z0` in `[-2^log2ao / 2, 2^log2ao / 2)`, as
/// `coder_enc_grandom` computes them.
fn split(z: i64, log2ao: u32) -> (i64, i64) {
    let ao = 1i64 << log2ao;
    let mut z0 = z & (ao - 1);
    if z0 >= ao / 2 {
        z0 -= ao;
    }
    // (z - z0) is a multiple of ao; i128 keeps the subtraction exact at the ends of i64.
    let z1 = ((i128::from(z) - i128::from(z0)) >> log2ao) as i64;
    (z1, z0)
}

/// Number of ones in the unary code of `z1` (LaZer: `nones`, an `unsigned int`).
fn unary_len(z1: i64) -> Option<u32> {
    let n = if z1 <= 0 {
        (z1 as i128) * -2
    } else {
        (z1 as i128) * 2 - 1
    };
    u32::try_from(n).ok()
}

/// Streaming encoder: `coder_enc_begin` .. `coder_enc_end`.
#[derive(Clone, Debug, Default)]
pub struct LazerEncoder {
    buf: Vec<u8>,
    nbits: usize,
}

impl LazerEncoder {
    /// `coder_enc_begin`.
    pub fn new() -> Self {
        Self::default()
    }

    fn push_bit(&mut self, bit: u8) {
        if self.nbits & 7 == 0 {
            self.buf.push(0);
        }
        if let Some(last) = self.buf.last_mut() {
            *last |= (bit & 1) << (self.nbits & 7);
        }
        self.nbits += 1;
    }

    fn push_bits(&mut self, v: u64, n: u32) {
        for j in 0..n {
            self.push_bit(((v >> j) & 1) as u8);
        }
    }

    /// `coder_t.enc_bytes`.
    pub fn bytes(&mut self, bytes: &[u8]) -> Result<(), LazerCoderError> {
        if self.nbits & 7 != 0 {
            return Err(LazerCoderError::Misaligned);
        }
        self.buf.extend_from_slice(bytes);
        self.nbits += 8 * bytes.len();
        Ok(())
    }

    /// `coder_enc_urandom2(state, poly, bnd, bnd.bit_length())`. LaZer's Python wrapper first
    /// reduces into `[0, bnd)` (`x.redp(x)`); this takes already-reduced coefficients and
    /// refuses anything else, as LaZer's `ASSERT_ERR` would if it were compiled in.
    pub fn urandom(&mut self, poly: &LazerPoly, bnd: i64) -> Result<(), LazerCoderError> {
        self.urandom_bits(poly, bnd, urandom_field_bits(bnd)?)
    }

    /// `coder_enc_urandom2` with LaZer's explicit field width.
    ///
    /// `lnp_tbox_encproof` passes `mbits = log2q - D` with `bnd = 2^(log2q - D)`, one bit less
    /// than `bnd.bit_length()`. The two are separate arguments in LaZer and must be separate
    /// here too, or the compressed `tA1` fields shift by one bit.
    pub fn urandom_bits(
        &mut self,
        poly: &LazerPoly,
        bnd: i64,
        mbits: u32,
    ) -> Result<(), LazerCoderError> {
        if mbits == 0 || mbits > 63 || bnd < 1 {
            return Err(LazerCoderError::UnsupportedParameter);
        }
        if poly.iter().any(|&c| c < 0 || c >= bnd) {
            return Err(LazerCoderError::ValueOutOfRange);
        }
        for &c in poly {
            self.push_bits(c as u64, mbits);
        }
        Ok(())
    }

    /// `coder_enc_urandom3`: [`Self::urandom`] on every polynomial in order.
    pub fn urandom_vec(&mut self, polys: &[LazerPoly], bnd: i64) -> Result<(), LazerCoderError> {
        for p in polys {
            self.urandom(p, bnd)?;
        }
        Ok(())
    }

    /// `coder_enc_urandom3` with LaZer's explicit field width.
    pub fn urandom_vec_bits(
        &mut self,
        polys: &[LazerPoly],
        bnd: i64,
        mbits: u32,
    ) -> Result<(), LazerCoderError> {
        for p in polys {
            self.urandom_bits(p, bnd, mbits)?;
        }
        Ok(())
    }

    /// `coder_enc_grandom2(state, poly, log2o)`.
    pub fn grandom(&mut self, poly: &[i64; LAZER_DEG], log2o: u32) -> Result<(), LazerCoderError> {
        let log2ao = check_log2o(log2o)?;
        if poly
            .iter()
            .any(|&z| unary_len(split(z, log2ao).0).is_none())
        {
            return Err(LazerCoderError::ValueOutOfRange);
        }
        for &z in poly {
            let (z1, z0) = split(z, log2ao);
            let ones = unary_len(z1).ok_or(LazerCoderError::ValueOutOfRange)?;
            for _ in 0..ones {
                self.push_bit(1);
            }
            self.push_bit(0);
            self.push_bits(z0 as u64, log2ao);
        }
        Ok(())
    }

    /// `coder_enc_grandom3`: [`Self::grandom`] on every polynomial in order.
    pub fn grandom_vec(
        &mut self,
        polys: &[[i64; LAZER_DEG]],
        log2o: u32,
    ) -> Result<(), LazerCoderError> {
        for p in polys {
            self.grandom(p, log2o)?;
        }
        Ok(())
    }

    /// `coder_enc_ghint2`: one sparse hint polynomial, `coder_enc_ghint` on its coefficients.
    ///
    /// `0`, `1`, `-1` are two bits; `|v| >= 2` is two one bits, `2|v|-4` zeros and a one bit
    /// (positive) or `2|v|-3` zeros and a one bit (negative). LaZer counts the zeros in an
    /// `int`; this refuses a value whose run length would not fit.
    pub fn ghint(&mut self, poly: &[i64; LAZER_DEG]) -> Result<(), LazerCoderError> {
        for &elem in poly {
            let mag = elem.unsigned_abs();
            if mag < 2 {
                self.push_bit((elem < 0) as u8);
                self.push_bit((elem > 0) as u8);
            } else {
                let zeros = mag
                    .checked_mul(2)
                    .and_then(|m| m.checked_sub(if elem > 0 { 4 } else { 3 }))
                    .and_then(|z| u32::try_from(z).ok())
                    .ok_or(LazerCoderError::ValueOutOfRange)?;
                self.push_bit(1);
                self.push_bit(1);
                for _ in 0..zeros {
                    self.push_bit(0);
                }
                self.push_bit(1);
            }
        }
        Ok(())
    }

    /// `coder_enc_ghint3`: [`Self::ghint`] on every polynomial in order.
    pub fn ghint_vec(&mut self, polys: &[[i64; LAZER_DEG]]) -> Result<(), LazerCoderError> {
        for p in polys {
            self.ghint(p)?;
        }
        Ok(())
    }

    /// Bits written so far (`coder_get_offset`).
    pub fn bit_len(&self) -> usize {
        self.nbits
    }

    /// `coder_enc_end` and `coder_t.enc_end`: append the one bit, pad with zeros, and return
    /// the encoding.
    pub fn finish(mut self) -> Vec<u8> {
        self.push_bit(1);
        self.buf
    }
}

/// Streaming decoder: `coder_dec_begin` .. `coder_dec_end`.
#[derive(Clone, Debug)]
pub struct LazerDecoder<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> LazerDecoder<'a> {
    /// `coder_dec_begin`.
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn need(&self, nbits: usize) -> Result<(), LazerCoderError> {
        match self.pos.checked_add(nbits) {
            Some(end) if end <= 8 * self.buf.len() => Ok(()),
            _ => Err(LazerCoderError::Truncated),
        }
    }

    fn bit(&self, pos: usize) -> u8 {
        (self.buf[pos >> 3] >> (pos & 7)) & 1
    }

    /// `coder_t.dec_bytes`.
    pub fn bytes(&mut self, out: &mut [u8]) -> Result<(), LazerCoderError> {
        if self.pos & 7 != 0 {
            return Err(LazerCoderError::Misaligned);
        }
        self.need(8 * out.len())?;
        let start = self.pos >> 3;
        out.copy_from_slice(&self.buf[start..start + out.len()]);
        self.pos += 8 * out.len();
        Ok(())
    }

    /// `coder_dec_urandom2(state, poly, bnd, bnd.bit_length())`: coefficients in `[0, bnd)`.
    /// On failure nothing is consumed, as in LaZer (`_udecode` returns before advancing).
    pub fn urandom(&mut self, bnd: i64) -> Result<LazerPoly, LazerCoderError> {
        self.urandom_bits(bnd, urandom_field_bits(bnd)?)
    }

    /// `coder_dec_urandom2` with LaZer's explicit field width. See
    /// [`LazerEncoder::urandom_bits`] for why the width is not always `bnd.bit_length()`.
    pub fn urandom_bits(&mut self, bnd: i64, mbits: u32) -> Result<LazerPoly, LazerCoderError> {
        if mbits == 0 || mbits > 63 || bnd < 1 {
            return Err(LazerCoderError::UnsupportedParameter);
        }
        let mbits = mbits as usize;
        self.need(LAZER_DEG * mbits)?;
        let mut p = [0i64; LAZER_DEG];
        for (k, c) in p.iter_mut().enumerate() {
            *c = read_bits_lsb_first(self.buf, self.pos + k * mbits, mbits);
        }
        // Fields of 63 bits read into i64's sign bit; `as u64` keeps the comparison unsigned,
        // as LaZer's limb comparison is.
        if p.iter().any(|&c| (c as u64) >= bnd as u64) {
            return Err(LazerCoderError::DecodedOutOfRange);
        }
        self.pos += LAZER_DEG * mbits;
        Ok(p)
    }

    /// `coder_dec_urandom3` into `n` polynomials.
    pub fn urandom_vec(&mut self, n: usize, bnd: i64) -> Result<Vec<LazerPoly>, LazerCoderError> {
        (0..n).map(|_| self.urandom(bnd)).collect()
    }

    /// `coder_dec_urandom3` with LaZer's explicit field width.
    pub fn urandom_vec_bits(
        &mut self,
        n: usize,
        bnd: i64,
        mbits: u32,
    ) -> Result<Vec<LazerPoly>, LazerCoderError> {
        (0..n).map(|_| self.urandom_bits(bnd, mbits)).collect()
    }

    /// `coder_dec_grandom2(state, poly, log2o)`.
    pub fn grandom(&mut self, log2o: u32) -> Result<[i64; LAZER_DEG], LazerCoderError> {
        let log2ao = check_log2o(log2o)?;
        let ao = 1i64 << log2ao;
        let mut pos = self.pos;
        let mut p = [0i64; LAZER_DEG];
        for z in p.iter_mut() {
            let mut ones: u64 = 0;
            loop {
                if pos >= 8 * self.buf.len() {
                    return Err(LazerCoderError::Truncated);
                }
                let b = self.bit(pos);
                pos += 1;
                if b == 0 {
                    break;
                }
                ones += 1;
            }
            let z1: i64 = if ones.is_multiple_of(2) {
                -((ones / 2) as i64)
            } else {
                ones.div_ceil(2) as i64
            };
            if pos + log2ao as usize > 8 * self.buf.len() {
                return Err(LazerCoderError::Truncated);
            }
            let mut z0 = read_bits_lsb_first(self.buf, pos, log2ao as usize);
            pos += log2ao as usize;
            if z0 & (ao >> 1) != 0 {
                z0 -= ao; // sign-extend from log2ao bits
            }
            *z = ao
                .checked_mul(z1)
                .and_then(|v| v.checked_add(z0))
                .ok_or(LazerCoderError::Overflow)?;
        }
        self.pos = pos;
        Ok(p)
    }

    /// `coder_dec_grandom3` into `n` polynomials.
    pub fn grandom_vec(
        &mut self,
        n: usize,
        log2o: u32,
    ) -> Result<Vec<[i64; LAZER_DEG]>, LazerCoderError> {
        (0..n).map(|_| self.grandom(log2o)).collect()
    }

    /// `coder_dec_ghint2`: one sparse hint polynomial.
    pub fn ghint(&mut self) -> Result<[i64; LAZER_DEG], LazerCoderError> {
        let mut p = [0i64; LAZER_DEG];
        for z in p.iter_mut() {
            let bit0 = self.bit_at(self.pos)?;
            let bit1 = self.bit_at(self.pos + 1)?;
            self.pos += 2;
            *z = match (bit0, bit1) {
                (0, 0) => 0,
                (0, 1) => 1,
                (1, 0) => -1,
                _ => {
                    let mut j: i64 = 0;
                    while self.bit_at(self.pos)? == 0 {
                        j = j.checked_add(1).ok_or(LazerCoderError::Overflow)?;
                        self.pos += 1;
                    }
                    self.pos += 1;
                    if j % 2 == 0 {
                        (j + 4) / 2
                    } else {
                        -(j + 3) / 2
                    }
                }
            };
        }
        Ok(p)
    }

    /// `coder_dec_ghint3` into `n` polynomials.
    pub fn ghint_vec(&mut self, n: usize) -> Result<Vec<[i64; LAZER_DEG]>, LazerCoderError> {
        (0..n).map(|_| self.ghint()).collect()
    }

    fn bit_at(&self, pos: usize) -> Result<u8, LazerCoderError> {
        if pos >= 8 * self.buf.len() {
            return Err(LazerCoderError::Truncated);
        }
        Ok(self.bit(pos))
    }

    /// `coder_dec_end` and `coder_t.dec_end`: check that the rest of the current byte is a one
    /// bit followed by zeros, and return the number of bytes the encoding occupied. Bytes after
    /// that are not looked at: LaZer accepts them (the masked message carries its proof there).
    pub fn finish(self) -> Result<usize, LazerCoderError> {
        let byte = self.pos >> 3;
        let bit = self.pos & 7;
        let last = *self.buf.get(byte).ok_or(LazerCoderError::Truncated)?;
        if (last >> bit) != 1 {
            return Err(LazerCoderError::BadPadding);
        }
        Ok(byte + 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_recombines_and_centres() {
        for log2ao in [1u32, 2, 8, 24, 62] {
            let ao = 1i64 << log2ao;
            for z in [
                0,
                1,
                -1,
                ao / 2 - 1,
                ao / 2,
                -ao / 2,
                -ao / 2 - 1,
                ao.saturating_mul(3),
                i64::MIN / 4,
            ] {
                let (z1, z0) = split(z, log2ao);
                assert!((-ao / 2..ao / 2).contains(&z0), "z0 range at {z}");
                assert_eq!(
                    i128::from(z1) * i128::from(ao) + i128::from(z0),
                    i128::from(z)
                );
            }
        }
    }

    #[test]
    fn round_trip_mixed_and_padding() {
        let g: [i64; LAZER_DEG] = core::array::from_fn(|k| (k as i64 - 32) * 37);
        let u: LazerPoly = core::array::from_fn(|k| (k as i64 * 191) % 12289);
        let mut e = LazerEncoder::new();
        e.bytes(&[1, 2, 3]).unwrap();
        e.grandom(&g, 3).unwrap();
        assert_eq!(e.bytes(&[0]), Err(LazerCoderError::Misaligned));
        e.urandom(&u, 12289).unwrap();
        let mut enc = e.finish();
        let n = enc.len();
        enc.extend_from_slice(&[0xFF, 0xEE]);
        let mut d = LazerDecoder::new(&enc);
        let mut b = [0u8; 3];
        d.bytes(&mut b).unwrap();
        assert_eq!(b, [1, 2, 3]);
        assert_eq!(d.grandom(3).unwrap(), g);
        assert_eq!(d.urandom(12289).unwrap(), u);
        assert_eq!(d.finish(), Ok(n));
    }

    #[test]
    fn decoder_refuses_what_lazer_reads_out_of_bounds() {
        // a run of ones with no terminating zero
        assert_eq!(
            LazerDecoder::new(&[0xFF; 4]).grandom(7),
            Err(LazerCoderError::Truncated)
        );
        // no pad byte at all
        assert_eq!(
            LazerDecoder::new(&[]).finish(),
            Err(LazerCoderError::Truncated)
        );
        // a too-short uniform field
        assert_eq!(
            LazerDecoder::new(&[0; 10]).urandom(12289),
            Err(LazerCoderError::Truncated)
        );
        // values out of range on the encoder
        let mut bad = [0i64; LAZER_DEG];
        bad[5] = 12289;
        assert_eq!(
            LazerEncoder::new().urandom(&bad, 12289),
            Err(LazerCoderError::ValueOutOfRange)
        );
        assert_eq!(
            LazerEncoder::new().grandom(&[i64::MAX; LAZER_DEG], 0),
            Err(LazerCoderError::ValueOutOfRange)
        );
        // ghint run lengths: 2|v|-4 must not overflow u64 (|v| >= 2^62) nor exceed u32 (|v| >= 2^32)
        for v in [
            i64::MIN,
            i64::MAX,
            1i64 << 62,
            -(1i64 << 62),
            1i64 << 33,
            -(1i64 << 33),
        ] {
            let mut hint = [0i64; LAZER_DEG];
            hint[0] = v;
            assert_eq!(
                LazerEncoder::new().ghint(&hint),
                Err(LazerCoderError::ValueOutOfRange),
                "{v}"
            );
        }
    }

    #[test]
    fn decoded_overflow_is_refused() {
        // log2o = 61 (a = 2^62), z1 = +2 (three ones, a zero), z0 = 0: 2 * 2^62 overflows.
        let mut buf = [0u8; 10];
        buf[0] = 0b0000_0111;
        assert_eq!(
            LazerDecoder::new(&buf).grandom(61),
            Err(LazerCoderError::Overflow)
        );
    }
}
