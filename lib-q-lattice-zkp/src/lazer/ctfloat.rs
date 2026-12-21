//! Constant-time, integer-only IEEE-754 binary64 arithmetic for the LaZer Gaussian sampler.
//!
//! LaZer's `gaussian155` and `BerExp` compute their acceptance test in `double`. A byte-exact
//! port must round exactly as that C does. It must also not run hardware floating point on
//! secret values: latency can depend on operand values (subnormals, early-out dividers). This
//! module reproduces the IEEE results with integer operations only. No operation branches on,
//! or indexes memory by, its operands.
//!
//! Provenance: a subset of the emulated `Flr` type in
//! `lib-q-fn-dsa/fn-dsa-sign/src/flr_emu.rs`, which is Thomas Pornin's `fn-dsa` crate.
//! That type is `pub(crate)` inside the FN-DSA signer, so the functions this sampler needs are
//! repeated here: `scaled`, `trunc`, `set_add`, `set_mul` and `set_div`. They are unchanged
//! except for one fix: `div` gives a signed zero, as IEEE requires, where `Flr` returns `+0`.
//! Folding both copies into one shared crate is a separate refactor.
//!
//! Contract (the same as `Flr`'s): every result is the correctly rounded IEEE-754 binary64
//! value under roundTiesToEven, **provided no operand or result is a subnormal, an infinity
//! or a NaN**. The sampler stays in that domain. Every non-zero intermediate lies in roughly
//! `[2^-120, 2^54]` (see `grandom.rs`), and the differential tests below compare each
//! operation with hardware `f64` on that range.

/// A binary64 value held as its IEEE bit pattern.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct CtF64(u64);

#[cfg(any(
    target_arch = "x86",
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "arm64ec"
))]
#[inline(always)]
const fn lzcnt_nz(x: u64) -> u32 {
    // `| 1` keeps the operand non-zero: `bsr` on zero is not constant time.
    (x | 1).leading_zeros()
}

#[cfg(not(any(
    target_arch = "x86",
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "arm64ec"
)))]
const fn lzcnt_nz(x: u64) -> u32 {
    #[inline(always)]
    const fn step(x: u32, n: u32, c: u32) -> (u32, u32) {
        let y = x >> n;
        let m = ((y.wrapping_sub(1) as i32) >> n) as u32;
        (y | (m & x), c + (n & m))
    }
    let y = x >> 32;
    let m = (y.wrapping_sub(1) >> 32) as u32;
    let x = (y as u32) | (m & (x as u32));
    let c = m & 32;
    let (x, c) = step(x, 16, c);
    let (x, c) = step(x, 8, c);
    let (x, c) = step(x, 4, c);
    let (x, c) = step(x, 2, c);
    c + (1 - (x >> 1))
}

// 64-bit shifts by a secret count. A barrel shifter is assumed on the 64-bit targets listed;
// elsewhere a 64-bit shift may be a library call that is not constant time, so it is split.
#[cfg(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "riscv64"
))]
#[inline(always)]
pub(super) const fn ursh(x: u64, c: u32) -> u64 {
    x >> c
}

#[cfg(not(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "riscv64"
)))]
#[inline(always)]
pub(super) const fn ursh(x: u64, n: u32) -> u64 {
    let x = x ^ ((x ^ (x >> 32)) & ((n >> 5) as u64).wrapping_neg());
    x >> (n & 31)
}

#[cfg(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "riscv64"
))]
#[inline(always)]
pub(super) const fn ulsh(x: u64, c: u32) -> u64 {
    x << c
}

#[cfg(not(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "riscv64"
)))]
#[inline(always)]
pub(super) const fn ulsh(x: u64, n: u32) -> u64 {
    let x = x ^ ((x ^ (x << 32)) & ((n >> 5) as u64).wrapping_neg());
    x << (n & 31)
}

const fn norm64(m: u64, e: i32) -> (u64, i32) {
    let c = lzcnt_nz(m | 1);
    (ulsh(m, c), e - (c as i32))
}

const M63: u64 = 0x7FFF_FFFF_FFFF_FFFF;
const M52: u64 = 0x000F_FFFF_FFFF_FFFF;

impl CtF64 {
    // Intermediate mantissas are 55 bits, in [2^54, 2^55-1], with a sticky low bit; rounding
    // to 53 bits adds 1 when the low three bits are 011, 110 or 111. See `flr_emu.rs`.
    #[inline(always)]
    const fn make(s: u64, e: i32, m: u64) -> Self {
        let cc = (0xC8u64 >> ((m as u32) & 7)) & 1;
        Self((s << 63) + (((e + 1076) as u64) << 52) + (m >> 2) + cc)
    }

    #[inline(always)]
    const fn make_z(s: u64, e: i32, m: u64) -> Self {
        let t = ((m >> 54) as u32).wrapping_neg();
        let e = ((e + 1076) as u32) & t;
        let cc = (0xC8u64 >> ((m as u32) & 7)) & 1;
        Self((s << 63) + ((e as u64) << 52) + (m >> 2) + cc)
    }

    /// The value with IEEE bit pattern `bits` (for compile-time constants and tests).
    pub(super) const fn from_bits(bits: u64) -> Self {
        Self(bits)
    }

    /// The IEEE bit pattern.
    #[cfg(test)]
    pub(super) const fn to_bits(self) -> u64 {
        self.0
    }

    /// `j * 2^sc`, correctly rounded; `j` must not be `i64::MIN`.
    #[inline(always)]
    pub(super) const fn scaled(j: i64, sc: i32) -> Self {
        let s = (j >> 63) as u64;
        let j = ((j as u64) ^ s).wrapping_sub(s);
        let (m, e) = norm64(j, sc + 9);
        let m = (m | ((m & 0x1FF) + 0x1FF)) >> 9;
        Self::make_z(s, e, m)
    }

    /// `(double)j`.
    #[inline(always)]
    pub(super) const fn from_i64(j: i64) -> Self {
        Self::scaled(j, 0)
    }

    /// C's conversion to an integer: round toward zero. The value must lie in
    /// `[-(2^63-1), 2^63-1]`.
    #[inline]
    pub(super) const fn trunc(self) -> i64 {
        let m = ((self.0 << 10) | (1u64 << 62)) & M63;
        let e = 1085 - (((self.0 >> 52) as i32) & 0x7FF);
        let e = ((e | ((63 - e) >> 16)) as u32) & 63;
        let x = ursh(m, e);
        let s = (self.0 as i64) >> 63;
        ((x as i64) ^ s).wrapping_sub(s)
    }

    /// `-self`.
    #[inline(always)]
    pub(super) const fn neg(self) -> Self {
        Self(self.0 ^ (1u64 << 63))
    }

    /// `self + other`.
    #[inline]
    pub(super) const fn add(self, other: Self) -> Self {
        // Order the operands so that |x| >= |y| (x positive on a tie of opposite signs).
        let (x, y) = (self.0, other.0);
        let za = (x & M63).wrapping_sub(y & M63);
        let za = za | (za.wrapping_sub(1) & x);
        let m = (x ^ y) & (((za as i64) >> 63) as u64);
        let (x, y) = (x ^ m, y ^ m);

        let ex = (x >> 52) as u32;
        let sx = ex >> 11;
        let ex = ex & 0x7FF;
        let xu = ((x & M52) << 3) | ((((ex + 0x7FF) >> 11) as u64) << 55);
        let ex = (ex as i32) - 1078;

        let ey = (y >> 52) as u32;
        let sy = ey >> 11;
        let ey = ey & 0x7FF;
        let yu = ((y & M52) << 3) | ((((ey + 0x7FF) >> 11) as u64) << 55);
        let ey = (ey as i32) - 1078;

        let n = ex - ey;
        let yu = yu & ((((n - 60) >> 16) as i64) as u64);
        let n = (n as u32) & 63;
        let m = ulsh(1, n) - 1;
        let yu = ursh(yu | ((yu & m) + m), n);

        let dm = ((sx ^ sy) as u64).wrapping_neg();
        let zu = xu.wrapping_add(yu.wrapping_sub((yu << 1) & dm));

        let (zu, ez) = norm64(zu, ex);
        let zu = (zu | ((zu & 0x1FF) + 0x1FF)) >> 9;
        let ez = ez + 9;
        Self::make_z(sx as u64, ez, zu)
    }

    /// `self - other`.
    #[inline(always)]
    pub(super) const fn sub(self, other: Self) -> Self {
        self.add(other.neg())
    }

    /// `self * other`.
    #[inline]
    pub(super) const fn mul(self, other: Self) -> Self {
        let xu = (self.0 & M52) | (1u64 << 52);
        let yu = (other.0 & M52) | (1u64 << 52);
        // 106-bit product in base 2^25 without a 64x64->128 multiply, which is not constant
        // time on every core (Cortex-A53/A55).
        let (x0, x1) = ((xu as u32) & 0x01FF_FFFF, (xu >> 25) as u32);
        let (y0, y1) = ((yu as u32) & 0x01FF_FFFF, (yu >> 25) as u32);
        let w = (x0 as u64) * (y0 as u64);
        let (z0, z1) = ((w as u32) & 0x01FF_FFFF, (w >> 25) as u32);
        let w = (x1 as u64) * (y0 as u64);
        let (z1, h) = (z1 + ((w as u32) & 0x01FF_FFFF), (w >> 25) as u32);
        let w = (x0 as u64) * (y1 as u64);
        let (z1, h) = (z1 + ((w as u32) & 0x01FF_FFFF), h + ((w >> 25) as u32));
        let w = (x1 as u64) * (y1 as u64);
        let zu = w + ((h + (z1 >> 25)) as u64);
        let z1 = z1 & 0x01FF_FFFF;
        let zu = zu | ((((z0 | z1) + 0x01FF_FFFF) >> 25) as u64);

        let es = ((zu >> 55) as u32) & 1;
        let zu = (zu >> es) | (zu & 1);

        let ex = ((self.0 >> 52) as i32) & 0x7FF;
        let ey = ((other.0 >> 52) as i32) & 0x7FF;
        let e = ex + ey - 2100 + (es as i32);
        let s = (self.0 ^ other.0) >> 63;

        let dz = ((ex - 1) | (ey - 1)) >> 16;
        let e = e ^ (dz & (e ^ -1076));
        let zu = zu & !((dz as i64) as u64);
        Self::make(s, e, zu)
    }

    /// `self / other`; `other` must be non-zero.
    #[inline]
    pub(super) const fn div(self, other: Self) -> Self {
        let mut xu = (self.0 & M52) | (1u64 << 52);
        let yu = (other.0 & M52) | (1u64 << 52);
        let mut q = 0u64;
        let mut i = 0;
        while i < 55 {
            let b = (xu.wrapping_sub(yu) >> 63).wrapping_sub(1);
            xu -= b & yu;
            q |= b & 1;
            xu <<= 1;
            q <<= 1;
            i += 1;
        }
        q |= (xu | xu.wrapping_neg()) >> 63;
        let es = ((q >> 55) as u32) & 1;
        q = (q >> es) | (q & 1);

        let ex = ((self.0 >> 52) as i32) & 0x7FF;
        let ey = ((other.0 >> 52) as i32) & 0x7FF;
        let e = ex - ey - 55 + (es as i32);
        let s = (self.0 ^ other.0) >> 63;

        // A zero dividend gives a zero quotient. Unlike `Flr`, which forces `+0`, its sign is
        // the XOR of the operand signs, as IEEE-754 requires: the sampler divides `+0` by a
        // negative number when `BerExp`'s reduced argument is exactly zero.
        let dz = (ex - 1) >> 16;
        let e = e ^ (dz & (e ^ -1076));
        q &= !((dz as i64) as u64);
        Self::make(s, e, q)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// xorshift64*: a deterministic operand generator for the differential tests.
    struct Gen(u64);
    impl Gen {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }
        /// A normal binary64 with random sign and mantissa and an exponent in `[lo, hi]`.
        fn float(&mut self, lo: i32, hi: i32) -> f64 {
            let r = self.next();
            let span = (hi - lo + 1) as u64;
            let e = lo + ((r >> 11) % span) as i32;
            let bits = (r & (1 << 63)) | (((e + 1023) as u64) << 52) | (self.next() & M52);
            f64::from_bits(bits)
        }
    }

    fn ct(x: f64) -> CtF64 {
        CtF64::from_bits(x.to_bits())
    }

    #[test]
    fn arithmetic_matches_hardware_binary64() {
        let mut g = Gen(0x9E37_79B9_7F4A_7C15);
        for i in 0..400_000 {
            // Mix nearby exponents (cancellation, ties) with distant ones (sticky bits).
            let (lo, hi) = if i % 2 == 0 { (-2, 3) } else { (-120, 54) };
            let a = g.float(lo, hi);
            let b = g.float(lo, hi);
            assert_eq!(
                ct(a).add(ct(b)).to_bits(),
                (a + b).to_bits(),
                "{a:e} + {b:e}"
            );
            assert_eq!(
                ct(a).sub(ct(b)).to_bits(),
                (a - b).to_bits(),
                "{a:e} - {b:e}"
            );
            assert_eq!(
                ct(a).mul(ct(b)).to_bits(),
                (a * b).to_bits(),
                "{a:e} * {b:e}"
            );
            assert_eq!(
                ct(a).div(ct(b)).to_bits(),
                (a / b).to_bits(),
                "{a:e} / {b:e}"
            );
            assert_eq!(
                ct(a).sub(ct(a)).to_bits(),
                (a - a).to_bits(),
                "{a:e} - itself"
            );
        }
    }

    #[test]
    fn zeros_behave_as_ieee() {
        let mut g = Gen(7);
        for _ in 0..10_000 {
            let a = g.float(-60, 60);
            for z in [0.0f64, -0.0f64] {
                assert_eq!(ct(a).add(ct(z)).to_bits(), (a + z).to_bits());
                assert_eq!(ct(z).add(ct(a)).to_bits(), (z + a).to_bits());
                assert_eq!(ct(a).mul(ct(z)).to_bits(), (a * z).to_bits());
                assert_eq!(ct(z).div(ct(a)).to_bits(), (z / a).to_bits());
            }
        }
        assert_eq!(
            ct(0.0).add(ct(-0.0)).to_bits(),
            (0.0f64 + -0.0f64).to_bits()
        );
        assert_eq!(
            ct(-0.0).add(ct(-0.0)).to_bits(),
            (-0.0f64 + -0.0f64).to_bits()
        );
    }

    #[test]
    fn conversions_match_c_semantics() {
        let mut g = Gen(11);
        for _ in 0..200_000 {
            let j = (g.next() >> (g.next() % 64)) as i64 * if g.next() & 1 == 0 { 1 } else { -1 };
            if j == i64::MIN {
                continue;
            }
            assert_eq!(CtF64::from_i64(j).to_bits(), (j as f64).to_bits(), "{j}");
            let sc = (g.next() % 60) as i32 - 30;
            let want = (j as f64) * 2f64.powi(sc);
            assert_eq!(
                CtF64::scaled(j, sc).to_bits(),
                want.to_bits(),
                "{j} * 2^{sc}"
            );
            let x = g.float(-10, 62);
            assert_eq!(ct(x).trunc(), x as i64, "trunc {x:e}");
        }
        assert_eq!(ct(0.0).trunc(), 0);
        assert_eq!(CtF64::from_i64(0).to_bits(), 0f64.to_bits());
    }
}
