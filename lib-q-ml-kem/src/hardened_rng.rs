//! Centralised entropy source for hardened ML-KEM internals (feature `hardened`).
//!
//! This is the **single location** in `lib-q-ml-kem` that calls `getrandom` directly.
//! All other hardened-path code obtains OS randomness through [`OsRngFill`].
//!
//! # Failure policy
//!
//! Masking randomness that silently degrades to a constant defeats the countermeasure entirely
//! (e.g. `r = 1` means no blinding; a stuck Fisher–Yates means no shuffle). If the OS CSPRNG is
//! unavailable while `hardened` is active, the system is in an unrecoverable insecure state.
//! [`OsRngFill`] therefore **panics** on `getrandom` failure rather than returning a fallback.

use rand_core::{Infallible, TryRng};

/// Infallible [`rand_core::Rng`] adapter backed by the OS CSPRNG.
///
/// Constructed inline at call sites within the hardened decapsulation path. Constructing a new
/// instance is zero-cost; it holds no state.
pub(crate) struct OsRngFill;

impl TryRng for OsRngFill {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        getrandom::fill(dest)
            .expect("OS CSPRNG unavailable: hardened masking requires a live entropy source");
        Ok(())
    }
}

/// Fisher–Yates shuffle of `0..k` into `perm[..k]`.
///
/// Caller supplies a buffer with `perm.len() >= k`. ML-KEM uses `k ≤ 4` (vector dimension).
#[allow(clippy::needless_range_loop)]
pub(crate) fn shuffle_indices<R: rand_core::Rng>(rng: &mut R, k: usize, perm: &mut [usize]) {
    for i in 0..k {
        perm[i] = i;
    }
    for i in (1..k).rev() {
        let mut buf = [0u8; 8];
        rng.fill_bytes(&mut buf);
        let j = usize::try_from(bounded_index(u64::from_le_bytes(buf), i as u64 + 1))
            .expect("shuffle index fits in usize (k <= 4)");
        perm.swap(i, j);
    }
}

/// Map a uniform `u64` (secret shuffle randomness) into `[0, n)` without a division: the high
/// 64 bits of `r * n` (Lemire). Bias is at most `n / 2^64`, negligible for `n <= 4`.
#[inline]
fn bounded_index(r: u64, n: u64) -> u64 {
    ((u128::from(r) * u128::from(n)) >> 64) as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_index_stays_in_range_and_covers_all_values() {
        for n in 1..=4u64 {
            // Boundary values and a stride sweep across the whole u64 range.
            let mut seen = [false; 4];
            let mut r = 0u64;
            for _ in 0..1_000_000 {
                let j = bounded_index(r, n);
                assert!(j < n);
                seen[usize::try_from(j).unwrap()] = true;
                r = r.wrapping_add(0x0000_4189_374B_C6A7);
            }
            assert!(bounded_index(u64::MAX, n) == n - 1 && bounded_index(0, n) == 0);
            assert!(seen[..usize::try_from(n).unwrap()].iter().all(|&s| s));
        }
    }

    #[test]
    fn shuffle_yields_permutation() {
        let mut rng = OsRngFill;
        for k in 0..=4 {
            let mut perm = [0usize; 4];
            shuffle_indices(&mut rng, k, &mut perm);
            let mut s = perm[..k].to_vec();
            s.sort_unstable();
            assert!(s.iter().copied().eq(0..k));
        }
    }
}
