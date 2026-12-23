//! Encryption function to compute error vector and syndrome to get ciphertext

use rand_core::{CryptoRng, Rng};

use crate::api::CRYPTO_CIPHERTEXTBYTES;
use crate::macros::sub;
use crate::params::{PK_NROWS, PK_ROW_BYTES, SYND_BYTES, SYS_N, SYS_T};
use crate::util::{Scratch, load_gf};

/// Takes two 16-bit integers and determines whether they are equal (u8::MAX) or different (0)
fn same_mask_u8(x: u16, y: u16) -> u8 {
    let mut mask = (x ^ y) as u32;
    mask = mask.wrapping_sub(1);
    mask = mask.wrapping_shr(31);
    mask = 0u32.wrapping_sub(mask);

    (mask & 0xFF) as u8 // ∈ {0, u8::MAX}
}

/// Generation of `e`, an error vector of weight `t`.
/// Does not take any input arguments.
/// If generation of pseudo-random numbers fails, an error is returned.
#[cfg(any(
    any(
        feature = "cbkem348864",
        feature = "cbkem348864f",
        feature = "cbkem460896",
        feature = "cbkem460896f",
        feature = "cbkem6688128",
        feature = "cbkem6688128f",
        feature = "cbkem6960119",
        feature = "cbkem6960119f"
    ),
    not(any(feature = "cbkem8192128", feature = "cbkem8192128f"))
))]
fn gen_e<R: CryptoRng + Rng>(e: &mut [u8; SYS_N / 8], rng: &mut R) {
    let mut ind = Scratch::new([0u16; SYS_T]);
    let mut val = Scratch::new([0u8; SYS_T]);

    // Loop protection to prevent infinite loops
    let mut loop_count = 0;
    const MAX_LOOP_ITERATIONS: usize = 1000;

    loop {
        loop_count += 1;
        if loop_count > MAX_LOOP_ITERATIONS {
            panic!(
                "CB-KEM gen_e failed: exceeded maximum loop iterations ({})",
                MAX_LOOP_ITERATIONS
            );
        }

        let mut bytes = Scratch::new([0u8; SYS_T * 4]);
        rng.fill_bytes(&mut *bytes);

        let mut nums = Scratch::new([0u16; SYS_T * 2]);
        for (i, chunk) in bytes.chunks(2).enumerate() {
            nums[i] = load_gf(sub!(chunk, 0, 2));
        }

        // moving and counting indices in the correct range

        let mut count = 0;
        for itr_num in nums.iter() {
            if count >= SYS_T {
                break;
            }
            if *itr_num < SYS_N as u16 {
                ind[count] = *itr_num;
                count += 1;
            }
        }

        if count < SYS_T {
            continue;
        }

        // check for repetition

        let mut eq = 0;

        for i in 1..SYS_T {
            for j in 0..i {
                if ind[i] == ind[j] {
                    eq = 1;
                }
            }
        }

        if eq == 0 {
            break;
        }
    }

    for j in 0..SYS_T {
        val[j] = 1 << (ind[j] & 7);
    }

    for (i, itr_e) in e.iter_mut().enumerate() {
        *itr_e = 0;

        for j in 0..SYS_T {
            let mask: u8 = same_mask_u8(i as u16, ind[j] >> 3);

            *itr_e |= val[j] & mask;
        }
    }
}

/// Generation of `e`, an error vector of weight `t`.
/// Does not take any input arguments.
/// If generation of pseudo-random numbers fails, an error is returned.
#[cfg(all(
    not(any(
        feature = "cbkem348864",
        feature = "cbkem348864f",
        feature = "cbkem460896",
        feature = "cbkem460896f",
        feature = "cbkem6688128",
        feature = "cbkem6688128f",
        feature = "cbkem6960119",
        feature = "cbkem6960119f"
    )),
    any(feature = "cbkem8192128", feature = "cbkem8192128f")
))]
fn gen_e<R: CryptoRng + Rng>(e: &mut [u8], rng: &mut R) {
    let mut ind = Scratch::new([0u16; SYS_T]);
    let mut bytes = Scratch::new([0u8; SYS_T * 2]);
    let mut val = Scratch::new([0u8; SYS_T]);

    // Loop protection to prevent infinite loops
    let mut loop_count = 0;
    const MAX_LOOP_ITERATIONS: usize = 1000;

    loop {
        loop_count += 1;
        if loop_count > MAX_LOOP_ITERATIONS {
            panic!(
                "CB-KEM gen_e (8192128) failed: exceeded maximum loop iterations ({})",
                MAX_LOOP_ITERATIONS
            );
        }

        rng.fill_bytes(&mut *bytes);

        for (i, chunk) in bytes.chunks(2).enumerate() {
            ind[i] = load_gf(sub!(chunk, 0, 2));
        }

        // check for repetition

        let mut eq = 0;

        for i in 1..SYS_T {
            for j in 0..i {
                if ind[i] == ind[j] {
                    eq = 1;
                }
            }
        }

        if eq == 0 {
            break;
        }
    }

    for j in 0..SYS_T {
        val[j] = 1 << (ind[j] & 7);
    }

    for i in 0..SYS_N / 8 {
        e[i] = 0;

        for j in 0..SYS_T {
            let mask: u8 = same_mask_u8(i as u16, ind[j] >> 3);

            e[i] |= val[j] & mask;
        }
    }
}

/// Syndrome computation.
///
/// Computes syndrome `s` based on public key `pk` and error vector `e`.
#[cfg(all(
    not(any(
        feature = "cbkem348864",
        feature = "cbkem348864f",
        feature = "cbkem460896",
        feature = "cbkem460896f",
        feature = "cbkem6688128",
        feature = "cbkem6688128f"
    )),
    any(feature = "cbkem6960119", feature = "cbkem6960119f")
))]
fn syndrome(
    s: &mut [u8; PK_NROWS.div_ceil(8)],
    pk: &[u8; PK_NROWS * PK_ROW_BYTES],
    e: &[u8; SYS_N / 8],
) {
    let mut row = [0u8; SYS_N / 8];

    let mut pk_segment = &pk[..];
    let tail = PK_NROWS % 8;

    s[0..SYND_BYTES].fill(0);

    for i in 0..PK_NROWS {
        row[0..SYS_N / 8].fill(0);

        for j in 0..PK_ROW_BYTES {
            row[SYS_N / 8 - PK_ROW_BYTES + j] = pk_segment[j];
        }

        for j in ((SYS_N / 8 - PK_ROW_BYTES)..SYS_N / 8).rev() {
            if tail == 0 {
                row[j] = row[j - 1];
            } else {
                row[j] = (row[j] << tail) | (row[j - 1] >> (8 - tail));
            }
        }

        row[i / 8] |= 1 << (i % 8);

        let mut b = 0u8;
        for j in 0..SYS_N / 8 {
            b ^= row[j] & e[j];
        }

        b ^= b >> 4;
        b ^= b >> 2;
        b ^= b >> 1;
        b &= 1;

        s[i / 8] |= b << (i % 8);

        pk_segment = &pk_segment[PK_ROW_BYTES..];
    }
}

/// Syndrome computation.
///
/// Computes syndrome `s` based on public key `pk` and error vector `e`.
#[cfg(any(
    any(
        feature = "cbkem348864",
        feature = "cbkem348864f",
        feature = "cbkem460896",
        feature = "cbkem460896f",
        feature = "cbkem6688128",
        feature = "cbkem6688128f"
    ),
    not(any(feature = "cbkem6960119", feature = "cbkem6960119f"))
))]
fn syndrome(
    s: &mut [u8; PK_NROWS.div_ceil(8)],
    pk: &[u8; PK_NROWS * PK_ROW_BYTES],
    e: &[u8; SYS_N / 8],
) {
    let mut row = [0u8; SYS_N / 8];

    let mut pk_segment = &pk[..];

    s[0..SYND_BYTES].fill(0);

    for i in 0..PK_NROWS {
        row[0..SYS_N / 8].fill(0);

        for j in 0..PK_ROW_BYTES {
            row[SYS_N / 8 - PK_ROW_BYTES + j] = pk_segment[j];
        }

        row[i / 8] |= 1 << (i % 8);

        let mut b = 0u8;
        for j in 0..SYS_N / 8 {
            b ^= row[j] & e[j];
        }

        b ^= b >> 4;
        b ^= b >> 2;
        b ^= b >> 1;
        b &= 1;

        s[i / 8] |= b << (i % 8);

        pk_segment = &pk_segment[PK_ROW_BYTES..];
    }
}

/// Encryption routine.
/// Takes a public key `pk` to compute error vector `e` and syndrome `s`.
pub(crate) fn encrypt<R: CryptoRng + Rng>(
    s: &mut [u8; CRYPTO_CIPHERTEXTBYTES],
    pk: &[u8; PK_NROWS * PK_ROW_BYTES],
    e: &mut [u8; SYS_N / 8],
    rng: &mut R,
) {
    gen_e(e, rng);
    syndrome(sub!(mut s, 0, PK_NROWS.div_ceil(8)), pk, e);
}

#[cfg(test)]
mod tests {
    #[cfg(all(
        not(any(
            feature = "cbkem348864",
            feature = "cbkem348864f",
            feature = "cbkem460896",
            feature = "cbkem460896f",
            feature = "cbkem6688128",
            feature = "cbkem6688128f",
            feature = "cbkem6960119",
            feature = "cbkem6960119f"
        )),
        all(feature = "alloc", feature = "cbkem8192128f")
    ))]
    use super::*;
    #[cfg(all(
        not(any(
            feature = "cbkem348864",
            feature = "cbkem348864f",
            feature = "cbkem460896",
            feature = "cbkem460896f",
            feature = "cbkem6688128",
            feature = "cbkem6688128f",
            feature = "cbkem6960119",
            feature = "cbkem6960119f"
        )),
        all(feature = "alloc", feature = "cbkem8192128f")
    ))]
    use crate::api::CRYPTO_CIPHERTEXTBYTES;
    #[cfg(all(
        not(any(
            feature = "cbkem348864",
            feature = "cbkem348864f",
            feature = "cbkem460896",
            feature = "cbkem460896f",
            feature = "cbkem6688128",
            feature = "cbkem6688128f",
            feature = "cbkem6960119",
            feature = "cbkem6960119f"
        )),
        all(feature = "alloc", feature = "cbkem8192128f")
    ))]
    use crate::api::CRYPTO_PUBLICKEYBYTES;
    #[cfg(all(
        not(any(
            feature = "cbkem348864",
            feature = "cbkem348864f",
            feature = "cbkem460896",
            feature = "cbkem460896f",
            feature = "cbkem6688128",
            feature = "cbkem6688128f",
            feature = "cbkem6960119",
            feature = "cbkem6960119f"
        )),
        all(feature = "alloc", feature = "cbkem8192128f")
    ))]
    use crate::nist_aes_rng::AesState;
    #[cfg(all(
        not(any(
            feature = "cbkem348864",
            feature = "cbkem348864f",
            feature = "cbkem460896",
            feature = "cbkem460896f",
            feature = "cbkem6688128",
            feature = "cbkem6688128f",
            feature = "cbkem6960119",
            feature = "cbkem6960119f"
        )),
        all(feature = "alloc", feature = "cbkem8192128f")
    ))]
    use crate::test_utils::TestData;

    #[test]
    #[cfg(all(
        not(any(
            feature = "cbkem348864",
            feature = "cbkem348864f",
            feature = "cbkem460896",
            feature = "cbkem460896f",
            feature = "cbkem6688128",
            feature = "cbkem6688128f",
            feature = "cbkem6960119",
            feature = "cbkem6960119f"
        )),
        all(feature = "alloc", feature = "cbkem8192128f")
    ))]
    fn test_encrypt() {
        let entropy_input = [
            6, 21, 80, 35, 77, 21, 140, 94, 201, 85, 149, 254, 4, 239, 122, 37, 118, 127, 46, 36,
            204, 43, 196, 121, 208, 157, 134, 220, 154, 188, 253, 231, 5, 106, 140, 38, 111, 158,
            249, 126, 208, 133, 65, 219, 210, 225, 255, 161,
        ];

        let mut rng_state = AesState::new();
        rng_state.randombytes_init(entropy_input);

        let mut second_seed = [0u8; 33];
        second_seed[0] = 64;

        rng_state.fill_bytes(&mut second_seed[1..]);

        let mut e = [0u8; SYS_N / 8];

        let mut c = [0u8; CRYPTO_CIPHERTEXTBYTES];
        let mut pk = TestData::new().u8vec("cbkem8192128f_pk1");

        let compare_ct = TestData::new().u8vec("cbkem8192128f_encrypt_ct");
        assert_eq!(compare_ct.len(), CRYPTO_CIPHERTEXTBYTES);

        encrypt(
            &mut c,
            sub!(mut pk, 0, CRYPTO_PUBLICKEYBYTES),
            sub!(mut e, 0, SYS_N / 8),
            &mut rng_state,
        );

        assert_eq!(compare_ct, c);
    }
}
