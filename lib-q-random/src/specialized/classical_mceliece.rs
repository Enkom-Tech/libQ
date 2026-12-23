//! Classical `McEliece` compatible RNG (secure OS-entropy mode plus a deterministic seeded mode).
//!
//! # Deterministic mode construction
//!
//! The deterministic mode is a KT128 (RFC 9861) keyed counter-mode stream:
//!
//! ```text
//! key      = KT128(domain; tag_seed || seed)[..32]          (the whole seed is absorbed)
//! block_i  = KT128(domain; TAG_BLOCK || key || le64(i))[..64]
//! key'     = KT128(domain; TAG_RESEED || key || entropy)[..32]   (`randombytes_init`)
//! ```
//!
//! Output blocks are never fed back into the state, so observing output does not reveal the key
//! or any other block (unlike the 64-bit LCG this replaced, and unlike a chain that hashes the
//! previous output block). Unpredictability is bounded by the entropy of the caller's seed.

use core::fmt;

use lib_q_k12::Kt128;
use lib_q_k12::digest::{ExtendableOutput, Update, XofReader};
use rand_core::{TryCryptoRng, TryRng};

/// KT128 customization string for the CB-KEM deterministic stream.
const DOMAIN_CB_KEM_DET_RNG: &[u8] = b"libQ-CB-KEM-DET-RNG-v1";

/// Key derivation from a `u64` seed (`ClassicalMcElieceRng::new_deterministic`).
#[cfg(any(test, feature = "kat-replay"))]
const TAG_SEED_U64: u8 = 0x00;
/// Key derivation from a byte seed ([`ClassicalMcElieceRng::new_deterministic_from_bytes`]).
const TAG_SEED_BYTES: u8 = 0x01;
/// Re-keying from the current key plus caller entropy (`ClassicalMcElieceRng::randombytes_init`).
#[cfg(any(test, feature = "kat-replay"))]
const TAG_RESEED: u8 = 0x02;
/// Output block generation.
const TAG_BLOCK: u8 = 0x03;

const KEY_LEN: usize = 32;
const BLOCK_LEN: usize = 64;

/// One KT128 call over `tag || parts...`, squeezed into `out`.
fn kt128_tagged(tag: u8, parts: &[&[u8]], out: &mut [u8]) {
    let mut k12 = Kt128::new(DOMAIN_CB_KEM_DET_RNG);
    k12.update(&[tag]);
    for part in parts {
        k12.update(part);
    }
    k12.finalize_xof().read(out);
}

/// Deterministic keyed counter-mode stream (see the module docs).
#[derive(Clone, PartialEq, Eq)]
struct DetStream {
    key: [u8; KEY_LEN],
    block_index: u64,
    buffer: [u8; BLOCK_LEN],
    /// Next unread byte of `buffer`; `BLOCK_LEN` means "empty".
    position: usize,
}

impl DetStream {
    fn from_seed(tag: u8, seed: &[u8]) -> Self {
        let mut key = [0u8; KEY_LEN];
        kt128_tagged(tag, &[seed], &mut key);
        Self {
            key,
            block_index: 0,
            buffer: [0u8; BLOCK_LEN],
            position: BLOCK_LEN,
        }
    }

    #[cfg(any(test, feature = "kat-replay"))]
    fn reseed(&mut self, entropy: &[u8]) {
        let mut key = [0u8; KEY_LEN];
        kt128_tagged(TAG_RESEED, &[&self.key, entropy], &mut key);
        self.key = key;
        self.block_index = 0;
        self.buffer = [0u8; BLOCK_LEN];
        self.position = BLOCK_LEN;
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let mut offset = 0;
        while offset < dest.len() {
            if self.position >= BLOCK_LEN {
                kt128_tagged(
                    TAG_BLOCK,
                    &[&self.key, &self.block_index.to_le_bytes()],
                    &mut self.buffer,
                );
                self.block_index = self.block_index.wrapping_add(1);
                self.position = 0;
            }
            let n = (dest.len() - offset).min(BLOCK_LEN - self.position);
            dest[offset..offset + n]
                .copy_from_slice(&self.buffer[self.position..self.position + n]);
            self.position += n;
            offset += n;
        }
    }
}

#[cfg(feature = "zeroize")]
impl Drop for DetStream {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.key.zeroize();
        self.buffer.zeroize();
    }
}

/// Compile-time guard: with `kat-replay` off, the weak `u64`-seeded constructor must not exist,
/// so production builds cannot drive keygen/encapsulation from it.
///
/// ```compile_fail,E0599
/// let _ = lib_q_random::ClassicalMcElieceRng::new_deterministic(1);
/// ```
#[cfg(not(feature = "kat-replay"))]
const _U64_SEED_CONSTRUCTOR_ABSENT: () = ();

/// Classical `McEliece` compatible RNG
///
/// This RNG provides the same interface as the original `AesState` but uses
/// libQ's standard RNG infrastructure instead of AES-based generation.
///
/// [`Self::new`] draws every byte from the OS. The deterministic constructors expand the
/// caller's seed with KT128 (see the module docs); their output is exactly as unpredictable as
/// the seed, so a production caller must supply a uniformly random secret of at least 32 bytes.
#[derive(Clone, PartialEq)]
pub struct ClassicalMcElieceRng {
    /// Deterministic stream; `None` means OS entropy.
    det: Option<DetStream>,
    /// Number of generate calls (and reseeds), kept for `AesState` interface parity.
    reseed_counter: u32,
}

impl ClassicalMcElieceRng {
    /// Create a new secure RNG using system entropy
    ///
    /// Random output is drawn with `getrandom::fill`. The `classical-mceliece` crate feature
    /// enables the `getrandom` dependency so non-test builds always have OS entropy available
    /// (including `wasm_js` on `wasm32-unknown-unknown` when configured in the dependency graph).
    #[must_use]
    pub fn new() -> Self {
        Self {
            det: None,
            reseed_counter: 0,
        }
    }

    /// Create a new deterministic RNG for testing
    ///
    /// The output is a KT128 stream keyed from `seed`. A `u64` carries at most 64 bits of
    /// entropy, so this constructor exists only for tests, benchmarks and KAT replay: it is
    /// compiled out unless the `kat-replay` feature (or `cfg(test)`) is on. Use
    /// [`Self::new_deterministic_from_bytes`] with a full-entropy seed for anything else.
    #[must_use]
    #[cfg(any(test, feature = "kat-replay"))]
    pub fn new_deterministic(seed: u64) -> Self {
        Self {
            det: Some(DetStream::from_seed(TAG_SEED_U64, &seed.to_le_bytes())),
            reseed_counter: 0,
        }
    }

    /// Create a new deterministic RNG from a byte seed
    ///
    /// Every byte of `seed_bytes` (any length) is absorbed by KT128 into a 256-bit stream key;
    /// seeds that differ in any byte, byte order, or length give unrelated streams. The stream
    /// is only as unpredictable as `seed_bytes`.
    #[must_use]
    pub fn new_deterministic_from_bytes(seed_bytes: &[u8]) -> Self {
        Self {
            det: Some(DetStream::from_seed(TAG_SEED_BYTES, seed_bytes)),
            reseed_counter: 0,
        }
    }

    /// Initialize the RNG with entropy (for deterministic mode)
    ///
    /// This method is provided for compatibility with the original `AesState` interface.
    /// In deterministic mode, it re-keys the stream from the current key and `entropy_input`.
    /// In secure mode, it's a no-op as the RNG uses system entropy.
    #[cfg(any(test, feature = "kat-replay"))]
    pub fn randombytes_init(&mut self, entropy_input: [u8; 48]) {
        if let Some(det) = self.det.as_mut() {
            det.reseed(&entropy_input);
            self.reseed_counter = 1;
        }
        // In secure mode, we don't need to initialize with entropy
        // as the RNG uses system entropy sources
    }

    /// Generate random bytes using the appropriate method
    fn generate_bytes(&mut self, dest: &mut [u8]) {
        if let Some(det) = self.det.as_mut() {
            det.fill_bytes(dest);
            self.reseed_counter = self.reseed_counter.wrapping_add(1);
        } else {
            self.generate_secure_bytes(dest);
        }
    }

    /// Generate secure random bytes using system entropy
    ///
    /// If this crate was built without the `getrandom` feature, this function panics instead of
    /// emitting predictable bytes. If `getrandom::fill` fails at runtime, this function also
    /// panics (`TryRng` uses [`core::convert::Infallible`], so errors cannot be propagated).
    fn generate_secure_bytes(&mut self, dest: &mut [u8]) {
        #[cfg(feature = "getrandom")]
        {
            // Never recurse: `TryRng` uses `Infallible`, so refuse OS RNG failure loudly.
            assert!(
                getrandom::fill(dest).is_ok(),
                "lib_q_random::ClassicalMcElieceRng: getrandom::fill failed; \
                 refusing non-OS RNG output (enable `custom-entropy` or fix the environment)"
            );
            self.reseed_counter = self.reseed_counter.wrapping_add(1);
        }

        #[cfg(not(feature = "getrandom"))]
        {
            let _ = dest;
            // Supported configurations that expose secure `ClassicalMcElieceRng` enable `getrandom`
            // (see the `classical-mceliece` feature). If this path is hit, the crate was built
            // without OS entropy support; do not substitute deterministic or PRNG output.
            panic!(
                "lib_q_random: ClassicalMcElieceRng requires the `getrandom` crate feature for secure output; \
                 enable `getrandom`/`secure`/`classical-mceliece`, or use `new_deterministic` for tests"
            );
        }
    }
}

impl Default for ClassicalMcElieceRng {
    fn default() -> Self {
        Self::new()
    }
}

impl Eq for ClassicalMcElieceRng {}

/// Redacted: the stream key and buffered output are secret and are never printed.
impl fmt::Debug for ClassicalMcElieceRng {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClassicalMcElieceRng")
            .field("deterministic", &self.det.is_some())
            .field("reseed_counter", &self.reseed_counter)
            .finish_non_exhaustive()
    }
}

/// Redacted: the stream key and buffered output are secret and are never printed.
impl fmt::Display for ClassicalMcElieceRng {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "ClassicalMcElieceRng {{")?;
        writeln!(f, "  deterministic = {}", self.det.is_some())?;
        writeln!(f, "  reseed_counter = {}", self.reseed_counter)?;
        writeln!(f, "}}")
    }
}

impl TryRng for ClassicalMcElieceRng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut bytes = [0u8; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut bytes = [0u8; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        self.generate_bytes(dest);
        Ok(())
    }
}

impl TryCryptoRng for ClassicalMcElieceRng {}

#[cfg(test)]
mod tests {
    use rand_core::Rng;

    use super::*;

    /// A 64-byte seed with no repeated structure.
    fn seed64() -> [u8; 64] {
        let mut seed = [0u8; 64];
        for (byte, i) in seed.iter_mut().zip(0u8..) {
            *byte = i.wrapping_mul(167).wrapping_add(13);
        }
        seed
    }

    fn stream<const N: usize>(mut rng: ClassicalMcElieceRng) -> [u8; N] {
        let mut out = [0u8; N];
        rng.fill_bytes(&mut out);
        out
    }

    #[test]
    fn test_classical_mceliece_rng_creation() {
        let rng = ClassicalMcElieceRng::new();
        assert!(rng.det.is_none());
        assert_eq!(rng.reseed_counter, 0);
    }

    #[test]
    fn test_classical_mceliece_deterministic_rng_creation() {
        let rng = ClassicalMcElieceRng::new_deterministic(12345);
        let det = rng.det.as_ref().expect("deterministic mode");
        assert_ne!(det.key, [0u8; KEY_LEN]);
        assert_eq!(det.block_index, 0);
    }

    #[test]
    fn test_classical_mceliece_deterministic_rng_consistency() {
        let bytes1: [u8; 32] = stream(ClassicalMcElieceRng::new_deterministic(42));
        let bytes2: [u8; 32] = stream(ClassicalMcElieceRng::new_deterministic(42));
        assert_eq!(bytes1, bytes2);
    }

    #[test]
    fn test_classical_mceliece_rng_interface() {
        let mut rng = ClassicalMcElieceRng::new_deterministic(100);

        // Test fill_bytes
        let mut bytes = [0u8; 16];
        rng.fill_bytes(&mut bytes);
        assert_ne!(bytes, [0u8; 16]); // Should not be all zeros

        // Test next_u32
        let val1 = rng.next_u32();
        let val2 = rng.next_u32();
        assert_ne!(val1, val2); // Should be different

        // Test next_u64
        let val3 = rng.next_u64();
        let val4 = rng.next_u64();
        assert_ne!(val3, val4); // Should be different
    }

    #[test]
    fn test_classical_mceliece_randombytes_init() {
        let mut rng = ClassicalMcElieceRng::new_deterministic(0);
        let before = rng.clone();

        rng.randombytes_init([1u8; 48]);

        assert_eq!(rng.reseed_counter, 1);
        assert_ne!(
            rng.det.as_ref().unwrap().key,
            before.det.as_ref().unwrap().key
        );
        // Different entropy => different stream; same entropy => same stream.
        let mut other = before.clone();
        other.randombytes_init([2u8; 48]);
        let mut same = before;
        same.randombytes_init([1u8; 48]);
        let a: [u8; 32] = stream(rng);
        assert_ne!(a, stream::<32>(other));
        assert_eq!(a, stream::<32>(same));
    }

    /// Pins the construction in the module docs (domain, tags, key/block layout) against an
    /// independent computation with KT128. Any change to a constant or to the layout fails here.
    #[test]
    fn deterministic_stream_matches_documented_kt128_construction() {
        fn kt(input: &[u8], out: &mut [u8]) {
            let mut k = Kt128::new(b"libQ-CB-KEM-DET-RNG-v1");
            k.update(input);
            k.finalize_xof().read(out);
        }
        let seed = seed64();

        let mut key = [0u8; 32];
        let mut input = [0u8; 65];
        input[0] = 0x01;
        input[1..].copy_from_slice(&seed);
        kt(&input, &mut key);

        let mut expected = [0u8; 160];
        for (i, block) in expected.chunks_mut(64).enumerate() {
            let mut input = [0u8; 41];
            input[0] = 0x03;
            input[1..33].copy_from_slice(&key);
            input[33..].copy_from_slice(&(i as u64).to_le_bytes());
            let mut full = [0u8; 64];
            kt(&input, &mut full);
            block.copy_from_slice(&full[..block.len()]);
        }

        // Read in uneven pieces so buffering across block boundaries is covered too.
        let mut rng = ClassicalMcElieceRng::new_deterministic_from_bytes(&seed);
        let mut got = [0u8; 160];
        let (a, rest) = got.split_at_mut(7);
        let (b, c) = rest.split_at_mut(90);
        rng.fill_bytes(a);
        rng.fill_bytes(b);
        rng.fill_bytes(c);
        assert_eq!(got, expected);
    }

    /// Pins the reseed construction in the module docs
    /// (`key' = KT128(domain; TAG_RESEED || key || entropy)[..32]`, counter restarts at 0,
    /// buffered bytes discarded) against an independent computation with KT128.
    #[test]
    fn reseed_matches_documented_kt128_construction() {
        fn kt(input: &[u8], out: &mut [u8]) {
            let mut k = Kt128::new(b"libQ-CB-KEM-DET-RNG-v1");
            k.update(input);
            k.finalize_xof().read(out);
        }
        let seed = seed64();
        let entropy = [0x5Au8; 48];

        let mut key = [0u8; 32];
        let mut input = [0u8; 65];
        input[0] = 0x01;
        input[1..].copy_from_slice(&seed);
        kt(&input, &mut key);

        let mut new_key = [0u8; 32];
        let mut input = [0u8; 81];
        input[0] = 0x02;
        input[1..33].copy_from_slice(&key);
        input[33..].copy_from_slice(&entropy);
        kt(&input, &mut new_key);

        // Two full blocks: the reseeded stream must start at index 0 and keep counting.
        let mut expected = [0u8; 128];
        for (i, block) in expected.chunks_mut(64).enumerate() {
            let mut input = [0u8; 41];
            input[0] = 0x03;
            input[1..33].copy_from_slice(&new_key);
            input[33..].copy_from_slice(&(i as u64).to_le_bytes());
            let mut full = [0u8; 64];
            kt(&input, &mut full);
            block.copy_from_slice(&full[..block.len()]);
        }

        let mut rng = ClassicalMcElieceRng::new_deterministic_from_bytes(&seed);
        // Leave buffered bytes and a nonzero counter behind: reseed must discard both.
        let _: [u8; 10] = {
            let mut b = [0u8; 10];
            rng.fill_bytes(&mut b);
            b
        };
        rng.randombytes_init(entropy);
        let got: [u8; 128] = stream(rng);
        assert_eq!(got, expected);
    }

    /// The reseed must mix the previous key: two streams from different seeds that receive the
    /// same `randombytes_init` entropy have to diverge. A reseed that ignored `self.key` would
    /// make them identical.
    #[test]
    fn reseed_mixes_the_previous_key() {
        let seed_a = seed64();
        let mut seed_b = seed64();
        seed_b[0] ^= 0x01;
        assert_ne!(seed_a, seed_b);

        let entropy = [0xA5u8; 48];
        let mut a = ClassicalMcElieceRng::new_deterministic_from_bytes(&seed_a);
        let mut b = ClassicalMcElieceRng::new_deterministic_from_bytes(&seed_b);
        a.randombytes_init(entropy);
        b.randombytes_init(entropy);

        let out_a: [u8; 64] = stream(a);
        let out_b: [u8; 64] = stream(b);
        assert_ne!(out_a, out_b);
    }

    /// Golden vector: first 32 bytes for the 64-byte seed `seed64()`, captured from this
    /// implementation (a change detector; the construction test above is the independent check).
    #[test]
    fn deterministic_stream_golden_vector() {
        let got: [u8; 32] = stream(ClassicalMcElieceRng::new_deterministic_from_bytes(&seed64()));
        assert_eq!(got, GOLDEN_SEED64_FIRST_32);
    }

    /// Regression: the old additive fold `sum(byte << (i % 8))` mapped every one of these seed
    /// pairs to the same 64-bit state. Each pair must now give a different stream.
    #[test]
    fn seeds_that_collided_under_the_additive_fold_now_differ() {
        let base = seed64();
        let reference: [u8; 32] = stream(ClassicalMcElieceRng::new_deterministic_from_bytes(&base));

        // Same bytes, positions 0 and 8 swapped (same shift under `i % 8`).
        let mut swapped = base;
        swapped.swap(0, 8);
        assert_ne!(swapped, base);

        // Same fold sum: +2 at shift 0, -1 at shift 1.
        let mut rebalanced = base;
        rebalanced[0] = rebalanced[0].wrapping_add(2);
        rebalanced[1] = rebalanced[1].wrapping_sub(1);
        assert!(base[0] <= 253 && base[1] >= 1);

        // Trailing zero bytes added nothing to the fold.
        let mut padded = [0u8; 72];
        padded[..64].copy_from_slice(&base);

        for other in [&swapped[..], &rebalanced[..], &padded[..]] {
            let got: [u8; 32] = stream(ClassicalMcElieceRng::new_deterministic_from_bytes(other));
            assert_ne!(got, reference);
        }
    }

    /// Regression: the removed generator was `mix(lcg^3(state) ^ counter)` per 8-byte word, so the
    /// first word gave away the state and every later word. Run that exact attack against the
    /// current output and require that it predicts nothing.
    #[test]
    fn old_lcg_state_recovery_attack_no_longer_predicts_output() {
        const A: u64 = 6_364_136_223_846_793_005;
        const C: u64 = 1_442_695_040_888_963_407;
        const M1: u64 = 0x9E37_79B9_7F4A_7C15;
        const M2: u64 = 0xC4CE_B9FE_1A85_EC53;
        fn inverse(a: u64) -> u64 {
            let mut x = a;
            for _ in 0..6 {
                x = x.wrapping_mul(2u64.wrapping_sub(a.wrapping_mul(x)));
            }
            x
        }
        fn undo_xorshift(v: u64, s: u32) -> u64 {
            let mut x = v;
            for _ in 0..3 {
                x = v ^ (x >> s);
            }
            x
        }
        fn mix(mut v: u64) -> u64 {
            v = v.wrapping_mul(M1);
            v ^= v >> 33;
            v = v.wrapping_mul(M1);
            v ^= v >> 29;
            v = v.wrapping_mul(M2);
            v ^ (v >> 32)
        }
        fn unmix(mut v: u64) -> u64 {
            v = undo_xorshift(v, 32).wrapping_mul(inverse(M2));
            v = undo_xorshift(v, 29).wrapping_mul(inverse(M1));
            undo_xorshift(v, 33).wrapping_mul(inverse(M1))
        }
        // The attack code itself is sound: it inverts the old finalizer.
        assert_eq!(unmix(mix(0x0123_4567_89AB_CDEF)), 0x0123_4567_89AB_CDEF);

        let out: [u8; 256] = stream(ClassicalMcElieceRng::new_deterministic_from_bytes(&seed64()));
        let mut state = unmix(u64::from_le_bytes(out[..8].try_into().unwrap())) ^ 1;
        let mut matched_words = 0;
        for (counter, word) in (2u64..).zip(out[8..].chunks(8)) {
            for _ in 0..3 {
                state = state.wrapping_mul(A).wrapping_add(C);
            }
            if mix(state ^ counter).to_le_bytes() == word {
                matched_words += 1;
            }
        }
        assert_eq!(matched_words, 0);
    }

    /// No output block is a public function of the output before it: hashing the previous block
    /// (with or without the block counter) under the public domain label must not give the next.
    #[test]
    fn next_block_is_not_derivable_from_previous_output() {
        let out: [u8; 192] = stream(ClassicalMcElieceRng::new_deterministic_from_bytes(&seed64()));
        for width in [32usize, 64] {
            for i in 0..(out.len() / width - 1) {
                let prev = &out[i * width..(i + 1) * width];
                let next = &out[(i + 1) * width..(i + 2) * width];
                for tag in [None, Some(TAG_BLOCK)] {
                    for with_counter in [false, true] {
                        let mut k = Kt128::new(DOMAIN_CB_KEM_DET_RNG);
                        if let Some(t) = tag {
                            k.update(&[t]);
                        }
                        k.update(prev);
                        if with_counter {
                            k.update(&(i as u64).to_le_bytes());
                        }
                        let mut guess = [0u8; 64];
                        k.finalize_xof().read(&mut guess);
                        assert_ne!(&guess[..width], next);
                    }
                }
            }
        }
    }

    #[test]
    fn u64_and_byte_seed_constructors_are_domain_separated() {
        let seed = 0x0102_0304_0506_0708_u64;
        let a: [u8; 32] = stream(ClassicalMcElieceRng::new_deterministic(seed));
        let b: [u8; 32] = stream(ClassicalMcElieceRng::new_deterministic_from_bytes(
            &seed.to_le_bytes(),
        ));
        assert_ne!(a, b);
    }

    #[test]
    fn debug_and_display_do_not_print_stream_state() {
        extern crate alloc;
        use alloc::format;

        let mut rng = ClassicalMcElieceRng::new_deterministic_from_bytes(&[0xABu8; 32]);
        let mut out = [0u8; 8];
        rng.fill_bytes(&mut out);
        for text in [format!("{rng:?}"), format!("{rng}")] {
            assert!(text.contains("deterministic"));
            assert!(!text.contains("key"));
            assert!(!text.contains("buffer"));
        }
    }

    const GOLDEN_SEED64_FIRST_32: [u8; 32] = [
        42, 10, 108, 157, 116, 79, 242, 181, 199, 113, 45, 148, 57, 46, 27, 125, 18, 120, 238, 97,
        210, 178, 249, 21, 229, 60, 156, 134, 43, 74, 172, 107,
    ];
}
