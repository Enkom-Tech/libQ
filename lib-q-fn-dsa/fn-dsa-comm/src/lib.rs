#![no_std]
// Suppress clippy warnings in reference implementation code
#![allow(
    clippy::too_many_arguments,
    clippy::needless_range_loop,
    clippy::uninlined_format_args,
    clippy::must_use_candidate,
    clippy::cast_precision_loss,
    clippy::cast_lossless,
    clippy::manual_clamp,
    clippy::unused_self,
    clippy::unnecessary_wraps,
    clippy::let_and_return,
    clippy::identity_op,
    clippy::erasing_op,
    clippy::struct_excessive_bools,
    clippy::doc_markdown,
    clippy::needless_borrows_for_generic_args,
    clippy::assertions_on_constants
)]

//! This crate contains utility functions which are used by FN-DSA for
//! key pair generation, signing, and verifying. It is not meant to
//! be used directly.

/// Encoding/decoding primitives.
pub mod codec;

/// Computations with polynomials modulo X^n+1 and modulo q = 12289.
pub mod mq;

/// SHAKE implementation.
pub mod shake;

/// Specialized versions of `mq` which use AVX2 opcodes (on x86 CPUs).
#[cfg(all(
    not(feature = "no_avx2"),
    any(target_arch = "x86_64", target_arch = "x86")
))]
pub mod mq_avx2;

// Re-export RNG traits to get a smooth dependency management.
pub use rand_core::{CryptoRng, Infallible, Rng, TryCryptoRng, TryRng};

/// Error type for RNG operations.
///
/// Note: The upstream reference uses `rand_core::Error` from rand_core 0.6.4,
/// but this implementation uses rand_core 0.9.3 which does not export `Error`.
/// We use `core::fmt::Error` instead, which is compatible with `no_std` and
/// provides the same functionality for our use case.
pub type RngError = core::fmt::Error;

/// Symbolic constant for FN-DSA with degree 512 (`logn = 9`).
pub const FN_DSA_LOGN_512: u32 = 9;

/// Symbolic constant for FN-DSA with degree 1024 (`logn = 10`).
pub const FN_DSA_LOGN_1024: u32 = 10;

/// Get the size (in bytes) of a signing key for the provided degree
/// (degree is `n = 2^logn`, with `2 <= logn <= 10`).
pub const fn sign_key_size(logn: u32) -> usize {
    let n = 1usize << logn;
    let nbits_fg = match logn {
        2..=5 => 8,
        6..=7 => 7,
        8..=9 => 6,
        _ => 5,
    };
    1 + (nbits_fg << (logn - 2)) + n
}

/// Get the size (in bytes) of a verifying key for the provided degree
/// (degree is `n = 2^logn`, with `2 <= logn <= 10`).
pub const fn vrfy_key_size(logn: u32) -> usize {
    1 + (7 << (logn - 2))
}

/// Get the size (in bytes) of a signature for the provided degree
/// (degree is `n = 2^logn`, with `2 <= logn <= 10`).
pub const fn signature_size(logn: u32) -> usize {
    // logn   n      size
    //   2      4      47
    //   3      8      52
    //   4     16      63
    //   5     32      82
    //   6     64     122
    //   7    128     200
    //   8    256     356
    //   9    512     666
    //  10   1024    1280
    44 + 3 * (256 >> (10 - logn))
        + 2 * (128 >> (10 - logn))
        + 3 * (64 >> (10 - logn))
        + 2 * (16 >> (10 - logn))
        - 2 * (2 >> (10 - logn))
        - 8 * (1 >> (10 - logn))
}

/// The message for which a signature is to be generated or verified is
/// pre-hashed by the caller and provided as a hash value along with
/// an identifier of the used hash function. The identifier is normally
/// an encoded ASN.1 OID. A special identifier is used for "raw" messages
/// (i.e. not pre-hashed at all); it uses a single byte of value 0x00.
pub struct HashIdentifier<'a>(pub &'a [u8]);

/// DER prefix of the NIST `hashAlgs` arc 2.16.840.1.101.3.4.2 (tag, length, first nine bytes).
const NIST_HASH_ALGS_PREFIX: [u8; 10] =
    [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02];

impl HashIdentifier<'_> {
    /// Whether this identifier names a SHA-2 function: SHA-256, SHA-384, SHA-512, SHA-224,
    /// SHA-512/224 or SHA-512/256 (`hashAlgs` arcs 1 to 6). lib-Q ships no SHA-2, so signing
    /// refuses these identifiers.
    pub fn is_sha2(&self) -> bool {
        self.0.len() == 11 && self.0[..10] == NIST_HASH_ALGS_PREFIX && (1..=6).contains(&self.0[10])
    }
}

/// Error returned when signing is asked to use a pre-hash identifier lib-Q refuses: any SHA-2
/// function (see [`HashIdentifier::is_sha2`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnsupportedHashIdentifier;

impl core::fmt::Display for UnsupportedHashIdentifier {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SHA-2 pre-hash identifiers are not supported: lib-Q ships no SHA-2")
    }
}

/// Hash function identifier: none.
///
/// This is the identifier used internally to specify that signature
/// generation and verification are performed over a raw message, without
/// pre-hashing.
pub const HASH_ID_RAW: HashIdentifier = HashIdentifier(&[0x00]);

// Original Falcon support has been removed for security reasons.
// The original Falcon design bypassed domain separation, creating a
// critical security vulnerability that could enable cross-protocol attacks.
// All operations now use proper FN-DSA domain separation as specified
// in the NIST standard.

/// Hash function identifier: SHA3-256
pub const HASH_ID_SHA3_256: HashIdentifier = HashIdentifier(&[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x08,
]);

/// Hash function identifier: SHA3-384
pub const HASH_ID_SHA3_384: HashIdentifier = HashIdentifier(&[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x09,
]);

/// Hash function identifier: SHA3-512
pub const HASH_ID_SHA3_512: HashIdentifier = HashIdentifier(&[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0A,
]);

/// Hash function identifier: SHAKE128
pub const HASH_ID_SHAKE128: HashIdentifier = HashIdentifier(&[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0B,
]);

/// Hash function identifier: SHAKE256
pub const HASH_ID_SHAKE256: HashIdentifier = HashIdentifier(&[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0C,
]);

/// When a message is signed or verified, it is accompanied with a domain
/// separation context, which is an arbitrary sequence of bytes of length
/// at most 255. Such a context is wrapped in a `DomainContext` structure.
pub struct DomainContext<'a>(pub &'a [u8]);

/// Empty domain separation context.
pub const DOMAIN_NONE: DomainContext = DomainContext(b"");

/// Hash a message into a polynomial modulo q = 12289.
///
/// Parameters are:
///
///  - `nonce`:            40-byte random nonce
///  - `hashed_vrfy_key`:  SHAKE256 hash of public (verifying) key (64 bytes)
///  - `ctx`:              domain separation context
///  - `id`:               identifier for pre-hash function
///  - `hv`:               message (pre-hashed)
///  - `c`:                output polynomial
///
/// If `id` is `HASH_ID_RAW`, then no-prehashing is applied and the message
/// itself should be provided as `hv`. Otherwise, the caller is responsible
/// for applying the pre-hashing, and `hv` shall be the hashed message.
pub fn hash_to_point(
    nonce: &[u8],
    hashed_vrfy_key: &[u8],
    ctx: &DomainContext,
    id: &HashIdentifier,
    hv: &[u8],
    c: &mut [u16],
) {
    // Original Falcon support has been removed for security reasons.
    // The implementation now properly enforces domain separation as required
    // by the FN-DSA specification, preventing cross-protocol attacks.

    // Input order:
    //   With pre-hashing:
    //     nonce || hashed_vrfy_key || 0x01 || len(ctx) || ctx || id || hv
    //   Without pre-hashing:
    //     nonce || hashed_vrfy_key || 0x00 || len(ctx) || ctx || message
    // 'len(ctx)' is the length of the context over one byte (0 to 255).

    assert!(nonce.len() == 40);
    assert!(hashed_vrfy_key.len() == 64);
    assert!(ctx.0.len() <= 255);
    let raw_message = id.0.len() == 1 && id.0[0] == 0x00;
    let mut sh = shake::SHAKE256::new();
    sh.inject(nonce);

    // Always use proper FN-DSA domain separation for security
    sh.inject(hashed_vrfy_key);
    sh.inject(&[if raw_message { 0u8 } else { 1u8 }]);
    sh.inject(&[ctx.0.len() as u8]);
    sh.inject(ctx.0);
    if !raw_message {
        sh.inject(id.0);
    }
    sh.inject(hv);
    sh.flip();
    let mut i = 0;
    while i < c.len() {
        let mut v = [0u8; 2];
        sh.extract(&mut v);
        let mut w = ((v[0] as u16) << 8) | (v[1] as u16);
        if w < 61445 {
            while w >= 12289 {
                w -= 12289;
            }
            c[i] = w;
            i += 1;
        }
    }
}

/// Trait for a deterministic pseudorandom generator.
///
/// The trait `PRNG` characterizes a stateful object that produces
/// pseudorandom bytes (and larger values) in a cryptographically secure
/// way; the object is created with a source seed, and the output is
/// indistinguishable from uniform randomness up to exhaustive enumeration
/// of the possible values of the seed.
///
/// `PRNG` instances must also implement `Copy` and `Clone` so that they
/// may be embedded in clonable structures. This implies that copying a
/// `PRNG` instance is supposed to clone its internal state, and the copy
/// will output the same values as the original.
pub trait PRNG: Copy + Clone {
    /// Create a new instance over the provided seed.
    fn new(seed: &[u8]) -> Self;
    /// Get the next byte from the PRNG.
    fn next_u8(&mut self) -> u8;
    /// Get the 16-bit value from the PRNG.
    fn next_u16(&mut self) -> u16;
    /// Get the 64-bit value from the PRNG.
    fn next_u64(&mut self) -> u64;
    /// Overwrite this instance's entire internal state (sponge state,
    /// output buffer, position) in place, using writes the compiler may
    /// not elide. After `wipe()` the instance must not be used for output.
    ///
    /// Because `PRNG: Copy`, this cannot be attached to `Drop`; owners of
    /// secret PRNG state use [`WipeOnDrop`] to call it at every exit
    /// (normal return, `continue`/retry, early return and unwinding).
    /// `wipe()` only erases the storage it is called on: bitwise copies
    /// made earlier (by-value moves, register spills) are not reached.
    fn wipe(&mut self);
}

/// Non-`Copy` owner of a secret PRNG state that calls [`PRNG::wipe`] on
/// its storage when dropped.
///
/// The PRNG is constructed in place from the seed, so the long-lived
/// state lives inside this owner. It is deliberately neither `Copy` nor
/// `Clone`.
pub struct WipeOnDrop<P: PRNG>(P);

impl<P: PRNG> WipeOnDrop<P> {
    /// Create the PRNG from `seed`, owned by a wiping guard.
    pub fn new(seed: &[u8]) -> Self {
        Self(P::new(seed))
    }
}

impl<P: PRNG> core::ops::Deref for WipeOnDrop<P> {
    type Target = P;
    fn deref(&self) -> &P {
        &self.0
    }
}

impl<P: PRNG> core::ops::DerefMut for WipeOnDrop<P> {
    fn deref_mut(&mut self) -> &mut P {
        &mut self.0
    }
}

impl<P: PRNG> Drop for WipeOnDrop<P> {
    fn drop(&mut self) {
        self.0.wipe();
    }
}

impl<P: PRNG> core::fmt::Debug for WipeOnDrop<P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("WipeOnDrop(..)")
    }
}

#[cfg(all(
    not(feature = "no_avx2"),
    any(target_arch = "x86_64", target_arch = "x86")
))]
// `cpufeatures::new!` expands to `const UNINIT: u8 = u8::max_value();` (cpufeatures 0.3.0
// src/lib.rs:40 -- 0.2.17 has it too, so there is no version to upgrade to). Current nightly
// makes that deprecation fire, and `-D warnings` turns it into a hard error.
//
// `--cap-lints allow` does not save us here, and that is the whole reason this attribute is
// needed: cargo caps lints for a REGISTRY dependency's own compilation, but this macro expands
// INTO this crate, so the deprecated call is linted as our source. Observed on nightly
// 1.99.0 (771916f90, LLVM 23.1.0) in the Test Coverage (nightly) job of run 31320711706:
//   error: use of deprecated associated function `core::num::<impl u8>::max_value`
//    --> lib-q-fn-dsa/fn-dsa-comm/src/lib.rs:270:1
//   = note: this error originates in the macro `cpufeatures::new`
//
// The attribute must sit on an enclosing MODULE, not on the macro invocation. A lint attribute
// written directly on `cpufeatures::new!(...)` does NOT reach the expansion -- rustc reports it
// as `unused_attributes`, which is itself an error under `-D warnings`. That spelling looks like
// a fix and is not one; it was tried here first and rejected on exactly that warning. Lint
// levels are lexically scoped, so a module wrapper does reach the expansion. The wrapper is also
// why the re-export exists: `cpufeatures::new!` expands to a PRIVATE `mod`, so the generated
// `get` is not reachable from the parent without it.
//
// Kept as narrow as possible: it covers this one generated module, so a future deprecation in
// our own code still fails the build. Remove once cpufeatures ships the `u8::MAX` fix.
#[allow(deprecated)]
mod cpuid_avx2_detect {
    cpufeatures::new!(cpuid_avx2, "avx2");
    pub(super) use cpuid_avx2::get;
}

#[cfg(all(
    not(feature = "no_avx2"),
    any(target_arch = "x86_64", target_arch = "x86")
))]
use cpuid_avx2_detect::get as cpuid_avx2_get;

/// Runtime check for AVX2 support (x86 and x86_64 only).
///
/// Uses `cpufeatures` for `no_std`-compatible runtime CPUID detection on x86/x86_64.
/// Returns `false` on all other targets.
#[cfg(all(
    not(feature = "no_avx2"),
    any(target_arch = "x86_64", target_arch = "x86")
))]
pub fn has_avx2() -> bool {
    cpuid_avx2_get()
}

/// Fallback for non-x86 targets or when `no_avx2` feature is enabled.
#[cfg(not(all(
    not(feature = "no_avx2"),
    any(target_arch = "x86_64", target_arch = "x86")
)))]
pub fn has_avx2() -> bool {
    false
}

#[cfg(test)]
mod wipe_on_drop_tests {
    use super::{PRNG, WipeOnDrop};
    use core::cell::Cell;

    extern crate std;
    std::thread_local! {
        static WIPES: Cell<usize> = const { Cell::new(0) };
    }

    // A PRNG that counts wipe() calls, to check that WipeOnDrop wipes on
    // every exit path of a retry loop without reading dropped storage.
    #[derive(Clone, Copy)]
    struct Counting(u8);
    impl PRNG for Counting {
        fn new(seed: &[u8]) -> Self {
            Counting(seed[0])
        }
        fn next_u8(&mut self) -> u8 {
            self.0
        }
        fn next_u16(&mut self) -> u16 {
            self.0 as u16
        }
        fn next_u64(&mut self) -> u64 {
            self.0 as u64
        }
        fn wipe(&mut self) {
            self.0 = 0;
            WIPES.with(|c| c.set(c.get() + 1));
        }
    }

    #[test]
    fn wipes_on_retry_return_and_early_exit() {
        WIPES.with(|c| c.set(0));
        let mut tries = 0;
        let out = loop {
            let mut r = WipeOnDrop::<Counting>::new(&[7]);
            tries += 1;
            if tries < 3 {
                continue; // retry path
            }
            break r.next_u8(); // normal exit
        };
        assert_eq!(out, 7);
        assert_eq!(WIPES.with(Cell::get), 3);

        fn early(fail: bool) -> Result<u8, ()> {
            let mut r = WipeOnDrop::<Counting>::new(&[9]);
            if fail {
                return Err(()); // error path
            }
            Ok(r.next_u8())
        }
        assert!(early(true).is_err());
        assert_eq!(early(false), Ok(9));
        assert_eq!(WIPES.with(Cell::get), 5);
    }

    // Formatting a guard must not print the PRNG state it owns, and must not
    // be reduced to an empty string (the `cargo-mutants` replacement for the
    // `Debug` body). `Counting` has no `Debug` impl, so the guard's own impl
    // is the only thing that can format it.
    #[test]
    fn debug_does_not_print_prng_state() {
        let w = WipeOnDrop::<Counting>::new(&[0xA5]);
        assert_eq!(std::format!("{w:?}"), "WipeOnDrop(..)");
    }
}
