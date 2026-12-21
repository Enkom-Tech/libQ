//! Known-answer test for `keygen_inner` through its only public caller,
//! `KeyPairGenerator::keygen`.
//!
//! `keygen_inner` derives everything from the 32-byte seed it pulls from the
//! supplied RNG, so a fixed-seed RNG makes the key pair deterministic. The
//! digest below pins that output: a `keygen_inner` that returns without
//! generating (the `cargo-mutants` replacement) leaves both destination
//! buffers zeroed, which fails the header assertions and the digest.
//!
//! The seed stream is SHAKE256 over a fixed label; `keygen` consumes exactly
//! 32 bytes of it.

use fn_dsa_comm::shake::{SHA3_256, SHAKE256};
use fn_dsa_comm::{Infallible, TryCryptoRng, TryRng};
use fn_dsa_kgen::{
    FN_DSA_LOGN_512, KeyPairGenerator, KeyPairGeneratorStandard, sign_key_size, vrfy_key_size,
};

struct FixedRng(SHAKE256);

impl FixedRng {
    fn new(seed: &[u8]) -> Self {
        let mut sh = SHAKE256::new();
        sh.inject(seed);
        sh.flip();
        Self(sh)
    }
}

impl TryRng for FixedRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut buf = [0u8; 4];
        self.0.extract(&mut buf);
        Ok(u32::from_le_bytes(buf))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut buf = [0u8; 8];
        self.0.extract(&mut buf);
        Ok(u64::from_le_bytes(buf))
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        self.0.extract(dest);
        Ok(())
    }
}

impl TryCryptoRng for FixedRng {}

#[test]
fn keygen_fixed_seed_matches_known_answer() {
    let mut rng = FixedRng::new(b"lib-q fn-dsa keygen KAT");
    let mut sign_key = [0u8; sign_key_size(FN_DSA_LOGN_512)];
    let mut vrfy_key = [0u8; vrfy_key_size(FN_DSA_LOGN_512)];
    let mut kg = KeyPairGeneratorStandard::default();
    kg.keygen(FN_DSA_LOGN_512, &mut rng, &mut sign_key, &mut vrfy_key);

    // Encoded headers written by keygen_inner after the polynomials.
    assert_eq!(sign_key[0], (0x50 + FN_DSA_LOGN_512) as u8);
    assert_eq!(vrfy_key[0], FN_DSA_LOGN_512 as u8);

    let mut h = SHA3_256::new();
    h.update(&sign_key);
    h.update(&vrfy_key);
    let got = hex::encode(h.digest());
    // The `shake256x4` feature switches keygen's internal PRNG, so it
    // produces a different (equally pinned) key pair.
    #[cfg(not(feature = "shake256x4"))]
    let expected = "ba40bb317830ec53d75024f77d27b7da5f88d4fc11b60a73148d6cf1f25828cb";
    #[cfg(feature = "shake256x4")]
    let expected = "48db98f6c6a8a894a02c6c666ec2b768f978cf993ff7cabb195dedd92dd3622f";
    assert_eq!(got, expected, "keygen output for the fixed seed changed");
}
