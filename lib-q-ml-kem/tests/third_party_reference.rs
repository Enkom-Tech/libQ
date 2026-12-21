//! Cross-implementation check: libQ ML-KEM vs. the independent pure-Rust `fips203` crate.
//!
//! Complements the self-referential ACVP replay tests: here a second, separately written FIPS 203
//! implementation (not derived from libQ's RustCrypto-descended code) must produce byte-identical
//! output for the same inputs, for all three parameter sets:
//!
//! * `KeyGen_internal(d, z)` -> identical `ek` and `dk`;
//! * `Encaps_internal(ek, m)` -> identical ciphertext and shared secret;
//! * `Decaps(dk, c)` -> each implementation recovers the same shared secret from the other's
//!   ciphertext, and both agree on the implicit-rejection secret for a corrupted ciphertext.
//!
//! Scope: not PQClean / the NIST C reference (those need a C build).
// `fips203` is a `cfg(not(target_arch = "wasm32"))` dev-dependency, so the test is host-only.
#![cfg(all(feature = "deterministic", not(target_arch = "wasm32")))]

use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use hybrid_array::Array;
use lib_q_ml_kem::{
    Decapsulate, EncapsulateDeterministic, EncodedSizeUser, KemCore, MlKem512, MlKem768, MlKem1024,
};

fn pattern(mul: u8, add: u8) -> [u8; 32] {
    let mut s = [0u8; 32];
    for (i, b) in s.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(mul).wrapping_add(add);
    }
    s
}

fn inputs() -> Vec<([u8; 32], [u8; 32], [u8; 32])> {
    vec![
        ([0; 32], [0; 32], [0; 32]),
        ([0xFF; 32], [0xFF; 32], [0xFF; 32]),
        (pattern(7, 3), pattern(11, 5), pattern(13, 17)),
        (pattern(1, 0), pattern(3, 9), pattern(5, 200)),
    ]
}

macro_rules! third_party_kem_test {
    ($name:ident, $lq:ty, $fips:ident) => {
        #[test]
        fn $name() {
            for (d, z, m) in inputs() {
                let (lq_dk, lq_ek) = <$lq>::generate_deterministic(
                    &Array::try_from(d.as_slice()).unwrap(),
                    &Array::try_from(z.as_slice()).unwrap(),
                );
                let (fips_ek, fips_dk) = fips203::$fips::KG::keygen_from_seed(d, z);

                let lq_ek_bytes = lq_ek.as_bytes();
                let lq_dk_bytes = lq_dk.as_bytes();
                let fips_ek_bytes = fips_ek.clone().into_bytes();
                let fips_dk_bytes = fips_dk.clone().into_bytes();
                assert_eq!(
                    lq_ek_bytes.as_slice(),
                    fips_ek_bytes.as_slice(),
                    "ek differs"
                );
                assert_eq!(
                    lq_dk_bytes.as_slice(),
                    fips_dk_bytes.as_slice(),
                    "dk differs"
                );

                let (lq_ct, lq_ss) = lq_ek
                    .encapsulate_deterministic(&Array::try_from(m.as_slice()).unwrap())
                    .expect("libQ encaps");
                let (fips_ss, fips_ct) = fips_ek.encaps_from_seed(&m);
                assert_eq!(
                    lq_ct.as_slice(),
                    fips_ct.clone().into_bytes().as_slice(),
                    "ct differs"
                );
                assert_eq!(
                    lq_ss.as_slice(),
                    fips_ss.clone().into_bytes().as_slice(),
                    "encaps shared secret differs"
                );

                // Cross-decapsulate.
                let lq_dec = lq_dk.decapsulate(&lq_ct).expect("libQ decaps");
                let fips_dec = fips_dk.try_decaps(&fips_ct).expect("fips203 decaps");
                assert_eq!(lq_dec.as_slice(), fips_ss.clone().into_bytes().as_slice());
                assert_eq!(fips_dec.into_bytes().as_slice(), lq_ss.as_slice());

                // Implicit rejection on a corrupted ciphertext must agree too.
                let mut bad = fips_ct.into_bytes();
                bad[0] ^= 1;
                let fips_bad_ct = fips203::$fips::CipherText::try_from_bytes(bad).unwrap();
                let mut lq_bad = lq_ct.clone();
                lq_bad[0] ^= 1;
                let lq_rej = lq_dk.decapsulate(&lq_bad).expect("libQ implicit rejection");
                let fips_rej = fips_dk.try_decaps(&fips_bad_ct).expect("fips203 rejection");
                assert_eq!(
                    lq_rej.as_slice(),
                    fips_rej.into_bytes().as_slice(),
                    "implicit-rejection secret differs"
                );
                assert_ne!(
                    lq_rej.as_slice(),
                    lq_ss.as_slice(),
                    "tampered ct was not rejected"
                );
            }
        }
    };
}

third_party_kem_test!(ml_kem_512_matches_fips203, MlKem512, ml_kem_512);
third_party_kem_test!(ml_kem_768_matches_fips203, MlKem768, ml_kem_768);
third_party_kem_test!(ml_kem_1024_matches_fips203, MlKem1024, ml_kem_1024);
