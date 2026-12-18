#![cfg(feature = "acvp")]
use std::fs::File;
use std::io::BufReader;
use std::path::Path;

use serde::Deserialize;
use serde::de::DeserializeOwned;

#[derive(Deserialize)]
#[allow(non_snake_case, dead_code)]
struct Prompts<TG> {
    vsId: usize,
    algorithm: String,
    mode: String,
    revision: String,
    isSample: bool,
    testGroups: Vec<TG>,
}

#[derive(Deserialize)]
#[allow(non_snake_case, dead_code)]
struct Results<TG> {
    vsId: usize,
    algorithm: String,
    mode: String,
    revision: String,
    isSample: bool,
    testGroups: Vec<TG>,
}

#[derive(Deserialize)]
#[allow(non_snake_case, dead_code)]
struct KeyGenPrompt {
    tcId: usize,

    #[serde(with = "hex::serde")]
    seed: [u8; 32],
}

#[derive(Deserialize)]
#[allow(non_snake_case, dead_code)]
struct KeyGenPromptTestGroup {
    tgId: usize,
    testType: String,
    parameterSet: String,
    tests: Vec<KeyGenPrompt>,
}

#[derive(Deserialize)]
#[allow(non_snake_case, dead_code)]
struct KeyGenResult {
    tcId: usize,

    #[serde(with = "hex::serde")]
    pk: Vec<u8>,

    #[serde(with = "hex::serde")]
    sk: Vec<u8>,
}

#[derive(Deserialize)]
#[allow(non_snake_case, dead_code)]
struct ResultPromptTestGroup {
    tgId: usize,
    tests: Vec<KeyGenResult>,
}

#[test]
fn keygen() {
    let prompts: Prompts<KeyGenPromptTestGroup> = read("keygen", "prompt.json");
    assert!(prompts.algorithm == "ML-DSA");
    assert!(prompts.revision == "FIPS204");

    let results: Results<ResultPromptTestGroup> = read("keygen", "expectedResults.json");
    assert!(results.algorithm == "ML-DSA");
    assert!(results.revision == "FIPS204");

    for kat in prompts.testGroups {
        let parameter_set = kat.parameterSet;
        assert!(
            parameter_set == "ML-DSA-44"
                || parameter_set == "ML-DSA-65"
                || parameter_set == "ML-DSA-87"
        );
        eprintln!("{parameter_set}");

        for test in kat.tests {
            keygen_inner(test, &results, kat.tgId, &parameter_set);
        }
    }
}

#[inline(never)]
#[allow(non_snake_case)]
fn keygen_inner(
    test: KeyGenPrompt,
    results: &Results<ResultPromptTestGroup>,
    tgId: usize,
    parameter_set: &str,
) {
    use lib_q_ml_dsa::*;
    eprintln!("  {}", test.tcId);
    #[inline(never)]
    fn check<const VK_LEN: usize, const SK_LEN: usize>(
        keys: MLDSAKeyPair<VK_LEN, SK_LEN>,
        result: &KeyGenResult,
    ) {
        assert_eq!(result.pk, keys.verification_key.as_slice());
        assert_eq!(result.sk, keys.signing_key.as_slice());
    }

    let expected_result = results
        .testGroups
        .iter()
        .find(|tg| tg.tgId == tgId)
        .unwrap()
        .tests
        .iter()
        .find(|t| t.tcId == test.tcId)
        .unwrap();

    match parameter_set {
        "ML-DSA-44" => check(
            ml_dsa_44::generate_key_pair_from_seed(&Zeroizing::new(test.seed)),
            expected_result,
        ),

        "ML-DSA-65" => check(
            ml_dsa_65::generate_key_pair_from_seed(&Zeroizing::new(test.seed)),
            expected_result,
        ),

        "ML-DSA-87" => check(
            ml_dsa_87::generate_key_pair_from_seed(&Zeroizing::new(test.seed)),
            expected_result,
        ),
        _ => unimplemented!(),
    }
}

fn read<T: DeserializeOwned>(variant: &str, file: &str) -> T {
    let katfile_path = Path::new("tests")
        .join("kats")
        .join("acvp-1_1_0_36")
        .join(variant)
        .join(file);
    let katfile = File::open(katfile_path).expect("Could not open KAT file.");
    let reader = BufReader::new(katfile);

    serde_json::from_reader(reader).expect("Could not deserialize KAT file.")
}

// The ML-DSA AVX2 reduce defect FIXED: root cause was `AVX2Operations::reduce` (src/simd/avx2.rs) only
// Barrett-reducing 4 of the 32 `SIMD_UNITS_IN_RING_ELEMENT` (indices 0, 8, 16, 24) instead of
// all of them -- portable's `reduce` correctly iterates every unit. This left 28/32 units'
// coefficients un-reduced (valid representatives mod q, but not canonical), which is invisible
// to ordinary use (final serialization/other reduces launder it) except in `hardened`'s
// `merge_masked_ntt_products` (src/matrix.rs), which relies on `reduce` producing the *canonical*
// representative right before an infinity-norm rejection check -- a non-canonical representative
// there flips the accept/reject decision, producing a different (but still valid, per
// tests/avx2_independent_verify.rs) signature than portable+hardened/NIST. Fixed by making
// `AVX2Operations::reduce` iterate all `SIMD_UNITS_IN_RING_ELEMENT` units, matching portable.
#[test]
fn siggen() {
    let prompts: Prompts<SigGenPromptTestGroup> = read("siggen", "prompt.json");
    assert!(prompts.algorithm == "ML-DSA");
    assert!(prompts.revision == "FIPS204");

    let results: Results<ResultSigGenTestGroup> = read("siggen", "expectedResults.json");
    assert!(results.algorithm == "ML-DSA");
    assert!(results.revision == "FIPS204");

    for kat in prompts.testGroups {
        let parameter_set = kat.parameterSet;
        assert!(
            parameter_set == "ML-DSA-44"
                || parameter_set == "ML-DSA-65"
                || parameter_set == "ML-DSA-87"
        );
        eprintln!("{parameter_set}");

        for test in kat.tests {
            siggen_inner(test, &results, kat.tgId, &parameter_set);
        }
    }
}

#[inline(never)]
#[allow(non_snake_case)]
fn siggen_inner(
    test: SigGenTest,
    results: &Results<ResultSigGenTestGroup>,
    tgId: usize,
    parameter_set: &str,
) {
    use lib_q_ml_dsa::*;
    eprintln!("  {}", test.tcId);
    let expected_result = results
        .testGroups
        .iter()
        .find(|tg| tg.tgId == tgId)
        .unwrap()
        .tests
        .iter()
        .find(|t| t.tcId == test.tcId)
        .unwrap();

    let Randomness(rnd) = test.rnd.unwrap_or(Randomness([0u8; 32]));

    match parameter_set {
        "ML-DSA-44" => {
            let signature = ml_dsa_44::sign_internal(
                &MLDSASigningKey::new(test.sk.clone().try_into().unwrap()),
                &test.message,
                rnd,
            )
            .unwrap_or_else(|e| {
                panic!(
                    "Signing failed for tcId {}: {:?} (test vector may be invalid)",
                    test.tcId, e
                )
            });
            assert_eq!(signature.as_slice(), expected_result.signature);
        }

        "ML-DSA-65" => {
            let signature = ml_dsa_65::sign_internal(
                &MLDSASigningKey::new(test.sk.clone().try_into().unwrap()),
                &test.message,
                rnd,
            )
            .unwrap_or_else(|e| {
                panic!(
                    "Signing failed for tcId {}: {:?} (test vector may be invalid)",
                    test.tcId, e
                )
            });
            assert_eq!(signature.as_slice(), expected_result.signature);
        }

        "ML-DSA-87" => {
            let signature = ml_dsa_87::sign_internal(
                &MLDSASigningKey::new(test.sk.clone().try_into().unwrap()),
                &test.message,
                rnd,
            )
            .unwrap_or_else(|e| {
                panic!(
                    "Signing failed for tcId {}: {:?} (test vector may be invalid)",
                    test.tcId, e
                )
            });
            assert_eq!(signature.as_slice(), expected_result.signature);
        }
        _ => unimplemented!(),
    }
}

#[test]
fn sigver() {
    let prompts: Prompts<SigVerPromptTestGroup> = read("sigver", "prompt.json");
    assert!(prompts.algorithm == "ML-DSA");
    assert!(prompts.revision == "FIPS204");

    let results: Results<ResultSigVerTestGroup> = read("sigver", "expectedResults.json");
    assert!(results.algorithm == "ML-DSA");
    assert!(results.revision == "FIPS204");

    for kat in prompts.testGroups {
        let parameter_set = kat.parameterSet;
        assert!(
            parameter_set == "ML-DSA-44"
                || parameter_set == "ML-DSA-65"
                || parameter_set == "ML-DSA-87"
        );
        eprintln!("{parameter_set}");

        for test in kat.tests {
            sigver_inner(test, &results, kat.tgId, &kat.pk, &parameter_set);
        }
    }
}

#[inline(never)]
#[allow(non_snake_case)]
fn sigver_inner(
    test: SigVerTest,
    results: &Results<ResultSigVerTestGroup>,
    tgId: usize,
    pk: &[u8],
    parameter_set: &str,
) {
    use lib_q_ml_dsa::*;
    eprintln!("  {}", test.tcId);
    let expected_result = results
        .testGroups
        .iter()
        .find(|tg| tg.tgId == tgId)
        .unwrap()
        .tests
        .iter()
        .find(|t| t.tcId == test.tcId)
        .unwrap();

    // Every accepted vector is also checked for tamper rejection: flipping one signature byte,
    // and separately one message byte, must make verification fail.
    macro_rules! check {
        ($m:ident) => {{
            let vk = MLDSAVerificationKey::new(pk.to_owned().try_into().unwrap());
            let sig = MLDSASignature::new(test.signature.clone().try_into().unwrap());
            let valid = $m::verify_internal(&vk, &test.message, &sig);
            assert_eq!(
                valid.is_ok(),
                expected_result.testPassed,
                "tcId {}",
                test.tcId
            );
            if expected_result.testPassed {
                let mut bad_sig = test.signature.clone();
                let mid = bad_sig.len() / 2;
                bad_sig[mid] ^= 1;
                assert!(
                    $m::verify_internal(
                        &vk,
                        &test.message,
                        &MLDSASignature::new(bad_sig.try_into().unwrap()),
                    )
                    .is_err(),
                    "tampered signature accepted, tcId {}",
                    test.tcId
                );
                let mut bad_msg = test.message.clone();
                if bad_msg.is_empty() {
                    bad_msg.push(0);
                } else {
                    bad_msg[0] ^= 1;
                }
                assert!(
                    $m::verify_internal(&vk, &bad_msg, &sig).is_err(),
                    "tampered message accepted, tcId {}",
                    test.tcId
                );
            }
        }};
    }

    match parameter_set {
        "ML-DSA-44" => check!(ml_dsa_44),
        "ML-DSA-65" => check!(ml_dsa_65),
        "ML-DSA-87" => check!(ml_dsa_87),
        _ => unimplemented!(),
    }
}

#[derive(Deserialize)]
struct Randomness(#[serde(with = "hex::serde")] [u8; 32]);

#[derive(Deserialize)]
#[allow(non_snake_case, dead_code)]
struct SigGenPromptTestGroup {
    tgId: usize,
    testType: String,
    parameterSet: String,
    deterministic: bool,
    tests: Vec<SigGenTest>,
}

#[derive(Deserialize)]
#[allow(non_snake_case, dead_code)]
struct SigGenTest {
    tcId: usize,
    #[serde(with = "hex::serde")]
    sk: Vec<u8>,
    #[serde(with = "hex::serde")]
    message: Vec<u8>,
    #[serde(default)]
    rnd: Option<Randomness>,
}

#[derive(Deserialize)]
#[allow(non_snake_case, dead_code)]
struct SigGenResult {
    tcId: usize,
    #[serde(with = "hex::serde")]
    signature: Vec<u8>,
}

#[derive(Deserialize)]
#[allow(non_snake_case, dead_code)]
struct ResultSigGenTestGroup {
    tgId: usize,
    tests: Vec<SigGenResult>,
}

#[derive(Deserialize)]
#[allow(non_snake_case, dead_code)]
struct SigVerPromptTestGroup {
    tgId: usize,
    testType: String,
    parameterSet: String,
    #[serde(with = "hex::serde")]
    pk: Vec<u8>,
    tests: Vec<SigVerTest>,
}

#[derive(Deserialize)]
#[allow(non_snake_case, dead_code)]
struct SigVerTest {
    tcId: usize,
    #[serde(with = "hex::serde")]
    message: Vec<u8>,
    #[serde(with = "hex::serde")]
    signature: Vec<u8>,
}

#[derive(Deserialize)]
#[allow(non_snake_case, dead_code)]
struct ResultSigVerTestGroup {
    tgId: usize,
    tests: Vec<SigVerResult>,
}

#[derive(Deserialize)]
#[allow(non_snake_case, dead_code)]
struct SigVerResult {
    tcId: usize,
    testPassed: bool,
}
