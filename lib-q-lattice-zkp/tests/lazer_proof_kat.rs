//! BLNS presentation L4, fourth slice: LaZer's LNP22 proof box must decode and re-encode byte for
//! byte.
//!
//! Oracle: `tests/vectors/lazer_p1_proof_v0.txt`, printed by LaZer's unmodified C code at commit
//! 10eafeca (see the file header and `tests/lazer-ref/gen_p1_proof_kat.sh`). This pins the field
//! order, the compressed `tA1` width, the sparse `hint` code and all four `grandom` widths. It
//! does not verify the proof; the algebra is not ported.

use lib_q_lattice_zkp::lazer::{LnpProof, P1_PROOF_PARAMS, P2_PROOF_PARAMS};

const KAT: &str = include_str!("vectors/lazer_p1_proof_v0.txt");

fn unhex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0, "hex length");
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}

fn field<'a>(lines: &'a [&'a str], name: &str) -> &'a str {
    lines
        .iter()
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(' '))
        .unwrap_or_else(|| panic!("missing {name}"))
}

#[test]
fn p1_proof_decodes_and_reencodes_exactly() {
    let lines: Vec<&str> = KAT.lines().filter(|l| !l.starts_with('#')).collect();
    assert_eq!(field(&lines, "params"), "p1");
    let len: usize = field(&lines, "len").parse().expect("len");
    let bytes = unhex(field(&lines, "proof"));
    assert_eq!(bytes.len(), len);

    let (proof, consumed) = LnpProof::decode(&bytes, &P1_PROOF_PARAMS).expect("decode");
    assert_eq!(consumed, len, "proof length");

    assert_eq!(proof.tb.len(), P1_PROOF_PARAMS.tb_len);
    assert_eq!(proof.h.len(), P1_PROOF_PARAMS.h_len);
    assert_eq!(proof.ta1.len(), P1_PROOF_PARAMS.kmsis);
    assert_eq!(proof.hint.len(), P1_PROOF_PARAMS.kmsis);
    assert_eq!(proof.z1.len(), P1_PROOF_PARAMS.z1_len);
    assert_eq!(proof.z21.len(), P1_PROOF_PARAMS.z21_len);
    assert_eq!(proof.z3.len(), P1_PROOF_PARAMS.z3_len);
    assert_eq!(proof.z4.len(), P1_PROOF_PARAMS.z4_len);

    let reencoded = proof.encode(&P1_PROOF_PARAMS).expect("encode");
    assert_eq!(reencoded, bytes);
}

#[test]
fn p2_parameter_set_is_the_wide_one() {
    // The p2 proof's z4 uses log2stdev4 = 29, the width whose LaZer sampler is defective. The
    // decoder is width-agnostic; this asserts the constants match `anon_cred_params.h`.
    assert_eq!(P2_PROOF_PARAMS.log2stdev4, 29);
    assert_eq!(P2_PROOF_PARAMS.log2q, 51);
    assert_eq!(P2_PROOF_PARAMS.kmsis, 20);
    assert_eq!(P2_PROOF_PARAMS.z1_len, 50);
    assert_eq!(P2_PROOF_PARAMS.z21_len, 44);
    assert_eq!(P2_PROOF_PARAMS.ta1_bound().unwrap(), 1i64 << 36);
    assert_eq!(P2_PROOF_PARAMS.ta1_mbits().unwrap(), 36);
}

#[test]
fn trailing_bytes_are_ignored_as_in_lazer() {
    let lines: Vec<&str> = KAT.lines().filter(|l| !l.starts_with('#')).collect();
    let len: usize = field(&lines, "len").parse().expect("len");
    let mut bytes = unhex(field(&lines, "proof"));
    bytes.extend_from_slice(&[0xFF, 0xEE]);
    let (_, consumed) = LnpProof::decode(&bytes, &P1_PROOF_PARAMS).expect("decode");
    assert_eq!(consumed, len);
}
