//! TSMH-1 known-answer tests.
//!
//! Provenance: every `tag` below was produced by `reference/tsmh1_ref.py`, an independent
//! pure-Python implementation written from the specification (not ported from this crate), whose
//! own Keccak-p[1600, 12] is checked against the RFC 9861 TurboSHAKE256 vector before it prints
//! anything. Regenerate with `python3 reference/tsmh1_ref.py --rust`. These vectors are therefore
//! a cross-check between two implementations of TSMH-1; TSMH-1 has no external conformance
//! vectors because it is defined in this repository.
//!
//! The same table is checked on every target the tests run on (x86_64, aarch64, wasm32), so a
//! result that depended on the platform would fail here.

use lib_q_pwhash::{Params, derive_with_secret};

struct Kat {
    name: &'static str,
    password: &'static str,
    salt: &'static str,
    secret: &'static str,
    context: &'static str,
    m_kib: u32,
    t: u32,
    p: u32,
    tag: &'static str,
}

const KATS: &[Kat] = &[
    Kat {
        name: "min_memory",
        password: "70617373776F7264",
        salt: "736F6D6573616C74736F6D6573616C74",
        secret: "",
        context: "6B6174",
        m_kib: 8,
        t: 1,
        p: 1,
        tag: "1FA0A24E1FCE4C0F2B2886AADFD7FEE11B2A330B5EC7FC3B1751E6FB83454931",
    },
    Kat {
        name: "rfc9106_shape",
        password: "0101010101010101010101010101010101010101010101010101010101010101",
        salt: "02020202020202020202020202020202",
        secret: "0303030303030303",
        context: "040404040404040404040404",
        m_kib: 32,
        t: 3,
        p: 4,
        tag: "FE27C9E5CA787B6D2E1ED119492B5B41C079F8FFFD8C8C30723B90105A03D88D",
    },
    Kat {
        name: "data_dependent_two_passes",
        password: "636F727265637420686F727365206261747465727920737461706C65",
        salt: "A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5",
        secret: "",
        context: "6B61742E74776F2D70617373",
        m_kib: 64,
        t: 2,
        p: 1,
        tag: "B0E3E12655B85C16D41CC1740AEBFF4C2157DB3B600B7FAA82069825973F3D76",
    },
    Kat {
        name: "memory_rounded_down",
        password: "7077",
        salt: "00000000000000000000000000000000",
        secret: "11111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111",
        context: "6B61742E726F756E64",
        m_kib: 37,
        t: 2,
        p: 2,
        tag: "7A47C35F91FD05B44CCE282D2DB79C9C118CB4B46C1E33D6FC16DE5D294ABC5031DC20D1DFF41B2E966DD38983E901C9",
    },
    Kat {
        name: "long_password_64_byte_tag",
        password: "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F202122232425262728292A2B2C2D2E2F303132333435363738393A3B3C3D3E3F404142434445464748494A4B4C4D4E4F505152535455565758595A5B5C5D5E5F606162636465666768696A6B6C6D6E6F707172737475767778797A7B7C7D7E7F808182838485868788898A8B8C8D8E8F909192939495969798999A9B9C9D9E9FA0A1A2A3A4A5A6A7A8A9AAABACADAEAFB0B1B2B3B4B5B6B7B8B9BABBBCBDBEBFC0C1C2C3C4C5C6C7",
        salt: "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F202122232425262728292A2B2C2D2E2F303132333435363738393A3B3C3D3E3F",
        secret: "",
        context: "6B61742E6C6F6E67",
        m_kib: 16,
        t: 1,
        p: 1,
        tag: "CC01D775E279B02CB8592FD477B88603C763348C8C4930542D298759A2BCB3982709549F701DCB120C90A00D94D7AF61F871A4E56FFD5F3CE6C15452F2A7E0D6",
    },
    Kat {
        name: "empty_password",
        password: "",
        salt: "5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A",
        secret: "",
        context: "6B61742E656D707479",
        m_kib: 24,
        t: 1,
        p: 3,
        tag: "7F81417DC88F2CBC551BBDC8E54D1840",
    },
    Kat {
        name: "two_address_blocks",
        password: "6164647265737320636F756E746572",
        salt: "3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C",
        secret: "",
        context: "6B61742E61646472",
        m_kib: 1024,
        t: 1,
        p: 1,
        tag: "8C99E247A8B4462B9ABEBB5C33E0C451FC9572BF76EF3176FC254A5CDB699209",
    },
];

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).expect("KAT hex")
}

#[test]
fn tsmh1_known_answers_match_the_independent_reference() {
    assert_eq!(KATS.len(), 7, "the KAT table lost or gained a row");
    for kat in KATS {
        let params = Params::new(kat.m_kib, kat.t, kat.p).expect("KAT params are in range");
        let expected = unhex(kat.tag);
        let mut out = vec![0u8; expected.len()];
        derive_with_secret(
            &params,
            &unhex(kat.password),
            &unhex(kat.salt),
            &unhex(kat.secret),
            &unhex(kat.context),
            &mut out,
        )
        .unwrap_or_else(|e| panic!("{}: derive failed: {e}", kat.name));
        assert_eq!(
            hex::encode_upper(&out),
            kat.tag,
            "KAT {} mismatch",
            kat.name
        );
    }
}
