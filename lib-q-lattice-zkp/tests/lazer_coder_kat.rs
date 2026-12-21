//! BLNS presentation L4, third slice: LaZer's wire coder (`src/coder.c`) must encode and decode
//! exactly as LaZer does, and so must the two anon_cred formats built on it, the masked message
//! `t` and the blind signature `(tau, s1, s2)`.
//!
//! Oracle: `tests/vectors/lazer_coder_v0.txt`, printed by LaZer's unmodified C code at commit
//! 10eafeca (see the file header and `tests/lazer-ref/gen_coder_kat.sh`).

use lib_q_lattice_zkp::lazer::anon_cred::{
    BLINDSIG_LOG2O, BLINDSIG_S_POLYS, BLINDSIG_SIGMA, BLINDSIG_TAU_BYTES,
};
use lib_q_lattice_zkp::lazer::{
    BlindSignature, GaussianSignBits, LazerCoderError, LazerDecoder, LazerEncoder,
    anon_cred_public_params, decode_blind_signature, decode_masked_message, encode_blind_signature,
    encode_masked_message, mask_randomness, masked_commitment, message_polys,
};

const KAT: &str = include_str!("vectors/lazer_coder_v0.txt");
const GRANDOM_KAT: &str = include_str!("vectors/lazer_grandom_v0.txt");

fn unhex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0, "hex length");
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}

fn poly(f: &[&str]) -> [i64; 64] {
    assert_eq!(f.len(), 64, "a polynomial has 64 coefficients");
    core::array::from_fn(|k| f[k].parse().expect("coefficient"))
}

#[derive(Clone, Debug)]
enum Op {
    Bytes(Vec<u8>),
    U(i64, [i64; 64]),
    G(u32, [i64; 64]),
}

#[derive(Clone, Debug)]
enum DOp {
    Bytes(usize),
    U(i64),
    G(u32),
}

/// One LaZer decoder result line: `None` = rc 1 (refused), else the decoded value.
#[derive(Clone, Debug, PartialEq)]
enum Res {
    Bytes(Option<Vec<u8>>),
    Poly(Option<Vec<i64>>),
}

#[derive(Default, Debug)]
struct EncCase {
    name: String,
    ops: Vec<Op>,
    enc: Vec<u8>,
    res: Vec<Res>,
    dend: Option<usize>,
}

#[derive(Default, Debug)]
struct DecCase {
    name: String,
    input: Vec<u8>,
    ops: Vec<DOp>,
    res: Vec<Res>,
    /// `None`: skipped (an op failed); `Some(None)`: padding refused; `Some(Some(n))`: ok.
    dend: Option<Option<usize>>,
}

fn parse_res(f: &[&str]) -> Res {
    let ok = f[1] == "0";
    match f[0] {
        "rb" => Res::Bytes(ok.then(|| unhex(f[2]))),
        "ru" | "rg" => Res::Poly(ok.then(|| poly(&f[2..]).to_vec())),
        other => panic!("not a result line: {other}"),
    }
}

fn parse() -> (Vec<EncCase>, Vec<DecCase>) {
    let (mut encs, mut decs) = (Vec::<EncCase>::new(), Vec::<DecCase>::new());
    let mut in_dec = false;
    for line in KAT
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
    {
        let f: Vec<&str> = line.split_whitespace().collect();
        match f[0] {
            "case" => {
                in_dec = false;
                encs.push(EncCase {
                    name: f[1].into(),
                    ..Default::default()
                });
            }
            "dcase" => {
                in_dec = true;
                decs.push(DecCase {
                    name: f[1].into(),
                    input: unhex(f[2]),
                    ..Default::default()
                });
            }
            "bytes" => encs.last_mut().unwrap().ops.push(Op::Bytes(unhex(f[1]))),
            "u" => encs
                .last_mut()
                .unwrap()
                .ops
                .push(Op::U(f[1].parse().unwrap(), poly(&f[2..]))),
            "g" => encs
                .last_mut()
                .unwrap()
                .ops
                .push(Op::G(f[1].parse().unwrap(), poly(&f[2..]))),
            "enc" => encs.last_mut().unwrap().enc = unhex(f[1]),
            "dbytes" => decs
                .last_mut()
                .unwrap()
                .ops
                .push(DOp::Bytes(f[1].parse().unwrap())),
            "du" => decs
                .last_mut()
                .unwrap()
                .ops
                .push(DOp::U(f[1].parse().unwrap())),
            "dg" => decs
                .last_mut()
                .unwrap()
                .ops
                .push(DOp::G(f[1].parse().unwrap())),
            "rb" | "ru" | "rg" => {
                let r = parse_res(&f);
                if in_dec {
                    decs.last_mut().unwrap().res.push(r);
                } else {
                    encs.last_mut().unwrap().res.push(r);
                }
            }
            "dend" => {
                let v = match f[1] {
                    "skipped" => None,
                    "0" => Some(None),
                    "1" => Some(Some(f[2].parse().unwrap())),
                    o => panic!("dend {o}"),
                };
                if in_dec {
                    decs.last_mut().unwrap().dend = v;
                } else {
                    encs.last_mut().unwrap().dend = Some(v.flatten().expect("round trip ok"));
                }
            }
            other => panic!("unknown line kind {other}"),
        }
    }
    (encs, decs)
}

fn encode(ops: &[Op]) -> Vec<u8> {
    let mut e = LazerEncoder::new();
    for op in ops {
        match op {
            Op::Bytes(b) => e.bytes(b),
            Op::U(bnd, p) => e.urandom(p, *bnd),
            Op::G(l, p) => e.grandom(p, *l),
        }
        .expect("LaZer encoded this");
    }
    e.finish()
}

fn decode_one(d: &mut LazerDecoder<'_>, op: &DOp) -> Res {
    match op {
        DOp::Bytes(n) => {
            let mut b = vec![0u8; *n];
            Res::Bytes(d.bytes(&mut b).ok().map(|()| b))
        }
        DOp::U(bnd) => Res::Poly(d.urandom(*bnd).ok().map(|p| p.to_vec())),
        DOp::G(l) => Res::Poly(d.grandom(*l).ok().map(|p| p.to_vec())),
    }
}

fn shape(op: &Op) -> DOp {
    match op {
        Op::Bytes(b) => DOp::Bytes(b.len()),
        Op::U(bnd, _) => DOp::U(*bnd),
        Op::G(l, _) => DOp::G(*l),
    }
}

#[test]
fn vector_file_is_complete() {
    let (encs, decs) = parse();
    assert_eq!(encs.len(), 9, "encoding cases");
    assert_eq!(decs.len(), 8, "decoding cases");
    for c in &encs {
        assert!(!c.enc.is_empty(), "{}: enc", c.name);
        assert_eq!(c.res.len(), c.ops.len(), "{}: one result per op", c.name);
        assert_eq!(
            c.dend,
            Some(c.enc.len()),
            "{}: LaZer consumed all of it",
            c.name
        );
    }
}

#[test]
fn encodings_equal_lazer() {
    for c in parse().0 {
        assert_eq!(encode(&c.ops), c.enc, "{}", c.name);
    }
}

#[test]
fn round_trip_decodings_equal_lazer() {
    for c in parse().0 {
        let mut d = LazerDecoder::new(&c.enc);
        for (i, op) in c.ops.iter().enumerate() {
            assert_eq!(
                decode_one(&mut d, &shape(op)),
                c.res[i],
                "{} op {i}",
                c.name
            );
        }
        assert_eq!(d.finish().ok(), c.dend, "{}", c.name);
    }
}

#[test]
fn decoder_accepts_and_refuses_what_lazer_does() {
    for c in parse().1 {
        let mut d = LazerDecoder::new(&c.input);
        let mut failed = false;
        let mut res = c.res.iter();
        for op in &c.ops {
            if failed {
                break; // LaZer's harness, like python/lazer.py, stops at the first failure
            }
            let want = res.next().expect("a LaZer result per op until a failure");
            let got = decode_one(&mut d, op);
            assert_eq!(&got, want, "{}", c.name);
            failed = matches!(got, Res::Bytes(None) | Res::Poly(None));
        }
        match c.dend {
            None => assert!(
                failed,
                "{}: LaZer skipped dend only after a failure",
                c.name
            ),
            Some(None) => {
                assert!(!failed);
                assert_eq!(d.finish(), Err(LazerCoderError::BadPadding), "{}", c.name);
            }
            Some(Some(n)) => {
                assert!(!failed);
                assert_eq!(d.finish(), Ok(n), "{}", c.name);
            }
        }
    }
}

fn case(name: &str) -> EncCase {
    parse()
        .0
        .into_iter()
        .find(|c| c.name == name)
        .expect("case present")
}

/// `user_t.maskmsg` from its inputs to `tenc`: the seed and message of the first `maskmsg` block
/// of the slice-2 vector, through this crate's sampler and ring product, encode to exactly the
/// bytes LaZer's coder printed for LaZer's own `t`.
#[test]
fn masked_message_end_to_end_equals_lazer() {
    let c = case("maskmsg_t");
    let head = GRANDOM_KAT
        .lines()
        .find(|l| l.starts_with("maskmsg "))
        .expect("maskmsg block");
    let f: Vec<&str> = head.split_whitespace().collect();
    let seed: [u8; 32] = unhex(f[1]).try_into().unwrap();
    let msg: [u8; 64] = unhex(f[2]).try_into().unwrap();
    let l2bound: i64 = f[3].parse().unwrap();

    let pp = anon_cred_public_params().expect("public parameters");
    let mr = mask_randomness(&seed, l2bound, &mut GaussianSignBits::fresh()).expect("width 1");
    let t = masked_commitment(&pp, &mr.r, &message_polys(&msg));
    let want_t: Vec<[i64; 64]> = c
        .ops
        .iter()
        .map(|o| match o {
            Op::U(12289, p) => *p,
            other => panic!("maskmsg_t op {other:?}"),
        })
        .collect();
    assert_eq!(t, want_t, "t");

    let tenc = encode_masked_message(&t).expect("t in range");
    assert_eq!(tenc, c.enc);
    assert_eq!(tenc.len(), 8 * 64 * 14 / 8 + 1);

    // signer side: proof bytes after tenc are left alone
    let mut masked_msg = tenc.clone();
    masked_msg.extend_from_slice(b"proof bytes follow");
    let (t2, tlen) = decode_masked_message(&masked_msg).expect("decodes");
    assert_eq!((t2, tlen), (t, tenc.len()));
}

#[test]
fn blind_signature_equals_lazer() {
    assert_eq!(
        BLINDSIG_LOG2O as f64,
        (f64::from(BLINDSIG_SIGMA) / 1.55).log2().ceil(),
        "coder_t.enc_grandom's log2o for sigma 165"
    );
    let c = case("blindsig");
    let Op::Bytes(tau) = &c.ops[0] else {
        panic!("tau first")
    };
    let gs: Vec<[i64; 64]> = c.ops[1..]
        .iter()
        .map(|o| match o {
            Op::G(l, p) if *l == BLINDSIG_LOG2O => *p,
            other => panic!("blindsig op {other:?}"),
        })
        .collect();
    assert_eq!(gs.len(), 2 * BLINDSIG_S_POLYS);
    let sig = BlindSignature {
        tau: tau.as_slice().try_into().expect("64 bytes"),
        s1: gs[..BLINDSIG_S_POLYS].to_vec(),
        s2: gs[BLINDSIG_S_POLYS..].to_vec(),
    };
    assert_eq!(sig.tau.len(), BLINDSIG_TAU_BYTES);
    let enc = encode_blind_signature(&sig).expect("encodes");
    assert_eq!(enc, c.enc);
    assert_eq!(decode_blind_signature(&enc).expect("decodes"), sig);

    // LaZer's dec_end ignores trailing bytes, and so does the user's decoder.
    let mut longer = enc.clone();
    longer.push(0xFF);
    assert_eq!(decode_blind_signature(&longer).expect("decodes"), sig);
    // A cut-off signature is refused, not read past its end.
    assert_eq!(
        decode_blind_signature(&enc[..enc.len() - 1]),
        Err(LazerCoderError::Truncated)
    );
}
