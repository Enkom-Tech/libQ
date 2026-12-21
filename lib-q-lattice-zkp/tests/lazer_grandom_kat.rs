//! BLNS presentation L4, second slice: LaZer's discrete-Gaussian sampler (`log2o < 24`) and the
//! user's masked message `t = AR*r + AM*m` must equal LaZer's own output byte for byte.
//!
//! Oracle: `tests/vectors/lazer_grandom_v0.txt`, printed by LaZer's unmodified C code at commit
//! 10eafeca linked with Intel HEXL (see the file header and `tests/lazer-ref/gen_grandom_kat.sh`).
//! Every block in it is one fresh LaZer process, so each block here starts from
//! `GaussianSignBits::fresh()` and threads that one value through the block's rows in order.

use lib_q_lattice_zkp::lazer::grandom::{grandom_i32, l2sqr};
use lib_q_lattice_zkp::lazer::{
    GaussianSignBits, anon_cred_public_params, mask_randomness, masked_commitment, message_polys,
};

const KAT: &str = include_str!("vectors/lazer_grandom_v0.txt");

fn unhex<const N: usize>(s: &str) -> [u8; N] {
    assert_eq!(s.len(), 2 * N, "hex length");
    let mut out = [0u8; N];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex");
    }
    out
}

fn nums<T: std::str::FromStr>(f: std::str::SplitWhitespace<'_>) -> Vec<T>
where
    T::Err: std::fmt::Debug,
{
    f.map(|x| x.parse().expect("number")).collect()
}

struct WidthRow {
    log2o: u32,
    dom: u32,
    want: Vec<i32>,
}

struct Widths {
    seed: [u8; 32],
    rows: Vec<WidthRow>,
}

#[derive(Default)]
struct MaskMsg {
    seed: [u8; 32],
    msg: Vec<u8>,
    l2bound: i64,
    rdom: u32,
    rl2sqr: i64,
    r: Vec<Vec<i64>>,
    m: Vec<Vec<i64>>,
    t: Vec<Vec<i64>>,
}

enum Block {
    Widths(Widths),
    MaskMsg(MaskMsg),
}

fn parse() -> Vec<Block> {
    let mut blocks = Vec::new();
    for line in KAT.lines().filter(|l| !l.starts_with('#') && !l.is_empty()) {
        let mut f = line.split_whitespace();
        let tag = f.next().expect("tag");
        match (tag, blocks.last_mut()) {
            ("widths", _) => blocks.push(Block::Widths(Widths {
                seed: unhex(f.next().expect("seed")),
                rows: Vec::new(),
            })),
            ("maskmsg", _) => {
                let seed = unhex(f.next().expect("seed"));
                let msg = unhex::<64>(f.next().expect("msg")).to_vec();
                let l2bound = f.next().expect("bound").parse().expect("bound");
                blocks.push(Block::MaskMsg(MaskMsg {
                    seed,
                    msg,
                    l2bound,
                    ..MaskMsg::default()
                }));
            }
            ("g", Some(Block::Widths(w))) => {
                let v: Vec<i64> = nums(f);
                let want: Vec<i32> = v[3..]
                    .iter()
                    .map(|&c| i32::try_from(c).expect("i32"))
                    .collect();
                assert_eq!(want.len(), v[1] as usize, "nelems");
                w.rows.push(WidthRow {
                    log2o: u32::try_from(v[0]).expect("log2o"),
                    dom: u32::try_from(v[2]).expect("dom"),
                    want,
                });
            }
            ("rdom", Some(Block::MaskMsg(m))) => {
                m.rdom = f.next().expect("rdom").parse().expect("rdom")
            }
            ("rl2sqr", Some(Block::MaskMsg(m))) => {
                m.rl2sqr = f.next().expect("rl2sqr").parse().expect("rl2sqr")
            }
            (vec @ ("r" | "m" | "t"), Some(Block::MaskMsg(m))) => {
                let row: Vec<i64> = nums(f);
                let i = row[0] as usize;
                let coeffs = row[1..].to_vec();
                assert_eq!(coeffs.len(), 64, "{vec} {i}");
                let target = match vec {
                    "r" => &mut m.r,
                    "m" => &mut m.m,
                    _ => &mut m.t,
                };
                assert_eq!(target.len(), i, "{vec} rows in order");
                target.push(coeffs);
            }
            (other, _) => panic!("unexpected line tag {other:?}"),
        }
    }
    blocks
}

fn widths_blocks() -> Vec<Widths> {
    parse()
        .into_iter()
        .filter_map(|b| match b {
            Block::Widths(w) => Some(w),
            Block::MaskMsg(_) => None,
        })
        .collect()
}

fn maskmsg_blocks() -> Vec<MaskMsg> {
    parse()
        .into_iter()
        .filter_map(|b| match b {
            Block::MaskMsg(m) => Some(m),
            Block::Widths(_) => None,
        })
        .collect()
}

#[test]
fn gaussian_rows_equal_lazer() {
    let blocks = widths_blocks();
    assert_eq!(blocks.len(), 1);
    let mut rows = 0;
    for w in &blocks {
        let mut signs = GaussianSignBits::fresh();
        for row in &w.rows {
            let mut got = vec![0i32; row.want.len()];
            grandom_i32(&mut got, row.log2o, &w.seed, u64::from(row.dom), &mut signs)
                .expect("width below 24");
            assert_eq!(got, row.want, "log2o {} dom {}", row.log2o, row.dom);
            rows += 1;
        }
    }
    // Widths 0..=23 incl. odd vector lengths and dom = 2^32 - 1.
    assert_eq!(rows, 14);
}

/// The static sign-bit buffer is real: sampling each row from a fresh state does NOT
/// reproduce LaZer, so a port that dropped the carried state would fail the test above.
#[test]
fn sign_state_carries_across_rows() {
    let w = &widths_blocks()[0];
    let differs = w.rows.iter().skip(1).any(|row| {
        let mut got = vec![0i32; row.want.len()];
        grandom_i32(
            &mut got,
            row.log2o,
            &w.seed,
            u64::from(row.dom),
            &mut GaussianSignBits::fresh(),
        )
        .expect("width below 24");
        got != row.want
    });
    assert!(differs);
}

#[test]
fn masked_message_equals_lazer() {
    let pp = anon_cred_public_params().expect("public parameters");
    let blocks = maskmsg_blocks();
    assert_eq!(blocks.len(), 3);
    for b in &blocks {
        let mut signs = GaussianSignBits::fresh();
        let mr = mask_randomness(&b.seed, b.l2bound, &mut signs).expect("width 1");
        assert_eq!(mr.dom, b.rdom, "resample count");
        assert_eq!(l2sqr(&mr.r), b.rl2sqr);
        assert!(b.rl2sqr <= b.l2bound);
        let r: Vec<Vec<i64>> =
            mr.r.iter()
                .map(|p| p.iter().map(|&c| i64::from(c)).collect())
                .collect();
        assert_eq!(r, b.r, "r");

        let msg: [u8; 64] = b.msg.clone().try_into().expect("64 bytes");
        let m = message_polys(&msg);
        let m_rows: Vec<Vec<i64>> = m.iter().map(|p| p.to_vec()).collect();
        assert_eq!(m_rows, b.m, "m");

        let t = masked_commitment(&pp, &mr.r, &m);
        let t_rows: Vec<Vec<i64>> = t.iter().map(|p| p.to_vec()).collect();
        assert_eq!(t_rows, b.t, "t");
    }
    // The vectors cover: the anon_cred bound with no resample, a resample that ends exactly AT
    // the bound (l2sqr == l2bound is accepted), and six resamples.
    let doms: Vec<u32> = blocks.iter().map(|b| b.rdom).collect();
    assert_eq!(doms, [0, 1, 6]);
    assert_eq!(blocks[1].rl2sqr, blocks[1].l2bound);
    assert_eq!(blocks[0].l2bound, 109 * 109);
}
