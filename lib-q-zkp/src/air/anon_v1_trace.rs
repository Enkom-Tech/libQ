//! Trace generation and the hiding prover/verifier of the `libq.anon.v1` engine
//! ([`crate::air::anon_v1_engine`]).
#![cfg_attr(not(feature = "anon"), allow(dead_code))]

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;

use lib_q_poseidon::poseidon2_baby_bear::WIDTH;
use lib_q_stark_baby_bear::BabyBear;
use lib_q_stark_field::{Field, PrimeCharacteristicRing, PrimeField32};
use lib_q_stark_matrix::dense::RowMajorMatrix;
use zeroize::Zeroize;

use crate::air::anon_hash_v1::{
    ATTR_CELLS_V1, CTX_CELLS_V1, ISSUER_CELLS_V1, PERMS_PER_HASH, T_CELLS_V1, dom_v1, hash_v1_perms,
};
use crate::air::anon_v1_engine::{
    Hk, MIN_HIDING_ROWS, RING, Src, V1Air, V1Kind, cols, num_perms, trace_height,
};
use crate::air::narrow_credential_baby_bear::RANGE_BITS;
use crate::air::poseidon2_rows_baby_bear::{ROWS_PER_PERM, perm_states};
use crate::air::wide_merkle_path_baby_bear::WideDigestBb;
use crate::air::wide_sponge_baby_bear::WIDE_DIGEST_ELEMS;
use crate::stark_baby_bear::ZkBbConfig;

// ============================= trace generation =============================

/// Why a trace or proof could not be produced.
#[derive(Debug)]
pub enum V1Error {
    /// Empty or inconsistent Merkle path (or a path for a path-less kind).
    BadPath,
    /// The trace has fewer rows than the hiding floor [`MIN_HIDING_ROWS`].
    TraceTooShort,
    /// A public predicate bound is `>= 2^29`.
    InvalidBounds,
    /// An attribute does not satisfy the public predicate.
    PredicateFalse,
    /// The token budget `k` is `0` or above `2^16`.
    InvalidBudget,
    /// The token counter is `>= k`.
    CounterOutOfRange,
    /// The STARK prover failed.
    Prover(lib_q_stark::ProverError),
}

/// Witness cells shared by all kinds (unused fields stay zero / empty).
#[derive(Clone)]
pub struct V1Witness {
    /// Holder secret.
    pub t: [BabyBear; T_CELLS_V1],
    /// Attributes.
    pub attrs: [BabyBear; ATTR_CELLS_V1],
    /// Token counter.
    pub ctr: u32,
    /// Direction bits, leaf to root.
    pub path_bits: Vec<bool>,
    /// Siblings, leaf to root.
    pub siblings: Vec<WideDigestBb>,
}

/// Overwrite secret field cells and keep the compiler from eliding the stores (the field types
/// have no `Zeroize`).
pub(crate) fn scrub_cells<T: Copy + Default>(cells: &mut [T]) {
    for c in cells.iter_mut() {
        *c = T::default();
    }
    core::hint::black_box(cells);
}

impl Drop for V1Witness {
    fn drop(&mut self) {
        scrub_cells(&mut self.t);
        scrub_cells(&mut self.attrs);
        self.ctr.zeroize();
        for s in &mut self.siblings {
            scrub_cells(s);
        }
        self.path_bits.zeroize();
    }
}

impl core::fmt::Debug for V1Witness {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("V1Witness(<redacted>)")
    }
}

struct Vals<'a> {
    w: &'a V1Witness,
    issuer: &'a [BabyBear; ISSUER_CELLS_V1],
    ctx: &'a [BabyBear; CTX_CELLS_V1],
    r: WideDigestBb,
    sib: WideDigestBb,
    dir: bool,
}

fn src_val(s: Src, idx: usize, v: &Vals<'_>) -> BabyBear {
    match s {
        Src::Dom(d) => dom_v1(d)[idx],
        Src::Issuer(i) => v.issuer[i],
        Src::T(i) => v.w.t[i],
        Src::Attr(i) => v.w.attrs[i],
        Src::Ctx(i) => v.ctx[i],
        Src::Ctr => BabyBear::new(v.w.ctr),
        Src::R(i) => v.r[i],
        Src::Left(i) => {
            if v.dir {
                v.sib[i]
            } else {
                v.r[i]
            }
        }
        Src::Right(i) => {
            if v.dir {
                v.r[i]
            } else {
                v.sib[i]
            }
        }
    }
}

struct Spec {
    stage: usize,
    input: [BabyBear; WIDTH],
    r: WideDigestBb,
    sib: WideDigestBb,
    dir: bool,
    rem: BabyBear,
}

/// Generate the trace. `dvals` are the canonical values of the range deltas (length
/// `kind.deltas()`). Returns `(trace, pinned output digest, root)`.
pub fn generate_trace(
    kind: V1Kind,
    w: &V1Witness,
    issuer: &[BabyBear; ISSUER_CELLS_V1],
    ctx: &[BabyBear; CTX_CELLS_V1],
    dvals: &[u32],
) -> Result<(RowMajorMatrix<BabyBear>, WideDigestBb, Option<WideDigestBb>), V1Error> {
    assert_eq!(dvals.len(), kind.deltas(), "delta count");
    let depth = w.path_bits.len();
    let nodes = kind.has_nodes();
    if (nodes && depth == 0) || depth != w.siblings.len() || (!nodes && depth != 0) {
        return Err(V1Error::BadPath);
    }
    let c = cols(kind);
    let (zero, one) = (BabyBear::ZERO, BabyBear::ONE);
    let zero_d = [zero; WIDE_DIGEST_ELEMS];
    let (sib0, dir0) = if nodes {
        (w.siblings[0], w.path_bits[0])
    } else {
        (zero_d, false)
    };
    let rem0 = BabyBear::new(depth.saturating_sub(1) as u32);
    let mut v = Vals {
        w,
        issuer,
        ctx,
        r: zero_d,
        sib: sib0,
        dir: dir0,
    };
    let mut specs: Vec<Spec> = Vec::new();
    let mut run = |h: Hk, v: &Vals<'_>, stage0: usize, rem: BabyBear| -> WideDigestBb {
        let input: Vec<BabyBear> = h
            .inputs()
            .iter()
            .enumerate()
            .map(|(i, s)| src_val(*s, i, v))
            .collect();
        let (perms, dig) = hash_v1_perms(h.role(), &input);
        for (p, st) in perms.iter().enumerate() {
            specs.push(Spec {
                stage: stage0 + p,
                input: *st,
                r: v.r,
                sib: v.sib,
                dir: v.dir,
                rem,
            });
        }
        dig
    };
    let mut out = zero_d;
    let mut stage0 = 0;
    for &h in kind.steps() {
        let dig = run(h, &v, stage0, rem0);
        out = dig;
        if h.captures() {
            v.r = dig;
        }
        stage0 += PERMS_PER_HASH;
    }
    let mut root = None;
    if nodes {
        for lvl in 0..depth {
            v.sib = w.siblings[lvl];
            v.dir = w.path_bits[lvl];
            let rem = BabyBear::new((depth - 1 - lvl) as u32);
            v.r = run(Hk::Node, &v, stage0, rem);
        }
        root = Some(v.r);
    }
    let height = trace_height(kind, depth);
    let pad_rem = if nodes { -one } else { zero };
    let (last_sib, last_dir) = if nodes {
        (w.siblings[depth - 1], w.path_bits[depth - 1])
    } else {
        (zero_d, false)
    };
    for _ in num_perms(kind, depth)..height.div_ceil(ROWS_PER_PERM) {
        specs.push(Spec {
            stage: c.ns - 1,
            input: [zero; WIDTH],
            r: v.r,
            sib: last_sib,
            dir: last_dir,
            rem: pad_rem,
        });
    }

    let mut cells: Vec<BabyBear> = Vec::with_capacity(height * c.width);
    let mut acc = vec![0u32; kind.deltas()];
    let mut row_idx = 0usize;
    'outer: for spec in &specs {
        for (p, state) in perm_states(spec.input).iter().enumerate() {
            if row_idx == height {
                break 'outer;
            }
            let mut row = vec![zero; c.width];
            row[..WIDTH].copy_from_slice(state);
            row[RING + p] = one;
            row[c.stage + spec.stage] = one;
            row[c.t..c.t + T_CELLS_V1].copy_from_slice(&w.t);
            row[c.attr..c.attr + ATTR_CELLS_V1].copy_from_slice(&w.attrs);
            row[c.ctr] = BabyBear::new(w.ctr);
            row[c.r..c.r + WIDE_DIGEST_ELEMS].copy_from_slice(&spec.r);
            row[c.sib..c.sib + WIDE_DIGEST_ELEMS].copy_from_slice(&spec.sib);
            row[c.dir] = if spec.dir { one } else { zero };
            row[c.rem] = spec.rem;
            if spec.rem == zero {
                row[c.isz] = one;
            } else {
                row[c.inv] = spec.rem.inverse();
            }
            for j in 0..dvals.len() {
                if row_idx < RANGE_BITS {
                    let bit = (dvals[j] >> (RANGE_BITS - 1 - row_idx)) & 1;
                    acc[j] = 2 * acc[j] + bit;
                    row[c.bit + j] = BabyBear::new(bit);
                }
                row[c.acc + j] = BabyBear::new(acc[j]);
            }
            cells.extend_from_slice(&row);
            row_idx += 1;
        }
    }
    debug_assert_eq!(cells.len(), height * c.width);
    Ok((RowMajorMatrix::new(cells, c.width), out, root))
}

/// Canonical value of a range delta, or `None` if it is not `< 2^29`.
pub fn delta_value(d: BabyBear) -> Option<u32> {
    let v = d.as_canonical_u32();
    (v < (1u32 << RANGE_BITS)).then_some(v)
}

/// Deltas `a0 - lo0, hi0 - a0, a1 - lo1, hi1 - a1` as canonical `< 2^29` integers.
pub fn predicate_dvals(
    attrs: &[BabyBear; ATTR_CELLS_V1],
    b: &crate::air::narrow_credential_baby_bear::CredentialBounds,
) -> Result<[u32; 4], V1Error> {
    if !b.is_valid() {
        return Err(V1Error::InvalidBounds);
    }
    let bv = [b.lo0, b.hi0, b.lo1, b.hi1].map(BabyBear::new);
    let d = [
        attrs[0] - bv[0],
        bv[1] - attrs[0],
        attrs[1] - bv[2],
        bv[3] - attrs[1],
    ];
    let mut out = [0u32; 4];
    for j in 0..4 {
        out[j] = delta_value(d[j]).ok_or(V1Error::PredicateFalse)?;
    }
    Ok(out)
}

/// Prove with the hiding config. The caller supplies the config (entropy-drawn masks). Refuses
/// traces below [`MIN_HIDING_ROWS`].
pub(crate) fn prove_zk(
    config: &ZkBbConfig,
    air: &V1Air,
    trace: RowMajorMatrix<BabyBear>,
    pubs: &[BabyBear],
) -> Result<lib_q_stark::Proof<ZkBbConfig>, V1Error> {
    use lib_q_stark_matrix::Matrix;
    if trace.height() < MIN_HIDING_ROWS {
        return Err(V1Error::TraceTooShort);
    }
    lib_q_stark::prove(config, air, trace, pubs).map_err(V1Error::Prover)
}

/// Verify a hiding proof. Rejects a wrong public-value count and any `degree_bits` other than the
/// honest one for `(kind, depth)`, so the priced FRI domain is pinned by the verifier.
pub(crate) fn verify_zk(
    config: &ZkBbConfig,
    air: &V1Air,
    proof: &lib_q_stark::Proof<ZkBbConfig>,
    pubs: &[BabyBear],
) -> bool {
    let nodes_ok = if air.kind.has_nodes() {
        air.depth >= 1
    } else {
        air.depth == 0
    };
    nodes_ok
        && pubs.len() == air.kind.layout().num
        && proof.degree_bits == trace_height(air.kind, air.depth).trailing_zeros() as usize + 1
        && lib_q_stark::verify(config, air, proof, pubs).is_ok()
}

#[cfg(test)]
pub(crate) mod testutil {
    use alloc::vec::Vec;

    use lib_q_stark_baby_bear::BabyBear;
    use lib_q_stark_field::PrimeCharacteristicRing;
    use lib_q_stark_matrix::dense::RowMajorMatrix;

    use crate::air::anon_hash_v1::node_hash_v1;
    use crate::air::anon_v1_engine::V1Air;
    use crate::air::wide_merkle_path_baby_bear::WideDigestBb;
    use crate::air::wide_sponge_baby_bear::WIDE_DIGEST_ELEMS;
    use crate::check_constraints;

    const P: u32 = 2_013_265_921;

    pub(crate) fn lcg(seed: u32, n: usize) -> Vec<BabyBear> {
        let mut x = seed.wrapping_mul(2_654_435_761).wrapping_add(7);
        (0..n)
            .map(|_| {
                x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                BabyBear::new(x % P)
            })
            .collect()
    }

    pub(crate) fn cells<const N: usize>(seed: u32) -> [BabyBear; N] {
        lcg(seed, N).try_into().unwrap()
    }

    /// Path of `depth` levels above `leaf`: `(bits, siblings, root)`.
    pub(crate) fn build_path(
        leaf: &WideDigestBb,
        depth: usize,
        seed: u32,
    ) -> (Vec<bool>, Vec<WideDigestBb>, WideDigestBb) {
        let (mut bits, mut sibs, mut running) = (Vec::new(), Vec::new(), *leaf);
        for lvl in 0..depth {
            let sib: WideDigestBb = lcg(seed * 1009 + lvl as u32 + 3, WIDE_DIGEST_ELEMS)
                .try_into()
                .unwrap();
            let dir = (seed as usize + lvl) & 1 == 1;
            running = if dir {
                node_hash_v1(&sib, &running)
            } else {
                node_hash_v1(&running, &sib)
            };
            bits.push(dir);
            sibs.push(sib);
        }
        (bits, sibs, running)
    }

    pub(crate) fn rejects(
        air: &V1Air,
        trace: &RowMajorMatrix<BabyBear>,
        pubs: &[BabyBear],
    ) -> bool {
        std::panic::catch_unwind(|| check_constraints(air, trace, pubs)).is_err()
    }

    /// Every single-cell corruption of the listed rows must be rejected.
    pub(crate) fn assert_corruption_rejected(
        air: &V1Air,
        trace: &RowMajorMatrix<BabyBear>,
        pubs: &[BabyBear],
        rows: &[usize],
    ) {
        let w = trace.width;
        for &row in rows {
            for col in 0..w {
                let mut bad = trace.clone();
                bad.values[row * w + col] += BabyBear::ONE;
                assert!(rejects(air, &bad, pubs), "row {row} col {col} not rejected");
            }
        }
    }

    /// Every public cell listed must be bound by the AIR.
    pub(crate) fn assert_public_bound(
        air: &V1Air,
        trace: &RowMajorMatrix<BabyBear>,
        pubs: &[BabyBear],
        idxs: &[usize],
    ) {
        for &i in idxs {
            let mut bad = pubs.to_vec();
            bad[i] += BabyBear::ONE;
            assert!(rejects(air, trace, &bad), "public cell {i} not bound");
        }
    }
}
