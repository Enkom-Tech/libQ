//! One narrow-trace AIR engine behind every `libq.anon.v1` statement.
//!
//! All v1 statements are chains of the 3-permutation hash of [`crate::air::anon_hash_v1`]
//! (one Poseidon2 round per row, 22 rows per permutation) followed by an optional Merkle path:
//!
//! | kind | hash chain | output pinned to |
//! |---|---|---|
//! | [`V1Kind::Credential`] | commit, leaf, credential nullifier, nodes | `N` |
//! | [`V1Kind::Membership`] | commit (= leaf), membership nullifier, nodes | `N` |
//! | [`V1Kind::Token`] | commit, leaf, token nullifier, nodes | `N` |
//! | [`V1Kind::Issuance`] | commit, leaf | `L` |
//!
//! The engine is private to the crate's AIR modules; each statement module exposes its own typed
//! prove/verify API. Only the hiding (zero-knowledge) prover exists: the transparent STARK opens
//! the constant secret columns in the clear.
//!
//! # Columns
//!
//! `state(16) ‖ ring(22) ‖ stage(NS) ‖ t(9) ‖ attrs(4) ‖ ctr(1) ‖ R(9) ‖ SIB(9) ‖ dir ‖ rem ‖
//! isz ‖ inv ‖ BIT(D) ‖ ACC(D)`. `stage` is one-hot over the `3·steps (+3 node) + 1 (pad)`
//! permutation slots, `R` is the running digest captured at the end of each commit, leaf and
//! node hash, and `BIT`/`ACC` are the `D` 29-bit range decompositions of rows `0..=28`
//! (both of the first two stages occur exactly once, so the window is unique). The range
//! argument is the one of `narrow_credential_baby_bear`.
#![cfg_attr(not(feature = "anon"), allow(dead_code))]

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;

use lib_q_poseidon::poseidon2_baby_bear::WIDTH;
use lib_q_stark_air::{Air, AirBuilder, BaseAir, WindowAccess};
use lib_q_stark_baby_bear::BabyBear;
use lib_q_stark_field::{Field, PrimeCharacteristicRing};

use crate::air::anon_hash_v1::{
    ATTR_CELLS_V1, CTX_CELLS_V1, DOM_COMMIT_STR, DOM_LEAF_STR, DOM_MEMBER_STR, DOM_NULL_STR,
    DOM_TOKEN_STR, ISSUER_CELLS_V1, PERMS_PER_HASH, ROLE_COMMIT, ROLE_CRED_NULL, ROLE_LEAF,
    ROLE_MEMBER_NULL, ROLE_NODE, ROLE_TOKEN_NULL, T_CELLS_V1, dom_v1,
};
use crate::air::narrow_credential_baby_bear::RANGE_BITS;
use crate::air::poseidon2_gadget::external_linear_expr;
use crate::air::poseidon2_rows_baby_bear::{
    ROWS_PER_PERM, ring_rotation_constraints, round_transition_constraints,
};
use crate::air::wide_sponge_baby_bear::{RATE, WIDE_DIGEST_ELEMS};

/// Minimum trace rows. The hiding PCS interleaves as many random rows as the trace has rows; they
/// must exceed the evaluations a proof reveals per column (`96` queries + `2·8` out-of-domain
/// extension coordinates = 112), so the floor is 128.
pub const MIN_HIDING_ROWS: usize = 128;

/// Statement kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum V1Kind {
    /// Credential presentation with attribute predicates.
    Credential,
    /// Registry membership with a nullifier.
    Membership,
    /// Rate-limited token.
    Token,
    /// Blind-issuance request.
    Issuance,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Hk {
    Commit,
    Leaf,
    CredNull,
    MemNull,
    TokenNull,
    Node,
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum Src {
    Dom(&'static str),
    Issuer(usize),
    T(usize),
    Attr(usize),
    Ctx(usize),
    Ctr,
    R(usize),
    Left(usize),
    Right(usize),
}

impl Hk {
    pub(crate) fn role(self) -> u32 {
        match self {
            Hk::Commit => ROLE_COMMIT,
            Hk::Leaf => ROLE_LEAF,
            Hk::CredNull => ROLE_CRED_NULL,
            Hk::MemNull => ROLE_MEMBER_NULL,
            Hk::TokenNull => ROLE_TOKEN_NULL,
            Hk::Node => ROLE_NODE,
        }
    }

    pub(crate) fn captures(self) -> bool {
        matches!(self, Hk::Commit | Hk::Leaf | Hk::Node)
    }

    /// Input cells in hash order.
    pub(crate) fn inputs(self) -> Vec<Src> {
        let dom = |s| [Src::Dom(s), Src::Dom(s)];
        let dom1 = |s| [Src::Dom(s)];
        let mut v: Vec<Src> = Vec::new();
        match self {
            Hk::Commit => {
                v.extend(dom1(DOM_COMMIT_STR));
                v.extend((0..ISSUER_CELLS_V1).map(Src::Issuer));
                v.extend((0..T_CELLS_V1).map(Src::T));
            }
            Hk::Leaf => {
                v.extend(dom(DOM_LEAF_STR));
                v.extend((0..WIDE_DIGEST_ELEMS).map(Src::R));
                v.extend((0..ATTR_CELLS_V1).map(Src::Attr));
            }
            Hk::CredNull | Hk::MemNull | Hk::TokenNull => {
                v.extend(dom1(match self {
                    Hk::CredNull => DOM_NULL_STR,
                    Hk::MemNull => DOM_MEMBER_STR,
                    _ => DOM_TOKEN_STR,
                }));
                v.extend((0..ISSUER_CELLS_V1).map(Src::Issuer));
                v.extend((0..T_CELLS_V1).map(Src::T));
                v.extend((0..CTX_CELLS_V1).map(Src::Ctx));
                if self == Hk::TokenNull {
                    v.push(Src::Ctr);
                }
            }
            Hk::Node => {
                v.extend((0..WIDE_DIGEST_ELEMS).map(Src::Left));
                v.extend((0..WIDE_DIGEST_ELEMS).map(Src::Right));
            }
        }
        v
    }
}

impl V1Kind {
    pub(crate) fn steps(self) -> &'static [Hk] {
        match self {
            V1Kind::Credential => &[Hk::Commit, Hk::Leaf, Hk::CredNull],
            V1Kind::Membership => &[Hk::Commit, Hk::MemNull],
            V1Kind::Token => &[Hk::Commit, Hk::Leaf, Hk::TokenNull],
            V1Kind::Issuance => &[Hk::Commit, Hk::Leaf],
        }
    }

    /// Whether a Merkle path is proven.
    pub const fn has_nodes(self) -> bool {
        !matches!(self, V1Kind::Issuance)
    }

    /// Number of range-decomposed deltas.
    pub const fn deltas(self) -> usize {
        match self {
            V1Kind::Credential | V1Kind::Issuance => 4,
            V1Kind::Token => 2,
            V1Kind::Membership => 0,
        }
    }

    /// Public-value layout of the kind.
    pub const fn layout(self) -> PubLayout {
        let (root, ctx, issuer, out, aux, signal, num) = match self {
            V1Kind::Credential => (Some(0), Some(9), 13, 19, 28, 32, 40),
            V1Kind::Membership => (Some(0), Some(9), 22, 13, 0, 28, 36),
            V1Kind::Token => (Some(0), Some(9), 13, 19, 28, 29, 37),
            V1Kind::Issuance => (None, None, 13, 0, 9, 19, 27),
        };
        PubLayout {
            root,
            ctx,
            issuer,
            out,
            aux,
            signal,
            num,
        }
    }

    fn stages(self) -> Vec<(Hk, usize)> {
        let mut s: Vec<(Hk, usize)> = Vec::new();
        for &h in self.steps() {
            s.extend((0..PERMS_PER_HASH).map(|p| (h, p)));
        }
        if self.has_nodes() {
            s.extend((0..PERMS_PER_HASH).map(|p| (Hk::Node, p)));
        }
        s
    }
}

/// Offsets of the public values of one kind.
#[derive(Debug, Clone, Copy)]
pub struct PubLayout {
    /// Merkle root (9), if any.
    pub root: Option<usize>,
    /// Context / scope (4), if any.
    pub ctx: Option<usize>,
    /// Issuer cells (6).
    pub issuer: usize,
    /// Pinned output digest (9): `N` or `L`.
    pub out: usize,
    /// Predicate bounds (4) or the token budget `k` (1).
    pub aux: usize,
    /// Signal (8).
    #[allow(dead_code)]
    pub signal: usize,
    /// Total public cells.
    pub num: usize,
}

pub(crate) struct Cols {
    pub(crate) stage: usize,
    pub(crate) ns: usize,
    pub(crate) t: usize,
    pub(crate) attr: usize,
    pub(crate) ctr: usize,
    pub(crate) r: usize,
    pub(crate) sib: usize,
    pub(crate) dir: usize,
    pub(crate) rem: usize,
    pub(crate) isz: usize,
    pub(crate) inv: usize,
    pub(crate) bit: usize,
    pub(crate) acc: usize,
    pub(crate) width: usize,
}

pub(crate) fn cols(kind: V1Kind) -> Cols {
    let ns = kind.stages().len() + 1;
    let stage = WIDTH + ROWS_PER_PERM;
    let t = stage + ns;
    let attr = t + T_CELLS_V1;
    let ctr = attr + ATTR_CELLS_V1;
    let r = ctr + 1;
    let sib = r + WIDE_DIGEST_ELEMS;
    let dir = sib + WIDE_DIGEST_ELEMS;
    let (rem, isz, inv) = (dir + 1, dir + 2, dir + 3);
    let bit = inv + 1;
    let acc = bit + kind.deltas();
    Cols {
        stage,
        ns,
        t,
        attr,
        ctr,
        r,
        sib,
        dir,
        rem,
        isz,
        inv,
        bit,
        acc,
        width: acc + kind.deltas(),
    }
}

pub(crate) const RING: usize = WIDTH;
const WINDOW_PHASES: usize = RANGE_BITS - ROWS_PER_PERM;
const _: () = assert!(RANGE_BITS > ROWS_PER_PERM && WINDOW_PHASES < ROWS_PER_PERM);

/// Trace width of `kind`.
pub fn row_width(kind: V1Kind) -> usize {
    cols(kind).width
}

/// Real (non-padding) permutations: `3·steps + 3·depth`.
pub fn num_perms(kind: V1Kind, depth: usize) -> usize {
    PERMS_PER_HASH * (kind.steps().len() + depth)
}

/// Trace height: next power of two ≥ `22·perms + 1`.
pub fn trace_height(kind: V1Kind, depth: usize) -> usize {
    (ROWS_PER_PERM * num_perms(kind, depth) + 1).next_power_of_two()
}

type Ex<AB> = <AB as AirBuilder>::Expr;

/// The v1 AIR for `kind` over a Merkle path of `depth` levels (`depth ≥ 1` iff the kind has
/// nodes, else `0`).
#[derive(Debug, Clone, Copy)]
pub struct V1Air {
    /// Statement kind.
    pub kind: V1Kind,
    /// Merkle levels.
    pub depth: usize,
}

impl<F: Field> BaseAir<F> for V1Air {
    fn width(&self) -> usize {
        row_width(self.kind)
    }
}

fn src_expr<AB: AirBuilder<F = BabyBear>>(
    s: Src,
    idx: usize,
    row: &[Ex<AB>],
    pubs: &[Ex<AB>],
    c: &Cols,
    lay: &PubLayout,
) -> Ex<AB> {
    match s {
        Src::Dom(d) => Ex::<AB>::from(dom_v1(d)[idx]),
        Src::Issuer(i) => pubs[lay.issuer + i].clone(),
        Src::T(i) => row[c.t + i].clone(),
        Src::Attr(i) => row[c.attr + i].clone(),
        Src::Ctx(i) => pubs[lay.ctx.unwrap_or(0) + i].clone(),
        Src::Ctr => row[c.ctr].clone(),
        Src::R(i) => row[c.r + i].clone(),
        Src::Left(i) => {
            let (r, sb, d) = (&row[c.r + i], &row[c.sib + i], &row[c.dir]);
            r.clone() + d.clone() * (sb.clone() - r.clone())
        }
        Src::Right(i) => {
            let (r, sb, d) = (&row[c.r + i], &row[c.sib + i], &row[c.dir]);
            sb.clone() + d.clone() * (r.clone() - sb.clone())
        }
    }
}

/// `(lane, expression)` pairs of permutation `p` of hash `h`, read from `row`.
fn block_exprs<AB: AirBuilder<F = BabyBear>>(
    h: Hk,
    p: usize,
    row: &[Ex<AB>],
    pubs: &[Ex<AB>],
    c: &Cols,
    lay: &PubLayout,
) -> Vec<(usize, Ex<AB>)> {
    let inp = h.inputs();
    let mut out: Vec<(usize, Ex<AB>)> = Vec::new();
    for (idx, s) in inp.iter().enumerate().skip(p * RATE).take(RATE) {
        let lane = idx - p * RATE;
        out.push((lane, src_expr::<AB>(*s, idx, row, pubs, c, lay)));
    }
    if p == 0 {
        out.push((RATE, Ex::<AB>::from(BabyBear::new(h.role()))));
        out.push((RATE + 1, Ex::<AB>::from(BabyBear::new(inp.len() as u32))));
    }
    out
}

/// The range deltas of `kind`.
fn delta_exprs<AB: AirBuilder<F = BabyBear>>(
    kind: V1Kind,
    l: &[Ex<AB>],
    pubs: &[Ex<AB>],
    c: &Cols,
    lay: &PubLayout,
) -> Vec<Ex<AB>> {
    match kind {
        V1Kind::Credential | V1Kind::Issuance => {
            let (a0, a1) = (l[c.attr].clone(), l[c.attr + 1].clone());
            let p = |k: usize| pubs[lay.aux + k].clone();
            vec![a0.clone() - p(0), p(1) - a0, a1.clone() - p(2), p(3) - a1]
        }
        V1Kind::Token => {
            let j = l[c.ctr].clone();
            vec![j.clone(), pubs[lay.aux].clone() - Ex::<AB>::ONE - j]
        }
        V1Kind::Membership => Vec::new(),
    }
}

fn window<AB: AirBuilder<F = BabyBear>>(row: &[Ex<AB>], c: &Cols) -> Ex<AB> {
    let mut early = Ex::<AB>::ZERO;
    for x in row[RING..RING + WINDOW_PHASES].iter() {
        early = early + x.clone();
    }
    row[c.stage].clone() + row[c.stage + 1].clone() * early
}

fn every_row<AB: AirBuilder<F = BabyBear>>(
    air: &V1Air,
    l: &[Ex<AB>],
    pubs: &[Ex<AB>],
    c: &Cols,
    lay: &PubLayout,
) -> Vec<Ex<AB>> {
    let one = Ex::<AB>::ONE;
    let ring21 = l[RING + ROWS_PER_PERM - 1].clone();
    let st = &l[..WIDTH];
    let (dir, rem, isz, inv) = (
        l[c.dir].clone(),
        l[c.rem].clone(),
        l[c.isz].clone(),
        l[c.inv].clone(),
    );
    let mut cs = vec![
        dir.clone() * (dir - one.clone()),
        rem.clone() * isz.clone(),
        isz.clone() - (one.clone() - rem * inv.clone()),
    ];
    if !air.kind.has_nodes() {
        // No path: the inverse witness of `rem` is unused and pinned.
        cs.push(inv.clone());
    }
    let d = delta_exprs::<AB>(air.kind, l, pubs, c, lay);
    if !d.is_empty() {
        let sel = window::<AB>(l, c);
        let window_end = l[c.stage + 1].clone() * l[RING + WINDOW_PHASES - 1].clone();
        for (j, dj) in d.iter().enumerate() {
            let bit = l[c.bit + j].clone();
            cs.push(bit.clone() * (bit.clone() - one.clone()));
            cs.push((one.clone() - sel.clone()) * bit);
            cs.push(window_end.clone() * (l[c.acc + j].clone() - dj.clone()));
        }
    }
    let last_step = PERMS_PER_HASH * air.kind.steps().len() - 1;
    for i in 0..WIDE_DIGEST_ELEMS {
        cs.push(
            ring21.clone()
                * l[c.stage + last_step].clone()
                * (st[i].clone() - pubs[lay.out + i].clone()),
        );
        if let (true, Some(root)) = (air.kind.has_nodes(), lay.root) {
            cs.push(
                ring21.clone()
                    * l[c.stage + last_step + PERMS_PER_HASH].clone()
                    * isz.clone()
                    * (st[i].clone() - pubs[root + i].clone()),
            );
        }
    }
    cs
}

fn boundary<AB: AirBuilder<F = BabyBear>>(
    air: &V1Air,
    l: &[Ex<AB>],
    n: &[Ex<AB>],
    pubs: &[Ex<AB>],
    c: &Cols,
    lay: &PubLayout,
) -> Vec<Ex<AB>> {
    let ring21 = l[RING + ROWS_PER_PERM - 1].clone();
    let mut cont = Ex::<AB>::ZERO;
    let mut block: Vec<Ex<AB>> = vec![Ex::<AB>::ZERO; WIDTH];
    for (s, (h, p)) in air.kind.stages().into_iter().enumerate() {
        let gate = n[c.stage + s].clone();
        if p > 0 {
            cont = cont + gate.clone();
        }
        for (lane, e) in block_exprs::<AB>(h, p, n, pubs, c, lay) {
            block[lane] = block[lane].clone() + gate.clone() * e;
        }
    }
    let pre: Vec<Ex<AB>> = (0..WIDTH)
        .map(|i| cont.clone() * l[i].clone() + block[i].clone())
        .collect();
    let target = external_linear_expr(&pre);
    (0..WIDTH)
        .map(|i| ring21.clone() * (n[i].clone() - target[i].clone()))
        .collect()
}

fn registers<AB: AirBuilder<F = BabyBear>>(
    air: &V1Air,
    l: &[Ex<AB>],
    n: &[Ex<AB>],
    c: &Cols,
) -> Vec<Ex<AB>> {
    let one = Ex::<AB>::ONE;
    let ring21 = l[RING + ROWS_PER_PERM - 1].clone();
    let stages = air.kind.stages();
    let ns = c.ns;
    let pad = ns - 1;
    let stg = |row: &[Ex<AB>], j: usize| row[c.stage + j].clone();
    let node2 = if air.kind.has_nodes() {
        stg(l, pad - 1)
    } else {
        Ex::<AB>::ZERO
    };
    let (isz, rem) = (l[c.isz].clone(), l[c.rem].clone());
    let mut cs: Vec<Ex<AB>> = Vec::new();
    for j in 0..ns {
        let mut succ = if j == 0 {
            Ex::<AB>::ZERO
        } else {
            stg(l, j - 1)
        };
        if air.kind.has_nodes() {
            let first_node = ns - 1 - PERMS_PER_HASH;
            if j == first_node {
                succ = succ + node2.clone() * (one.clone() - isz.clone());
            }
            if j == pad {
                succ = stg(l, pad) + node2.clone() * isz.clone();
            }
        } else if j == pad {
            succ = succ + stg(l, pad);
        }
        cs.push(stg(n, j) - ((one.clone() - ring21.clone()) * stg(l, j) + ring21.clone() * succ));
    }
    let mut cap = Ex::<AB>::ZERO;
    for (s, (h, p)) in stages.iter().enumerate() {
        if h.captures() && *p == PERMS_PER_HASH - 1 {
            cap = cap + stg(l, s);
        }
    }
    let cap = ring21.clone() * cap;
    for i in 0..WIDE_DIGEST_ELEMS {
        let (r, nr) = (l[c.r + i].clone(), n[c.r + i].clone());
        cs.push(nr - (r.clone() + cap.clone() * (l[i].clone() - r)));
    }
    for k in 0..T_CELLS_V1 {
        cs.push(n[c.t + k].clone() - l[c.t + k].clone());
    }
    for k in 0..ATTR_CELLS_V1 {
        cs.push(n[c.attr + k].clone() - l[c.attr + k].clone());
    }
    cs.push(n[c.ctr].clone() - l[c.ctr].clone());
    let chg = ring21 * node2;
    let keep = one.clone() - chg.clone();
    for i in 0..WIDE_DIGEST_ELEMS {
        cs.push(keep.clone() * (n[c.sib + i].clone() - l[c.sib + i].clone()));
    }
    cs.push(keep * (n[c.dir].clone() - l[c.dir].clone()));
    cs.push(n[c.rem].clone() - (rem - chg));
    let two = Ex::<AB>::from(BabyBear::TWO);
    let nsel = window::<AB>(n, c);
    for j in 0..air.kind.deltas() {
        let (acc, nacc) = (l[c.acc + j].clone(), n[c.acc + j].clone());
        cs.push(
            nsel.clone() * (nacc.clone() - (two.clone() * acc.clone() + n[c.bit + j].clone()))
                + (one.clone() - nsel.clone()) * (nacc - acc),
        );
    }
    cs
}

impl<AB: AirBuilder<F = BabyBear>> Air<AB> for V1Air {
    fn eval(&self, b: &mut AB) {
        assert!(
            self.depth >= 1 || !self.kind.has_nodes(),
            "v1 path statements need depth >= 1"
        );
        assert!(
            self.depth == 0 || self.kind.has_nodes(),
            "issuance has no path"
        );
        let c = cols(self.kind);
        let lay = self.kind.layout();
        let (l, n): (Vec<Ex<AB>>, Vec<Ex<AB>>) = {
            let main = b.main();
            let to_e = |v: &AB::Var| -> Ex<AB> { (*v).into() };
            (
                main.current_slice().iter().map(to_e).collect(),
                main.next_slice().iter().map(to_e).collect(),
            )
        };
        let pubs: Vec<Ex<AB>> = b.public_values().iter().map(|v| (*v).into()).collect();
        {
            let mut fb = b.when_first_row();
            let mut init: Vec<Ex<AB>> = vec![Ex::<AB>::ZERO; WIDTH];
            for (lane, e) in block_exprs::<AB>(Hk::Commit, 0, &l, &pubs, &c, &lay) {
                init[lane] = e;
            }
            let exp = external_linear_expr(&init);
            for i in 0..WIDTH {
                fb.assert_eq(l[i].clone(), exp[i].clone());
            }
            fb.assert_one(l[RING].clone());
            for k in 1..ROWS_PER_PERM {
                fb.assert_zero(l[RING + k].clone());
            }
            for j in 0..c.ns {
                if j == 0 {
                    fb.assert_one(l[c.stage].clone());
                } else {
                    fb.assert_zero(l[c.stage + j].clone());
                }
            }
            let rem0 = self.depth.saturating_sub(1) as u32;
            fb.assert_eq(l[c.rem].clone(), Ex::<AB>::from(BabyBear::new(rem0)));
            for j in 0..self.kind.deltas() {
                fb.assert_eq(l[c.acc + j].clone(), l[c.bit + j].clone());
            }
        }
        b.when_last_row().assert_one(l[c.stage + c.ns - 1].clone());
        // Columns no constraint reads are pinned to zero so they carry no free witness data.
        let mut unused: Vec<usize> = Vec::new();
        match self.kind {
            V1Kind::Credential => unused.push(c.ctr),
            V1Kind::Membership => {
                unused.extend(c.attr..c.attr + ATTR_CELLS_V1);
                unused.push(c.ctr);
            }
            V1Kind::Issuance => {
                unused.push(c.ctr);
                unused.extend(c.sib..c.sib + WIDE_DIGEST_ELEMS);
                unused.push(c.dir);
            }
            V1Kind::Token => {}
        }
        for col in unused {
            b.assert_zero(l[col].clone());
        }
        for e in every_row::<AB>(self, &l, &pubs, &c, &lay) {
            b.assert_zero(e);
        }
        let mut cs = Vec::new();
        cs.extend(ring_rotation_constraints::<AB>(
            &l[RING..RING + ROWS_PER_PERM],
            &n[RING..RING + ROWS_PER_PERM],
        ));
        cs.extend(round_transition_constraints::<AB>(
            &l[RING..RING + ROWS_PER_PERM],
            &l[..WIDTH],
            &n[..WIDTH],
        ));
        cs.extend(boundary::<AB>(self, &l, &n, &pubs, &c, &lay));
        cs.extend(registers::<AB>(self, &l, &n, &c));
        let mut tb = b.when_transition();
        for e in cs {
            tb.assert_zero(e);
        }
    }
}
