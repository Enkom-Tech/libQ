//! Narrow-trace anonymous-credential AIR over Poseidon2-BabyBear (Track S step S2, ADR 231 E3).
//!
//! RED / research prototype. Nothing here is a soundness or privacy claim; the Poseidon2
//! round-count obligations of the membership crate docs apply unchanged, and the construction
//! below has not had an independent cryptographic review. See
//! `lib-q-zkp/docs/credential-narrow-trace-s2.md`.
//!
//! # Statement (`libq.zkfri.credential.v0`, prototype, not frozen)
//!
//! Public: `root(9) ‖ ctx(4) ‖ N(9) ‖ lo0 hi0 lo1 hi1 ‖ signal(8)` (34 BabyBear cells).
//!
//! The prover knows `t` (6 cells), `attrs` (4 cells) and a Merkle path such that
//!
//! * `C = H(t)` is the holder commitment (the same leaf hash as the membership statement);
//! * `L = H(dom_leaf ‖ C ‖ attrs)` is a leaf of the issuer's credential tree with root `root`;
//! * `N = H(dom_null ‖ t ‖ ctx)` (one nullifier per holder per context);
//! * `lo0 ≤ attrs[0] ≤ hi0` and `lo1 ≤ attrs[1] ≤ hi1` as integers (29-bit range checks);
//! * `signal` is the caller's per-presentation digest. It is not used by any constraint; it is
//!   bound because public values are absorbed into the Fiat–Shamir transcript before the first
//!   challenge (`lib_q_stark::prover`, `challenger.observe_slice(public_values)`).
//!
//! Issuance: the holder sends `C` to the issuer; the issuer checks the attributes out of band,
//! computes `L` with [`credential_leaf_bb`] and inserts it into its tree. A verifier needs only
//! the issuer's current root. `attrs[2]` and `attrs[3]` are committed but never revealed.
//!
//! # Range-check soundness (the part that is new relative to S1)
//!
//! For each bounded slot the AIR decomposes `d_lo = a - lo` and `d_hi = hi - a` (mod p) into
//! [`RANGE_BITS`] = 29 bits, so both are `< 2^29` as canonical integers. The verifier refuses any
//! public bound `≥ 2^29`. Then `d_lo < 2^29` and `lo < 2^29` force `a ∈ [lo, lo + 2^29)` without
//! wrap-around (`lo + 2^29 < 2^30 < p`). If `a > hi`, `hi - a ∈ (-2^30, 0)` and its canonical
//! residue is `> p - 2^30 ≈ 9.4·10^8 > 2^29`, so `d_hi` cannot be decomposed. Hence `lo ≤ a ≤ hi`.
//! (With 30 bits this argument fails: `d_lo + d_hi` could equal `hi - lo + p`.)
//!
//! # Layout
//!
//! One Poseidon2 round per row ([`crate::air::poseidon2_rows_baby_bear`]). Permutations in order
//! `LEAF` (C), `CRED0..2` (L), `NULL0..1` (N), then `NODE0..2` per level, then `PAD`.
//!
//! | cols | meaning |
//! |---|---|
//! | 0..16 | state before this row's round |
//! | 16..38 | one-hot phase ring (22) |
//! | 38..48 | one-hot stage (LEAF, CRED0, CRED1, CRED2, NULL0, NULL1, NODE0, NODE1, NODE2, PAD) |
//! | 48..54 | secret `t` (constant) |
//! | 54..58 | attributes (constant) |
//! | 58..67 | `R` running digest (captured at the end of LEAF, CRED2 and every NODE2) |
//! | 67..76 | `SIB` sibling of the current level |
//! | 76 | `dir` direction bit |
//! | 77..80 | `rem` levels remaining, `isz = (rem == 0)`, `inv` |
//! | 80..84 | `BIT` one bit per row of each of the four range deltas (MSB first) |
//! | 84..88 | `ACC` running value of each delta |
//!
//! The range window is rows 0..=28 (all of `LEAF` and phases 0..=6 of `CRED0`; both stages occur
//! exactly once). Outside it `BIT` is zero and `ACC` holds, so every cell is determined.

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;

use lib_q_poseidon::poseidon2_baby_bear::WIDTH;
use lib_q_stark_air::{Air, AirBuilder, BaseAir, WindowAccess};
use lib_q_stark_baby_bear::BabyBear;
use lib_q_stark_field::{Field, PrimeCharacteristicRing, PrimeField32};
use lib_q_stark_matrix::dense::RowMajorMatrix;

use crate::air::poseidon2_gadget::external_linear_expr;
use crate::air::poseidon2_rows_baby_bear::{
    ROWS_PER_PERM, perm_output, perm_states, ring_rotation_constraints,
    round_transition_constraints,
};
use crate::air::unlinkable_membership_baby_bear::{
    CTX_ELEMS, DOMAIN_ELEMS, SECRET_T_ELEMS, membership_leaf_bb,
};
use crate::air::wide_merkle_path_baby_bear::WideDigestBb;
use crate::air::wide_sponge_baby_bear::{WIDE_DIGEST_ELEMS, poseidon2_wide_hash_bb};
use crate::stark_baby_bear::{ZkBbConfig, ZkProfileBb};

/// Attribute cells per credential.
pub const CRED_ATTRS: usize = 4;
/// Number of range-checked attribute slots (`attrs[0]`, `attrs[1]`).
pub const CRED_RANGE_SLOTS: usize = 2;
/// Bits per range delta. See the module docs for why this is 29 and not 30.
pub const RANGE_BITS: usize = 29;
/// Exclusive upper bound for public range bounds and range-checked attributes.
pub const RANGE_LIMIT: u32 = 1 << RANGE_BITS;
/// Per-presentation signal cells (~248 bits).
pub const CRED_SIGNAL_ELEMS: usize = 8;
/// Number of public values: `root ‖ ctx ‖ N ‖ bounds ‖ signal`.
pub const CRED_NUM_PUBLIC: usize =
    2 * WIDE_DIGEST_ELEMS + CTX_ELEMS + 2 * CRED_RANGE_SLOTS + CRED_SIGNAL_ELEMS;

/// Domain string for the credential leaf hash.
pub const CRED_LEAF_DOMAIN_STR: &str = "libq.zkfri.credential.v0.leaf";
/// Domain string for the credential nullifier hash.
pub const CRED_NULL_DOMAIN_STR: &str = "libq.zkfri.credential.v0.nullifier";

const DELTAS: usize = 2 * CRED_RANGE_SLOTS;
const N_STAGES: usize = 10;

const STATE: usize = 0;
const RING: usize = STATE + WIDTH; // 16
const STAGE: usize = RING + ROWS_PER_PERM; // 38
const T: usize = STAGE + N_STAGES; // 48
const ATTR: usize = T + SECRET_T_ELEMS; // 54
const R: usize = ATTR + CRED_ATTRS; // 58
const SIB: usize = R + WIDE_DIGEST_ELEMS; // 67
const DIR: usize = SIB + WIDE_DIGEST_ELEMS; // 76
const REM: usize = DIR + 1; // 77
const ISZ: usize = REM + 1; // 78
const INV: usize = ISZ + 1; // 79
const BIT: usize = INV + 1; // 80
const ACC: usize = BIT + DELTAS; // 84
/// Trace width.
pub const CRED_ROW_WIDTH: usize = ACC + DELTAS; // 88

const S_LEAF: usize = 0;
const S_CRED0: usize = 1;
const S_CRED1: usize = 2;
const S_CRED2: usize = 3;
const S_NULL0: usize = 4;
const S_NULL1: usize = 5;
const S_NODE0: usize = 6;
const S_NODE1: usize = 7;
const S_NODE2: usize = 8;
const S_PAD: usize = 9;

const PUB_ROOT: usize = 0;
const PUB_CTX: usize = PUB_ROOT + WIDE_DIGEST_ELEMS; // 9
const PUB_NULL: usize = PUB_CTX + CTX_ELEMS; // 13
const PUB_BOUNDS: usize = PUB_NULL + WIDE_DIGEST_ELEMS; // 22
const PUB_SIGNAL: usize = PUB_BOUNDS + DELTAS; // 26

/// Phases of `CRED0` that belong to the range window.
const WINDOW_CRED0_PHASES: usize = RANGE_BITS - ROWS_PER_PERM; // 7
const _: () = assert!(RANGE_BITS > ROWS_PER_PERM && WINDOW_CRED0_PHASES < ROWS_PER_PERM);
const _: () = assert!(PUB_SIGNAL + CRED_SIGNAL_ELEMS == CRED_NUM_PUBLIC);

pub(crate) fn domain_of(s: &str) -> [BabyBear; DOMAIN_ELEMS] {
    let felts: Vec<BabyBear> = s.bytes().map(|b| BabyBear::new(b as u32)).collect();
    let h = poseidon2_wide_hash_bb(&felts);
    core::array::from_fn(|i| h[i])
}

/// Leaf-hash domain cells.
pub fn credential_leaf_domain_bb() -> [BabyBear; DOMAIN_ELEMS] {
    domain_of(CRED_LEAF_DOMAIN_STR)
}

/// Nullifier-hash domain cells.
pub fn credential_null_domain_bb() -> [BabyBear; DOMAIN_ELEMS] {
    domain_of(CRED_NULL_DOMAIN_STR)
}

/// Holder commitment `C = H(t)`, what the holder hands the issuer.
pub fn credential_holder_commitment_bb(t: &[BabyBear; SECRET_T_ELEMS]) -> WideDigestBb {
    membership_leaf_bb(t)
}

/// Credential leaf `L = H(dom_leaf ‖ C ‖ attrs)`, what the issuer inserts into its tree.
pub fn credential_leaf_bb(
    commitment: &WideDigestBb,
    attrs: &[BabyBear; CRED_ATTRS],
) -> WideDigestBb {
    let mut input = Vec::with_capacity(DOMAIN_ELEMS + WIDE_DIGEST_ELEMS + CRED_ATTRS);
    input.extend_from_slice(&credential_leaf_domain_bb());
    input.extend_from_slice(commitment);
    input.extend_from_slice(attrs);
    poseidon2_wide_hash_bb(&input)
}

/// Credential nullifier `N = H(dom_null ‖ t ‖ ctx)`.
pub fn credential_nullifier_bb(
    t: &[BabyBear; SECRET_T_ELEMS],
    ctx: &[BabyBear; CTX_ELEMS],
) -> WideDigestBb {
    let mut input = Vec::with_capacity(DOMAIN_ELEMS + SECRET_T_ELEMS + CTX_ELEMS);
    input.extend_from_slice(&credential_null_domain_bb());
    input.extend_from_slice(t);
    input.extend_from_slice(ctx);
    poseidon2_wide_hash_bb(&input)
}

/// Public inclusive bounds for the two range-checked slots. Every bound must be `< 2^29`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CredentialBounds {
    /// `lo0 ≤ attrs[0]`.
    pub lo0: u32,
    /// `attrs[0] ≤ hi0`.
    pub hi0: u32,
    /// `lo1 ≤ attrs[1]`.
    pub lo1: u32,
    /// `attrs[1] ≤ hi1`.
    pub hi1: u32,
}

impl CredentialBounds {
    /// The widest bounds (`0 ..= 2^29 - 1` on both slots): disables the predicate.
    pub const OPEN: Self = Self {
        lo0: 0,
        hi0: RANGE_LIMIT - 1,
        lo1: 0,
        hi1: RANGE_LIMIT - 1,
    };

    /// `true` iff every bound is `< 2^29` (the precondition of the range-check argument).
    pub fn is_valid(&self) -> bool {
        self.as_array().iter().all(|&b| b < RANGE_LIMIT)
    }

    fn as_array(&self) -> [u32; DELTAS] {
        [self.lo0, self.hi0, self.lo1, self.hi1]
    }
}

/// The public statement of a credential presentation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialStatement {
    /// Issuer credential-tree root.
    pub root: WideDigestBb,
    /// Presentation context (verifier / epoch); one nullifier per holder per context.
    pub ctx: [BabyBear; CTX_ELEMS],
    /// Nullifier.
    pub nullifier: WideDigestBb,
    /// Range predicate on `attrs[0]` and `attrs[1]`.
    pub bounds: CredentialBounds,
    /// Per-presentation signal (digest of the message the presentation accompanies).
    pub signal: [BabyBear; CRED_SIGNAL_ELEMS],
}

/// The holder's secret witness.
#[derive(Clone)]
pub struct CredentialWitness {
    /// Holder secret.
    pub t: [BabyBear; SECRET_T_ELEMS],
    /// Attributes the issuer attested.
    pub attrs: [BabyBear; CRED_ATTRS],
    /// Direction bits, leaf to root (`true` = current node is the right child).
    pub path_bits: Vec<bool>,
    /// Siblings, leaf to root.
    pub siblings: Vec<WideDigestBb>,
}

impl Drop for CredentialWitness {
    fn drop(&mut self) {
        crate::air::anon_v1_trace::scrub_cells(&mut self.t);
        crate::air::anon_v1_trace::scrub_cells(&mut self.attrs);
        for s in &mut self.siblings {
            crate::air::anon_v1_trace::scrub_cells(s);
        }
        zeroize::Zeroize::zeroize(&mut self.path_bits);
    }
}

impl zeroize::ZeroizeOnDrop for CredentialWitness {}

/// Never prints the secret.
impl core::fmt::Debug for CredentialWitness {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CredentialWitness").finish_non_exhaustive()
    }
}

/// Why a credential presentation could not be produced.
#[derive(Debug)]
pub enum CredentialError {
    /// A public bound is `≥ 2^29`.
    InvalidBounds,
    /// A range-checked attribute does not satisfy the public bounds.
    PredicateFalse,
    /// The path is empty or `path_bits` and `siblings` differ in length.
    BadPath,
    /// The STARK prover failed.
    Prover(lib_q_stark::ProverError),
}

/// Public values in AIR order.
pub fn credential_public_values_bb(st: &CredentialStatement) -> Vec<BabyBear> {
    let mut out = Vec::with_capacity(CRED_NUM_PUBLIC);
    out.extend_from_slice(&st.root);
    out.extend_from_slice(&st.ctx);
    out.extend_from_slice(&st.nullifier);
    out.extend(st.bounds.as_array().iter().map(|&b| BabyBear::new(b)));
    out.extend_from_slice(&st.signal);
    out
}

/// Number of real (non-padding) permutations for a tree of `depth` levels.
pub const fn credential_num_perms(depth: usize) -> usize {
    6 + 3 * depth
}

/// Trace height for `depth` levels: next power of two ≥ `22·perms + 1`.
pub const fn credential_trace_height(depth: usize) -> usize {
    (ROWS_PER_PERM * credential_num_perms(depth) + 1).next_power_of_two()
}

/// The narrow-trace credential AIR for a tree of exactly `depth` levels (`depth ≥ 1`).
#[derive(Debug, Clone, Copy)]
pub struct NarrowCredentialBbAir {
    /// Number of Merkle levels the statement proves.
    pub depth: usize,
}

impl<F: Field> BaseAir<F> for NarrowCredentialBbAir {
    fn width(&self) -> usize {
        CRED_ROW_WIDTH
    }
}

impl<AB: AirBuilder<F = BabyBear>> Air<AB> for NarrowCredentialBbAir {
    fn eval(&self, b: &mut AB) {
        assert!(self.depth >= 1, "narrow credential needs depth >= 1");
        let (l, n): (Vec<AB::Expr>, Vec<AB::Expr>) = {
            let main = b.main();
            let to_e = |v: &AB::Var| -> AB::Expr { (*v).into() };
            (
                main.current_slice().iter().map(to_e).collect(),
                main.next_slice().iter().map(to_e).collect(),
            )
        };
        let pubs: Vec<AB::Expr> = {
            let p = b.public_values();
            p.iter().map(|v| (*v).into()).collect()
        };
        let cst = |x: BabyBear| -> AB::Expr { AB::Expr::from(x) };
        let one = AB::Expr::ONE;
        let zero = AB::Expr::ZERO;
        let two = cst(BabyBear::TWO);

        let st = &l[STATE..STATE + WIDTH];
        let nst = &n[STATE..STATE + WIDTH];
        let ring = &l[RING..RING + ROWS_PER_PERM];
        let nring = &n[RING..RING + ROWS_PER_PERM];
        let stage = &l[STAGE..STAGE + N_STAGES];
        let nstage = &n[STAGE..STAGE + N_STAGES];
        let t = &l[T..T + SECRET_T_ELEMS];
        let nt = &n[T..T + SECRET_T_ELEMS];
        let attr = &l[ATTR..ATTR + CRED_ATTRS];
        let nattr = &n[ATTR..ATTR + CRED_ATTRS];
        let r = &l[R..R + WIDE_DIGEST_ELEMS];
        let nr = &n[R..R + WIDE_DIGEST_ELEMS];
        let sib = &l[SIB..SIB + WIDE_DIGEST_ELEMS];
        let nsib = &n[SIB..SIB + WIDE_DIGEST_ELEMS];
        let dir = &l[DIR];
        let ndir = &n[DIR];
        let rem = &l[REM];
        let nrem = &n[REM];
        let isz = &l[ISZ];
        let inv = &l[INV];
        let bit = &l[BIT..BIT + DELTAS];
        let nbit = &n[BIT..BIT + DELTAS];
        let acc = &l[ACC..ACC + DELTAS];
        let nacc = &n[ACC..ACC + DELTAS];
        let ring21 = ring[ROWS_PER_PERM - 1].clone();

        // Range window selector (rows 0..=28) on this row and the next, and its last row.
        let window = |rg: &[AB::Expr], sg: &[AB::Expr]| -> AB::Expr {
            let mut early = zero.clone();
            for k in 0..WINDOW_CRED0_PHASES {
                early = early + rg[k].clone();
            }
            sg[S_LEAF].clone() + sg[S_CRED0].clone() * early
        };
        let sel = window(ring, stage);
        let nsel = window(nring, nstage);
        let window_end = stage[S_CRED0].clone() * ring[WINDOW_CRED0_PHASES - 1].clone();
        // The four deltas: a0 - lo0, hi0 - a0, a1 - lo1, hi1 - a1.
        let deltas: [AB::Expr; DELTAS] = [
            attr[0].clone() - pubs[PUB_BOUNDS].clone(),
            pubs[PUB_BOUNDS + 1].clone() - attr[0].clone(),
            attr[1].clone() - pubs[PUB_BOUNDS + 2].clone(),
            pubs[PUB_BOUNDS + 3].clone() - attr[1].clone(),
        ];

        // ---------------- first row ----------------
        {
            let mut fb = b.when_first_row();
            let mut leaf_in: Vec<AB::Expr> = vec![zero.clone(); WIDTH];
            for i in 0..SECRET_T_ELEMS {
                leaf_in[i] = t[i].clone();
            }
            leaf_in[SECRET_T_ELEMS] = one.clone(); // absorbed = 6, pad and final bit coincide
            let exp = external_linear_expr(&leaf_in);
            for i in 0..WIDTH {
                fb.assert_eq(st[i].clone(), exp[i].clone());
            }
            fb.assert_one(ring[0].clone());
            for k in 1..ROWS_PER_PERM {
                fb.assert_zero(ring[k].clone());
            }
            for j in 0..N_STAGES {
                if j == S_LEAF {
                    fb.assert_one(stage[j].clone());
                } else {
                    fb.assert_zero(stage[j].clone());
                }
            }
            fb.assert_eq(rem.clone(), cst(BabyBear::new((self.depth - 1) as u32)));
            for j in 0..DELTAS {
                fb.assert_eq(acc[j].clone(), bit[j].clone());
            }
        }
        // ---------------- last row ----------------
        b.when_last_row().assert_one(stage[S_PAD].clone());

        // ---------------- every row ----------------
        b.assert_bool(dir.clone());
        b.assert_zero(rem.clone() * isz.clone());
        b.assert_eq(isz.clone(), one.clone() - rem.clone() * inv.clone());
        for j in 0..DELTAS {
            b.assert_bool(bit[j].clone());
            // No bits outside the window.
            b.assert_zero((one.clone() - sel.clone()) * bit[j].clone());
            // At the end of the window the accumulator equals the delta.
            b.assert_zero(window_end.clone() * (acc[j].clone() - deltas[j].clone()));
        }
        for i in 0..WIDE_DIGEST_ELEMS {
            b.assert_zero(
                ring21.clone()
                    * stage[S_NULL1].clone()
                    * (st[i].clone() - pubs[PUB_NULL + i].clone()),
            );
            b.assert_zero(
                ring21.clone()
                    * stage[S_NODE2].clone()
                    * isz.clone()
                    * (st[i].clone() - pubs[PUB_ROOT + i].clone()),
            );
        }

        // ---------------- transitions ----------------
        let mut cs: Vec<AB::Expr> = Vec::new();
        cs.extend(ring_rotation_constraints::<AB>(ring, nring));
        cs.extend(round_transition_constraints::<AB>(ring, st, nst));

        // Permutation boundary (phase 21 -> next phase 0).
        {
            let cont = nstage[S_CRED1].clone()
                + nstage[S_CRED2].clone()
                + nstage[S_NULL1].clone()
                + nstage[S_NODE1].clone()
                + nstage[S_NODE2].clone();
            let mut node: Vec<AB::Expr> = Vec::with_capacity(2 * WIDE_DIGEST_ELEMS);
            for i in 0..WIDE_DIGEST_ELEMS {
                node.push(nr[i].clone() + ndir.clone() * (nsib[i].clone() - nr[i].clone()));
            }
            for i in 0..WIDE_DIGEST_ELEMS {
                node.push(nsib[i].clone() + ndir.clone() * (nr[i].clone() - nsib[i].clone()));
            }
            let dl = credential_leaf_domain_bb();
            let dn = credential_null_domain_bb();
            let mut block: Vec<AB::Expr> = vec![zero.clone(); WIDTH];
            let mut add = |lane: usize, gate: &AB::Expr, v: AB::Expr| {
                block[lane] = block[lane].clone() + gate.clone() * v;
            };
            // CRED0: dl0 dl1 C0..C4 (R holds C after LEAF).
            add(0, &nstage[S_CRED0], cst(dl[0]));
            add(1, &nstage[S_CRED0], cst(dl[1]));
            for k in 0..5 {
                add(2 + k, &nstage[S_CRED0], nr[k].clone());
            }
            // CRED1: C5..C8 a0 a1 a2.
            for k in 0..4 {
                add(k, &nstage[S_CRED1], nr[5 + k].clone());
            }
            for k in 0..3 {
                add(4 + k, &nstage[S_CRED1], nattr[k].clone());
            }
            // CRED2: a3 ‖ pad at lane 1 ‖ final bit at lane 6.
            add(0, &nstage[S_CRED2], nattr[3].clone());
            add(1, &nstage[S_CRED2], one.clone());
            add(6, &nstage[S_CRED2], one.clone());
            // NULL0: dn0 dn1 t0..t4.
            add(0, &nstage[S_NULL0], cst(dn[0]));
            add(1, &nstage[S_NULL0], cst(dn[1]));
            for k in 0..5 {
                add(2 + k, &nstage[S_NULL0], nt[k].clone());
            }
            // NULL1: t5 c0..c3 1 1 (public ctx).
            add(0, &nstage[S_NULL1], nt[5].clone());
            for k in 0..CTX_ELEMS {
                add(1 + k, &nstage[S_NULL1], pubs[PUB_CTX + k].clone());
            }
            add(5, &nstage[S_NULL1], one.clone());
            add(6, &nstage[S_NULL1], one.clone());
            // NODE blocks: node[0..7], node[7..14], node[14..18] ‖ pad at lanes 4 and 6.
            for k in 0..7 {
                add(k, &nstage[S_NODE0], node[k].clone());
                add(k, &nstage[S_NODE1], node[7 + k].clone());
            }
            for k in 0..4 {
                add(k, &nstage[S_NODE2], node[14 + k].clone());
            }
            add(4, &nstage[S_NODE2], one.clone());
            add(6, &nstage[S_NODE2], one.clone());

            let pre: Vec<AB::Expr> = (0..WIDTH)
                .map(|i| cont.clone() * st[i].clone() + block[i].clone())
                .collect();
            let target = external_linear_expr(&pre);
            for i in 0..WIDTH {
                cs.push(ring21.clone() * (nst[i].clone() - target[i].clone()));
            }
        }

        // Stage successor at the boundary; hold elsewhere.
        {
            let nz = one.clone() - isz.clone();
            let succ: [AB::Expr; N_STAGES] = [
                zero.clone(),
                stage[S_LEAF].clone(),
                stage[S_CRED0].clone(),
                stage[S_CRED1].clone(),
                stage[S_CRED2].clone(),
                stage[S_NULL0].clone(),
                stage[S_NULL1].clone() + stage[S_NODE2].clone() * nz,
                stage[S_NODE0].clone(),
                stage[S_NODE1].clone(),
                stage[S_PAD].clone() + stage[S_NODE2].clone() * isz.clone(),
            ];
            for j in 0..N_STAGES {
                cs.push(
                    nstage[j].clone()
                        - ((one.clone() - ring21.clone()) * stage[j].clone()
                            + ring21.clone() * succ[j].clone()),
                );
            }
        }

        // Registers.
        let cap = ring21.clone()
            * (stage[S_LEAF].clone() + stage[S_CRED2].clone() + stage[S_NODE2].clone());
        for i in 0..WIDE_DIGEST_ELEMS {
            cs.push(nr[i].clone() - (r[i].clone() + cap.clone() * (st[i].clone() - r[i].clone())));
        }
        for k in 0..SECRET_T_ELEMS {
            cs.push(nt[k].clone() - t[k].clone());
        }
        for k in 0..CRED_ATTRS {
            cs.push(nattr[k].clone() - attr[k].clone());
        }
        let chg = ring21.clone() * stage[S_NODE2].clone();
        let keep = one.clone() - chg.clone();
        for i in 0..WIDE_DIGEST_ELEMS {
            cs.push(keep.clone() * (nsib[i].clone() - sib[i].clone()));
        }
        cs.push(keep * (ndir.clone() - dir.clone()));
        cs.push(nrem.clone() - (rem.clone() - chg));
        // Range accumulators: shift in one bit per window row, hold outside.
        for j in 0..DELTAS {
            cs.push(
                nsel.clone() * (nacc[j].clone() - (two.clone() * acc[j].clone() + nbit[j].clone()))
                    + (one.clone() - nsel.clone()) * (nacc[j].clone() - acc[j].clone()),
            );
        }

        let mut tb = b.when_transition();
        for c in cs {
            tb.assert_zero(c);
        }
    }
}

// ============================= trace generation =============================

struct PermSpec {
    stage: usize,
    input: [BabyBear; WIDTH],
    r: WideDigestBb,
    sib: WideDigestBb,
    dir: bool,
    rem: BabyBear,
}

/// Canonical integer value of a range delta, or `None` if it is not `< 2^29`.
fn delta_u32(d: BabyBear) -> Option<u32> {
    let v = d.as_canonical_u32();
    (v < RANGE_LIMIT).then_some(v)
}

/// Generate the credential trace. Returns `(trace, nullifier, root)`; `root` is the root the
/// honest path reaches. Refuses invalid bounds and a false predicate instead of producing a
/// trace that cannot satisfy the AIR.
pub fn generate_credential_trace_bb(
    w: &CredentialWitness,
    ctx: &[BabyBear; CTX_ELEMS],
    bounds: &CredentialBounds,
) -> Result<(RowMajorMatrix<BabyBear>, WideDigestBb, WideDigestBb), CredentialError> {
    let depth = w.path_bits.len();
    if depth == 0 || depth != w.siblings.len() {
        return Err(CredentialError::BadPath);
    }
    if !bounds.is_valid() {
        return Err(CredentialError::InvalidBounds);
    }
    let bv = bounds.as_array().map(BabyBear::new);
    let a = &w.attrs;
    let deltas = [a[0] - bv[0], bv[1] - a[0], a[1] - bv[2], bv[3] - a[1]];
    let mut dvals = [0u32; DELTAS];
    for j in 0..DELTAS {
        dvals[j] = delta_u32(deltas[j]).ok_or(CredentialError::PredicateFalse)?;
    }

    let zero = BabyBear::ZERO;
    let one = BabyBear::ONE;
    let digest = |o: &[BabyBear; WIDTH]| -> WideDigestBb { core::array::from_fn(|i| o[i]) };
    let zero_d = [zero; WIDE_DIGEST_ELEMS];
    let (sib0, dir0) = (w.siblings[0], w.path_bits[0]);
    let rem0 = BabyBear::new((depth - 1) as u32);
    let mut specs: Vec<PermSpec> = Vec::new();
    let mut push = |stage, input, r, sib, dir, rem| {
        specs.push(PermSpec {
            stage,
            input,
            r,
            sib,
            dir,
            rem,
        })
    };

    // LEAF: C = H(t).
    let mut leaf_in = [zero; WIDTH];
    leaf_in[..SECRET_T_ELEMS].copy_from_slice(&w.t);
    leaf_in[SECRET_T_ELEMS] = one;
    let c = digest(&perm_output(leaf_in));
    push(S_LEAF, leaf_in, zero_d, sib0, dir0, rem0);

    // CRED0..2: L = H(dl ‖ C ‖ attrs).
    let dl = credential_leaf_domain_bb();
    let mut c0 = [zero; WIDTH];
    c0[0] = dl[0];
    c0[1] = dl[1];
    c0[2..7].copy_from_slice(&c[..5]);
    let mut c1 = perm_output(c0);
    for k in 0..4 {
        c1[k] += c[5 + k];
    }
    for k in 0..3 {
        c1[4 + k] += a[k];
    }
    let mut c2 = perm_output(c1);
    c2[0] += a[3];
    c2[1] += one;
    c2[6] += one;
    let leaf = digest(&perm_output(c2));
    for (stage, input) in [(S_CRED0, c0), (S_CRED1, c1), (S_CRED2, c2)] {
        push(stage, input, c, sib0, dir0, rem0);
    }

    // NULL0..1: N = H(dn ‖ t ‖ ctx).
    let dn = credential_null_domain_bb();
    let mut n0 = [zero; WIDTH];
    n0[0] = dn[0];
    n0[1] = dn[1];
    n0[2..7].copy_from_slice(&w.t[..5]);
    let mut n1 = perm_output(n0);
    n1[0] += w.t[5];
    for k in 0..CTX_ELEMS {
        n1[1 + k] += ctx[k];
    }
    n1[5] += one;
    n1[6] += one;
    let nullifier = digest(&perm_output(n1));
    for (stage, input) in [(S_NULL0, n0), (S_NULL1, n1)] {
        push(stage, input, leaf, sib0, dir0, rem0);
    }

    // Levels.
    let mut running = leaf;
    for lvl in 0..depth {
        let (sib, dir) = (w.siblings[lvl], w.path_bits[lvl]);
        let rem = BabyBear::new((depth - 1 - lvl) as u32);
        let (left, right) = if dir { (sib, running) } else { (running, sib) };
        let mut node = [zero; 2 * WIDE_DIGEST_ELEMS];
        node[..WIDE_DIGEST_ELEMS].copy_from_slice(&left);
        node[WIDE_DIGEST_ELEMS..].copy_from_slice(&right);
        let mut i0 = [zero; WIDTH];
        i0[..7].copy_from_slice(&node[..7]);
        let mut i1 = perm_output(i0);
        for k in 0..7 {
            i1[k] += node[7 + k];
        }
        let mut i2 = perm_output(i1);
        for k in 0..4 {
            i2[k] += node[14 + k];
        }
        i2[4] += one;
        i2[6] += one;
        let o2 = perm_output(i2);
        for (stage, input) in [(S_NODE0, i0), (S_NODE1, i1), (S_NODE2, i2)] {
            push(stage, input, running, sib, dir, rem);
        }
        running = digest(&o2);
    }
    let root = running;
    let (last_sib, last_dir) = (w.siblings[depth - 1], w.path_bits[depth - 1]);
    let height = credential_trace_height(depth);
    let total_perms = height.div_ceil(ROWS_PER_PERM);
    for _ in credential_num_perms(depth)..total_perms {
        push(S_PAD, [zero; WIDTH], root, last_sib, last_dir, -one);
    }

    let mut cells: Vec<BabyBear> = Vec::with_capacity(height * CRED_ROW_WIDTH);
    let mut acc = [0u32; DELTAS];
    let mut row_idx = 0usize;
    'outer: for spec in &specs {
        let states = perm_states(spec.input);
        for (p, state) in states.iter().enumerate() {
            if row_idx == height {
                break 'outer;
            }
            let mut row = [zero; CRED_ROW_WIDTH];
            row[STATE..STATE + WIDTH].copy_from_slice(state);
            row[RING + p] = one;
            row[STAGE + spec.stage] = one;
            row[T..T + SECRET_T_ELEMS].copy_from_slice(&w.t);
            row[ATTR..ATTR + CRED_ATTRS].copy_from_slice(a);
            row[R..R + WIDE_DIGEST_ELEMS].copy_from_slice(&spec.r);
            row[SIB..SIB + WIDE_DIGEST_ELEMS].copy_from_slice(&spec.sib);
            row[DIR] = if spec.dir { one } else { zero };
            row[REM] = spec.rem;
            if spec.rem == zero {
                row[ISZ] = one;
            } else {
                row[INV] = spec.rem.inverse();
            }
            for j in 0..DELTAS {
                if row_idx < RANGE_BITS {
                    let bit = (dvals[j] >> (RANGE_BITS - 1 - row_idx)) & 1;
                    acc[j] = 2 * acc[j] + bit;
                    row[BIT + j] = BabyBear::new(bit);
                }
                row[ACC + j] = BabyBear::new(acc[j]);
            }
            cells.extend_from_slice(&row);
            row_idx += 1;
        }
    }
    debug_assert_eq!(cells.len(), height * CRED_ROW_WIDTH);
    debug_assert_eq!(acc, dvals);
    Ok((RowMajorMatrix::new(cells, CRED_ROW_WIDTH), nullifier, root))
}

fn statement_for(
    w: &CredentialWitness,
    ctx: &[BabyBear; CTX_ELEMS],
    bounds: &CredentialBounds,
    signal: &[BabyBear; CRED_SIGNAL_ELEMS],
) -> Result<(RowMajorMatrix<BabyBear>, CredentialStatement), CredentialError> {
    let (trace, nullifier, root) = generate_credential_trace_bb(w, ctx, bounds)?;
    Ok((
        trace,
        CredentialStatement {
            root,
            ctx: *ctx,
            nullifier,
            bounds: *bounds,
            signal: *signal,
        },
    ))
}

/// Prove a credential presentation in zero knowledge under `profile`, with masks seeded from the
/// OS CSPRNG. Returns the statement (its `root` is the one the path reaches) and the proof.
pub fn prove_credential_bb_zk(
    profile: ZkProfileBb,
    w: &CredentialWitness,
    ctx: &[BabyBear; CTX_ELEMS],
    bounds: &CredentialBounds,
    signal: &[BabyBear; CRED_SIGNAL_ELEMS],
) -> Result<(CredentialStatement, lib_q_stark::Proof<ZkBbConfig>), CredentialError> {
    let (trace, st) = statement_for(w, ctx, bounds, signal)?;
    let depth = w.path_bits.len();
    let height = credential_trace_height(depth);
    if height < profile.min_rows() {
        return Err(CredentialError::Prover(
            lib_q_stark::ProverError::TraceTooShortToHide {
                height,
                min: profile.min_rows(),
            },
        ));
    }
    let config = profile.prover_config().map_err(CredentialError::Prover)?;
    let air = NarrowCredentialBbAir { depth };
    let proof = lib_q_stark::prove(&config, &air, trace, &credential_public_values_bb(&st))
        .map_err(CredentialError::Prover)?;
    Ok((st, proof))
}

/// Verify a zero-knowledge credential presentation made under `profile` for a tree of `depth`
/// levels. Refuses out-of-range public bounds before running the STARK verifier, and a proof
/// whose trace is below the profile's hiding floor.
pub fn verify_credential_bb_zk(
    profile: ZkProfileBb,
    depth: usize,
    proof: &lib_q_stark::Proof<ZkBbConfig>,
    st: &CredentialStatement,
) -> bool {
    depth >= 1
        && st.bounds.is_valid()
        && profile.accepts_degree_bits(proof.degree_bits)
        && lib_q_stark::verify(
            &profile.verifier_config(),
            &NarrowCredentialBbAir { depth },
            proof,
            &credential_public_values_bb(st),
        )
        .is_ok()
}

#[cfg(test)]
mod tests {
    use lib_q_stark_field_testing::assert_rejects_changed_public_inputs;
    use lib_q_stark_matrix::Matrix;

    use super::*;
    use crate::air::wide_merkle_path_baby_bear::compress_bb;
    use crate::check_constraints;

    const P: u32 = 2_013_265_921;

    fn lcg(seed: u32, n: usize) -> Vec<BabyBear> {
        let mut x = seed.wrapping_mul(2_654_435_761).wrapping_add(7);
        (0..n)
            .map(|_| {
                x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                BabyBear::new(x % P)
            })
            .collect()
    }

    /// Birth day 9000 (days since an epoch), expiry day 21000, two opaque attributes.
    pub(crate) fn witness(depth: usize, seed: u32) -> (CredentialWitness, WideDigestBb) {
        let t: [BabyBear; SECRET_T_ELEMS] = lcg(seed, SECRET_T_ELEMS).try_into().unwrap();
        let opaque = lcg(seed + 2, 2);
        let attrs = [
            BabyBear::new(9000),
            BabyBear::new(21_000),
            opaque[0],
            opaque[1],
        ];
        let mut running = credential_leaf_bb(&credential_holder_commitment_bb(&t), &attrs);
        let (mut bits, mut sibs) = (Vec::new(), Vec::new());
        for lvl in 0..depth {
            let sib: WideDigestBb = lcg(seed * 1009 + lvl as u32 + 3, WIDE_DIGEST_ELEMS)
                .try_into()
                .unwrap();
            let dir = (seed as usize + lvl) & 1 == 1;
            bits.push(dir);
            sibs.push(sib);
            running = if dir {
                compress_bb(&sib, &running)
            } else {
                compress_bb(&running, &sib)
            };
        }
        (
            CredentialWitness {
                t,
                attrs,
                path_bits: bits,
                siblings: sibs,
            },
            running,
        )
    }

    fn ctx(seed: u32) -> [BabyBear; CTX_ELEMS] {
        lcg(seed + 1, CTX_ELEMS).try_into().unwrap()
    }

    fn signal(seed: u32) -> [BabyBear; CRED_SIGNAL_ELEMS] {
        lcg(seed + 5, CRED_SIGNAL_ELEMS).try_into().unwrap()
    }

    /// "Born on or before day 12000 and not expired on day 20000."
    const BOUNDS: CredentialBounds = CredentialBounds {
        lo0: 0,
        hi0: 12_000,
        lo1: 20_000,
        hi1: RANGE_LIMIT - 1,
    };

    fn statement(
        w: &CredentialWitness,
        root: WideDigestBb,
        c: [BabyBear; CTX_ELEMS],
        bounds: CredentialBounds,
    ) -> CredentialStatement {
        CredentialStatement {
            root,
            ctx: c,
            nullifier: credential_nullifier_bb(&w.t, &c),
            bounds,
            signal: signal(0),
        }
    }

    fn trace_and_pubs(depth: usize, seed: u32) -> (RowMajorMatrix<BabyBear>, CredentialStatement) {
        let (w, root) = witness(depth, seed);
        let c = ctx(seed);
        let (trace, null, r) = generate_credential_trace_bb(&w, &c, &BOUNDS).unwrap();
        assert_eq!(r, root, "AIR root equals the value-level tree root");
        let st = statement(&w, root, c, BOUNDS);
        assert_eq!(
            null, st.nullifier,
            "AIR nullifier equals the value-level nullifier"
        );
        (trace, st)
    }

    #[test]
    fn honest_trace_matches_reference_and_satisfies_constraints() {
        for depth in [1usize, 2, 3, 4] {
            let (trace, st) = trace_and_pubs(depth, depth as u32 + 10);
            assert_eq!(trace.height(), credential_trace_height(depth));
            check_constraints(
                &NarrowCredentialBbAir { depth },
                &trace,
                &credential_public_values_bb(&st),
            );
        }
    }

    #[test]
    fn domains_are_distinct_from_each_other_and_from_membership() {
        let m = crate::air::unlinkable_membership_baby_bear::membership_domain_bb();
        assert_ne!(credential_leaf_domain_bb(), credential_null_domain_bb());
        assert_ne!(credential_null_domain_bb(), m);
        assert_ne!(credential_leaf_domain_bb(), m);
    }

    #[test]
    fn nullifier_depends_on_ctx_not_on_attributes_or_path() {
        let (w1, _) = witness(3, 40);
        let mut w2 = w1.clone();
        w2.attrs[2] += BabyBear::ONE;
        let c = ctx(40);
        let (_, n1, r1) = generate_credential_trace_bb(&w1, &c, &BOUNDS).unwrap();
        let (_, n2, r2) = generate_credential_trace_bb(&w2, &c, &BOUNDS).unwrap();
        assert_eq!(n1, n2, "same holder, same ctx -> same nullifier");
        assert_ne!(r1, r2, "a different attribute is a different leaf");
        let (_, n3, _) = generate_credential_trace_bb(&w1, &ctx(41), &BOUNDS).unwrap();
        assert_ne!(n1, n3, "different ctx -> different nullifier");
    }

    #[test]
    fn generator_refuses_false_predicates_and_bad_bounds() {
        let (w, _) = witness(2, 3);
        let c = ctx(3);
        for bounds in [
            CredentialBounds {
                hi0: 8_999,
                ..BOUNDS
            }, // born too late
            CredentialBounds {
                lo0: 9_001,
                hi0: 12_000,
                ..BOUNDS
            },
            CredentialBounds {
                lo1: 21_001,
                ..BOUNDS
            }, // expired
            CredentialBounds {
                hi1: 20_999,
                ..BOUNDS
            },
        ] {
            assert!(matches!(
                generate_credential_trace_bb(&w, &c, &bounds),
                Err(CredentialError::PredicateFalse)
            ));
        }
        // Boundaries are inclusive.
        let tight = CredentialBounds {
            lo0: 9_000,
            hi0: 9_000,
            lo1: 21_000,
            hi1: 21_000,
        };
        assert!(generate_credential_trace_bb(&w, &c, &tight).is_ok());
        assert!(matches!(
            generate_credential_trace_bb(
                &w,
                &c,
                &CredentialBounds {
                    hi1: RANGE_LIMIT,
                    ..BOUNDS
                }
            ),
            Err(CredentialError::InvalidBounds)
        ));
        let mut big = w.clone();
        big.attrs[0] = BabyBear::new(P - 1); // "negative" attribute
        assert!(matches!(
            generate_credential_trace_bb(&big, &c, &CredentialBounds::OPEN),
            Err(CredentialError::PredicateFalse)
        ));
    }

    /// A trace built for wide bounds must not satisfy a statement with a bound it violates.
    #[test]
    fn statement_bounds_the_witness_does_not_meet_are_rejected() {
        let depth = 2;
        let (w, root) = witness(depth, 12);
        let c = ctx(12);
        let (trace, _, _) = generate_credential_trace_bb(&w, &c, &BOUNDS).unwrap();
        let air = NarrowCredentialBbAir { depth };
        for bad in [
            CredentialBounds {
                hi0: 8_999,
                ..BOUNDS
            },
            CredentialBounds {
                lo1: 21_001,
                ..BOUNDS
            },
        ] {
            let pubs = credential_public_values_bb(&statement(&w, root, c, bad));
            let res = std::panic::catch_unwind(|| check_constraints(&air, &trace, &pubs));
            assert!(res.is_err(), "bounds {bad:?} were accepted");
        }
    }

    /// Forge the range bits for an out-of-range attribute (low 29 bits of the wrapped delta):
    /// the accumulator check must reject it.
    #[test]
    fn forged_range_bits_for_a_false_predicate_are_rejected() {
        let depth = 2;
        let (mut w, _) = witness(depth, 13);
        let c = ctx(13);
        let (mut trace, _, _) =
            generate_credential_trace_bb(&w, &c, &CredentialBounds::OPEN).unwrap();
        // Claim hi0 = 8_000 while a0 = 9_000: delta hi0 - a0 = p - 1000.
        let bounds = CredentialBounds {
            hi0: 8_000,
            ..CredentialBounds::OPEN
        };
        let wrapped = (BabyBear::new(8_000) - w.attrs[0]).as_canonical_u32();
        let forged = wrapped & (RANGE_LIMIT - 1);
        let mut acc = 0u32;
        for row in 0..RANGE_BITS {
            let bit = (forged >> (RANGE_BITS - 1 - row)) & 1;
            acc = 2 * acc + bit;
            trace.values[row * CRED_ROW_WIDTH + BIT + 1] = BabyBear::new(bit);
            trace.values[row * CRED_ROW_WIDTH + ACC + 1] = BabyBear::new(acc);
        }
        for row in RANGE_BITS..trace.height() {
            trace.values[row * CRED_ROW_WIDTH + ACC + 1] = BabyBear::new(acc);
        }
        // Recompute the leaf/root for the real attribute so only the range check can fail.
        w.attrs[0] = BabyBear::new(9_000);
        let mut root = credential_leaf_bb(&credential_holder_commitment_bb(&w.t), &w.attrs);
        for (dir, sib) in w.path_bits.iter().zip(&w.siblings) {
            root = if *dir {
                compress_bb(sib, &root)
            } else {
                compress_bb(&root, sib)
            };
        }
        let pubs = credential_public_values_bb(&statement(&w, root, c, bounds));
        let air = NarrowCredentialBbAir { depth };
        let res = std::panic::catch_unwind(|| check_constraints(&air, &trace, &pubs));
        assert!(res.is_err(), "forged range decomposition accepted");
    }

    /// The AIR alone accepts a proof for an out-of-range public bound: `lo0 = p - 1` with
    /// `attrs[0] = 9000` gives `d_lo = 9001 < 2^29` and a decomposable `d_hi`. Only the
    /// verifier's `bounds.is_valid()` gate refuses it. This test pins that gate: remove it and
    /// the two verifier assertions below fail.
    #[test]
    fn verifier_refuses_out_of_range_public_bounds_the_air_accepts() {
        let depth = 2;
        let (w, _) = witness(depth, 23);
        let c = ctx(23);
        let s = signal(23);
        // Honest deltas for OPEN bounds, then rewrite delta 0 (`a0 - lo0`) to 9001, the value
        // `lo0 = p - 1`, `a0 = 9000` produces. `generate_credential_trace_bb` refuses invalid
        // bounds, so the trace is built for OPEN and patched.
        let (mut trace, nullifier, root) =
            generate_credential_trace_bb(&w, &c, &CredentialBounds::OPEN).unwrap();
        let d_lo = 9_001u32;
        let mut acc = 0u32;
        for row in 0..RANGE_BITS {
            let bit = (d_lo >> (RANGE_BITS - 1 - row)) & 1;
            acc = 2 * acc + bit;
            trace.values[row * CRED_ROW_WIDTH + BIT] = BabyBear::new(bit);
            trace.values[row * CRED_ROW_WIDTH + ACC] = BabyBear::new(acc);
        }
        for row in RANGE_BITS..trace.height() {
            trace.values[row * CRED_ROW_WIDTH + ACC] = BabyBear::new(acc);
        }
        let bounds = CredentialBounds {
            lo0: P - 1,
            hi0: RANGE_LIMIT - 1,
            lo1: 0,
            hi1: RANGE_LIMIT - 1,
        };
        assert!(!bounds.is_valid(), "p - 1 must be out of range");
        let st = CredentialStatement {
            root,
            ctx: c,
            nullifier,
            bounds,
            signal: s,
        };
        let pubs = credential_public_values_bb(&st);
        let air = NarrowCredentialBbAir { depth };
        // The AIR by itself accepts: 9001 < 2^29 and 2^29 - 1 - 9000 < 2^29.
        check_constraints(&air, &trace, &pubs);

        let zk = ZkProfileBb::DEFAULT.prover_config().expect("entropy");
        let zk_proof = lib_q_stark::prove(&zk, &air, trace, &pubs).expect("prove zk");
        assert!(
            !verify_credential_bb_zk(ZkProfileBb::DEFAULT, depth, &zk_proof, &st),
            "zk verifier accepted an out-of-range bound"
        );
    }

    #[test]
    fn wrong_public_values_are_rejected() {
        let depth = 3;
        let (trace, st) = trace_and_pubs(depth, 5);
        let air = NarrowCredentialBbAir { depth };
        let good = credential_public_values_bb(&st);
        // root, ctx, nullifier and bounds cells (the signal is not a constraint input).
        for idx in [
            PUB_ROOT,
            PUB_ROOT + 8,
            PUB_CTX,
            PUB_CTX + 3,
            PUB_NULL,
            PUB_NULL + 8,
            PUB_BOUNDS + 1,
            PUB_BOUNDS + 2,
        ] {
            let mut bad = good.clone();
            bad[idx] += BabyBear::ONE;
            let res = std::panic::catch_unwind(|| check_constraints(&air, &trace, &bad));
            assert!(res.is_err(), "public value {idx} not bound");
        }
        let res = std::panic::catch_unwind(|| {
            check_constraints(&NarrowCredentialBbAir { depth: depth + 1 }, &trace, &good)
        });
        assert!(res.is_err(), "depth not bound");
    }

    /// Corrupt every column at rows in each region; each must be rejected.
    #[test]
    fn corruption_of_any_cell_is_rejected() {
        let depth = 3;
        let (trace, st) = trace_and_pubs(depth, 9);
        let pubs = credential_public_values_bb(&st);
        let air = NarrowCredentialBbAir { depth };
        let h = trace.height();
        // range window (LEAF), window end (CRED0 phase 6), CRED1, NULL1, level 1, PAD.
        for &row in &[3usize, 28, 50, 22 * 5 + 4, 22 * 9 + 3, h - 2] {
            for col in 0..CRED_ROW_WIDTH {
                let mut bad = trace.clone();
                bad.values[row * CRED_ROW_WIDTH + col] += BabyBear::ONE;
                let res = std::panic::catch_unwind(|| check_constraints(&air, &bad, &pubs));
                assert!(
                    res.is_err(),
                    "corrupting row {row} col {col} was not rejected"
                );
            }
        }
    }

    #[test]
    fn prove_verify_roundtrip_signal_binding_and_tamper() {
        let profile = ZkProfileBb::DEFAULT;
        let depth = 4;
        let (w, root) = witness(depth, 21);
        let (st, proof) =
            prove_credential_bb_zk(profile, &w, &ctx(21), &BOUNDS, &signal(21)).expect("prove");
        assert_eq!(st.root, root);

        let honest = (depth, st);
        let change = |label: &'static str, i: usize, f: &dyn Fn(&mut CredentialStatement)| {
            let mut changed = honest.clone();
            f(&mut changed.1);
            ((label, i), changed)
        };
        let mut changed = Vec::from([
            change("bound", 0, &|s| s.bounds.lo0 ^= 1),
            change("bound", 1, &|s| s.bounds.hi0 ^= 1),
            change("bound", 2, &|s| s.bounds.lo1 ^= 1),
            change("bound", 3, &|s| s.bounds.hi1 ^= 1),
            change("out of range bound", 0, &|s| s.bounds.hi1 = RANGE_LIMIT),
            (("depth", depth + 1), (depth + 1, honest.1.clone())),
            (("depth", depth - 1), (depth - 1, honest.1.clone())),
        ]);
        for i in 0..WIDE_DIGEST_ELEMS {
            changed.push(change("root", i, &|s| s.root[i] += BabyBear::ONE));
            changed.push(change("nullifier", i, &|s| s.nullifier[i] += BabyBear::ONE));
        }
        for i in 0..CTX_ELEMS {
            changed.push(change("ctx", i, &|s| s.ctx[i] += BabyBear::ONE));
        }
        for i in 0..CRED_SIGNAL_ELEMS {
            changed.push(change("signal", i, &|s| s.signal[i] += BabyBear::ONE));
        }
        assert_rejects_changed_public_inputs(&honest, changed, |(depth, st)| {
            verify_credential_bb_zk(profile, *depth, &proof, st)
        });
    }

    /// The phone profile (early-stopped FRI, 67 queries) proves and verifies, its packed wire form
    /// round-trips to identical bytes and verifies after decoding, and a flipped byte anywhere in
    /// the packed form or a verifier with other FRI parameters is refused.
    #[test]
    fn phone_profile_packed_wire_round_trip_and_tamper() {
        use crate::wire::proof_pack::{pack, unpack};
        let profile = ZkProfileBb::PHONE;
        let depth = 8;
        let (w, _) = witness(depth, 23);
        let (st, proof) =
            prove_credential_bb_zk(profile, &w, &ctx(23), &BOUNDS, &signal(23)).expect("prove");
        assert!(verify_credential_bb_zk(profile, depth, &proof, &st));

        let raw = postcard::to_allocvec(&proof).unwrap();
        let packed = pack(&raw);
        assert!(packed.len() < raw.len(), "{} < {}", packed.len(), raw.len());
        assert_eq!(unpack(&packed).unwrap(), raw);
        let decoded: lib_q_stark::Proof<ZkBbConfig> =
            postcard::from_bytes(&unpack(&packed).unwrap()).unwrap();
        assert!(verify_credential_bb_zk(profile, depth, &decoded, &st));

        // Any single-byte change of the packed form is refused: the packing layer rejects
        // non-canonical forms and the proof layer rejects altered contents.
        for at in [packed.len() / 3, packed.len() / 2, packed.len() - 1] {
            let mut bad = packed.clone();
            bad[at] ^= 1;
            let accepted = unpack(&bad)
                .ok()
                .and_then(|r| postcard::from_bytes::<lib_q_stark::Proof<ZkBbConfig>>(&r).ok())
                .is_some_and(|p| verify_credential_bb_zk(profile, depth, &p, &st));
            assert!(!accepted, "flip at {at} accepted");
        }
        // A verifier with the default FRI parameters does not accept the phone-profile proof.
        assert!(!verify_credential_bb_zk(
            ZkProfileBb::DEFAULT,
            depth,
            &proof,
            &st
        ));
    }

    /// FRI-parameter sweep for the S2 credential proof (hiding config, depth 20), the data behind
    /// the size table in `docs/credential-narrow-trace-s2.md`.
    /// `cargo test -p lib-q-zkp --release --lib narrow_credential_baby_bear::tests::measure_credential_fri_sweep -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn measure_credential_fri_sweep() {
        use std::time::Instant;

        let depth = 20;
        let (w, _) = witness(depth, 77);
        let (c, s) = (ctx(77), signal(77));
        println!(
            "SWEEP,log_blowup,log_final_poly_len,queries,pow,prove_ms,verify_ms,bytes,commitments,opened_values,opening_proof,input_proofs,commit_openings,final_poly"
        );
        for (lb, fpl, q, pow) in [
            (4usize, 0usize, 96usize, 20usize),
            (4, 0, 67, 20),
            (4, 8, 67, 20),
            (5, 0, 52, 20),
            (5, 8, 52, 20),
            (6, 0, 43, 20),
            (6, 8, 43, 20),
        ] {
            let profile = ZkProfileBb::measurement_only(lb, fpl, q, pow);
            let t0 = Instant::now();
            let (st, proof) = prove_credential_bb_zk(profile, &w, &c, &BOUNDS, &s).expect("prove");
            let pm = t0.elapsed().as_secs_f64() * 1e3;
            let t1 = Instant::now();
            assert!(verify_credential_bb_zk(profile, depth, &proof, &st));
            let vm = t1.elapsed().as_secs_f64() * 1e3;
            let bytes = postcard::to_allocvec(&proof).unwrap().len();
            let cm = postcard::to_allocvec(&proof.commitments).unwrap().len();
            let ov = postcard::to_allocvec(&proof.opened_values).unwrap().len();
            let op = postcard::to_allocvec(&proof.opening_proof).unwrap().len();
            let fri = &proof.opening_proof.1;
            let ip: usize = fri
                .query_proofs
                .iter()
                .map(|x| postcard::to_allocvec(&x.input_proof).unwrap().len())
                .sum();
            let co: usize = fri
                .query_proofs
                .iter()
                .map(|x| {
                    postcard::to_allocvec(&x.commit_phase_openings)
                        .unwrap()
                        .len()
                })
                .sum();
            let fp = postcard::to_allocvec(&fri.final_poly).unwrap().len();
            println!(
                "SWEEP,{lb},{fpl},{q},{pow},{pm:.0},{vm:.1},{bytes},{cm},{ov},{op},{ip},{co},{fp}"
            );
        }
    }
}

#[cfg(test)]
mod debug_redaction {
    extern crate std;

    use super::*;

    #[test]
    fn debug_prints_no_secret() {
        assert_eq!(
            std::format!(
                "{:?}",
                CredentialWitness {
                    t: Default::default(),
                    attrs: Default::default(),
                    path_bits: std::vec![true],
                    siblings: Vec::new(),
                }
            ),
            "CredentialWitness { .. }"
        );
    }
}
