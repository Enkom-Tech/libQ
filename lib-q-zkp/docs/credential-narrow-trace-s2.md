# STARK credential and membership proofs with nullifiers (Track S, S2 and S3 input), RED / research

Source: ADR 231 section 6 approach E3, decision D5, section 12 card 29.
Code: `lib-q-zkp/src/air/narrow_credential_baby_bear.rs` (S2, new),
`lib-q-zkp/src/air/narrow_membership_baby_bear.rs` (S1, existing),
`lib-q-phone-bench` workloads `stark.credential_s2_zk` and `stark.membership_s1_zk`.

**Not a soundness or privacy claim.** The construction has had no independent cryptographic review
(section 5 lists what the review has to cover). The statement is a prototype, not frozen, with no wire
envelope and no KATs.

Register used below: **MEASURED** = run in this card's VM, command given. **INHERITED** = copied from
another document, not re-run here. **INFERRED** = reasoning, not measured.

## 1. What was built

### 1.1 Statement (`libq.zkfri.credential.v0`, prototype)

Public values (34 BabyBear cells): `root(9) ‖ ctx(4) ‖ N(9) ‖ lo0 hi0 lo1 hi1 ‖ signal(8)`.

The prover knows `t` (6 cells), `attrs` (4 cells) and a Merkle path such that

| relation | how the AIR enforces it |
|---|---|
| `C = H(t)`, the holder commitment | `LEAF` permutation, the same leaf hash as the S1 membership statement |
| `L = H(dom_leaf ‖ C ‖ attrs)` is a leaf under `root` | `CRED0..2` (15 absorbed cells, rate 7, `10*1` padding), then `NODE0..2` per level |
| `N = H(dom_null ‖ t ‖ ctx)` | `NULL0..1`, public `ctx` absorbed, output pinned to the public `N` |
| `lo0 ≤ attrs[0] ≤ hi0`, `lo1 ≤ attrs[1] ≤ hi1` | four 29-bit decompositions, one bit per row over rows 0..=28 (section 1.3) |
| `signal` bound to the proof | public value, absorbed into Fiat–Shamir before the first challenge; no constraint uses it (section 5, R2) |

`dom_leaf` and `dom_null` are the first two cells of the Poseidon2 wide hash of
`"libq.zkfri.credential.v0.leaf"` and `"libq.zkfri.credential.v0.nullifier"`. Both differ from the
membership domain (unit test `domains_are_distinct_from_each_other_and_from_membership`), so the
same `t` used in a membership tree and in a credential gives unrelated nullifiers.

### 1.2 Issuance model

The holder sends `C = H(t)` to the issuer. The issuer checks the attributes out of band, computes
`L = credential_leaf_bb(C, attrs)` and inserts `L` into its credential tree. A verifier needs only
the issuer's current root. Revocation means publishing a new root without the leaf. This is the
"issuance list" pattern (Semaphore-style, with attributes in the leaf). There is no signature inside
the circuit.

Privacy properties this model gives, INFERRED and not reviewed:

- The issuer learns `(C, attrs)` at issuance. It does not learn `t`, so it cannot compute any
  nullifier.
- A presentation reveals `root`, `ctx`, `N`, the bounds and the signal. It does not reveal `L`,
  `C`, the path position or the attributes beyond the predicate.
- Two presentations under the same `ctx` have the same `N`. That is the point: one show per
  context, Sybil resistance, last-vote-wins. Presentations under different `ctx` are unlinkable,
  provided the proof is zero-knowledge (hiding config) and the anonymity set is the whole tree.
- The anonymity set is the set of leaves under the root the verifier accepts. A root that the
  issuer publishes to one verifier only would shrink that set to the leaves added for it. Roots
  must be public and few, which is a deployment rule, not something the AIR can enforce.

### 1.3 Range predicate, and why it is 29 bits

Slot `j` uses the deltas `d_lo = a - lo` and `d_hi = hi - a` (mod p). Each is decomposed into
`RANGE_BITS = 29` bits, MSB first, one bit per row: `ACC[0] = BIT[0]`,
`ACC[r+1] = 2·ACC[r] + BIT[r+1]` on rows 0..=28, and `ACC[28] = d` at the window end. Outside the
window `BIT = 0` and `ACC` holds, so every cell of the trace is determined (unit test
`corruption_of_any_cell_is_rejected`).

Soundness argument (INFERRED, to be checked in review): the verifier refuses any public bound
`≥ 2^29`. `d_lo < 2^29` with `lo < 2^29` forces `a ∈ [lo, lo + 2^29)` with no wrap-around, because
`lo + 2^29 < 2^30 < p`. If `a > hi`, then `hi - a ∈ (-2^30, 0)` and its canonical residue is
`> p - 2^30 ≈ 9.4·10^8 > 2^29`, so `d_hi` has no 29-bit decomposition. Hence `lo ≤ a ≤ hi`.
**At 30 bits this argument fails**: `d_lo + d_hi < 2^31` can equal `hi - lo + p`.

The window is all of `LEAF` (22 rows) plus phases 0..=6 of `CRED0`. Both stages occur exactly once,
because the stage successor relation never returns to them. That is why no counter column is needed.
The cost is 8 columns for 4 deltas. A column-wise decomposition would have cost 116.

### 1.4 Layout and cost

88 columns: the 73 of S1, plus 3 more stages, 4 attribute columns and 8 range columns. The height
is `22·(6 + 3·depth) + 1` rounded up to a power of two: 1024 rows at depth 8, 2048 at depth 20, 4096
at depth 32 (the same heights as S1 at depth 20 and 32). The maximum constraint degree is 9, the
same as S1.

## 2. Measurements (MEASURED, this VM, not a phone)

Host: 2-vCPU microVM, `AMD EPYC` (cpuinfo), x86_64, single thread, release profile, no
`target-cpu=native`. The hiding (ZK) config `default_zk_config_bb` is used: blowup 16, 96 queries,
PoW 20, degree-8 challenge field, SHAKE256 Merkle with salted leaves. These are VM numbers. Only the
size column carries over to a phone (section 3).

ev: `phone-bench run --class desktop-x86 --iters 11 --depth D` for D in 8, 20, 32, run one after
another on an otherwise idle VM, then `python3 scripts/phone-bench-compare.py <json>`. The median of
11 is reported.

| workload | depth | rows × cols | prove ms | verify ms | proof bytes | peak RSS MiB |
|---|---|---|---|---|---|---|
| `stark.credential_s2_zk` (S2) | 8  | 1024 × 88 | 2868 | 19.5 | 699 291 | 64.4 |
| `stark.credential_s2_zk` (S2) | 20 | 2048 × 88 | 3958 | 20.9 | 760 522 | 123.8 |
| `stark.credential_s2_zk` (S2) | 32 | 4096 × 88 | 6746 | 22.9 | 824 766 | 242.0 |
| `stark.membership_s1_zk` (S1) | 8  | 1024 × 73 | 1610 | 19.4 | 691 271 | 62.0 |
| `stark.membership_s1_zk` (S1) | 20 | 2048 × 73 | 3154 | 20.9 | 752 310 | 119.3 |
| `stark.membership_s1_zk` (S1) | 32 | 4096 × 73 | 6052 | 22.9 | 816 510 | 233.8 |
| `stark.membership_bb_zk` (wide Arm B, stand-in) | 32 (depth 20 rounds up) | 32 × 1661 | 878 | 54.0 | 1 296 620 | 21.8 |
| `lattice.private_membership` (stand-in) | - | - | 0.1 | 0.0 | 2 310 | 2.6 |
| `lattice.opening` (stand-in) | - | - | 0.2 | 0.1 | 3 593 | 2.6 |

The raw JSON of these three runs is committed next to this file as `credential-narrow-trace-s2-vm-d{8,20,32}.json`.

Observations (MEASURED unless marked):

- The S2 proof is about 1% larger than S1 (+8 KB). It is slower to prove by 11% (depth 32), 25%
  (depth 20) and 78% (depth 8). The depth-8 gap is larger than the extra width explains, since both
  traces are 1024 rows. An earlier 5-iteration run at depth 8 gave 34%, so treat the time ratios as
  noisy. On size, attributes and range predicates are nearly free once the trace is narrow; the size
  is set by the Merkle path and FRI.
- Size grows by about 5 KB per tree level. Prove time and RSS roughly double with each doubling of
  the trace height.
- The wide Arm B AIR proves about 4x faster, because it has 32 rows instead of 2048, but its proof is
  1.7x larger and its verify is 2.6x slower.

### 2.1 FRI-parameter sweep (S2, depth 20, hiding config, one run each)

ev: `cargo test -p lib-q-zkp --release --lib narrow_credential_baby_bear::tests::measure_credential_fri_sweep -- --ignored --nocapture`

Security column: the FRI query term only, post-quantum, with grinding Grover-halved (PoW 20 counts as
10 bits). "proven" uses the BCIKS20 Thm 8.3 query term `(sqrt(ρ)(1 + 1/(2m)))^s` at `m = 3`, which is
the model in `docs/membership-arm-b-soundness-params.md`. "conj." is the capacity conjecture,
`s·log2(blowup)`. The overall soundness is still capped at 128 by the SHAKE256 Merkle collision.
ev for the column: `python3 -c "import math; print(s*-math.log2(math.sqrt(2**-lb)*(1+1/6))+10)"` (proven) and `s*lb+10` (conj.) for each row.
The other terms of that document were **not** recomputed for these configs (INFERRED: they do not
depend on the query count).

| log_blowup | queries | query term, PQ | prove ms | verify ms | proof bytes | opening_proof bytes |
|---|---|---|---|---|---|---|
| 4 | 96 | 180.7 proven (today's default) | 4312 | 23.9 | 760 316 | 748 062 |
| 4 | 67 | 129.1 proven | 4287 | 17.3 | 535 403 | 523 149 |
| 4 | 30 | 130 conj. | 4541 | 7.8 | 248 337 | 236 083 |
| 5 | 52 | 128.4 proven | 7500 | 14.6 | 444 119 | 431 846 |
| 5 | 24 | 130 conj. | 7558 | 6.7 | 213 444 | 201 171 |
| 6 | 43 | 129.4 proven | 11658 | 12.3 | 390 729 | 378 432 |
| 6 | 20 | 130 conj. | 11480 | 6.0 | 190 143 | 177 846 |

## 3. S3 assessment

S3 bounds (INHERITED from `scripts/phone-bench-compare.py`): phone prove ≤ 3 s, verify ≤ 50 ms,
peak RSS ≤ 256 MB, proof ≤ 200 KB.

- **Size: FAIL, independent of the host.** The proof bytes are the postcard encoding of the same
  `StarkProof` on any target. Only the hiding salts vary, and they have a fixed length. At the
  repository's 128-bit config the S2 proof is about 3.7x the bound at depth 20. The only swept
  config under 200 KB (blowup 64, 20 queries) relies on the capacity conjecture.
- **Prove time: not measured on a phone.** On this VM, S2 at depth 20 takes about 4 s with the
  default config and about 11.5 s with the one config that meets the size bound. A phone would
  have to prove almost 4x faster than one EPYC vCPU to meet 3 s with that config. INFERRED:
  unlikely, but only a phone run settles it.
- **Verify: PASS on this VM** (about 20 ms against a 50 ms bound). It still needs to be confirmed
  on the phone.
- **Peak RSS: under the bound on this VM** at depth 8 and 20. Depth 32 comes close to 256 MB
  (section 2 table). It needs a phone run.

On the size bound alone, S3 does not pass at 128-bit proven soundness with this proof stack, at
any depth measured. The phone run can only add the time and memory dimensions. Levers, none
measured: Merkle-path de-duplication or caps across queries (opening_proof is about 98% of the
bytes), a Poseidon2 Merkle hash (faster proving, but it leaves the NIST-track SHAKE256 commitment),
smaller digests (cuts into the 128-bit collision margin), or recursion/aggregation.

## 4. Comparison with the lattice track (card 31) for D5

The lattice track has no `libQ` implementation of the BLNS presentation yet (L4). The
`lattice.*` phone-bench workloads are stand-ins, so the lattice column below is INHERITED from
the LaZer reproduction, which ran C code with AVX2 on a desktop.

| | STARK E3 (this card) | lattice E4 (BLNS / LNP22, card 31) |
|---|---|---|
| statement | issuer tree + attributes + 2 range predicates + nullifier + signal, **implemented** | BLNS show with attributes, **not implemented in libQ** |
| proof size | 760 KB (128-bit proven FRI), 248 KB (conj.), MEASURED | about 29.1 KB show, INHERITED (`docs/lazer-blns-parameter-note.md` section 2); grows with the L2 rank bump, size not re-measured (`lib-q-zkp/docs/blns-138bit-parameter-set.md`) |
| prove / show time | about 4.1 s at depth 20 on a 2-vCPU EPYC VM, MEASURED | 0.15 s median on a 2-vCPU EPYC VM, LaZer C + AVX2, INHERITED |
| verify time | about 20 ms, MEASURED | not reported in the inherited notes |
| assumptions | hash only: Poseidon2 (round-count obligations O1/O4 open), SHAKE256, FRI proximity gaps | MLWE + MSIS: 129.2 / 129.4 bits on the default estimator model, 89 to 122 bits on other models (INHERITED, L1 note) |
| setup | transparent, issuer publishes a root | issuer key pair, blind issuance |
| issuance and revocation | issuer learns `(C, attrs)`; revocation = new root | blind issuance; revocation needs a separate mechanism |
| L5 / S3 phone bound on size | fails 200 KB by about 3.7x at 128-bit proven | 29.1 KB is under 64 KB (INHERITED, before the L2 rank bump) |

What this means for D5 (INFERRED; the decision is not this card's to make):

1. On every size and speed axis measured or inherited, the lattice show is one to two orders of
   magnitude cheaper than S2. What the STARK track has is conservative, hash-only assumptions and a
   working implementation of the full credential statement, nullifier included.
2. Read literally, the note's decision rule needs a phone run on both tracks. What this card
   adds: **S3 cannot pass on size at the repository's 128-bit proven parameters**, whatever the
   phone does. So the realistic D5 outcomes are "L5 pass → E4 lattice" or "neither → v1 pairwise
   credentials". "L5 fail and S3 pass" would need a conjecture-based FRI config and a fast phone.
3. For membership only (S1, no attributes) the same size wall applies: 752 KB at depth 20. It is
   not the "low hundreds of KB" the downstream doc hoped for.

## 5. RED review: what the review has to cover

Nothing below has been reviewed. Each item is something a reviewer must sign off before any
claim is made.

- **R1, range-check argument** (section 1.3). Check the 29-bit bound and the verifier's
  `bounds.is_valid()` precondition. The issuer must refuse slot-0 and slot-1 attributes `≥ 2^29`.
  That only affects completeness, but it is a deployment rule. The verifier gate is pinned by
  `verifier_refuses_out_of_range_public_bounds_the_air_accepts`: a patched trace for `lo0 = p - 1`
  passes `check_constraints` on its own, and both verifiers refuse it. Deleting either
  `bounds.is_valid()` check makes that test fail.
- **R2, signal binding through the transcript only.** The signal appears in no constraint. It is
  bound because `lib_q_stark::prover` observes all public values before sampling any challenge.
  Re-using a captured proof with a different signal therefore needs simulation-extractability of
  the Fiat–Shamir-compiled STARK for the extended statement, not just soundness. Arm A binds its
  signal with constrained columns. The two choices should be reconciled. Tested:
  `prove_verify_roundtrip_signal_binding_and_tamper` and `zk_prove_verify_roundtrip` reject a
  changed signal.
- **R3, leaf-sponge layout.** Check that `CRED0..2` match `poseidon2_wide_hash_bb` (unit-tested:
  the AIR root equals the value-level root at depths 1 to 4). Check that the 15-cell input with
  `10*1` padding is injective given the fixed length, and that domain separation from the
  membership and node hashes holds.
- **R4, nullifier.** `N` depends on `t` and `ctx` only, not on the attributes or the leaf, so
  re-issuing a credential with new attributes keeps the same nullifier per context. That is the
  intended behaviour for one-person-one-show, but the review should confirm it.
  The nullifier does not include the issuer root, so the same `t` presented to two issuers under one `ctx` yields linkable nullifiers; deployments must fold the issuer root or tree id into `ctx` when that matters.
- **R5, depth and height.** The depth is pinned by `rem` on row 0, and the root check is gated
  on `rem == 0`. As for S1, the trace height is not bound to the depth, so extra `PAD` rows are
  harmless but change `|D|` in the soundness accounting.
- **R6, zero knowledge.** Only the hiding config may be used for presentations. The transparent
  `prove_credential_bb` is for measurement only and leaks the witness through openings. Attributes
  are constant columns, and leakage through OOD openings relies on the hiding PCS's randomisation,
  the same assumption as the membership arms.
- **R7, inherited.** Poseidon2 round-count obligations O1/O4 and the FRI soundness accounting of
  `membership-arm-b-soundness-params.md`. The batching count `l` differs for this AIR and was not
  re-measured by `soundness_gate_shape_tests.rs`.

## 6. Verified vs not

Verified by running (this VM): 12 unit tests in `narrow_credential_baby_bear::tests`. They cover
reference equality of `C`, `L`, `N` and the root at depths 1 to 4; false predicates and invalid
bounds refused by the generator; inclusive bounds; tighter public bounds rejected by the AIR; an
out-of-range public bound the AIR accepts but both verifiers refuse; forged
range bits for a false predicate rejected; root, ctx, nullifier, bounds and depth bound; every cell
corrupted at six rows rejected; a transparent prove/verify with tampered signal, nullifier and
bounds rejected; and a ZK prove/verify. Also: the narrow-membership tests after the refactor, the
phone-bench runs and the FRI sweep above.

`cargo check --target aarch64-linux-android -p lib-q-phone-bench` and `--target aarch64-unknown-linux-gnu`
both pass (type-check only, not linked, not run).

**Not done:** any run on the reference phone (this VM has no Android device, NDK or adb; the
command is `scripts/phone-bench-android.sh -o phone.json -l "<device>"`, then
`scripts/phone-bench-compare.py phone.json`); a linked aarch64 binary or a wasm build of the new code; a wire
envelope and KATs; the soundness-gate shape test for this AIR; any independent review.
