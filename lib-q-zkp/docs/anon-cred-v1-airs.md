# libq.anon.v1 AIRs: rate-limited token, blind issuance, credential, membership

Status: RED. Constraint systems and negative tests only; no independent review of these AIRs has
been completed. Source: `air/anon_hash_v1.rs` (hash), `air/anon_v1_engine.rs` (constraints),
`air/anon_v1_trace.rs` (trace generation, hiding prover/verifier), and one statement module per
kind: `narrow_credential_v1`, `narrow_membership_v1`, `rate_limited_token_baby_bear`,
`issuance_request_baby_bear`. The frozen v0 AIRs are untouched.

## 1. The v1 hash

`H_role(m)`: Poseidon2-BabyBear, width 16, rate 7, capacity 9, digest = state cells `0..9` after
the last permutation. The capacity is initialised to `lane 7 = role`, `lane 8 = |m|`; `m` is
added to lanes `0..7` block by block (the last block zero-extended); there is no `10*1` padding.
For a fixed `(role, |m|)` two inputs share the first permutation input only if they are equal, so
the v0 collision `H(m) = H(m ‖ 1)` for `|m| ≡ 5 (mod 7)` does not exist (tested against the v0
hash). Every v1 hash is 3 permutations (inputs of 15 to 21 cells; the node is 18 cells).

| role | hash | input (cells) |
|---|---|---|
| 1 | commitment `C` | `dom_commit(1) ‖ issuer(6) ‖ t(9)` = 16 |
| 2 | credential leaf `L` | `dom_leaf(2) ‖ C(9) ‖ attrs(4)` = 15 |
| 3 | credential nullifier | `dom_null(1) ‖ issuer(6) ‖ t(9) ‖ ctx(4)` = 20 |
| 4 | membership nullifier | `dom_member(1) ‖ issuer(6) ‖ t(9) ‖ ctx(4)` = 20 |
| 5 | token nullifier | `dom_token(1) ‖ issuer(6) ‖ t(9) ‖ scope(4) ‖ j` = 21 |
| 6 | Merkle node | `left(9) ‖ right(9)` = 18 |

The issuer is 6 cells (185.4 bits: about `2^185` classical work and about `2^92.7` Grover work for
a key-grinding issuer to match another issuer's cells; 4 cells gave 123.6 bits). No post-quantum
level above 92.7 bits is claimed for issuer-id collisions. Six issuer cells and 21 cells for the token
nullifier still fit 3 permutations only with one domain cell, so every hash except the leaf uses one
(the role number in the capacity separates roles as well; the leaf keeps two so its input stays at
15 cells = 3 permutations). The domain cells are the first cells of `domain_of("libq.anon.v1.{commit,leaf,nullifier,membership,token}")`
(distinctness is a unit test). `t` has 9 cells: `9 · log2(2013265921) = 278.2` bits, so a Grover
search over `t` costs about `2^139`.

## 2. Shared layout

One Poseidon2 round per row, 22 rows per permutation, one-hot phase ring (22) and one-hot stage
over the permutation slots. Columns: `state(16) ‖ ring(22) ‖ stage(NS) ‖ t(9) ‖ attrs(4) ‖ ctr ‖
R(9) ‖ SIB(9) ‖ dir ‖ rem ‖ isz ‖ inv ‖ BIT(D) ‖ ACC(D)`; width `74 + NS + 2D`.

| kind | hash chain | NS | D | width | perms (`depth` levels) | min height |
|---|---|---|---|---|---|---|
| credential | commit, leaf, null(3), nodes | 13 | 4 | 95 | `9 + 3·depth` | 512 (depth 1) |
| membership | commit, null(4), nodes | 10 | 0 | 84 | `6 + 3·depth` | 256 (depth 1) |
| token | commit, leaf, null(5), nodes | 13 | 2 | 91 | `9 + 3·depth` | 512 (depth 1) |
| issuance | commit, leaf | 7 | 4 | 89 | 6 | 256 |

Trace height is the next power of two above `22 · perms + 1`. Constraint degree is 8 (the `x^7`
S-box).

## 3. Constraints (all kinds)

| # | constraint | where |
|---|---|---|
| 1 | first row: `state = M_E(commit block 0)` from `t` and the public issuer cells; ring and stage are the first slot; `rem = depth - 1` (0 without a path); `ACC = BIT` | first row |
| 2 | last row is the `PAD` stage | last row |
| 3 | `dir` boolean, `rem · isz = 0`, `isz = 1 - rem · inv` (no-path kinds: `inv = 0`) | every row |
| 4 | Poseidon2 round transition and ring rotation | every transition |
| 5 | permutation boundary: next state `= M_E(cont · state + block)` where `block` holds the hash-input cells of the next slot (public cells for issuer/ctx/scope, committed `t`/`attrs`/`ctr`, `R`, or the direction-selected `R`/`SIB`) and, on the first permutation of a hash, `role` and `len` in lanes 7 and 8; `cont = 1` on the 2nd and 3rd permutation of a hash | boundary |
| 6 | stage advances only at a boundary, in fixed order; node levels loop while `rem ≠ 0`, then `PAD` | transition |
| 7 | `R` is captured at the end of every commit, leaf and node hash and held otherwise | transition |
| 8 | `t`, `attrs`, `ctr` constant; `SIB`, `dir` constant within a level; `rem` decreases by one per level | transition |
| 9 | output pin: at the end of the last hash of the chain, `state[0..9] = N` (or `L` for issuance) | boundary row |
| 10 | root pin: at the end of the last node when `isz = 1`, `state[0..9] = root` | boundary row |
| 11 | range window (rows `0..=28`, the first two stages occur once each): `BIT` boolean and zero outside the window, `ACC' = 2·ACC + BIT` inside, `ACC = delta` at the window end | `D > 0` kinds |

Range deltas: credential and issuance `a0 - lo0, hi0 - a0, a1 - lo1, hi1 - a1`; token
`j, k - 1 - j`. Argument (as in the v0 credential AIR): each delta is a 29-bit integer, so with
bounds `< 2^29` the predicate holds over the integers without wrap-around. Token:
`j + (k - 1 - j) < 2^30 < p` and the sum is `≡ k - 1`, so it is an integer equality once the
verifier has refused `k - 1 ≥ 2^16`; hence `0 ≤ j ≤ k - 1`.

## 4. Statements

| statement | public cells (order) | private | pinned relations |
|---|---|---|---|
| credential (40) | `root(9) ctx(4) issuer(6) N(9) lo0 hi0 lo1 hi1 signal(8)` | `t`, `attrs`, path | `L = H2(dom ‖ H1(issuer, t) ‖ attrs)` under `root`; `N = H3(issuer, t, ctx)`; two predicates |
| membership (36) | `root(9) ctx(4) N(9) issuer(6) signal(8)` | `t`, path | `leaf = H1(issuer, t)` under `root`; `N = H4(issuer, t, ctx)` |
| token (37) | `root(9) scope(4) issuer(6) N(9) k signal(8)` | `t`, `attrs`, `j`, path | credential leaf under `root`; `N = H5(issuer, t, scope, j)`; `0 ≤ j < k`, `1 ≤ k ≤ 2^16` |
| issuance (27) | `L(9) lo0 hi0 lo1 hi1 issuer(6) signal(8)` | `t`, `attrs` | `L = H2(dom ‖ H1(issuer, t) ‖ attrs)`; two predicates |

`signal` is used by no constraint; it is bound because the verifier absorbs every public value
into the Fiat-Shamir transcript before the first challenge (the same argument as v0, recorded as
open item R2 of `credential-narrow-trace-s2.md`). In the token statement `scope` is
`scope ‖ epoch` hashed to 4 cells by the caller; a holder owns at most `k` nullifiers per scope.
For issuance the issuer inserts `L` blind: it sees the policy bounds and `L`, not `t` or `attrs`.

## 5. Prover and verifier discipline

- Only the hiding prover exists (`prove_*_zk`); the transparent STARK opens the constant secret
  columns in the clear. All v1 AIR modules (`anon_hash_v1`, `anon_v1_engine`, `anon_v1_trace`,
  `narrow_credential_v1`, `narrow_membership_v1`, `rate_limited_token_baby_bear`,
  `issuance_request_baby_bear`) are `pub(crate)`, so nothing outside the crate can build a v1 AIR or
  trace and prove it with a caller config; the only public entry points are those of
  `lib_q_zkp::anon`, which build the pinned config (statement kind and depth in the Fiat-Shamir
  tag) and draw both mask seeds from OS entropy. `tests/anon_api_surface.rs` checks that the modules
  are not exported. Witness types print `<redacted>` and overwrite their secrets on drop. Constant columns
  no constraint reads (attrs and ctr in membership, ctr in credential and issuance, SIB and dir in
  issuance) are pinned to zero.
- Hiding-row guard: `prove_zk` refuses a trace below `MIN_HIDING_ROWS = 128` rows, and the anon
  module derives its own floor from the config constants (`NUM_QUERIES + 2·8 + 16`, see
  `anon::params::require_hiding_rows`). The hiding PCS
  interleaves as many random rows as the trace has; a proof reveals `96` query rows and
  `2 · 8` out-of-domain extension coordinates per column (`112`), so `128` is the floor. Every
  honest trace is at least 256 rows.
- Verifier: refuses `depth = 0` for path kinds (and `depth ≠ 0` for issuance), a wrong
  public-value count, any `proof.degree_bits` other than `log2(trace_height) + 1` (pins the priced
  FRI domain), predicate bounds `≥ 2^29`, and `k` outside `1..=2^16`.

## 6. Negative tests (per module)

Honest trace satisfies the constraints; each public cell flips the AIR to rejection; any
single-cell corruption of a sample of rows in every region is rejected; false predicates are
refused by the generator and rejected by the AIR (including forged wrapped range bits); token:
`j = k` and `j > k` refused by the generator and rejected by the AIR when a trace built for a
larger budget meets the smaller public `k`, `k = 0` and `k > 2^16` refused, forged range bits
rejected, wrong-domain nullifier rejected, depth and public `k` bound; issuance: wrong `L`, wrong
bounds; zero-knowledge round trip with signal, issuer, root, nullifier and bound tampering.

## 7. Not claimed

No soundness-level or post-quantum figure is stated for these AIRs here: the FRI/Poseidon2
accounting is computed by `anon::params::security_bits` from the live parameters, and the
Poseidon2 round-count adequacy and the hiding-PCS simulator remain the open obligations of the v0
review packet. No independent review of the v1 AIRs has been completed.
