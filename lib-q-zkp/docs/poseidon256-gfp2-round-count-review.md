# Poseidon-256 over GF(p²): round counts against the Aug–Nov 2026 cryptanalysis

**Scope:** obligation O1 of [`membership-freeze-gate-review.md`](membership-freeze-gate-review.md).
**Status:** evidence for the RED cryptographer review, prepared by an automated agent on 2026-12-05
against `main` at `3ce23e20`. It is not a sign-off and it does not change the tier.
**Reproduce:** `python3 lib-q-zkp/tools/poseidon256_round_review.py` (pure Python, about five
seconds, exit status 0 when all 23 of its checks pass).

## Result

1. **No attack model from the papers reviewed costs less than 2^128 field operations on this
   instance**, and none is cheaper than plain search for the problem it solves. The cheapest attack
   that applies is univariate root finding for CICO-1 after the two-full-round skip, at 2^171.1.
   For CICO-2 the cheapest is guess-and-GCD at 2^232.6; the new resultant bound of ePrint 2026/1905
   gives 2^249.6.
2. **The 2026 techniques that skip partial rounds do not reach this instance.** Each needs
   something this instance does not offer: at most three initial full rounds (2026/1692), a matrix chosen after
   the constants (2026/1579, 2026/1760, 2026/1901), or a cubic S-box with six full rounds
   (2026/1254). 2026/1792 applies, but its models are multivariate and far more expensive than the
   univariate attack at width 7.
3. **The tightest figure in this review is hypothetical.** If every skip from every paper applied
   at once (13 of the 68 rounds, which no paper claims), the cost model would give 2^145.1 and the
   bare polynomial degree would be 2^127.7.
4. **Minimum R_P.** 24 (26 with the designers' margin) under the criterion the hash needs; 53 (57
   with margin) if the field size is ignored and 128 bits of degree are demanded. Deployed: 60. No
   change to the round counts is prescribed.
5. **Matrix and constants.** Both come from fixed formulas with no tunable parameter, and the
   script rebuilds them and reproduces the crate's known-answer value. Git history cannot show
   which was fixed first: both arrive in the same commit. The matrix **fails the commonly used
   sufficient test** for subspace trails (its characteristic polynomial is reducible) and **passes
   the exact conditions**. This was not recorded in the repository before.

On this evidence O1's criterion is met. Three judgements remain with the reviewer; they are listed
under [For the reviewer](#for-the-reviewer).

## The instance, and what "128 bits" can mean on a 62-bit field

| | |
|---|---|
| Field | `Complex<Mersenne31>` = GF(p²), p = 2³¹ − 1, size q ≈ 2^62 |
| S-box, width | x⁵, t = 7 |
| Rounds | R_F = 8 full (4 before, 4 after) + R_P = 60 partial, S-box on cell 0 |
| Linear layer | 7×7 Cauchy matrix, entries 1/(i + j + 9) for i, j = 0..6, all in GF(p) |
| Round constants | SHAKE256("Poseidon256_Mersenne31_v1_w7"), 476 elements of GF(p²) |
| Mode | sponge, rate 2, capacity 5, digest = first 5 cells; Merkle nodes use the same sponge |

The papers measure security by **CICO-k**: find an input whose first k cells are zero and whose
output has its first k cells zero. On any permutation, plain search solves CICO-k in q^k
evaluations. Here that is 2^62 for k = 1 and 2^124 for k = 2. So a requirement of "at least 128
bits for every attack" cannot hold literally for CICO-1 and CICO-2 on this field, whatever the round
count. This review uses two readings and reports both:

- **Beats-search reading (what the hash needs).** An algebraic attack matters only if it is cheaper
  than search for the same problem. This is the reading behind the designers' formulas, which use
  min(128, log₂ q).
- **Field-blind reading (stricter).** The cost model must reach 2^128 even when the field size is
  ignored, as if the field were large. Every number in the cost table is of this kind.

The 128-bit claim of the hash does not rest on CICO-1 or CICO-2. It rests on the 5-cell capacity
(310 bits, generic collision cost 2^155; obligation O2). A sponge call gives the attacker two free
cells, so the strongest algebraic step per call is a two-variable system, which is the CICO-2
shape. That step costs at least 2^232.6 by the models below, against 2^124 for doing the same step
by search. An algebraic step that is more expensive than search cannot improve on the generic
sponge bounds. *(Inference: this is the standard argument, not something proved here.)*

## Method, and the check on the method

The script implements each paper's cost formula as a function and evaluates it at
(t, α, R_F, R_P) = (7, 5, 8, 60) with q = p². Before that it reproduces published numbers:

| Published numbers | Outcome |
|---|---|
| 2026/1905 Table 2: CICO-2 cost of four attacks, six parameter sets, full-round and round-reduced rows (48 costs) | all within one bit; 46 equal after truncation; largest difference from a printed integer 0.99 bit |
| 2026/1905 Table 2: highest R_P each attack breaks (24 round-reduced results) | 24 of 24 equal |
| 2026/1905 Table 3: theoretical cost columns (15 costs) | 12 equal after truncation; three Villard entries differ in the last integer, largest difference 1.01 bit |
| 2026/1692 Table 1: four time costs | within 0.05 bit |
| 2026/1792 Table C.1: minimum r_P under the nonlinear-trail model (5 entries) | 5 of 5 equal |
| 2026/1931 Table 5: Poseidon round numbers at 128 bits (25 entries) | 25 of 25 equal |

The instance itself is anchored to the code: the script rebuilds the matrix and the constants from
their definitions and reproduces `KAT_ZEROS_256` and `PERM_KAT_128` from
`lib-q-poseidon/tests/kat_tests.rs`.

## Cost per paper

"Bits" is log₂ of field operations from the paper's model with the field size ignored. Rows marked
*if granted* assume the technique transfers although its precondition fails.

| Paper | Technique and precondition | Applies here? | CICO-1 | CICO-2 |
|---|---|---|---|---|
| [2026/1905](https://eprint.iacr.org/2026/1905) Bak, Hostettler | CICO-2 by a modified Villard resultant: Õ(D_I · δ^(1−1/ω)), δ = α^(R_F−1+R_P), D_I = α^(2(R_F−1)+R_P) | yes | not addressed | **289.8** (ω = 2.81); **249.6** by their designer-side bound α^(2.5(R_F−1)+1.5·R_P) |
| [2026/150](https://eprint.iacr.org/2026/150), as costed in 2026/1905 | evaluation-interpolation resultant D_I·M(δ)·log δ; guess one variable and take a GCD, q·M(δ)·log δ | yes | not addressed | 344.8; **232.6** (guess and GCD, two full rounds skipped) |
| [2026/1692](https://eprint.iacr.org/2026/1692) Bhati, Tariq, Ashur | (k+1)-wise collapsing skips the first two full rounds if ⌊(t−k)/(k+1)⌋ ≥ k. GSR also linearises partial rounds: t − 2k of them when one full round precedes the partial rounds, fewer when two do, none otherwise | collapsing: k = 1 yes, k = 2 no (1 < 2). GSR: no, four full rounds precede the partial rounds | **171.1**; 168.8 counting the last full round as skipped too; 161.7 *if granted* GSR | 628.2 with the paper's solver (d⁴ log q); otherwise the 2026/1905 row |
| [2026/1579](https://eprint.iacr.org/2026/1579) Vitto, Slipway | a matrix built from the constants carries a family through the four initial full rounds into a trail of t − k partial rounds | no: the matrix is fixed. The direct construction also needs R_f(k+1) ≤ t, here 8 ≤ 7 | 152.2 *if granted* | 216.6 *if granted* |
| [2026/1792](https://eprint.iacr.org/2026/1792) Li, Liu, Wang | Gröbner models with a nonlinear subspace trail of length 2·Ec, Ec = t − (c + d) | permutation level: yes (Ec = 5, 3, 1 for k = 1, 2, 3). Sponge as deployed: Ec = 2 − 5 < 0, no budget | 1163.9 to 1718.5 (their models 2 to 5); 149.8 *if* the 10 trail rounds are simply deducted from the univariate degree | 1357.6 to 1712.2 |
| [2026/1254](https://eprint.iacr.org/2026/1254) Sanso, Vitto, Top Gun | degree annihilation: cubic S-box, R_F = 6, two partial rounds made affine (three as an extension) | no: x⁵ and R_F = 8 | 164.0 *if granted* (2 full + 3 partial) | not evaluated |
| [2025/1920](https://eprint.iacr.org/2025/1920) Boeuf, Perrin, ALFOMs | argument: a lower bound on the ideal degree D_I suffices against polynomial-system attacks | yes | D_I = 2^153.2 | D_I = 2^171.8 (k = 3: 2^188.1) |
| [2026/1931](https://eprint.iacr.org/2026/1931) SoK | survey; round numbers from the designers' scripts; its Table 5 states that no Poseidon round number needs updating under the latest attacks | method yes; extension fields are not treated | see minimum R_P below | same |
| [2026/1760](https://eprint.iacr.org/2026/1760) Jo, Midpoint Reset | collision when the matrix is chosen after the constants, in compression mode with feed-forward; needs L + 2 ≤ t prescribed images for L two-round blocks | no: fixed matrix, sponge mode, and 36 ≤ 7 fails | n/a | n/a |
| [2026/1901](https://eprint.iacr.org/2026/1901) Jeong, Leip, Son | backdoored matrix mapping a chosen input to a chosen output; needs R_P + t(R_f + 1) ≤ t² | no: 95 ≤ 49 fails. The authors leave Cauchy-restricted matrices as future work | n/a | n/a |
| all skips at once | 2 front + 1 back full rounds + 10 partial rounds. Not an attack: no paper combines them, and three of the four ingredients have failed preconditions | no | **145.1** (degree alone: 2^127.7) | 217.1 |

CICO-3 is the largest k a width-7 state allows with a determined system. The Gröbner change of
ordering costs D_I² = 2^376.2 there (D_I = α^(3(R_F−1)+R_P) = 2^188.1).

Why the partial-round techniques stop at the full-round prefix: after the two-round skip the state
is still affine in the variables, but two more full rounds follow before the first partial round.
Forcing a partial-round S-box input to a constant is then an equation of degree 25, not a linear
constraint. 2026/1692 treats exactly this case for one remaining full round (its "(3, x, y)"
instances) and obtains a Gröbner system, not a skip. For CICO-2 at width 7 even the two-round skip
is unavailable: both 2026/1692's count and the condition t ≥ c + d(c + s + 1) quoted in 2026/1931
§4.3.1 require t ≥ 8.

## Matrix and round constants

**Provenance (2026/1760, 2026/1901, 2026/1579).** *Verified:* the matrix is `cauchy_mds(7)`, with
x_i = i + 1 and y_j = 7 + j + 1, and has no free parameter. The constants are the SHAKE256 output
of one ASCII string. Neither definition has changed since both entered the repository in commit
`837000c3` (2026-05-17); later diffs to `constants.rs` touch comments and import formatting only.
*Not verifiable:* the order in which the two were fixed, because they arrive in the same commit. An
old comment in that commit names seeds without the `_w5`/`_w7` suffix, so at least one earlier
variant of the constants existed before the history starts.

What can be said without the order:

- The three papers need the matrix to take prescribed values on several vectors. A formula with no
  parameter offers nothing to prescribe. The designer's remaining freedom was the choice among a
  few natural Cauchy sequences and the seed string. *(Inference: that freedom is far too small to
  satisfy a relation of the size these constructions need; each prescribed image is seven field
  elements.)*
- *Verified:* none of the three direct constructions fits a 7×7 matrix at these round counts even
  for a malicious designer (inequalities in the table above). The papers say other constructions
  are not ruled out.
- *Verified:* the step of 2026/1579 that cancels the constant part before the last full-round
  S-box layer needs a zero coordinate in M⁻¹c for that round's constant vector c. No round has one.

Two departures from what 2026/1579 §6.3 recommends, neither blocking: the constants are not derived
from an encoding of the matrix and parameters, and they are sampled as `u32 mod p`, not by
rejection (2³² = 2p + 2, so two residues have three preimages and the rest two).

**Structure.** *Verified by the script:*

- All 3431 square minors are nonzero, so the matrix is MDS over GF(p) and over GF(p²).
- The characteristic polynomial factors over GF(p) into irreducibles of degree 2 and 5. The test
  "characteristic polynomial of M^i irreducible", used by the Poseidon2 generator and by the 2026
  bounty verifier, therefore fails for this matrix, for every power checked (1 to 28). That test is
  sufficient, not necessary.
- The exact conditions hold. With one S-box at cell 0: (a) no nonzero subspace keeps cell 0
  constant for ever, because e₀, Mᵀe₀, …, (Mᵀ)⁶e₀ span everything; (b) no proper invariant subspace
  contains e₀, because e₀, Me₀, …, M⁶e₀ span everything; (c) M[0][0] ≠ 0. The same rank tests pass
  for M^r, r = 1..28. Ranks do not change under field extension, so this holds over GF(p²).
- Rank growth is maximal: the directions that keep cell 0 constant for r partial rounds have
  dimension 7 − r, the minimum any matrix allows. Finite trails are as short as possible.
- Along the line a + X·e₀ the leading coefficient is nonzero in every cell after every round, so
  the univariate degree is exactly 5^r. The cost models are not overestimating the degree.

*Inference (own argument, for the reviewer to check):* (a), (b) and (c) exclude every infinite
trail, not only invariant ones. A step whose subspace contains e₀ is followed by a subspace
containing Me₀, whose cell 0 is nonzero by (c); so that subspace must contain e₀ too. By induction
the starting subspace contains every M⁻ʲe₀, which is everything by (b). A trail that never contains
e₀ is excluded by (a). The designers' reference generator (Sage) was not run; (a), (b) and the
power tests are my reading of its Algorithms 1 to 3 for one S-box.

## Minimum R_P and margin

| Criterion | Minimum R_P | With the designers' 7.5% margin |
|---|---|---|
| Designers' formulas at log₂ q = 62 (beats-search reading); the same method as 2026/1931 Table 5 | 24 (with R_F = 6) | 26 (with R_F = 8) |
| Same formulas with the field size ignored | 53 (with R_F = 6) | **57** (with R_F = 8) |
| CICO-1: degree alone ≥ 2^128 after the two-full-round skip | 50 | 54 |
| CICO-1: univariate cost ≥ 2^128 after the two-full-round skip | 42 | 46 |
| CICO-3: ideal degree ≥ 2^128 (2025/1920) | 35 | 38 |
| CICO-2: resultant bound of 2026/1905 ≥ 2^128 | 26 | 28 |
| CICO-1: degree alone, all 13 skips at once (not an attack) | 61 | not applicable |

The strictest minimum that applies is **57**. The deployed 60 is three rounds above it, seven
rounds above the corresponding raw minimum of 53, and ten rounds (23.2 bits of degree) above the
raw CICO-1 degree minimum of 50. Under the beats-search reading, 60 is 2.3 times the margined 26.

The last row is the only one 60 does not meet, by one round. It combines the strictest reading
with a combination of skips that no paper claims and whose preconditions fail here. It is listed
because it is the tightest number found, not because it is an attack. Meeting it too would take
R_P = 61. Changing R_P changes every digest and breaks the frozen v0 wire, so I do not recommend it
on this evidence.

## Points specific to GF(p²)

None of the papers treats an extension field (2026/1931 says so in its title). These are the
places where GF(p²) differs, and what was done about each.

1. **Subfield and rotated subfields.** *Verified:* the matrix has base-field entries and x⁵
   commutes with Frobenius, so without constants GF(p)⁷ would be invariant. The same holds for
   β·GF(p)⁷ whenever β⁴ ∈ GF(p): the real line, the imaginary line and the two diagonals. No round
   constant lies on any of the four lines (0 of 476), which extends the existing "nonzero imaginary
   part" check to all four.
2. **Degree over GF(p).** Frobenius is GF(p)-linear, so a function of one GF(p²) cell has
   GF(p)-degree at most 2(p − 1), not q − 1. Zero-sum distinguishers over GF(p)-subspaces
   therefore exist with cheaper data than over a prime field of the same size, but for fewer
   rounds: 13 of 68 rounds with 2^31 evaluations, 14 with 2^124, against 26 rounds with 2^62 over
   a 62-bit prime field. *(Inference, own derivation; a distinguisher on 14 rounds does not touch
   the full permutation.)*
3. **Weil descent.** Rewriting the univariate CICO-1 polynomial as two GF(p)-equations in two
   GF(p)-variables keeps the degree per round and doubles the variables. *(Inference: no gain; not
   tested.)*
4. **Eigenvectors.** The degree-2 factor of the characteristic polynomial splits over GF(p²), so
   the matrix has two eigenvectors there that do not exist over GF(p). By (a) neither has a zero
   cell 0, and by (b) neither is e₀, so neither gives a trail.
5. **Statistical bound.** x⁵ has differential uniformity at most 4 over any field, so the
   designers' condition for R_F = 6 + 2 holds with q in place of p (480 ≥ 128).

## Verified, inferred, not checked

**Verified by running the script:** the instance matches the crate's known-answer values; the
structural facts above; the reproduction of the published tables; every number in the cost and
minimum-R_P tables.

**Inferred:** that the sponge reduces to a two-variable step per call; that a parameter-free matrix
and hash-derived constants cannot satisfy the adaptive constructions' relations; the argument that
(a), (b), (c) exclude all infinite trails; the two extension-field arguments marked above.

**Not checked:**

- No attack was run. No reduced-round instance over GF(p²) was solved, so the assumption that the
  papers' cost models, validated on prime fields, carry over to GF(p²) unchanged is untested beyond
  the degree check.
- The designers' Sage generator and its subspace-trail algorithms were not run (no Sage in the
  build image). The round-number formulas were re-implemented and validated against 2026/1931
  Table 5 only.
- The papers were read from the opencryptology.org mirror of ePrint, because ePrint answered every
  PDF request with a bot challenge. Titles and authors were compared with the ePrint abstract
  pages; versions were not.
- Model 3 of 2026/1792 was reconstructed from a damaged text extraction and validated only against
  the five entries of its Table C.1.
- Statistical attacks beyond the designers' R_F condition, and Poseidon-128 (width 5, 8+56), are
  outside this review. Ad hoc, the width-5 matrix passes the same exact conditions; its
  characteristic polynomial has three roots in GF(p).

## For the reviewer

1. **Accept or reject the reading of the criterion.** CICO-1 and CICO-2 cost 2^62 and 2^124 by
   search on this field. This review treats O1 as met because no algebraic model beats search and
   all models exceed 2^128 with the field size ignored. If a literal 128 bits for CICO-2 is
   required, the field is too small and no round count fixes it.
2. **Confirm the subspace-trail argument.** The sufficient test fails; the exact conditions and the
   induction above are what excludes infinite trails. This replaces action item (2) of the earlier
   O1 analysis.
3. **Decide whether the hypothetical last row matters.** If the degree-alone criterion must hold
   under all skips at once, R_P = 61 is the minimum and the v0 wire would have to change.

Possible follow-ups, each its own card if wanted: a Rust test that pins conditions (a) to (c) for
both Cauchy matrices; a note in `lib-q-poseidon/src/constants.rs` that the irreducibility test
fails; binding the constants to the matrix in any future wire version.

## Sources

Papers as listed in the table, plus: Grassi, Rechberger, Schofnegger, "Proving Resistance Against
Infinitely Long Subspace Trails" ([ePrint 2020/500](https://eprint.iacr.org/2020/500)), cited from
memory for the sufficient condition and the three algorithms, not re-read for this review; Bariant,
Bouvier, Leurent, Perrin, ToSC 2022(3), for the two-round skip, as summarised in 2026/1931 §5.2.1.
The designers' round-number script is reproduced from memory of the Poseidon2 reference repository
and validated only through the Table 5 comparison above.
