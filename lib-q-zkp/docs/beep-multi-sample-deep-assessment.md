# BEEP multi-sample DEEP (ePrint 2026/2930) and the membership STARK

**Status:** assessment, Tier RED. No code path changes. The mapping in section 2 is the part that
needs a cryptographer's review; the numbers in section 3 are arithmetic on that mapping.

**Verdict: keep the current BCIKS20 / BCGM analysis. Do not switch, and do not offer both.**

- BEEP does not apply to the PCS `lib-q-zkp` runs. Its theorem needs `m` samples before *each*
  two-word fold and a PCS that then proves the folded word consistent with them. Ours samples one
  point once (DEEP-ALI) and batches thousands of words with powers of one challenge.
- A PCS rebuilt in BEEP's shape would not raise the reported soundness: every set is bound at 128
  bits by the SHAKE256 commitment, and the FRI phase is already above that (Table 1).
- With list decoding only, `m = 2` reaches no set and `m = 3` does not reach Arm A. The useful range
  is `m >= 4` (Arm A) and `m >= 3` (Arm B).
- The only measurable gain is fewer queries for Arm A, 79 against 85, and none for Arm B (Table 3).

The term BEEP would replace is not an assumption today. For Reed-Solomon codes below the Johnson
bound, mutual correlated agreement is a theorem (BCIKS20, BCGM), and `eps_MCA` in the gate is that
theorem's bound. BEEP offers a smaller bound there, not a weaker hypothesis; "list decoding instead
of MCA" matters for other codes or beyond the Johnson bound, which the gate does not use.

## 1. What was read

| source | how | limit |
|---|---|---|
| ePrint 2026/2930, abstract page | fetched | the PDF could not be fetched (HTTP 403) |
| paper source, `paper/main.typ` of `github.com/worldfnd/BEEP` at `037da80d` (2026-11-27) | read in full for sections 1 to 5, the theorem and proof of section 6 | may differ from the ePrint PDF; theorem numbers below are that source's labels |
| the authors' tables, `paper/tables/tables128.json` (same commit) | reproduced, section 4 | the experiments section is compiled out of the submitted PDF |
| the authors' Lean formalization | README read | not run. It covers the two counting theorems, not the protocol theorem |
| `lib-q-stark`, `lib-q-stark-fri`, `lib-q-zkp` at `17dbfde0` | read; proofs generated and measured | |

The source is a preprint dated November 2026. It still carries authors' review notes, and the two
composition statements of its general-arity section are labelled conjectures.

## 2. Mapping the theorem onto the protocol

BEEP, label `t:main_thm`: two words `u_1, u_2` of a code that is `(delta, L)`-list decodable are
fixed; the verifier samples `z`; the prover answers `b_1, b_2`, each `m` values of a zero evader
(for Reed-Solomon: `m` evaluations of the message polynomial); the verifier samples the fold
challenge `alpha`. Except with probability `kappa_1` over `z`, at most `t` challenges are bad, where
a bad `alpha` is one whose fold `theta_1(alpha) u_1 + theta_2(alpha) u_2` is `delta`-close to a
codeword that matches the answers although `u_1, u_2` have no correlated agreement. The protocol
theorem (`t:beep_soundness`) adds a sumcheck round and a batching round; its errors are in section 3.

| ingredient | BEEP needs | `lib-q-zkp` does | fits |
|---|---|---|---|
| words combined per challenge | two | all `l` opened (column, point) quotients with powers of one `alpha`: `l` = 3 386 to 34 441 (`lib-q-stark-fri/src/verifier.rs`, `let alpha` in `verify_fri`; `l` measured in `tests/soundness_gate_shape_tests.rs`) | no |
| samples | `m` per fold, drawn after the two words are fixed and immediately before the fold challenge | one point `zeta`, drawn once after the trace and quotient commitments; trace opened at `zeta` and `zeta * g`, quotient chunks at `zeta` (`lib-q-stark/src/prover.rs`, `let zeta` and the four `round*` lines after it) | no |
| samples inside FRI | as above, for every fold | none: each round commits, observes, samples `beta`, folds (`lib-q-stark-fri/src/prover.rs`, `commit_phase`) | no |
| folded word bound to the answers | the folded codeword must evaluate to `theta_1(alpha) b_1 + theta_2(alpha) b_2`; the claim is carried by sumcheck to the next step | the `zeta` openings are enforced once, by the quotients fed to FRI; FRI carries no claim between rounds | no |
| fold challenge | a field element, weights `(a_1 + alpha d_1, a_2 + alpha d_2)` with `a_1 d_2 != a_2 d_1` | a field element `beta`, weights `(1, beta)` on the even and odd parts | yes |
| fold geometry | rows of an interleaved code at one block length, then a code switch | block length halves every round, a new oracle per round, consistency by queries | not covered: the source says a Basefold-style variant "can be envisioned" and states no theorem for it |
| code and radius | any linear code, `delta` below the Johnson bound by a slack `eta` | Reed-Solomon, agreement `sqrt(rho) (1 + 1/(2m))`, `m = 3` | yes |
| challenge field | large enough for `kappa_2`; the authors use `GF(2^128)` | Arm A `GF(p^6)`, `p = 2^31 - 1`, 186.0 bits (`stark.rs`, `ConfigChallenge`); Arm B `GF(q^8)`, `q = 2013265921`, 247.3 bits (`stark_baby_bear.rs`, `BbChallenge`) | yes |

Three consequences.

1. **The existing `zeta` opening is not a BEEP sample.** It is drawn before the batching challenge,
   for `l` words at once. The two-word theorem says nothing about that step. The source's
   general-arity theorem (`thm:main_batch`) does, with the bound
   `(|F| L)^(b+1) eps_evader / ((t - beta) prod (t - N eps_d))` for `b` words. INFERRED from that
   formula, not computed by the script: holding the fold error `t/|F|` at `2^-128` needs
   `m (log2|F| - log2 k) >= (b + 1)(128 + log2 L)`, about `0.6 l` (Arm B) to `0.7 l` (Arm A)
   samples, each an opening of every column. That is not a design.
2. **"m - 1 extra openings per proof" is not the cost.** The cost is `2m` challenge-field elements
   per fold, for every fold, plus the machinery that proves each folded word consistent with them.
   `lib-q-stark-fri` has no such machinery; WHIR, Ligerito and Basefold have it because they are
   built on sumcheck.
3. **The batching would have to change too.** The term that binds the FRI phase today is the
   BCGM bound for the `l`-word batching (`eps_MCA`, Table 1), not the fold term. BEEP on the FRI
   folds alone leaves it in place.

The hiding variants add random polynomials to the same batch and change nothing above.

## 3. Numbers

(a) is the current analysis. (b) is a counterfactual PCS, defined in the header of
`tools/beep_soundness.py`: **b1** turns each FRI fold into a BEEP round and keeps the batching;
**b2** also replaces the batching by `ceil(log2 l)` BEEP folds. The BEEP rounds use list decoding
only (`M = |F|` in the paper's notation). Per BEEP round, with `N = floor(delta n) + 1` and an integer
threshold `t > N`:

```
kappa_1(t) = (|F| L)^3 (mu/|F|)^m / (t (t-1) (t-N))     kappa_2(t) = (t - 1 + 2L)/|F|     kappa_3 = L/|F|
```

The script takes the least `t` with `kappa_1 <= kappa_2` and adds all round errors and the query
error, as (a) adds its terms. Applying these formulas to FRI's halving folds is this document's
inference; the paper proves them for the WHIR / Ligerito shape.

<!-- beep_soundness.py:begin -->
**Table 1. Bits of the FRI phase, parameters unchanged** (96 queries, PoW 20 counted in full, the agreement of (a) for every column; `system` is the post-quantum minimum with the DEEP-ALI term and the hash, PoW halved).

| set | log2 F | log2 n | l | (a) eps_MCA | (a) eps_C | (a) query | (a) FRI | (a) system | (b1) m=2 | (b1) m=3 | (b1) m=4 | (b1) m=5 | (b2) m=2 | (b2) m=3 | (b2) m=4 | (b2) m=5 | (b2) system, best m |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| arm_a | 186.0 | 9 | 34326 | 137.4 | 151.8 | 142.7 | 137.3 | 128.0 | 84.7 | 130.3 | 137.3 | 137.3 | 76.3 | 118.1 | 142.7 | 142.7 | 128.0 |
| arm_a_zk | 186.0 | 10 | 34441 | 135.4 | 149.8 | 142.7 | 135.4 | 128.0 | 84.1 | 129.4 | 135.4 | 135.4 | 75.8 | 117.3 | 142.7 | 142.7 | 128.0 |
| arm_b | 247.3 | 27 | 3386 | 164.5 | 175.6 | 190.7 | 164.5 | 128.0 | 105.7 | 162.1 | 164.5 | 164.5 | 99.7 | 153.5 | 190.7 | 190.7 | 128.0 |
| arm_b_zk | 247.3 | 27 | 3534 | 164.4 | 175.6 | 190.7 | 164.4 | 128.0 | 105.7 | 162.1 | 164.4 | 164.4 | 99.7 | 153.5 | 190.7 | 190.7 | 128.0 |

**Table 2. Proof bytes, parameters unchanged** (measured proofs at tree depth 32; the (b) columns add the sample answers only, a lower bound).

| set | (a) measured | of which queries | fold rounds | (b1) m=2 | (b1) m=3 | (b1) m=4 | (b1) m=5 | (b2) m=2 | (b2) m=3 | (b2) m=4 | (b2) m=5 |
|---|---|---|---|---|---|---|---|---|---|---|---|
| arm_a | 17 217 438 | 16 211 753 | 5 | 17 218 024 | 17 218 317 | 17 218 610 | 17 218 903 | 17 219 898 | 17 221 129 | 17 222 359 | 17 223 589 |
| arm_a_zk | 17 476 032 | 16 468 367 | 6 | 17 476 734 | 17 477 085 | 17 477 436 | 17 477 787 | 17 478 606 | 17 479 893 | 17 481 180 | 17 482 467 |
| arm_b | 1 106 044 | 973 978 | 5 | 1 106 822 | 1 107 212 | 1 107 601 | 1 107 990 | 1 108 691 | 1 110 014 | 1 111 338 | 1 112 661 |
| arm_b_zk | 1 296 525 | 1 158 613 | 6 | 1 297 459 | 1 297 926 | 1 298 394 | 1 298 861 | 1 299 328 | 1 300 729 | 1 302 131 | 1 303 532 |

**Table 3. Fewest queries whose post-quantum FRI phase reaches 128 bits** (PoW halved; bytes are the measured proof rescaled to that many queries, plus the sample answers for (b2)).

| set | (a) m=3: queries | bytes | (a) best m: queries | m | bytes | (b2) m=4: queries | eta | bytes | (b2) m=5: queries | eta | bytes |
|---|---|---|---|---|---|---|---|---|---|---|---|
| arm_a | 93 | 16 710 821 | 85 | 7 | 15 359 841 | 79 | 0.001 | 14 351 528 | 79 | 0.001 | 14 352 758 |
| arm_a_zk | 93 | 16 961 396 | 86 | 6 | 15 760 577 | 79 | 0.001 | 14 564 906 | 79 | 0.001 | 14 566 193 |
| arm_b | 67 | 811 821 | 60 | 22 | 740 802 | 60 | 0.005 | 746 096 | 60 | 0.005 | 747 419 |
| arm_b_zk | 67 | 946 527 | 60 | 22 | 862 045 | 60 | 0.005 | 867 651 | 60 | 0.005 | 869 052 |

**Table 4. Affine fold challenges** (the closed form of the paper's affine theorem for the first FRI fold: bits of the sample error per m, and of the fold challenge error 2/|F|; `none` is a bound of 1 or more).

| set | samples, m=2 | samples, m=3 | samples, m=4 | samples, m=5 | fold challenge |
|---|---|---|---|---|---|
| arm_a | none | none | 153.8 | 334.8 | 185.0 |
| arm_a_zk | none | none | 149.9 | 329.9 | 185.0 |
| arm_b | none | none | 144.1 | 369.3 | 246.3 |
| arm_b_zk | none | none | 144.1 | 369.3 | 246.3 |
<!-- beep_soundness.py:end -->

Reading the tables:

- **Table 1.** b1 never improves on (a): with `m >= 4` it equals (a), because `eps_MCA` of the
  batching still binds; with `m <= 3` it is worse, because few samples without an MCA bound give a
  weaker fold term than BCIKS20 does. b2 with `m >= 4` lifts the FRI phase to the query term
  (Arm A 137.3 to 142.7, Arm B 164.5 to 190.7). The system figure stays 128.0 in every column.
- **Table 2.** At unchanged parameters (b) is (a) plus the sample answers: at most 0.6 % of the
  proof. This is a lower bound, since the bytes of the consistency machinery are not specified for
  this PCS and are not counted. The fold-round count is that of the measured proof (depth 32),
  not of the verifier-maximum domain Table 1 prices.
- **Table 3.** Query openings are 88 % to 94 % of a proof, so the query count is what moves bytes.
  The current theorems with a larger `m` already allow 85 or 86 queries (Arm A) and 60 (Arm B) at a
  128-bit post-quantum FRI phase. b2 reaches 79 for Arm A, 6.6 % to 7.6 % fewer bytes than that,
  and 60 for Arm B, no fewer. This table is arithmetic on the bounds; it is not a proposal to
  change `num_queries`, and the other terms of the gate were not re-run at these counts.
- **Table 4.** With affine challenges the fold error is `2/|F|`, but the sample error is again
  vacuous for `m <= 3`, and the fold then moves one degree up (`RS[k]` to `RS[k+1]`), which FRI's
  degree schedule does not allow for.

Proof bytes are `postcard` sizes of real proofs from `tools/proof_bytes_probe.rs`, recorded in
`tools/proof_bytes.csv` (four sets, depths 8 and 32; every proof verifies and its parts add up to
the whole, both asserted).

## 4. Positive control

`python3 lib-q-zkp/tools/beep_soundness.py --selftest` feeds the script the parameters of the
paper's own table (first fold round of BEEP-Ligerito, `GF(2^128)`, rate 1/2, `eta = 0.001`, messages
of `2^14` to `2^26` elements; values in `tools/beep_paper_vectors.json`, with their provenance). For
each of the 7 rows it must reproduce the list size, the line bound `N`, the number of samples
(4 or 5), the threshold `t`, `kappa_1(t)` and `kappa_2(t)` to `1e-6` bit, and both query counts
(225, and 244 at the baseline slack). It also checks the paper's remark that the one-sample bound of
DEEP-FRI needs `|F| >= 2^904 L^6` for 128 bits.

It can fail. Two wrong formulas are run against the same rows and must be rejected: the list factor
squared instead of cubed, and the fold error `(delta n + 1)/|F|` as the abstract states it, without
the `2L` the protocol round adds. A vector file with one value changed makes the run exit 1.

`python3 lib-q-zkp/tools/beep_soundness.py --check lib-q-zkp/docs/beep-multi-sample-deep-assessment.md`
fails when the tables above are not what the script prints.

## 5. What a switch would need

Not recommended; listed so the cost is on record.

1. A new PCS. Either DEEP-FRI with `m` samples per round, where each next oracle is the quotient by
   the sampled points (the BEEP source has no theorem for it), or a sumcheck-based PCS of the
   WHIR / Basefold family. Both replace `lib-q-stark-fri`'s prover and verifier and the `FriProof`
   layout.
2. A new batching: `ceil(log2 l)` pairwise folds with their own samples, in place of the powers of
   `alpha`. Without it the BCGM term remains and nothing is gained (b1).
3. `m >= 4` for Arm A and `m >= 3` for Arm B, with a per-round threshold `t` chosen as in the script.
4. Wire: the proof body is opaque and not frozen (`membership-wire-v0-FROZEN.md`, section 6), but a
   verifier must know which PCS produced it. That is a new parameter row and a way to signal it; the
   envelope's flag bits 1 to 7 are reserved and reject when set, so it means a new envelope version
   or an assigned flag.
5. The recursive verifier AIR (`src/air/fri_verifier.rs`) mirrors the FRI verifier and would be
   rewritten with it.
6. A new proven gate in `tests/soundness_gate` and new shape tests.

## 6. Verified, inferred, not checked

**Verified by running:** the script reproduces the paper's 7 table rows and rejects the two wrong
formulas; the (a) columns equal `fri_soundness.py` (137.3 / 135.4 / 164.5 / 164.4); the proof bytes
come from 8 proofs that verify.

**Verified by reading code:** the right-hand column of the mapping table.

**Inferred:** that the round formulas carry over to FRI's halving folds (b1, b2); the univariate
evader over a half of the rows for the batching folds; the `0.6 l` to `0.7 l` estimate for the
general-arity theorem.

**Not checked:** the ePrint PDF of record; the paper's proofs; the Lean development; the round-by-round
proof of the protocol theorem (`t:beep_soundness`), which the source defers to an appendix; the
cost of the consistency machinery in bytes or prover time.

**Related, not assessed here:** the source quotes ePrint 2026/2056 (Theorem 4.4) for a two-word
Reed-Solomon MCA error of about `8 (r + 1/2)^3 n / (3 rho |F|)`, linear in `n` where the bound the
gate uses is quadratic. If that result covers the powers-of-`alpha` batching it would tighten
`eps_MCA` with no protocol change. The quote is second-hand; that paper was not read.

## 7. Reproduce

```text
python3 lib-q-zkp/tools/beep_soundness.py --selftest
python3 lib-q-zkp/tools/beep_soundness.py
python3 lib-q-zkp/tools/beep_soundness.py --check lib-q-zkp/docs/beep-multi-sample-deep-assessment.md
```

The byte measurements: see the header of `lib-q-zkp/tools/proof_bytes_probe.rs`.
