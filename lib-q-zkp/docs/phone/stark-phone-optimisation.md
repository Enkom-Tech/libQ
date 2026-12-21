# S1/S2 phone optimisation pass (STARK credential and membership proofs)

RED / research. Not a soundness claim. Register: **MEASURED** = run, command given; **INFERRED** =
estimate, not run. Baseline: `phone/README.md` (Pixel 7 Pro, commit e916c9e7). Raw output of the
sweeps: `stark-opt-phone-sweeps.txt` (phone, `phone-bench worker`, S2 unless noted, depth 20).

Measurement knob: `PHONE_BENCH_FRI=log_blowup,log_final_poly_len,queries,pow_bits` and
`PHONE_BENCH_PACK=1` (packed wire form; verify then includes unpack and decode).

## 1. Result

Recommended: `phone_zk_config_bb` (`log_blowup 4`, `log_final_poly_len 8`, 67 queries, PoW 20) plus the
packed wire form `wire::proof_pack`. Pixel 7 Pro, median of 11, S2 (S1 in the last row):

| config | depth | proof B | prove ms | verify ms | RSS MiB |
|---|---|---|---|---|---|
| default (4,0,96,20), postcard | 20 | 760 522 | 3423 | 20.5 | 136.9 |
| phone profile, postcard | 20 | 383 618 | 3122 | 10.3 | 134.9 |
| **phone profile, packed** | 20 | **310 528** | 3290 | 23.0 | 135.4 |
| phone profile, packed | 8 | 276 164 | 1863 | 21.7 | 76.9 |
| phone profile, packed | 32 | 349 269 | 6556 | 28.0 | 253.5 |
| phone profile, packed, S1 | 20 | 303 732 | 3100 | 23.5 | 130.4 |
| *conjectured-only* (4,8,30,20), packed | 20 | 162 566 | 3236 | 11.7 | 134.3 |

Against S3 (prove <= 3 s, verify <= 50 ms, RSS <= 256 MiB, proof <= 200 KB): verify and RSS pass at
all depths; prove is at the bound at depth 20 (min of 11: 2.7-2.9 s, median 3.1-3.3 s, the spread is
PoW grinding luck); **size still fails at proven 128 bits: 310 KB, 1.55x the bound.** The only row
under 200 KB uses 30 queries, which prices only under the capacity conjecture.

Security of the rows (FRI query term only; overall level is capped at 128 by the SHAKE256 Merkle
collision; the other terms of `membership-arm-b-soundness-params.md` do not depend on the query
count but **were not recomputed for S2**, whose batching count `l` differs):

| (lb, queries, PoW) | proven query term, PQ / classical | conjectured, PQ / classical |
|---|---|---|
| 4, 96, 20 (default) | 180.7 / 190.7 | 394 / 404 |
| **4, 67, 20 (phone profile)** | **129.1 / 139.1** | 278 / 288 |
| 4, 30, 20 | **63.3 / 73.3** | 130 / 140 |

The phone profile keeps the documented 128-bit level but the query-term margin over 128 falls from
52.7 to 1.1 bits PQ. A unit test pins it (one query fewer is below 128). The 30-query row is **not**
a 128-bit proven configuration and must not be shipped as one.

## 2. Levers, ranked by what they buy on S2 depth 20 (size is exact; times are phone medians)

| # | lever | bytes | prove | verify | security consequence |
|---|---|---|---|---|---|
| 1 | early-stopped FRI, final poly 2^8 (config only) | 535 403 -> 383 618 (at 67 q) | no extra cost once grinding is fixed (#6) | -40% | none: the final polynomial is sent in clear and its degree checked directly; fewer folding rounds also shrinks the eps_C sum. Host sweep: 2^0 760 K, 2^3 697 K, 2^5 640 K, 2^7 574 K, 2^9 506 K (96 q); the 2^8 point sends 10 KB of final poly. |
| 2 | query count 96 -> 67 (blowup 4) | 760 K -> 535 K | -12% | -30% | query term 180.7 -> 129.1 PQ (proven); overall 128 unchanged but margin 1.1 bits |
| 3 | packed wire (repeat elimination of shared Merkle-path digests) | 383 618 -> 310 528 (-19%) | n/a | +13 ms (unpack + decode) | none: lossless, byte-level, canonical (non-canonical forms rejected, so no malleability) |
| 4 | blowup 5 (52 q, proven 128.4) | 444 K (315 K with final poly 2^8) | 5.4 s | 8 ms | same level; **RSS 251 MiB**: at the RSS bound, prove 1.9x |
| 5 | blowup 6/7/8 (43/37/32 q) | 390/356/325 K (x final poly: 275/237/217 K host) | 13.6/27/55 s host | | same level; **RSS 487/969/1933 MiB host**: unusable on a phone |
| 6 | PoW grinding fix (prover only) | 0 | final poly 2^7 used to cost 20+ s host (the grind hashed the whole transcript per attempt); now 0.5 s per 2^20 | 0 | none: same transcript, same predicate, same witness (test `fast_grind_matches_generic_grind` compares against the generic path); `check_witness` still runs after |
| 7 | PoW bits 20 -> 0..24 | 0 | 0 bits: 2.77 s; 20 bits: min 2.7-3.2 s, median 3.1-3.4 s; 24 bits: 10+ s host | 0 | a PoW bit is worth 0.5 PQ bit; one query is worth 1.78 and costs ~4.6 KB packed. Grinding is the dominant source of prove-time variance. |
| 8 | Merkle cap / path de-duplication across queries | INFERRED -75..-100 K | | | equals lever 3 on the wire (the top levels are what repeats); not implemented in the MMCS (changes the `Commitment` type in 4 crates) |
| 9 | fixed-width field encoding instead of postcard varints | INFERRED about -8% (a random 31-bit cell takes 4.9 B, not 4 B) | | | none; needs a schema-aware codec |
| 10 | FRI folding arity 4 | INFERRED about -60 K | | | `TwoAdicFriFolder` asserts arity 2; the prover/verifier/folding need a rewrite of the commit and query logic |
| 11 | Merkle hash SHAKE256 vs Poseidon2 / BLAKE3 | digests stay 32 B, no size change | Poseidon2 AIR-native hash only helps recursion | | SHAKE256 collision (128 bits, NIST Cat-2) is the binding term; Poseidon2 8-cell digests are 124-bit collision classical. Not changed. |
| 12 | trace width 88 -> narrower, AIR degree 9 -> lower | INFERRED: input openings are 226 K of the 384 K (88 + 64 quotient columns per query) | | | no change to the level; needs an AIR redesign (more columns for lower degree shrink the quotient, fewer rows grow height) |
| 13 | recursion/aggregation | not evaluated: `aggregation.rs` is a feature-gated stub (`recursive` off); the recursive verifier AIR is not benchmarked | | | |

Size composition at (4, 8, 67, 20), host, S2 depth 20: input-proof openings 226 K (59%), FRI
commit-phase openings 132 K, final polynomial 10 K, OOD opened values 12 K. Merkle paths are about
210 K of it.

## 3. Alternatives evaluated

PCS-level numbers below are **a single multilinear polynomial of 2^18 cells (about the 2048 x 88
trace), one opening point, BabyBear, degree-8 challenge field, Poseidon2 Merkle (32 B digests),
single thread**. They are not full proofs: no AIR, no quotient, no zerocheck, no zero knowledge.
Measured with the upstream Plonky3 `whir` example (commit 0d80373, `whir_bb8` variant),
`-d 18 -l 128 -k 4`. Pixel 7 Pro (NEON): RSS 38 MiB, prove 0.54-0.58 s, verify 1.6-3.8 ms.

| WHIR soundness mode | proof KiB (rate 2 / 3 / 4) | phone prove ms (rate 2) | status |
|---|---|---|---|
| UniqueDecoding | 218 / 219 / 226 | 581 | **proven**, the only mode the WHIR paper proves |
| JohnsonBound | 100 / 85 / 75 | 560 | upstream labels it "no conjectures", citing Hab25, BCGM26, DKT26; **not reviewed here** and the paper itself proves only unique decoding; treat as unproven until reviewed |
| CapacityBound | 55 / 46 / 41 | 538 | **conjectured** (the up-to-capacity conjectures were disproved over large fields in 2025; see `lib-q-stark-fri/src/config.rs`) |

A real S2 on WHIR also needs the sumcheck/zerocheck front-end (upstream `multi-stark`) and the hiding
variant (HVZK-WHIR, ePrint 2026/391, new), so the PCS numbers are a lower bound: estimate (INFERRED)
+10-30 KiB for sumcheck rounds and the 88 column evaluations.

**Porting WHIR into libQ.** Upstream sizes (lines incl. inline tests): whir 20 K, sumcheck 61 K,
multilinear-util 10 K, security 11.5 K, zk-codes 1 K, multi-stark 55 K. libQ's `lib-q-stark-*` forks an
older Plonky3 (no `MultilinearPcs`, different field/matrix/challenger APIs; it has an older
`lib-q-plonky-multilinear-util`), so it is a port, not a copy: `lib-q-stark-whir`,
`-sumcheck`, `-security`, `-zk-codes`, `-multi-stark`, then re-express the S1/S2 AIRs through
multi-stark (multilinear, sumcheck-based; the uni-stark AIRs are not directly consumable). Effort:
INFERRED several engineer-weeks for the PCS and sumcheck alone and a further multi-week AIR migration plus
review; the hiding path is the least mature. Not started. Proven-128 size would be the unique-decoding
row (about 220 KiB for the PCS alone), which does not meet 200 KB on its own.

**SmallWood / SmallWood+** (Feneuil-Provin-Rivain; ePrint 2026/2880, hash-based, claimed smallest
proofs for witnesses of 2^6 to 2^16 cells; ML-DSA-44 PoK about 87 KB; reference code C/Python,
Apache-2.0). Not run here (no code fetched, no numbers measured). INFERRED fit: a hand-arithmetised
S2 statement (66 Poseidon2 permutations plus four 29-bit range decompositions) is on the order of
2^14-2^16 witness cells, inside the regime. It is a different paradigm (no AIR, no FRI: constraint
system over the witness, MPC-in-the-head/PIOP with a hash-based polynomial commitment), so it would be
a new crate and a hand arithmetisation of the statement, a Rust port with constant-time and no-SHA-2
rules, and a security review. Size at proven 128: the survey figure for comparable statements is
tens of KB; at conjectured: not stated here. Neither figure is measured by us and neither should be
quoted as a libQ result.

## 4. What is in the tree

- `lib-q-stark-symmetric`, `-shake256`, `-challenger`: transcript-preserving fast PoW grind
  (prefix-state probe; same witness as the generic path).
- `lib-q-zkp`: `stark_baby_bear::zk_config_bb_tuned`, `stark_phone_profile`, `wire::proof_pack`.
- `lib-q-phone-bench`: `PHONE_BENCH_FRI`, `PHONE_BENCH_PACK`.
- Tests: `grind_probe` (fast grind equals generic grind for 0, 1, 40, 1500 observed elements),
  `proof_pack::tests`, `phone_profile_*` (round trip, packed round trip, single-byte tampering
  of the packed form refused, a default-config verifier refuses a phone-profile proof, query-term
  >= 128 and one query fewer < 128).

Open: S3 size at proven 128 bits (310 KB packed vs 200 KB). Levers 8-10 together are INFERRED to reach
about 200-230 KB; they touch the MMCS and FRI core and were not done in this pass.
