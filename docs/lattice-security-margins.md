# Lattice Security Margins: ML-KEM-768 and ML-DSA-65 (2026 re-derivation)

Research backfill over ePrint 2026-08-14..2026-11-26. This document
re-derives the concrete security of the two lattice parameter sets lib-Q ships and states, per
parameter set, the core-SVP estimate and the delta contributed by each 2026 paper.

**Outcome: no parameter change.** The 2026 papers move ML-KEM-768 by at most 1 bit and
ML-DSA-65 by at most 4.6 bits. Neither crosses a threshold that the parameter sets were not
already below before 2026: under the core-SVP convention the best known attacks are 174.3
bits for ML-KEM-768 and 176.1 for ML-DSA-65, 17.7 and 15.9 bits below the 192-bit category-3
*classical* figure, and both stay well above the 128-bit *quantum* figure. The pre-existing
gap between "NIST category 3" and the core-SVP bit count is an operator decision, not a 2026
regression.

## 1. Parameter sets in scope

| Product surface | Parameter set | Where verified |
|---|---|---|
| `Algorithm::MlKem768` | ML-KEM-768 (FIPS 203: k=3, η₁=η₂=2, q=3329) | `lib-q-core/src/algorithm_registry.rs` (`security_level: 3`, "192-bit security"), `benches/lib.rs` |
| `Algorithm::MlDsa65` | ML-DSA-65 (FIPS 204: k=6, l=5, q=8380417) | `lib-q-core/src/algorithm_registry.rs` (`security_level: 3`, "192-bit security"), `benches/lib.rs` |
| GIP `SuiteV0` | ML-KEM-768 + ML-DSA-65 | GIP `sdk/CHANGELOG.md` ("`SuiteV0` (ML-KEM-768 + ML-DSA-65)") |

The estimator models match the standards' secret distributions: `schemes.Kyber768` is
`CenteredBinomial(2)` for secret and error (η=2, non-sparse), and the ML-DSA-65 MSIS instances
are `Dilithium3_MSIS_WkUnf` (n=1536, m=3072, bound 724481) and `Dilithium3_MSIS_StrUnf`
(n=1536, m=2816, bound 1048184), i.e. k·256 rows over a uniform secret in [-4,4].

## 2. Reproducing the run

* Estimator: `malb/lattice-estimator` at commit `67e4e7d7f658b572128c22698a0fb6226e1e8358`.
* Interpreter: Python 3.13 with the `passagemath-*` 10.5.49 split packages
  (`passagemath-categories`, `-flint`, `-modules`, `-objects`, `-environment`, `cysignals`);
  no monolithic Sage install is needed. `LD_LIBRARY_PATH` must point at the gcc runtime that
  ships with those wheels (`libstdc++.so.6`), otherwise `import sage.all` fails. The estimation
  path does not import `fpylll`, so nothing needs a C toolchain.
* Driver: `est.py`, reproduced verbatim below. `deny_list` drops only `bkw` and `arora-gb`
  (both hopeless at these parameters); everything else the estimator knows is run.

```python
# lattice-estimator runs for ML-KEM-768 and ML-DSA-65.
# Estimator: malb/lattice-estimator @ 67e4e7d7f658b572128c22698a0fb6226e1e8358
import sys, time
import math
from estimator import *
from estimator import schemes
from estimator.nd import CenteredBinomial, Uniform

DENY = ("bkw", "arora-gb")


def bits(cost):
    return math.log2(float(cost["rop"]))


def run(tag, fn):
    t = time.time()
    try:
        r = fn()
        best = min(bits(v) for v in r.values())
        print(f"### {tag}: min log2(rop) = {best:.2f}  ({time.time()-t:.0f}s)")
        for k, v in r.items():
            print(f"    {k}: {bits(v):.2f} bits  {dict(v)}")
    except Exception as e:
        print(f"### {tag}: ERROR {type(e).__name__}: {e}")
    sys.stdout.flush()


mode = sys.argv[1]

if mode == "kem_mat":
    run("ML-KEM-768 MLWE (MATZOV default)",
        lambda: LWE.estimate(schemes.Kyber768, deny_list=DENY))
if mode == "kem_adps":
    run("ML-KEM-768 MLWE (ADPS16)",
        lambda: LWE.estimate(schemes.Kyber768, red_cost_model=RC.ADPS16, deny_list=DENY))
if mode == "dsa_msis":
    run("ML-DSA-65 MSIS weak-unforgeability (MATZOV default)",
        lambda: SIS.estimate(schemes.Dilithium3_MSIS_WkUnf))
    run("ML-DSA-65 MSIS strong-unforgeability (MATZOV default)",
        lambda: SIS.estimate(schemes.Dilithium3_MSIS_StrUnf))
if mode == "dsa_msis_adps":
    run("ML-DSA-65 MSIS weak-unforgeability (ADPS16)",
        lambda: SIS.estimate(schemes.Dilithium3_MSIS_WkUnf, red_cost_model=RC.ADPS16))
    run("ML-DSA-65 MSIS strong-unforgeability (ADPS16)",
        lambda: SIS.estimate(schemes.Dilithium3_MSIS_StrUnf, red_cost_model=RC.ADPS16))
if mode == "dsa_mlwe":
    p = LWE.Parameters(n=256 * 5, q=8380417, Xs=Uniform(-4, 4), Xe=Uniform(-4, 4),
                       m=256 * 6, tag="ML-DSA-65 MLWE")
    print("params:", p)
    run("ML-DSA-65 MLWE (MATZOV default)", lambda: LWE.estimate(p, deny_list=DENY))
if mode == "dsa_mlwe_adps":
    p = LWE.Parameters(n=256 * 5, q=8380417, Xs=Uniform(-4, 4), Xe=Uniform(-4, 4),
                       m=256 * 6, tag="ML-DSA-65 MLWE")
    print("params:", p)
    run("ML-DSA-65 MLWE (ADPS16)", lambda: LWE.estimate(p, red_cost_model=RC.ADPS16, deny_list=DENY))
```

Invocation (`le` is the estimator checkout):

```sh
cd le
export LD_LIBRARY_PATH=<gcc-runtime-lib>/lib PYTHONPATH="$PWD"
python -u est.py kem_mat
python -u est.py kem_adps
python -u est.py dsa_msis
python -u est.py dsa_msis_adps
python -u est.py dsa_mlwe
python -u est.py dsa_mlwe_adps
```

### 2.1 Controls: the pipeline reproduces published numbers

Both controls are positive: if the harness were silently using the wrong parameter set or
skipping the MLWE side, these numbers would not come out.

1. **Published core-SVP for Kyber768.** The Kyber round-3 submission quotes 183 bits
   core-SVP classical for Kyber768 (FIPS 203 itself gives no core-SVP figure). The estimator's
   uSVP attack under `RC.ADPS16` returns β=624, i.e. 0.292·624 = **182.21 bits**. Reproduced
   within rounding. A wrong parameter set (e.g. `Kyber512`, η=3) does not land here.
2. **Published 2026/279 MLWE-vs-LWE contribution ("about 1 bit").** 2026/279 Table 2 gives
   Kyber768 contributions of **0.3 bits under C0, 0.8 under CC, 0.9 under CN**. Ogilvie's
   reference implementation (`TabOg/CodedDualAttack` @ `e2104ca`, the post-fix tree) ships the
   result pickles for the Table 5 parameters; reading them gives:

   | cost model | MLWE | LWE | gap |
   |---|---|---|---|
   | C0 | 172.31 | 172.64 | **0.33** |
   | CC | 193.71 | 194.56 | **0.85** |
   | CN | 188.56 | 189.46 | **0.90** |

   These round to 0.3/0.8/0.9 as published. The abstract's "around 1 bit" is the CC/CN
   figure; the Core-SVP gap is 0.3 bits, which is why the margin statement below uses 1.0 bit
   (the largest published contribution) rather than adding 279 and 366.

### 2.2 Raw estimator output

The commands in §2 produce the following (abridged to the attacks that matter; full output in
the run log):

```text
$ python -u est.py kem_adps
usvp                 :: rop: ≈2^182.2, red: ≈2^182.2, δ: 1.002902, β: 624, d: 1427, tag: usvp
bdd                  :: rop: ≈2^183.1, red: ≈2^182.2, svp: ≈2^181.9, β: 624, η: 622, d: 1448, tag: bdd
dual                 :: rop: ≈2^189.2, mem: ≈2^143.8, m: 719, β: 648, d: 1487, ↻: 1, tag: dual
dual_hybrid          :: rop: ≈2^174.3, red: ≈2^174.3, guess: ≈2^162.5, β: 597, p: 4, ζ: 10, t: 60, β': 597, N: ≈2^122.7, m: 768
### ML-KEM-768 MLWE (ADPS16): min log2(rop) = 174.32  (74s)

$ python -u est.py dsa_msis_adps
lattice  :: rop: ≈2^186.3, red: ≈2^186.3, sieve: ≈2^-332.2, β: 638, η: 638, ζ: 0, d: 3072, prob: 1, ↻: 1, tag: infinity
### ML-DSA-65 MSIS weak-unforgeability (ADPS16): min log2(rop) = 186.30  (9s)
lattice  :: rop: ≈2^176.1, red: ≈2^176.1, sieve: ≈2^-332.2, β: 603, η: 603, ζ: 1, d: 2815, prob: 1, ↻: 1, tag: infinity
### ML-DSA-65 MSIS strong-unforgeability (ADPS16): min log2(rop) = 176.08  (8s)

$ python -u est.py dsa_mlwe_adps
params: LWEParameters(n=1280, q=8380417, Xs=D(σ=2.58), Xe=D(σ=2.58), m=1536, tag='ML-DSA-65 MLWE')
dual_hybrid          :: rop: ≈2^180.2, red: ≈2^180.2, guess: ≈2^175.2, β: 617, p: 14, ζ: 0, t: 40, β': 617, N: ≈2^127.5, m: 1280
### ML-DSA-65 MLWE (ADPS16): min log2(rop) = 180.21  (119s)
```

## 3. Per-paper deltas

`Δ` is the change to the *binding* estimate for that parameter set, in bits, as a positive
number to subtract. A paper that does not touch the binding problem gets 0 even if it is
mathematically interesting.

| ePrint | Problem | ML-KEM-768 Δ | ML-DSA-65 Δ | Basis |
|---|---|---|---|---|
| 2026/279 | MLWE (coefficient-isometry hybrids) | **0.0–0.9** (use 1.0) | 0 on MSIS; ≤1 on MLWE key recovery, which is not the binding problem | Reproduced in §2.1; published MLWE-vs-LWE contributions for Kyber768: C0 0.3, CC 0.8, CN 0.9 |
| 2026/366 | MLWE/RLWE (enhanced hybrid decoding) | **0** (does not apply) | 0 (does not apply) | Remark 1.1 + Remark D.1 + §5 (sparse FHE sets only); see §3.1 |
| 2026/2622 | sieving (matmul) | 0 | 0 | Requires ω ≤ 9/4 − η; known algorithms give subquadratic bucket search only, no exponent change |
| 2026/2386 | MLWE/MSIS families | 0 | 0 | 2^{(½+o(1))·n/ln ln n}; at n=768/1536 the stated form evaluates to ≈2^203/2^385, above every heuristic estimate here; authors state no concrete reduction |
| 2026/2420 | Module-SIS | 0 | 0 | 2^{(1/(2b)+ξ)·n/ln ln n} with b≈1.26 for ML-DSA-65 (n=1536) → ≈2^306 |
| 2026/607 | MSIS (refined rank reduction) | 0 | **4.6** for ML-DSA-65; 3.65–6.09 across the Dilithium levels | Authors' Table 6: Dilithium-III 176.37 → 171.75 bits (-4.62); D4f + compact rank-reduction conditions |
| 2026/1048, 2117, 2166, 2186, 2565 | dual attack, provable | 0 | 0 | Provable analyses; no concrete improvement over the estimator's heuristic dual hybrid (the binding attack) |

### 3.1 2026/366 does not apply to ML-KEM (confirmation)

ML-KEM's secret is CBD(η=2): 37.5% zeros and Hamming weight ≈ 0.625·N (480 of 768 for
ML-KEM-768) — the opposite of sparse. 2026/366 states the boundary itself:

* **Remark 1.1:** "Our enhanced hybrid decoding attack has no impact on the concrete security
  of schemes such as Kyber and Dilithium, since the secrets of these schemes possess a
  relatively large Hamming weight. Under such parameter regimes, the enhanced hybrid decoding
  attack is not superior to the uSVP method."
* **Remark D.1:** the gain is zero "because the Hamming weight h is relatively large for these
  parameter sets, which makes the complexity of the hybrid attack minimized when no guessing
  is performed." Its positive results are all for sparse `B_h^-` RLWE, with the sparsity ratio
  ζ = h/λ ranging up to about 1.5; ML-KEM's h/N = 0.625 is not in that family.
* **§5:** the concrete evaluation is 16 FHE parameter sets, of which 12 fall below 128 bits,
  with reductions of 5.7–13.0 bits in the guess-and-verify variant and 4.1–12.2 bits in the
  Howgrave-Graham variant. No Kyber or ML-KEM set is evaluated.

The gain is confined to sparse ternary secrets. ML-KEM is unaffected. Confirmed.

## 4. Margin statements

`core-SVP` = the reduction-oracle exponent of the best attack, converted with 0.292·β
(classical) and 0.265·β (quantum), the convention used by the FIPS submissions. The
estimator's own `rop` is also given because its default `RC.MATZOV` includes progressive-BKZ
overhead and d4f, which is why the same β yields a larger `rop` there than under `RC.ADPS16`.

### 4.1 ML-KEM-768

Estimator output (β = BKZ block size):

| attack | `RC.ADPS16` | `RC.MATZOV` (default) |
|---|---|---|
| uSVP | 2^182.21 (β=624) | 2^204.90 (β=624) |
| BDD | 2^183.07 (β=624) | 2^201.02 (β=606) |
| dual | 2^189.22 (β=648) | 2^214.30 (β=654) |
| **dual hybrid** (best) | **2^174.32 (β=597)** | **2^196.40 (β=589)** |

**Margin statement.** ML-KEM-768's best known attack is the hybrid dual at β=597:

* core-SVP: **174.3 bits classical** (0.292·597), **158.2 bits quantum** (0.265·597).
* 2026/279 isometry gain: **−1.0 bit** (published MLWE-vs-LWE contributions for Kyber768 are
  0.3 bits under C0, 0.8 under CC, 0.9 under CN; use the largest) →
  **173.3 classical / 157.2 quantum**.
* 2026/366: **−0.0** (not applicable, §3.1). It measures a different, sparse-secret
  hybrid-decoding gain; do not add it to 279's isometry delta.
* Every other 2026 paper: **0**.
* Against the category-3 *quantum* target (128 bits): **+29.2 bits of margin**.
* Against the 192-bit *classical* figure often quoted for category 3: the best attack was
  already **17.7 bits below** before 2026 (192 − 174.3) and is **18.7 bits below** after it.
  The Kyber round-3 submission's own 183-bit core-SVP entry is the uSVP figure (182.2
  reproduced here), which is 9 bits below 192, but uSVP is not the best attack. The 2026 work
  does not create the gap.

### 4.2 ML-DSA-65

Estimator output:

| problem | `RC.ADPS16` | `RC.MATZOV` (default) |
|---|---|---|
| MSIS weak-unforgeability (bound 724481) | 2^186.30 (β=638) | 2^211.49 (β=638) |
| **MSIS strong-unforgeability** (bound 1048184) | **2^176.08 (β=603)** | **2^201.51 (β=603)** |
| MLWE key recovery (n=1280, m=1536, secret and error Uniform[-4,4]) | 2^180.21 (dual hybrid, β=617) | 2^203.77 (BDD, β=613) |

The binding constraint for signature security is MSIS strong-unforgeability, not MLWE key
recovery: the latter is 4.1 bits harder under `RC.ADPS16` (180.21 vs 176.08) and 2.3 bits
harder under the default `RC.MATZOV` (203.77 vs 201.51), so no adjustment to the MLWE side
(including anything from 2026/279 or 2026/366) can overturn the MSIS number.

**Margin statement.** ML-DSA-65's binding attack is the MSIS lattice reduction at β=603:

* core-SVP: **176.1 bits classical** (0.292·603), **159.8 bits quantum** (0.265·603).
* 2026/607 (refined rank-reduction conditions + D4f): **−4.62 bits** (authors' Table 6 for
  Dilithium-III: 176.37 → 171.75; 3.65–6.09 is the range across the three Dilithium levels)
  → **171.5 classical / 155.2 quantum**. Our reproduced baseline is 176.08 rather than the
  paper's 176.37, so the delta applied to our number gives 171.46; the paper's own absolute
  refined estimate is 171.75.
* 2026/279 and 2026/366 act on MLWE, not on MSIS, so they do not move this number.
* Every other 2026 paper: **0**.
* Against the category-3 *quantum* target (128 bits): **+27.2 bits of margin**.
* Against the 192-bit classical figure: 15.9 bits below **before** any 2026 adjustment;
  2026/607 widens that to 20.5.

## 5. Decision

No parameter change. Neither delta crosses the 128-bit quantum target, and neither creates a
classical gap that the submissions did not already have.

The concrete anchor is lib-Q's own registry: both algorithms are registered with
`security_level: 3` and the description "192-bit security"
(`lib-q-core/src/algorithm_registry.rs:65` and `:167`). Read as a core-SVP statement, that
string overstates by 18.7 bits for ML-KEM-768 and 20.5 bits for ML-DSA-65 **after** the 2026
deltas — but it already overstated by 17.7 and 15.9 bits before them, so the 2026 work does
not change whether the string is defensible. NIST's category 3 is defined by the cost of an
AES-192 key search, not by a core-SVP bit count, which is the standard resolution of that
gap; whether the product wants the string tied to the core-SVP figure instead is the
operator's call. Raising ML-KEM to ML-KEM-1024 or ML-DSA to ML-DSA-87 would move the estimate
up by tens of bits, at the cost of wire size and throughput; that trade is out of scope for
this card.

## 6. What was verified, what was inferred

Verified by running:

* every `RC.ADPS16` estimator number in §4 at estimator commit `67e4e7d` (commands in §2;
  raw output in §2.2). The `RC.MATZOV` columns are from the same driver and are not used for
  the core-SVP margin;
* the reproduction of Kyber768 uSVP = 182.21 (published 183);
* the reproduction of the 2026/279 MLWE-vs-LWE contributions from Ogilvie's shipped result
  pickles: C0 0.33, CC 0.85, CN 0.90 (published 0.3 / 0.8 / 0.9);
* the 2026/366 statements in §3.1: Remark 1.1, Remark D.1 and the sparse-FHE scope in §5
  (read from the full paper body, not the abstract);
* the parameter sets in §1 (lib-Q registry and benches; GIP `SuiteV0`).

Inferred, not verified by running:

* the deltas for 2026/2386, 2026/2420, 2026/2622 and the provable-dual papers: read from
  abstracts plus the bound's evaluation at the parameters' dimensions. None is close enough to
  the heuristic estimates to change the margin, but none was re-implemented.
* 2026/607's 4.62-bit reduction for Dilithium-III is the authors' Table 6 claim; their MSIS
  framework was not re-run here, and it is a heuristic (D4f + experimentally validated
  rank-reduction conditions). The paper's absolute 171.75-bit refined estimate and our
  171.46-bit delta-applied estimate agree to 0.3 bits.
* 2026/279's effect on ML-DSA-65's MLWE instance is not quantified by the paper; it is not the
  binding problem, so the margin statement does not depend on it.
