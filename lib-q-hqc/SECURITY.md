# Security assurance (`lib-q-hqc`)

Security posture, verification scope, and known limits for the HQC KEM crate. For an
evidence-based assessment with open findings, see
[docs/audit-package/README.md](docs/audit-package/README.md).

**Status:** not production-ready. Randomized KEM/PKE round-trip correctness, byte-exact
regression-pin KEM KAT self-consistency (F3 — self-generated vectors, not official HQC reference
data; see `kats/regression-pins/PROVENANCE.md` for a known divergence from the official
reference), and internal wall-clock self-certification (F4) are verified in-repo
(see [What is verified](#what-is-verified-in-this-repository)); accredited lab evaluation,
genuine upstream KAT conformance, and instrumented power/EM TVLA remain out of scope.

## Specification alignment

The implementation targets the [NIST HQC specification (2025-08-22)](https://pqc-hqc.org/doc/hqc_specifications_2025_08_22.pdf)
— the post-selection construction with implicit-rejection `FO_m` and `(ek, salt)` binding into `K`
and `θ` (see `src/hqc_kem.rs` and `kats/regression-pins/PROVENANCE.md`). It supersedes the earlier
[October 2024 specification](https://pqc-hqc.org/doc/hqc-specification_2024-10-30.pdf).
Cryptographic object sizes are defined in [`lib-q-types::hqc`](../lib-q-types/src/hqc.rs)
and mirrored in `params`:

| Set | N1 | N2 | OMEGA | DELTA | Public key (B) | Ciphertext (B) |
|-----|----|----|-------|-------|----------------|----------------|
| HQC-128 | 46 | 384 | 66 | 15 | 2241 | 4433 |
| HQC-192 | 56 | 640 | 100 | 16 | 4514 | 8978 |
| HQC-256 | 90 | 640 | 131 | 29 | 7237 | 14421 |

The `OMEGA` column above was fixed 2026-08-09 from 103/134 (HQC-192/256) to the
v5.0.0 reference's 100/131 (`Hqc3Params::OMEGA_R` was also fixed from 115 to the reference's 114);
those wrong values gave the secret support `(x, y)` the wrong Hamming weight, verified against the
upstream `intermediates_values` oracle in `kats/reference-intermediates/`. This is a breaking
wire-format change for HQC-192/256 keys, ciphertexts, and shared secrets — see `CHANGELOG.md`.

The HQC-192/256 public key sizes above were fixed from 4522/7245: those were
the HQC round-3 (2020 submission) values, which used a 40-byte `seed_ek` (40 + 4482 = 4522,
40 + 7205 = 7245); the v5.0.0 spec's 32-byte `seed_ek` gives 32 + 4482 = 4514 and 32 + 7205 = 7237.
HQC-128 was already migrated (2249 → 2241); HQC-192/256 were not, and the extra 8 bytes were inert
zero padding rather than data — a pure interop break, not a semantic divergence. **This is a
breaking wire-format change**: the whole public key is absorbed into `hash_h` during encapsulation,
so the ciphertext and shared secret change too for HQC-192/256; peers on `lib-q-types <= 0.0.10` do
not interoperate. At-rest keys convert losslessly by truncation (`pk_new = pk_old[..4514]` resp.
`[..7237]`) because the dropped bytes are provably zero and the retained prefix is byte-identical.

Parameter validation tests in `tests/compliance_parameter_validation.rs` and
`tests/compliance/parameter_validation.rs` check these constants against the
specification.

### Non-standard code/decoder optimizations (tracked, not adopted)

Published proposals reduce HQC key/ciphertext sizes by redesigning the error-correcting
code or decoder — e.g. ePrint [2026/656](https://eprint.iacr.org/2026/656) (a two-level
generalized concatenated code plus reliability-based errors-and-erasures decoding, up to
4.34 % smaller for NIST-1) and HARE. These change `n` and the wire sizes, so they are
**breaking, non-interoperable, and off-standard**; this crate does not implement them and
targets the NIST spec above instead. Rationale, verified figures, and the side-channel
caveat the 2026/656 authors raise for the threshold-based scheme are in
[docs/code-decoder-optimizations.md](docs/code-decoder-optimizations.md).

## Classical security margin (Information-Set Decoding literature)

HQC's IND-CCA2 security reduces to the hardness of syndrome decoding for random
quasi-cyclic codes in the sublinear-weight regime. The best known classical attacks are
Information-Set Decoding (ISD) variants (Prange, Stern, and refinements). This crate does
not implement or track ISD attack costs itself; this section records the current best
published estimate against the parameter sets above so an integrator can see where the
posture stands.

- **[eprint 2026/1498](https://eprint.iacr.org/2026/1498)** — Carrier, Hatey, Luzzi,
  Tillich, "Multilevel Amortized Gaussian Elimination in Information-Set Decoding:
  Applications to HQC and PCG" (2026). Introduces MAGE-Stern, a multilevel
  amortized-Gaussian-elimination variant of Stern's ISD algorithm that reuses partial
  pivots across search iterations. Under a consistent logic-gate cost model, MAGE-Stern
  improves the best previously known ISD attack against HQC by approximately 3 bits in
  time complexity while reducing memory complexity by about 12 bits. The paper estimates
  the **standardized HQC Category I parameter set (`Hqc1Params`, `SECURITY_LEVEL = 128`)
  at approximately 140 bits classical security, about 3 bits below its NIST security
  target** — i.e. a margin erosion, not a break. The paper's own abstract gives no
  comparably quantified single figure for HQC-192/256 (`Hqc3Params`, `Hqc5Params`); this
  crate has not independently re-derived one and treats the ~140-bit estimate as applying
  only to the Category I set named above.
- **Register of the claim:** this is a **logic-gate cost-model complexity estimate**, not
  a demonstrated break. No key recovery has been shown feasible against HQC-128 at its
  published parameters, and this crate is not aware of any implemented attack. The
  estimate narrows — it does not eliminate — the margin between HQC-128 and its intended
  NIST Category I floor.
- **This crate defers to upstream HQC's own parameter selection** and makes no
  independent bit-security claim for any parameter set beyond the table above; this
  section only records the datapoint from the cited paper so a downstream integrator
  making a Category I risk decision can find it. Whether upstream HQC's own security
  estimates already account for this attack is a standards-tracking question this crate
  defers to upstream and does not settle here.

Verdict: MARGIN-EROSION


## What is verified in this repository

| Area | Evidence |
|------|----------|
| KEM round-trip (pinned seeds) | `tests/integration_test.rs` — HQC-1/3/5 shared-secret match with fixed key and encapsulation PRNG seeds |
| KEM round-trip (varied keys, all sets) | `tests/integration_test.rs::test_kem_roundtrip_varied_keys_all_params` — many independent keypairs per parameter set |
| PKE round-trip (varied keys) | `tests/integration_test.rs::test_pke_integration`, `tests/pke_roundtrip_basic.rs` — distinct keypairs, asserted equality |
| Randomized decapsulation (stress) | `tests/random_keypair_failure_test.rs` (`#[ignore]`, on demand) — zero failures observed over large OS-random batches |
| Error-correcting codes encode/decode | `src/reed_muller.rs`, `src/reed_solomon.rs`, `src/concatenated_code.rs` unit tests — full N1-byte RM/RS/concatenated round-trip and single-error correction |
| SHAKE256 PRNG | `tests/shake256_prng_kat.rs`, `tests/sha3_hqc_kat.rs` |
| Regression-pin KEM KAT (HQC-128/192/256) | `tests/nist_kem_kat.rs` — byte-exact `pk`/`ct`/`ss`/`sk` (NIST layout) vs `kats/regression-pins/` (self-generated by this crate, NOT official HQC reference data); full `.rsp` sweep; provenance and a known divergence from the official reference in `kats/regression-pins/PROVENANCE.md`; CI `test-hqc` |
| NIST `sk` import/export | `HqcKemSecretKey::to_nist_bytes()` / `from_nist_bytes()` — wire `dk_pke ‖ sigma ‖ ek_pke`; gated in `nist_kem_kat.rs` |
| Hardened decapsulation | Feature `hardened` — `subtle` CT compare/select on implicit rejection; `tests/hardened_dudect_smoke.rs` |
| Hardened fixed-weight sampling (branchless dedup) | Feature `hardened` — `subtle`-based branchless duplicate-check in `vect_generate_random_support1`/`2`; `tests/hardened_support_sampling_isolated.rs`; `nist_kem_kat` byte-identical with `--features hardened` (see "Power/EM side channel on fixed-weight sampling" below) |
| Internal timing self-cert | `lib-q-sca-test` feature `hqc-hardened` (builds `lib-q-hqc` with `hardened`) — nine wall-clock TVLA targets; CI smoke in `algorithm-tests` |
| SIMD vs portable | `tests/simd_correctness.rs`; CI `simd-debug-tests` |
| Provider / types | `tests/basic_functionality_test.rs` |
| WASM smoke | `tests/wasm_smoke.rs` |

## What is not verified

- **Accredited or instrumented side-channel certification** — internal wall-clock TVLA
  smoke (`hqc-hardened`) is pre-laboratory screening only; no power/EM traces, no
  ~10⁶-trace TVLA, and no independent lab report.

## SIMD

AVX2 paths use bounded `unsafe` with runtime feature detection and bit-exact fallback to
portable code. See `tests/simd_correctness.rs` and [docs/simd-architecture.md](docs/simd-architecture.md).

## Implementation properties

- **Memory safety:** Rust ownership; `zeroize` on sensitive buffers when enabled.
- **Constant-time intent:** Polynomial and decoding paths are written for constant-time
  execution where the specification requires it; this is not a substitute for measurement.
- **Pure Rust:** No C/FFI in the KEM path; auditable Rust only.

## Known limitations

### Side-channel tooling

HQC is wired into [`lib-q-sca-test`](../lib-q-sca-test) via the `hqc-hardened` feature,
which builds `lib-q-hqc` with the `hardened` feature (nine wall-clock targets: keygen /
encapsulate / decapsulate × HQC-128/192/256). Results
are software timing regression evidence only; see
[side-channel self-certification](../docs/sca-self-certification.md) for boundaries vs
accredited evaluation.

### Power/EM side channel on fixed-weight sampling (partially mitigated under `hardened`)

[Hesse, Krausz, Murugananthan, Wollinger, Güneysu, "Power Reveals Timing Conceals" (ePrint
2026/1462)](https://eprint.iacr.org/2026/1462) demonstrates a practical power-analysis
key-recovery attack on HQC's fixed-weight vector sampling — the exact algorithm this crate
ports as `HqcPke::vect_generate_random_support1` / `vect_generate_random_support2`
(`src/hqc_pke.rs`; see `docs/vector-operations.md`'s posture table). Their first attack
targets support generation directly (100% key-recovery success, 900,000 distinguisher calls
against an unmasked implementation, following the Guo et al. CHES 2022 strategy); their
second targets a masked implementation's support *conversion* step with a single-trace
attack, also 100% success, by exploiting unintended share recombination. `support1` samples
the long-term secret `x`/`y` in keygen (higher severity); `support2` samples ephemeral
encryption noise `r1`/`r2`/`e` (same attack class, lower severity).

Distinct from ePrint 2026/1491, which targets the data values transferred by loads
and stores of the resulting sparse coefficient vectors, including WSV, addition,
and multiplication. Fixed addresses and branchless selection do not prevent that
power/EM leakage. The branchless dedup below is not additive secret sharing; see
the countermeasure decision in the 2026/1491 section.

**What this change implements (`hardened` feature only; default build is byte-for-byte
unchanged):**

- The duplicate-check in both samplers is now fully **branchless** — equality against every
  already-accepted value accumulates into a `subtle::Choice` with no `if` on secret data,
  using `subtle::ConstantTimeEq`/`ConditionallySelectable`. `support1`'s dedup previously had
  no masking at all (`if support[k] == support[i] { inc = 0 }`); `support2`'s dedup had a
  masked *write* but an unmasked *comparison* (`if support[j] == support[i] { found = 1 }`,
  `if found != 0 {..} else {..}`) — both branches are gone now, closing `support2`'s branch
  surface completely.
- `support1`'s rejection accept-test uses `subtle::ConstantTimeLess` instead of a native `<`,
  so the comparison resolves via `subtle`'s audited bitwise construction rather than
  compiler/target-dependent codegen.
- Output is verified byte-identical to the default path: `nist_kem_kat` (all HQC-128/192/256
  vectors) passes unchanged with `--features hardened` added, proving this is a pure
  hiding/masking change, not a spec change. A new isolated harness,
  `tests/hardened_support_sampling_isolated.rs`, calls only the sampler (not the whole KEM),
  giving a future power/EM evaluation a narrower call boundary than the existing whole-op
  `tests/hardened_dudect_smoke.rs`.

**What is deliberately NOT implemented, and why:**

- **The rejection loop's own continuation branch.** `support1` draws candidates until one is
  accepted; the `if accept { break }` that ends that inner loop *is* the loop's length, and
  the length must match the un-hardened path exactly (same XOF stream, same accepted values)
  to stay byte-identical with every KAT — a mandatory constraint for this change. No software
  transformation removes that branch without abandoning rejection sampling's output entirely
  (e.g. a fixed-trip-count oversample-and-compact redesign), which is a spec-level rewrite,
  not a hiding/masking one, and out of scope here. This is the one secret-dependent branch
  the `hardened` path still has.
- **Shuffling / hiding.** The paper found dummy-operation hiding only linearly increases the
  attack's trace requirement (weak) while shuffling fully prevented their second attack —
  correct guidance, but it targets a masked implementation's support *conversion* step over an
  already-shared secret domain, which this crate does not have (no secret-sharing/masked
  arithmetic architecture exists here at all). Applied to `support1`'s *generation* step —
  strictly sequential over one XOF stream — shuffling has no independent ordering freedom to
  exploit without changing which bytes get consumed when, which would break KAT byte-identity.
  A real hiding countermeasure would need an entropy source independent of the keygen XOF; the
  only one already in the dependency graph, `lib_q_random::new_secure_rng()`, is gated behind
  `lib-q-random/getrandom`, which neither this crate's `random` nor `hardened` feature forwards
  (verified by inspecting both Cargo.toml files) — it would return `FeatureNotAvailable` in
  every current build configuration. Wiring it up would mean trading away the no_std/WASM,
  OS-entropy-optional posture this crate otherwise holds for every other code path, for the
  `hardened` feature specifically. That is a bigger architecture decision than this change's
  scope (masking vs. hiding tradeoff, not "add fallible OS entropy to a keygen path"); left
  open for a follow-up if a maintainer decides the platform/performance budget affords it.

**Verdict: GAP — PARTIALLY ADDRESSED.** Masking implemented and verified (branchless
duplicate-check, both samplers, `hardened`-gated, byte-identical KAT). Hiding/shuffling not
implemented (reasoning above); one secret-dependent branch remains in `support1`'s rejection
loop, inherent to rejection sampling and irreducible while preserving this crate's existing
output. Power/EM instrumented measurement itself is still out of scope (no power/EM lab hardware was
available for this work) — this section describes source-level hardening, not an accredited result.

### ARM Cortex-M4 poly-mul / sampler-expansion optimizations (ePrint 2026/1450, informational)

[Jang, Shin, Kim, Hong, Kwon, "Optimizing Polynomial Multiplication and Fixed-Weight
Sampling for HQC on ARM Cortex-M4" (ePrint
2026/1450)](https://eprint.iacr.org/2026/1450) — the full PDF was fetched and read for
this assessment, not only the abstract — is a performance/engineering paper, not an
attack: it reports (i) a dirty-aware register-allocation policy (SPF) and XOR-operation
reordering for the Frobenius Additive-FFT (FAFFT) polynomial-multiplication butterfly
that cuts VMOV register-move instructions by 37.6-48.1% at an unchanged EOR count, plus
a 34%-sparser FAFFT modulus for HQC-1; (ii) a rewrite of `vect_write_support_to_vector`
(WSV) — the function that scatters a fixed-weight support (a list of *ω* positions)
into a dense bit vector, distinct from the support-generation step that produces that
list — using Cortex-M4 IT-block/`orreq` predicated instructions and 4-way unrolling,
cutting its inner-loop cost from ~22 to ~6 cycles/word; and (iii) an optional cache of
the public transforms/hash recomputed under a fixed key. All figures are measured on a
NUCLEO-L4R5ZI (Cortex-M4) board; the paper does not claim or describe an attack.

**Contribution (i), FAFFT poly-mul, is out-of-model for this crate.** Polynomial
multiplication dispatches from `vect_mul` to portable recursive Karatsuba or, on
`x86_64` with runtime AVX2, Toom-3 + Karatsuba + PCLMUL. Neither is FAFFT or shares
the paper's bit-sliced Cortex-M4 GP/VFP butterfly register-pressure profile.
The VMOV-count and sparser-modulus performance results do not transfer.

**Contribution (ii) targets `vect_write_support_to_vector` (WSV), not support
generation.** HQC first samples support positions with
`vect_generate_random_support1/2`, then WSV expands them into a coefficient vector.
libQ's WSV uses fixed loop bounds and branchless word selection; the proposed
Cortex-M4 predication/unrolling is a performance optimization of that selection.
It is **not a power/EM countermeasure**: WSV still stores sparse secret words, one
of the explicit targets in ePrint 2026/1491 Table 2. Earlier text here incorrectly
restricted that paper to rejection sampling and called WSV safe without this
qualification. Constant-time addresses/control flow do not establish safe data
transfers on the memory bus.

No target-specific assembly optimization is adopted from contribution (ii).
The crate retains its portable Rust implementation; this decision does not
mitigate WSV's load/store leakage.

**Contribution (iii), fixed-key caching, is a protocol/API-level optimization, not a
security property**, and orthogonal to (i)/(ii): it caches `H(ek)` and the forward
transforms of the public `h`/`s` under a fixed key, all public values, compared via a
full-length constant-time equality check on cache lookup (the paper states this
preserves the constant-time property; no secret is cached). This crate's public KEM
API (`encapsulate`/`decapsulate`) does not expose a fixed-key session/cache concept,
so adopting it would be an API-shape change for a specific deployment pattern (a
device repeatedly decapsulating under its own fixed key), not a drop-in optimization;
noted here for completeness and not evaluated further.

This is a performance literature assessment, not evidence that the sparse-vector
representation is safe. The load/store countermeasure decision below applies to
WSV and multiplication independently of these optimization proposals.

**Not checked:** reproducing any of the paper's cycle counts (no Cortex-M4 hardware or
ARM Thumb-2 toolchain measurement in this environment; the `thumbv7em-none-eabi`
target is only compile-checked elsewhere in this repo, per the 2026/1491
assessment); whether libQ's
`vect_generate_random_support2` (the sibling of `support1`, used for `r1`/`r2`/`e`)
has the identical duplicate-scan shape — plausible by inspection but not the subject
of this assessment; the AVX2 `gf2x.rs` path's own constant-time properties, which this
paper does not analyse either.

Verdict: INFORMATIONAL

### Formal verification

No machine-checked proof (Kani, etc.) ships with this crate. Correctness relies on tests
and manual review.

### Side-channel: load/store leakage of sparse secret vectors (ePrint 2026/1491)

**Decision (2026-12-05): neither countermeasure is adopted. Verdict:
ACCEPTED RISK for non-production research use only; NOT MITIGATED.** This does not
authorize production use or exclude a physical adversary from the assessment.
Do not deploy this implementation where an adversary can observe power/EM during
key generation, encapsulation, or decapsulation. The existing not-production-ready
status remains in force, including on the CI-built Cortex-M4-class target.

Banegas, Smith, and Zahreddine, [ePrint 2026/1491](https://eprint.iacr.org/2026/1491),
attack data-dependent load/store leakage, not just secret-dependent addresses or
branches. Their Table 2 covers `x`/`y` and `r1`/`r2`/`e` in support expansion,
addition, and multiplication. The [author-hosted full paper](https://www.cryptme.in/files/papers/load.pdf)
was read for this decision, including Sections 6.1–6.2; the ePrint PDF endpoint
returned HTTP 403 when it was requested. The reported zero-word distinguisher and key-recovery
cost are measurements/estimates for the authors' implementation, not libQ results.

**Current source and compiler evidence.** Assessed source revision:
`3ce23e208c163d2c9d0b4977a8a98c798e029bf1`. In `src/hqc_pke.rs`:

- `keygen_from_derived_seeds` samples `y`, then `x`, and computes `s = y*h + x`.
- `HqcPkeSecretKey::parse` reconstructs `y` **and a discarded `x`** into unmasked
  coefficient buffers on every decryption.
- `encrypt` samples `r2`, `e`, `r1`, and computes `u = r2*h + r1` and
  `v = Encode(m) + Truncate(r2*s + e)`. `HqcKem::decapsulate` calls both `decrypt`
  and this `encrypt` routine for re-encryption, so its ephemeral vectors matter too.
- Both fixed-weight samplers zero their output and call
  `vect_write_support_to_vector`, whose `temp_val` and stored output are unmasked.
  The `hardened` feature's selection masks do not change this representation.
- `vect_mul` now falls back to `gf2x_karatsuba::karatsuba_vect_mul_mod_xnm1`,
  **not** `schoolbook_vect_mul_mod_xnm1` (retained as an equivalence oracle).
  `full_mul` passes original low/high operand slices recursively to its
  `schoolbook_full_mul` base case; these are not random shares or transforms.
  The paper itself also attacks a schoolbook base case beneath Karatsuba.

The original assessment's schoolbook disassembly remains historical evidence,
but its claim that this function is the current fallback is superseded. The
current `.github/actions/test-hqc/action.yml` still compile-checks
`no_std,hqc128` on `thumbv7em-none-eabi`. This assessment additionally executed:

```sh
cargo rustc -p lib-q-hqc --no-default-features --features "no_std,hqc128" --target thumbv7em-none-eabi --release -- --emit=asm -C opt-level=s
```

Result: exit 0, `Finished release profile [optimized]`; rustc
`1.99.1 (58cf8f9c3 2026-10-13)`, LLVM `23.1.1`. Cargo warned that `cdylib` is
unsupported on this target; the Rust library assembly was emitted and inspected.
In `release/deps/lib_q_hqc.s`, the base case is inlined into `full_mul`:

```asm
ldrd r2, r3, [r6], #8       @ load a[i] (assembly line 20101)
strd r3, r2, [sp, #36]     @ spill its halves (20106)
ldr  r3, [sp, #36]         @ reload in per-bit loop (20117)
ldr  r2, [sp, #40]         @ reload other half (20123)
```

These are selected instructions, not a contiguous listing. The same build's
standalone schoolbook oracle has `ldrd r0, r2, [r5], #8` followed by
`strd r2, r0, [sp, #36]` and half-word reloads. Source and assembly together show
that **raw sparse words still reach the active spill path**. No masked-spill claim
is made. Assembly establishes the dataflow, not the strength of a physical signal.

**Option 1 — per-call additive masking: not adopted.** The paper's construction is
`z0 = z XOR m`, `z1 = m`, with fresh independent uniform `m`, and
`a*z = a*z0 XOR a*z1`. It does **not** unmask `z` before calling the existing
multiply: doing so recreates the vulnerable operand and potential spills.
Masking an already-materialized vector also leaves its earlier WSV stores exposed.
An end-to-end implementation would have to:

- Change `vect_sample_fixed_weight1/2` and WSV to produce shares directly, without
  a raw sparse accumulator spilling during conversion. Simply initializing `v`
  with random bits and retaining `*val |= temp_val` is algebraically wrong.
  Support conversion, share transitions on the bus, and compiler spills need
  their own analysis; uniform individual shares alone do not prove physical safety.
  The paper's masking variants are first-order; combining leakage from both
  shares remains outside that protection.
- In `keygen_from_derived_seeds`, keep `x` and `y` shared through `y*h + x`,
  recombining only the public `s`. In `encrypt`, keep `r1`, `r2`, `e` shared through
  both products and additions, recombining only ciphertext outputs.
- In secret-key `parse`/`decrypt`, avoid raw `y` and the discarded `x` stores.
  Carry shares through `u*y`, addition, and truncation. Recombination before the
  existing decoder is a separate secret-dependent boundary, not a claim that the
  decoder is masked. Cover the re-encryption path in `HqcKem::decapsulate` too.
- Supply fresh mask entropy independently of `seed_dk` and `theta`, without
  advancing their deterministic XOF streams. `decapsulate`, `decrypt`, `encrypt`,
  and the deterministic keygen entry points currently accept no mask RNG.
  Deriving repeated masks from the key or ciphertext would defeat per-call
  freshness. An explicit caller-supplied RNG design is needed for `no_std`;
  silently adding OS entropy or changing KAT stream consumption is not acceptable.

**Analytical cost, not a benchmark:** let `M` be one current full ring multiply
(portable Karatsuba, or AVX2 where selected), and `W = ceil(N/64)` limbs. Computing
each protected product sharewise adds one `M` and a `W`-limb XOR to combine its
results; delaying combination through additions/truncation keeps those shared too.

| Operation | Existing ring products | Extra products for symmetric masking |
|-----------|------------------------|--------------------------------------|
| Keygen | `y*h` | `+1 M` |
| Encapsulation / PKE encrypt | `r2*h`, `r2*s` | `+2 M` |
| Full decapsulation | `y*u`, then both re-encryption products | `+3 M` |

These counts follow from the call sites above. In addition, direct shared
construction needs fresh dense masks for `x,y` at keygen and `r1,r2,e` at encryption,
plus `y` (and `x` if its discarded reconstruction is retained) at decryption.
Each mask is `N` random bits, held in `W` limbs; a second share adds `8W` bytes per
live vector, with additional product scratch and linear XOR passes. Neither
peak RAM nor cycles has been measured. The paper's Table 5 protects only the
decryption product, not this symmetric scope, and its host C timings must not be
presented as libQ/Cortex-M4 measurements. Its refreshed stored-share variant also
requires stateful, rollback-resistant key storage; it is not a seed-key drop-in.

**Option 2 — transform-domain storage: not adopted.** Section 6.2 specifically
proposes FAFFT, not a ready-made generic NTT replacement. libQ's ring multiplication
has no FAFFT backend. This would require direct transformed sampling at the same
keygen/parse/encrypt boundaries, transformed `x,y,r1,r2,e` storage and arithmetic,
and inverse conversion only at public outputs or the separately reviewed decoder
boundary. Transforming an existing raw WSV output does not protect its stores.
The paper leaves direct fixed-weight transform-domain generation and its security
analysis open. A cached transformed key can save a forward transform per use, but
libQ currently reconstructs from a seed. Without a chosen backend, no defensible
extra field-operation or RAM count relative to `M` is available; none is claimed.

**Rationale and scope.** Neither proposal is a local representation wrapper that
meets all the requested leakage boundaries. Masking is the more direct candidate,
but needs an entropy/API contract, safe support conversion, and compiler/physical
validation; FAFFT additionally replaces the polynomial arithmetic architecture.
This section records a decision; it does not attempt a cryptographic rewrite
without its own design review. Retaining the explicitly non-production implementation
with this restriction is preferable to labeling partial masking a mitigation.
Adopted runtime cost: none; no code, key format, ciphertext, or KAT semantics change.

**Verification limits:** no power/EM traces, zero-word classification, or libQ key
recovery; no AVX2 leakage audit; no other rustc/optimization combinations. The
change recording this decision touches documentation only, so KEM/KAT behaviour
is unchanged by it. Any later implementation
must pass `cargo test -p lib-q-hqc --features alloc,hqc` (including
`nist_kem_kat` and `reference_intermediates_kat`), and inspect generated code for
support expansion, addition, and the active multiply path before claiming mitigation.

## Recommendations

**Development**

1. Run `cargo test -p lib-q-hqc --features alloc,hqc` before merging crypto changes.
2. Run Clippy with `-D warnings` on touched code.
3. Run `cargo test -p lib-q-hqc --release --features alloc,hqc,random --test nist_kem_kat` after KEM/PKE changes (uses seeded keygen; no AES DRBG required). Enable `kat-drbg` only when validating DRBG-specific reference paths.
4. Run `cargo test -p lib-q-sca-test --features hqc-hardened` after timing-sensitive changes.
5. Touching `vect_generate_random_support1`/`2`: also run `cargo test -p lib-q-hqc --release --features alloc,hqc,random,hardened --test nist_kem_kat` — the `hardened` masked/branchless rewrite must stay byte-identical, same as step 3 without the feature. `cargo test -p lib-q-hqc --release --features alloc,hqc,random --test hardened_support_sampling_isolated` (add `,hardened` to exercise the masked path) exercises the sampler in isolation.

**Deployment**

Do not use this crate for production confidentiality without your own security review
and any required external evaluation. Third-party cryptographic audit is recommended for
high-assurance deployments regardless.

## Reporting security issues

Follow the workspace [SECURITY.md](../SECURITY.md) policy (private disclosure via
GitHub security advisories or **github@enkom.dev**).

## References

- [NIST PQC project](https://csrc.nist.gov/projects/post-quantum-cryptography)
- [HQC specification (2025-08-22)](https://pqc-hqc.org/doc/hqc_specifications_2025_08_22.pdf)
- [Internal assessment](docs/audit-package/README.md)
